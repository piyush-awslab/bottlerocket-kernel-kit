#![no_main]
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
extern crate alloc;
mod device;
mod initrd;
mod measurement;
mod security;
mod trust;
use alloc::vec::Vec;
use br_bootloader::boot::{load_payload, Trust};
use br_bootloader::disk::BootDisk;
use br_bootloader::kernel::Architecture;
use core::error::Error as _;
use core::time::Duration;
use snafu::Snafu;
use uefi::boot;
use uefi::proto::device_path::DevicePath;
use uefi::proto::loaded_image::LoadedImage;
use uefi::runtime::{self, ResetType, VariableVendor};
use uefi::{cstr16, Status};

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    runtime::reset(ResetType::COLD, Status::ABORTED, None)
}
#[uefi::entry]
fn main() -> Status {
    if let Err(error) = uefi::helpers::init() {
        runtime::reset(ResetType::COLD, error.status(), None);
    }
    uefi::println!("BRBOOT loader-version=1");
    match run() {
        Ok(()) => uefi::println!("BRBOOT kernel-returned"),
        Err(error) => {
            uefi::println!("BRBOOT failure: {}", error);
            let mut source = error.source();
            while let Some(error) = source {
                uefi::println!("BRBOOT caused-by: {}", error);
                source = error.source();
            }
        }
    }
    boot::stall(Duration::from_secs(30));
    runtime::reset(ResetType::COLD, Status::ABORTED, None)
}
fn run() -> Result<(), Error> {
    let mut value = [0u8; 1];
    let secure_boot = match runtime::get_variable(
        cstr16!("SecureBoot"),
        &VariableVendor::GLOBAL_VARIABLE,
        &mut value,
    ) {
        Ok(([value @ 0..=1], _)) => *value,
        Ok(_) => return Err(Error::Options),
        Err(error) if error.status() == Status::NOT_FOUND => 0,
        Err(error) => {
            return Err(Error::Firmware {
                operation: "read SecureBoot",
                status: error.status(),
            })
        }
    };
    uefi::println!("BRBOOT SecureBoot={}", secure_boot);
    let dbx =
        match runtime::get_variable_boxed(cstr16!("dbx"), &VariableVendor::IMAGE_SECURITY_DATABASE)
        {
            Ok((bytes, _)) => bytes.into_vec(),
            Err(error) if error.status() == Status::NOT_FOUND => Vec::new(),
            Err(error) => {
                return Err(Error::Firmware {
                    operation: "read dbx",
                    status: error.status(),
                })
            }
        };
    let trust = trust::Trust::embedded().map_err(|source| Error::Trust { source })?;
    let (device, origin) = device::Origin::discover()
        .map_err(|source| Error::Device { source })?
        .into_parts();
    let disk = BootDisk::open(device).map_err(|source| Error::Disk { source })?;
    #[cfg(target_arch = "x86_64")]
    let architecture = Architecture::X86_64;
    #[cfg(target_arch = "aarch64")]
    let architecture = Architecture::Aarch64;
    let payload = load_payload(
        disk,
        Trust {
            config_key: &trust.config_key,
            vendor_certificate: &trust.vendor_certificate,
        },
        &dbx,
        architecture,
    )
    .map_err(|source| Error::Payload { source })?;
    uefi::println!(
        "BRBOOT selected={} retry={:?}",
        payload.boot_partition().uuid(),
        payload.retry_commit()
    );
    let path = device::kernel_path(&origin, payload.boot_partition())
        .map_err(|source| Error::Device { source })?;
    let device_path = <&DevicePath>::try_from(path.as_slice()).map_err(|_| Error::Options)?;
    let command_line: Vec<u16> = payload
        .command_line()
        .encode_utf16()
        .chain(core::iter::once(0))
        .collect();
    let options_bytes = command_line
        .len()
        .checked_mul(2)
        .and_then(|bytes| u32::try_from(bytes).ok())
        .ok_or(Error::Options)?;
    let _initrd = payload
        .bootconfig()
        .map(initrd::Initrd::install)
        .transpose()
        .map_err(|status| Error::Firmware {
            operation: "install bootconfig LoadFile2",
            status,
        })?;
    let measurement = measurement::Measurement::begin(payload.kernel())
        .map_err(|source| Error::Measurement { source })?;
    let child = security::load(payload.kernel(), device_path)
        .map_err(|source| Error::Security { source })?;
    uefi::println!("BRBOOT kernel-loaded callback-restored=true");
    if let Some(measurement) = measurement {
        measurement
            .finish(child, payload.kernel(), &path)
            .map_err(|source| Error::Measurement { source })?;
        uefi::println!("BRBOOT kernel-measurements=1 PCR4-replay=true");
    }
    {
        let mut loaded =
            boot::open_protocol_exclusive::<LoadedImage>(child).map_err(|e| Error::Firmware {
                operation: "open loaded kernel",
                status: e.status(),
            })?;
        // SAFETY: Owned UTF-16 options, payload and initrd protocol outlive StartImage.
        unsafe {
            loaded.set_load_options(command_line.as_ptr().cast(), options_bytes);
        }
    }
    uefi::println!("BRBOOT StartImage");
    let result = boot::start_image(child);
    boot::unload_image(child).map_err(|e| Error::Firmware {
        operation: "unload returned kernel",
        status: e.status(),
    })?;
    result.map_err(|e| Error::Firmware {
        operation: "start verified kernel",
        status: e.status(),
    })
}
#[derive(Debug, Snafu)]
#[snafu(module)]
enum Error {
    #[snafu(display("Invalid firmware handoff options"))]
    Options,
    #[snafu(display("Cannot load embedded public trust"))]
    Trust { source: trust::Error },
    #[snafu(display("Cannot access originating boot disk"))]
    Device { source: device::Error },
    #[snafu(display("Cannot validate boot disk GPT"))]
    Disk {
        source: br_bootloader::disk::OpenError<device::Error>,
    },
    #[snafu(display("Cannot authenticate selected boot payload"))]
    Payload {
        source: br_bootloader::boot::LoadError<device::Error>,
    },
    #[snafu(display("Cannot hand verified kernel to firmware"))]
    Security { source: security::Error },
    #[snafu(display("Cannot preserve kernel TPM measurement"))]
    Measurement { source: measurement::Error },
    #[snafu(display("Firmware failed to {operation}: {status:?}"))]
    Firmware {
        operation: &'static str,
        status: Status,
    },
}
