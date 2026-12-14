#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

mod capabilities;
mod record;

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::vec::Vec;
use core::ptr;
use core::time::Duration;
use record::{hex, Records};
use sha2::{Digest, Sha256};
use snafu::Snafu;
use uefi::boot::{self, OpenProtocolAttributes, OpenProtocolParams};
use uefi::proto::device_path::build::{self, DevicePathBuilder};
use uefi::proto::device_path::DevicePath;
use uefi::proto::loaded_image::LoadedImage;
use uefi::runtime::{self, ResetType, VariableVendor};
use uefi::{cstr16, CStr16, CString16, Status};
use uefi_observer::LoadAttempt;

const TARGET: &CStr16 = cstr16!("\\EFI\\TEST\\target.efi");
const TARGET_SHA256: &str = env!("PROBE_TARGET_SHA256");
const EXPERIMENT: &str = env!("PROBE_EXPERIMENT");

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    uefi::println!("BRPROBE panic={info}");
    boot::stall(Duration::from_secs(180));
    runtime::reset(ResetType::SHUTDOWN, Status::ABORTED, None)
}

#[uefi::entry]
fn main() -> Status {
    if let Err(error) = uefi::helpers::init() {
        return error.status();
    }
    let mut records = Records::new();
    records.emit(format_args!(
        "begin version=1 experiment={EXPERIMENT} status_bits={}",
        usize::BITS
    ));
    capabilities::observe(&mut records);
    let result = observe_policy(&mut records);
    if let Err(error) = &result {
        records.emit(format_args!("failure error={error}"));
    }
    records.finish(result.is_ok());
    boot::stall(Duration::from_secs(180));
    runtime::reset(ResetType::SHUTDOWN, Status::SUCCESS, None)
}

fn observe_policy(records: &mut Records) -> Result<(), Error> {
    let global = &VariableVendor::GLOBAL_VARIABLE;
    let database = &VariableVendor::IMAGE_SECURITY_DATABASE;
    let secure = variable(records, cstr16!("SecureBoot"), global, true)?;
    let setup = variable(records, cstr16!("SetupMode"), global, true)?;
    for (name, vendor) in [
        (cstr16!("PK"), global),
        (cstr16!("KEK"), global),
        (cstr16!("db"), database),
        (cstr16!("dbx"), database),
    ] {
        variable(records, name, vendor, false)?;
    }
    let mut entries = BTreeSet::new();
    for name in [
        cstr16!("BootCurrent"),
        cstr16!("BootOrder"),
        cstr16!("BootNext"),
    ] {
        if let Some(bytes) = variable(records, name, global, true)? {
            snafu::ensure!(bytes.len() % 2 == 0, BootVariablesSnafu);
            for pair in bytes.as_chunks::<2>().0 {
                entries.insert(u16::from_le_bytes([pair[0], pair[1]]));
            }
        }
    }
    for entry in entries {
        let name = CString16::try_from(format!("Boot{entry:04X}").as_str())
            .map_err(|_| Error::BootVariables)?;
        variable(records, &name, global, true)?;
    }
    snafu::ensure!(
        secure.as_deref() == Some(&[1]) && setup.as_deref() == Some(&[0]),
        SecureBootSnafu
    );

    let file_system = boot::get_image_file_system(boot::image_handle())
        .map_err(|error| firmware("open-filesystem", error))?;
    let mut file_system = uefi::fs::FileSystem::new(file_system);
    let metadata = file_system
        .metadata(TARGET)
        .map_err(|source| Error::TargetRead { source })?;
    snafu::ensure!(metadata.file_size() <= 16 * 1024 * 1024, TargetSizeSnafu);
    let bytes = file_system
        .read(TARGET)
        .map_err(|source| Error::TargetRead { source })?;
    let digest = hex(&Sha256::digest(&bytes));
    records.emit(format_args!(
        "target path={TARGET} bytes={} sha256={digest}",
        bytes.len()
    ));
    snafu::ensure!(digest == TARGET_SHA256, TargetIdentitySnafu);
    drop(file_system);
    let path_bytes = target_path()?;
    let path = <&DevicePath>::try_from(path_bytes.as_slice()).map_err(|_| Error::TargetPath)?;
    records.emit(format_args!("target device_path={}", hex(&path_bytes)));
    let attempt = load_policy(path)?;
    records.emit(format_args!(
        "load status={:#x} handle={} unload={} result={:?}",
        attempt.load_status,
        u8::from(attempt.handle_present),
        attempt
            .unload_status
            .map(|status| format!("{status:#x}"))
            .unwrap_or_else(|| "none".into()),
        attempt.classify()
    ));
    Ok(())
}

fn variable(
    records: &mut Records,
    name: &CStr16,
    vendor: &VariableVendor,
    include_data: bool,
) -> Result<Option<Vec<u8>>, Error> {
    match runtime::get_variable_boxed(name, vendor) {
        Ok((bytes, attributes)) => {
            records.emit(format_args!(
                "variable name={name} status=0 attributes={:#x} bytes={} sha256={}",
                attributes.bits(),
                bytes.len(),
                hex(&Sha256::digest(&bytes))
            ));
            if include_data {
                records.emit(format_args!(
                    "variable_data name={name} hex={}",
                    hex(&bytes)
                ));
            }
            Ok(Some(bytes.into_vec()))
        }
        Err(error) => {
            records.emit(format_args!(
                "variable name={name} status={:#x}",
                error.status().0
            ));
            if error.status() == Status::NOT_FOUND {
                Ok(None)
            } else {
                Err(firmware("read-variable", error))
            }
        }
    }
}

fn target_path() -> Result<Vec<u8>, Error> {
    let loaded = boot::open_protocol_exclusive::<LoadedImage>(boot::image_handle())
        .map_err(|error| firmware("open-parent-image", error))?;
    let device = loaded.device().ok_or(Error::TargetPath)?;
    drop(loaded);
    // SAFETY: Reading this device path does not disconnect its filesystem driver.
    let path = unsafe {
        boot::open_protocol::<DevicePath>(
            OpenProtocolParams {
                handle: device,
                agent: boot::image_handle(),
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    }
    .map_err(|error| firmware("open-device-path", error))?;
    let mut bytes = Vec::new();
    let mut builder = DevicePathBuilder::with_vec(&mut bytes);
    for node in path.node_iter() {
        builder = builder.push(&node).map_err(|_| Error::TargetPath)?;
    }
    builder
        .push(&build::media::FilePath { path_name: TARGET })
        .map_err(|_| Error::TargetPath)?
        .finalize()
        .map_err(|_| Error::TargetPath)?;
    Ok(bytes)
}

fn load_policy(path: &DevicePath) -> Result<LoadAttempt, Error> {
    let system = uefi::table::system_table_raw().ok_or(Error::Services)?;
    // SAFETY: The entry point initialized the live system table and boot services remain active.
    let services = unsafe { system.as_ref().boot_services };
    // SAFETY: A nonnull boot-services table remains firmware-owned for this complete operation.
    let services = unsafe { services.as_ref() }.ok_or(Error::Services)?;
    let mut child = ptr::null_mut();
    // SAFETY: The complete path and parent stay valid; firmware owns the output image handle.
    let status = unsafe {
        (services.load_image)(
            false.into(),
            boot::image_handle().as_ptr(),
            path.as_ffi_ptr().cast(),
            ptr::null(),
            0,
            &mut child,
        )
    };
    let unload_status = if child.is_null() {
        None
    } else {
        // SAFETY: LoadImage returned this handle. Every nonnull output gets exactly one unload.
        Some(unsafe { (services.unload_image)(child) }.0)
    };
    Ok(LoadAttempt {
        load_status: status.0,
        handle_present: !child.is_null(),
        unload_status,
    })
}

fn firmware(operation: &'static str, error: uefi::Error) -> Error {
    Error::Firmware {
        operation,
        status: error.status(),
    }
}

#[derive(Debug, Snafu)]
enum Error {
    #[snafu(display("Secure-Boot-is-not-enabled-outside-Setup-Mode"))]
    SecureBoot,
    #[snafu(display("Invalid-boot-selection-variables"))]
    BootVariables,
    #[snafu(display("Cannot-read-target: {source:?}"))]
    TargetRead { source: uefi::fs::Error },
    #[snafu(display("Target-exceeds-16-MiB-limit"))]
    TargetSize,
    #[snafu(display("Target-digest-does-not-match"))]
    TargetIdentity,
    #[snafu(display("Cannot-construct-target-device-path"))]
    TargetPath,
    #[snafu(display("Boot-services-unavailable"))]
    Services,
    #[snafu(display("{operation}-status-{status:?}"))]
    Firmware {
        operation: &'static str,
        status: Status,
    },
}
