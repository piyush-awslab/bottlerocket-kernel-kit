use alloc::vec::Vec;
use br_bootloader::kernel::VerifiedKernel;
use core::ptr;
use sha2::{Digest, Sha256};
use snafu::Snafu;
use uefi::boot;
use uefi::proto::loaded_image::LoadedImage;
use uefi::proto::tcg::v2::{HashLogExtendEventFlags, PcrEventInputs, Tcg};
use uefi::proto::tcg::{AlgorithmId, EventType, PcrIndex};
use uefi::{Handle, Status};
use uefi_raw::protocol::loaded_image::LoadedImageProtocol;

#[derive(Debug)]
pub struct Measurement {
    handle: Handle,
}
impl Measurement {
    pub fn begin(kernel: &VerifiedKernel) -> Result<Option<Self>, Error> {
        let handle = match boot::get_handle_for_protocol::<Tcg>() {
            Ok(handle) => handle,
            Err(error) if error.status() == Status::NOT_FOUND => return Ok(None),
            Err(error) => return Err(firmware("locate TCG2", error)),
        };
        let measurement = Self { handle };
        snafu::ensure!(
            measurement.snapshot(kernel)? == 0,
            error::AlreadyMeasuredSnafu
        );
        Ok(Some(measurement))
    }
    pub fn finish(self, child: Handle, kernel: &VerifiedKernel, path: &[u8]) -> Result<(), Error> {
        snafu::ensure!(self.snapshot(kernel)? == 0, error::AlreadyMeasuredSnafu);
        let loaded = boot::open_protocol_exclusive::<LoadedImage>(child)
            .map_err(|e| firmware("open loaded kernel for measurement", e))?;
        // SAFETY: LoadedImage is repr(transparent) over this exact uefi-raw protocol.
        let raw = unsafe { &*ptr::from_ref(&*loaded).cast::<LoadedImageProtocol>() };
        let location = raw.image_base as u64;
        let length = raw.image_size;
        drop(loaded);
        let mut data = Vec::new();
        data.extend_from_slice(&location.to_le_bytes());
        data.extend_from_slice(&length.to_le_bytes());
        data.extend_from_slice(&kernel.preferred_image_base().to_le_bytes());
        data.extend_from_slice(&(path.len() as u64).to_le_bytes());
        data.extend_from_slice(path);
        let event = PcrEventInputs::new_in_box(
            PcrIndex(4),
            EventType::EFI_BOOT_SERVICES_APPLICATION,
            &data,
        )
        .map_err(|e| firmware("construct kernel image event", e))?;
        let mut tcg = boot::open_protocol_exclusive::<Tcg>(self.handle)
            .map_err(|e| firmware("open TCG2 for kernel measurement", e))?;
        tcg.hash_log_extend_event(
            HashLogExtendEventFlags::PE_COFF_IMAGE,
            kernel.bytes(),
            &event,
        )
        .map_err(|e| firmware("measure kernel PE image", e))?;
        drop(tcg);
        snafu::ensure!(self.snapshot(kernel)? == 1, error::EventCountSnafu);
        Ok(())
    }
    fn snapshot(&self, kernel: &VerifiedKernel) -> Result<usize, Error> {
        let mut tcg = boot::open_protocol_exclusive::<Tcg>(self.handle)
            .map_err(|e| firmware("open TCG2 event log", e))?;
        let log = tcg
            .get_event_log_v2()
            .map_err(|e| firmware("read TCG2 event log", e))?;
        snafu::ensure!(!log.is_truncated(), error::TruncatedSnafu);
        let mut count = 0;
        let mut replay = [0u8; 32];
        for event in log.iter() {
            if event.pcr_index() != PcrIndex(4) || event.event_type() == EventType::NO_ACTION {
                continue;
            }
            let digest = event
                .digests()
                .into_iter()
                .find(|(algorithm, _)| *algorithm == AlgorithmId::SHA256)
                .ok_or(Error::Unsupported)?
                .1;
            snafu::ensure!(digest.len() == 32, error::UnsupportedSnafu);
            if event.event_type() == EventType::EFI_BOOT_SERVICES_APPLICATION
                && digest == kernel.authenticode_sha256()
            {
                count += 1;
            }
            let mut hash = Sha256::new();
            hash.update(replay);
            hash.update(digest);
            replay = hash.finalize().into();
        }
        snafu::ensure!(read_pcr4(&mut tcg)? == replay, error::ReplaySnafu);
        Ok(count)
    }
}
fn read_pcr4(tcg: &mut Tcg) -> Result<[u8; 32], Error> {
    let request = [
        0x80, 0x01, 0, 0, 0, 20, 0, 0, 0x01, 0x7e, 0, 0, 0, 1, 0, 0x0b, 3, 0x10, 0, 0,
    ];
    let mut response = [0u8; 128];
    tcg.submit_command(&request, &mut response)
        .map_err(|e| firmware("read TPM SHA256 PCR4", e))?;
    snafu::ensure!(
        response.get(6..10) == Some(&[0, 0, 0, 0])
            && response.get(14..30)
                == Some(&[0, 0, 0, 1, 0, 0x0b, 3, 0x10, 0, 0, 0, 0, 0, 1, 0, 32]),
        error::UnsupportedSnafu
    );
    response
        .get(30..62)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Error::Unsupported)
}
fn firmware(operation: &'static str, error: uefi::Error) -> Error {
    Error::Firmware {
        operation,
        status: error.status(),
    }
}
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum Error {
    #[snafu(display("Kernel was already measured by firmware"))]
    AlreadyMeasured,
    #[snafu(display("Kernel image event did not occur exactly once"))]
    EventCount,
    #[snafu(display("Firmware TPM event log is truncated"))]
    Truncated,
    #[snafu(display("Firmware TPM event log does not replay to PCR4"))]
    Replay,
    #[snafu(display("Unsupported TPM SHA256 PCR4 response or event"))]
    Unsupported,
    #[snafu(display("Firmware failed to {operation}: {status:?}"))]
    Firmware {
        operation: &'static str,
        status: Status,
    },
}
