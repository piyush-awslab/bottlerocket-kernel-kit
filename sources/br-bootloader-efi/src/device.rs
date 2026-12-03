use alloc::vec::Vec;
use br_bootloader::disk::{BlockDevice, DiskGeometry, Partition};
use snafu::Snafu;
use uefi::boot::{self, OpenProtocolAttributes, OpenProtocolParams, ScopedProtocol};
use uefi::proto::device_path::build::{self, DevicePathBuilder};
use uefi::proto::device_path::media::{PartitionFormat, PartitionSignature};
use uefi::proto::device_path::{DevicePath, DeviceSubType, DeviceType};
use uefi::proto::loaded_image::LoadedImage;
use uefi::proto::media::block::BlockIO;
use uefi::{cstr16, Guid, Handle, Status};

#[derive(Debug)]
pub struct Origin {
    pub disk: Disk,
    path: Vec<u8>,
}
impl Origin {
    pub fn discover() -> Result<Self, Error> {
        let loaded = boot::open_protocol_exclusive::<LoadedImage>(boot::image_handle())
            .map_err(|e| firmware("open loader image", e))?;
        let esp = loaded.device().ok_or(Error::Origin)?;
        drop(loaded);
        let path = device_path(esp).map_err(|e| firmware("open ESP device path", e))?;
        let mut prefix = Vec::new();
        let mut builder = DevicePathBuilder::with_vec(&mut prefix);
        let mut ancestors = 0;
        let mut partition_seen = false;
        for node in path.node_iter() {
            if partition_seen {
                return Err(Error::Origin);
            }
            if node.full_type() == (DeviceType::MEDIA, DeviceSubType::MEDIA_HARD_DRIVE) {
                partition_seen = true;
            } else {
                builder = builder.push(&node).map_err(|_| Error::Origin)?;
                ancestors += 1;
            }
        }
        snafu::ensure!(partition_seen && ancestors > 0, error::OriginSnafu);
        builder.finalize().map_err(|_| Error::Origin)?;
        drop(path);
        let mut selected = None;
        for handle in
            boot::find_handles::<BlockIO>().map_err(|e| firmware("enumerate block devices", e))?
        {
            let path = match device_path(handle) {
                Ok(path) => path,
                Err(error) if error.status() == Status::UNSUPPORTED => continue,
                Err(error) => return Err(firmware("open block device path", error)),
            };
            if path.as_bytes() == prefix {
                snafu::ensure!(selected.is_none(), error::AmbiguousSnafu);
                selected = Some(handle);
            }
        }
        let handle = selected.ok_or(Error::Origin)?;
        let protocol = boot::open_protocol_exclusive::<BlockIO>(handle)
            .map_err(|e| firmware("open originating disk", e))?;
        let media = protocol.media();
        let alignment = usize::try_from(media.io_align())
            .map_err(|_| Error::Media)?
            .max(1);
        snafu::ensure!(
            media.is_media_present()
                && !media.is_logical_partition()
                && !media.is_read_only()
                && media.block_size().is_power_of_two()
                && alignment.is_power_of_two(),
            error::MediaSnafu
        );
        let disk = Disk {
            media_id: media.media_id(),
            geometry: DiskGeometry {
                logical_block_bytes: media.block_size(),
                last_block: media.last_block(),
            },
            alignment,
            protocol,
        };
        Ok(Self { disk, path: prefix })
    }
    pub fn into_parts(self) -> (Disk, Vec<u8>) {
        (self.disk, self.path)
    }
}
fn device_path(handle: Handle) -> uefi::Result<ScopedProtocol<DevicePath>> {
    // SAFETY: Discovery only reads paths and never disconnects or changes a controller.
    // Exclusive access would disconnect partition drivers and invalidate enumerated handles.
    unsafe {
        boot::open_protocol(
            OpenProtocolParams {
                handle,
                agent: boot::image_handle(),
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    }
}
pub fn kernel_path(origin: &[u8], boot: Partition) -> Result<Vec<u8>, Error> {
    let origin = <&DevicePath>::try_from(origin).map_err(|_| Error::Origin)?;
    let mut bytes = Vec::new();
    let mut builder = DevicePathBuilder::with_vec(&mut bytes);
    for node in origin.node_iter() {
        builder = builder.push(&node).map_err(|_| Error::Origin)?;
    }
    builder
        .push(&build::media::HardDrive {
            partition_number: boot.number(),
            partition_start: boot.first_block(),
            partition_size: boot
                .last_block()
                .checked_sub(boot.first_block())
                .and_then(|n| n.checked_add(1))
                .ok_or(Error::Origin)?,
            partition_signature: PartitionSignature::Guid(Guid::from_bytes(
                boot.uuid().gpt_bytes(),
            )),
            partition_format: PartitionFormat::GPT,
        })
        .map_err(|_| Error::Origin)?
        .push(&build::media::FilePath {
            path_name: cstr16!("\\vmlinuz"),
        })
        .map_err(|_| Error::Origin)?
        .finalize()
        .map_err(|_| Error::Origin)?;
    Ok(bytes)
}
#[derive(Debug)]
pub struct Disk {
    protocol: ScopedProtocol<BlockIO>,
    media_id: u32,
    geometry: DiskGeometry,
    alignment: usize,
}
impl BlockDevice for Disk {
    type Error = Error;
    fn geometry(&self) -> DiskGeometry {
        self.geometry
    }
    fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> Result<(), Error> {
        let mut aligned = Aligned::new(out.len(), self.alignment)?;
        self.protocol
            .read_blocks(self.media_id, lba, aligned.bytes_mut())
            .map_err(|e| firmware("read disk blocks", e))?;
        out.copy_from_slice(aligned.bytes_mut());
        Ok(())
    }
    fn write_blocks(&mut self, lba: u64, bytes: &[u8]) -> Result<(), Error> {
        let mut aligned = Aligned::new(bytes.len(), self.alignment)?;
        aligned.bytes_mut().copy_from_slice(bytes);
        self.protocol
            .write_blocks(self.media_id, lba, aligned.bytes_mut())
            .map_err(|e| firmware("write disk blocks", e))
    }
    fn flush(&mut self) -> Result<(), Error> {
        self.protocol
            .flush_blocks()
            .map_err(|e| firmware("flush disk blocks", e))
    }
}
struct Aligned {
    storage: Vec<u8>,
    offset: usize,
    length: usize,
}
impl Aligned {
    fn new(length: usize, alignment: usize) -> Result<Self, Error> {
        let capacity = length.checked_add(alignment - 1).ok_or(Error::Media)?;
        let mut storage = Vec::new();
        storage
            .try_reserve_exact(capacity)
            .map_err(|_| Error::Allocation)?;
        storage.resize(capacity, 0);
        let offset = storage.as_ptr().align_offset(alignment);
        snafu::ensure!(
            offset <= capacity && length <= capacity - offset,
            error::MediaSnafu
        );
        Ok(Self {
            storage,
            offset,
            length,
        })
    }
    fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.storage[self.offset..self.offset + self.length]
    }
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
    #[snafu(display("Cannot resolve the loader ESP to its physical disk"))]
    Origin,
    #[snafu(display("Multiple physical disks have the loader's ancestor device path"))]
    Ambiguous,
    #[snafu(display("Unsupported or unavailable disk media"))]
    Media,
    #[snafu(display("Cannot allocate aligned disk buffer"))]
    Allocation,
    #[snafu(display("Firmware failed to {operation}: {status:?}"))]
    Firmware {
        operation: &'static str,
        status: Status,
    },
}
