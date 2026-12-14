use super::{BlockDevice, CommittedAttempt, DiskGeometry, PartUuid, Partition, RetryCommit};
use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::error::Error;
use ext4_view::{Ext4, Ext4Error, Ext4Read, FileType};
use snafu::Snafu;

/// The supported files in a BOOT filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootFile {
    Config,
    ConfigSignature,
    Kernel,
}

impl BootFile {
    fn path(self) -> &'static str {
        match self {
            Self::Config => "/grub/grub.cfg",
            Self::ConfigSignature => "/grub/grub.cfg.sig",
            Self::Kernel => "/vmlinuz",
        }
    }

    fn limit(self) -> u64 {
        match self {
            Self::Config | Self::ConfigSignature => 64 * 1024,
            Self::Kernel => 256 * 1024 * 1024,
        }
    }
}

/// One committed attempt with fixed-file access to its BOOT and PRIVATE.
pub struct MountedAttempt<D> {
    device: Rc<RefCell<D>>,
    geometry: DiskGeometry,
    boot_partition: Partition,
    private_partition: Option<Partition>,
    boot: Ext4,
    private: Option<Ext4>,
    durability: RetryCommit,
}

impl<D> core::fmt::Debug for MountedAttempt<D> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MountedAttempt")
            .field("boot_partition", &self.boot_partition)
            .field("private_partition", &self.private_partition)
            .field("durability", &self.durability)
            .finish_non_exhaustive()
    }
}

impl<D: BlockDevice + 'static> MountedAttempt<D> {
    pub(super) fn new(attempt: CommittedAttempt<D>) -> Result<Self, FileError> {
        let geometry = attempt.device.geometry();
        let device = Rc::new(RefCell::new(attempt.device));
        let boot = mount(Rc::clone(&device), geometry, attempt.boot)?;
        Ok(Self {
            device,
            geometry,
            boot_partition: attempt.boot,
            private_partition: attempt.private,
            boot,
            private: None,
            durability: attempt.durability,
        })
    }

    pub fn boot_partuuid(&self) -> PartUuid {
        self.boot_partition.uuid
    }

    pub fn retry_commit(&self) -> RetryCommit {
        self.durability
    }

    /// Reads a bounded regular file from the selected BOOT.
    pub fn read_boot(&self, file: BootFile) -> Result<Vec<u8>, FileError> {
        read_file(&self.boot, file.path(), file.limit())
    }

    /// Returns the PRIVATE bootconfig bytes without interpreting their contents.
    pub fn read_bootconfig(&mut self) -> Result<Option<Vec<u8>>, FileError> {
        let private = match &self.private {
            Some(private) => private,
            None => {
                let Some(partition) = self.private_partition else {
                    return Ok(None);
                };
                self.private
                    .insert(mount(Rc::clone(&self.device), self.geometry, partition)?)
            }
        };
        match read_file(private, "/bootconfig.data", 16 * 1024 * 1024) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(FileError::Read {
                source: Ext4Error::NotFound,
                ..
            }) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

fn mount<D: BlockDevice + 'static>(
    device: Rc<RefCell<D>>,
    geometry: DiskGeometry,
    partition: Partition,
) -> Result<Ext4, FileError> {
    let mut reader = PartitionReader {
        device,
        geometry,
        partition,
        scratch: vec![0; geometry.logical_block_bytes as usize],
    };
    let mut superblock = [0; 1024];
    reader
        .read(1024, &mut superblock)
        .map_err(|source| FileError::Mount {
            partition: partition.uuid,
            source: Ext4Error::Io(source),
        })?;
    let partition_bytes = partition
        .last_block
        .checked_sub(partition.first_block)
        .and_then(|blocks| blocks.checked_add(1))
        .and_then(|blocks| blocks.checked_mul(u64::from(geometry.logical_block_bytes)));
    if !within_mount_limits(&superblock, partition_bytes) {
        return Err(FileError::FilesystemResources {
            partition: partition.uuid,
        });
    }
    Ext4::load(Box::new(reader)).map_err(|source| FileError::Mount {
        partition: partition.uuid,
        source,
    })
}

// ext4-view allocates its group table before the bounded group-descriptor reads. This
// resource prefilter runs first; ext4-view still owns format and checksum validation.
fn within_mount_limits(superblock: &[u8; 1024], partition_bytes: Option<u64>) -> bool {
    const BLOCK_COUNT_LOW: usize = 0x04;
    const FIRST_DATA_BLOCK: usize = 0x14;
    const LOG_BLOCK_SIZE: usize = 0x18;
    const BLOCKS_PER_GROUP: usize = 0x20;
    const BLOCK_COUNT_HIGH: usize = 0x150;
    const MAX_GROUPS: u64 = 4096;
    let field = |offset| {
        let mut bytes = [0; 4];
        bytes.copy_from_slice(&superblock[offset..offset + 4]);
        u32::from_le_bytes(bytes)
    };
    let blocks = (u64::from(field(BLOCK_COUNT_HIGH)) << 32) | u64::from(field(BLOCK_COUNT_LOW));
    let block_bytes = 1024_u64.checked_shl(field(LOG_BLOCK_SIZE));
    let fs_bytes = block_bytes.and_then(|size| blocks.checked_mul(size));
    let groups = blocks
        .checked_sub(u64::from(field(FIRST_DATA_BLOCK)))
        .zip(core::num::NonZeroU64::new(u64::from(field(
            BLOCKS_PER_GROUP,
        ))))
        .map(|(blocks, per_group)| blocks.div_ceil(per_group.get()));
    block_bytes.is_some_and(|size| (1024..=65536).contains(&size))
        && fs_bytes
            .zip(partition_bytes)
            .is_some_and(|(fs, partition)| fs <= partition)
        && groups.is_some_and(|groups| groups <= MAX_GROUPS)
}

fn read_file(fs: &Ext4, path: &'static str, limit: u64) -> Result<Vec<u8>, FileError> {
    let metadata = fs
        .symlink_metadata(path)
        .map_err(|source| FileError::Read { path, source })?;
    if metadata.file_type() != FileType::Regular {
        return Err(FileError::NotRegular { path });
    }
    let mut file = fs
        .open(path)
        .map_err(|source| FileError::Read { path, source })?;
    let length = file.metadata().len();
    if length > limit {
        return Err(FileError::TooLarge {
            path,
            length,
            limit,
        });
    }
    let length = usize::try_from(length).map_err(|_| FileError::TooLarge {
        path,
        length,
        limit,
    })?;
    let mut bytes = vec![0; length];
    let mut remaining = bytes.as_mut_slice();
    while !remaining.is_empty() {
        let read = file
            .read_bytes(remaining)
            .map_err(|source| FileError::Read { path, source })?;
        if read == 0 {
            return Err(FileError::Truncated { path });
        }
        remaining = &mut remaining[read..];
    }
    Ok(bytes)
}

#[derive(Debug)]
struct PartitionReader<D> {
    device: Rc<RefCell<D>>,
    geometry: DiskGeometry,
    partition: Partition,
    scratch: Vec<u8>,
}

impl<D: BlockDevice> PartitionReader<D> {
    fn read_partition(
        &mut self,
        offset: u64,
        mut out: &mut [u8],
    ) -> Result<(), PartitionReadError<D::Error>> {
        let block_bytes = u64::from(self.geometry.logical_block_bytes);
        let length = self
            .partition
            .last_block
            .checked_sub(self.partition.first_block)
            .and_then(|blocks| blocks.checked_add(1))
            .and_then(|blocks| blocks.checked_mul(block_bytes))
            .ok_or(PartitionReadError::Bounds {
                offset,
                length: out.len(),
            })?;
        let end = u64::try_from(out.len())
            .ok()
            .and_then(|length| offset.checked_add(length));
        if end.is_none_or(|end| end > length)
            || self.partition.last_block > self.geometry.last_block
        {
            return Err(PartitionReadError::Bounds {
                offset,
                length: out.len(),
            });
        }
        let mut device = self
            .device
            .try_borrow_mut()
            .map_err(|_| PartitionReadError::Busy)?;
        let mut lba = self.partition.first_block + offset / block_bytes;
        let mut skip =
            usize::try_from(offset % block_bytes).map_err(|_| PartitionReadError::Bounds {
                offset,
                length: out.len(),
            })?;
        while !out.is_empty() {
            if skip == 0 && out.len() >= self.scratch.len() {
                let whole_blocks = out.len() / self.scratch.len();
                let (whole, rest) = out.split_at_mut(whole_blocks * self.scratch.len());
                device
                    .read_blocks(lba, whole)
                    .map_err(|source| PartitionReadError::Read { lba, source })?;
                lba += u64::try_from(whole_blocks).map_err(|_| PartitionReadError::Bounds {
                    offset,
                    length: rest.len(),
                })?;
                out = rest;
            } else {
                device
                    .read_blocks(lba, &mut self.scratch)
                    .map_err(|source| PartitionReadError::Read { lba, source })?;
                let count = out.len().min(self.scratch.len() - skip);
                let (part, rest) = out.split_at_mut(count);
                part.copy_from_slice(&self.scratch[skip..skip + count]);
                out = rest;
                skip = 0;
                lba += 1;
            }
        }
        Ok(())
    }
}

impl<D: BlockDevice> Ext4Read for PartitionReader<D> {
    fn read(
        &mut self,
        offset: u64,
        out: &mut [u8],
    ) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
        self.read_partition(offset, out)
            .map_err(|error| Box::new(error) as _)
    }
}

#[derive(Debug, Snafu)]
#[snafu(module)]
enum PartitionReadError<E: Error + 'static> {
    #[snafu(display("Read of {length} bytes at offset {offset} exceeds partition bounds"))]
    Bounds { offset: u64, length: usize },
    #[snafu(display("Block device is already borrowed"))]
    Busy,
    #[snafu(display("Cannot read partition block {lba}"))]
    Read { lba: u64, source: E },
}

#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum FileError {
    #[snafu(display("Cannot mount partition {partition}"))]
    Mount {
        partition: PartUuid,
        source: Ext4Error,
    },
    #[snafu(display("Filesystem in partition {partition} exceeds mount resource limits"))]
    FilesystemResources { partition: PartUuid },
    #[snafu(display("Cannot read {path}"))]
    Read {
        path: &'static str,
        source: Ext4Error,
    },
    #[snafu(display("{path} is not a regular file"))]
    NotRegular { path: &'static str },
    #[snafu(display("{path} has {length} bytes, exceeding its {limit} byte limit"))]
    TooLarge {
        path: &'static str,
        length: u64,
        limit: u64,
    },
    #[snafu(display("{path} ended before its declared length"))]
    Truncated { path: &'static str },
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    use core::convert::Infallible;

    #[derive(Debug)]
    struct ReadDevice {
        bytes: Vec<u8>,
        calls: Rc<Cell<usize>>,
    }

    impl BlockDevice for ReadDevice {
        type Error = Infallible;

        fn geometry(&self) -> DiskGeometry {
            DiskGeometry {
                logical_block_bytes: 512,
                last_block: 7,
            }
        }

        fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> Result<(), Self::Error> {
            self.calls.set(self.calls.get() + 1);
            let start = lba as usize * 512;
            out.copy_from_slice(&self.bytes[start..start + out.len()]);
            Ok(())
        }

        fn write_blocks(&mut self, _: u64, _: &[u8]) -> Result<(), Self::Error> {
            panic!("partition readers cannot write")
        }

        fn flush(&mut self) -> Result<(), Self::Error> {
            panic!("partition readers cannot flush")
        }
    }

    fn fixture() -> PartitionReader<ReadDevice> {
        let device = ReadDevice {
            bytes: (0..4096).map(|index| (index % 251) as u8).collect(),
            calls: Rc::new(Cell::new(0)),
        };
        let geometry = device.geometry();
        PartitionReader {
            device: Rc::new(RefCell::new(device)),
            geometry,
            partition: Partition {
                index: 0,
                uuid: PartUuid([1; 16]),
                first_block: 2,
                last_block: 5,
            },
            scratch: vec![0; 512],
        }
    }

    #[test]
    fn reads_exact_bytes_across_block_boundaries() {
        let mut reader = fixture();
        for (offset, length) in [
            (0, 2048),
            (1, 2047),
            (511, 1026),
            (512, 512),
            (2047, 1),
            (2048, 0),
        ] {
            let mut out = vec![0; length];
            reader.read_partition(offset, &mut out).unwrap();
            let start = 1024 + offset as usize;
            let expected: Vec<u8> = (start..start + length)
                .map(|index| (index % 251) as u8)
                .collect();
            assert_eq!(out, expected);
        }
    }

    #[test]
    fn rejects_outside_partition_and_overflow_before_reading() {
        for (offset, length) in [(2048, 1), (2049, 0), (2047, 2), (u64::MAX, 1), (1, 2048)] {
            let mut reader = fixture();
            let calls = Rc::clone(&reader.device.borrow().calls);
            let mut out = vec![0; length];
            assert!(matches!(
                reader.read_partition(offset, &mut out),
                Err(PartitionReadError::Bounds { .. })
            ));
            assert_eq!(calls.get(), 0);
        }
        let mut reader = fixture();
        reader.geometry.last_block = 4;
        assert!(matches!(
            reader.read_partition(0, &mut [0]),
            Err(PartitionReadError::Bounds { .. })
        ));
        assert_eq!(reader.device.borrow().calls.get(), 0);
    }

    #[test]
    fn reentry_returns_an_error_instead_of_panicking() {
        let mut reader = fixture();
        let device = Rc::clone(&reader.device);
        let _borrow = device.borrow_mut();
        assert!(matches!(
            reader.read_partition(0, &mut [0]),
            Err(PartitionReadError::Busy)
        ));
    }

    #[test]
    fn bounds_ext4_preallocation_before_dependency_parsing() {
        let mut block = [0; 1024];
        block[4..8].copy_from_slice(&8192_u32.to_le_bytes());
        block[0x20..0x24].copy_from_slice(&8192_u32.to_le_bytes());
        assert!(within_mount_limits(&block, Some(8192 * 1024)));
        assert!(!within_mount_limits(&block, Some(8192 * 1024 - 1)));
        block[0x20..0x24].copy_from_slice(&1_u32.to_le_bytes());
        assert!(!within_mount_limits(&block, Some(8192 * 1024)));
        for shift in [7_u32, 60, 64] {
            block[0x18..0x1c].copy_from_slice(&shift.to_le_bytes());
            assert!(!within_mount_limits(&block, Some(u64::MAX)));
        }
    }
}
