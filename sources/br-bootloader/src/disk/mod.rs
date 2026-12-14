//! Selects a GPT boot slot and persists its retry debit before exposing files.
mod filesystem;
mod gpt;

use core::error::Error;
use core::fmt;
use snafu::Snafu;

pub use filesystem::{BootFile, FileError, MountedAttempt};
pub use gpt::{CopyError, GptFormatError, OpenError};

/// Logical geometry reported by the device. The adapter owns DMA alignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskGeometry {
    pub logical_block_bytes: u32,
    pub last_block: u64,
}

/// Whole-disk I/O. Buffers contain a whole number of logical blocks.
pub trait BlockDevice {
    type Error: Error + Send + Sync + 'static;

    fn geometry(&self) -> DiskGeometry;
    fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> Result<(), Self::Error>;
    fn write_blocks(&mut self, lba: u64, bytes: &[u8]) -> Result<(), Self::Error>;
    fn flush(&mut self) -> Result<(), Self::Error>;
}

impl<D: BlockDevice + ?Sized> BlockDevice for &mut D {
    type Error = D::Error;

    fn geometry(&self) -> DiskGeometry {
        (**self).geometry()
    }

    fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> Result<(), Self::Error> {
        (**self).read_blocks(lba, out)
    }

    fn write_blocks(&mut self, lba: u64, bytes: &[u8]) -> Result<(), Self::Error> {
        (**self).write_blocks(lba, bytes)
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        (**self).flush()
    }
}

/// A partition UUID in the GPT wire byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartUuid([u8; 16]);

impl PartUuid {
    pub fn gpt_bytes(self) -> [u8; 16] {
        self.0
    }
}

impl fmt::Display for PartUuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6],
            b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
        )
    }
}

/// A validated, nonempty partition in the authoritative GPT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Partition {
    index: u32,
    uuid: PartUuid,
    first_block: u64,
    last_block: u64,
}

impl Partition {
    pub fn number(self) -> u32 {
        self.index + 1
    }

    pub fn uuid(self) -> PartUuid {
        self.uuid
    }

    pub fn first_block(self) -> u64 {
        self.first_block
    }

    pub fn last_block(self) -> u64 {
        self.last_block
    }
}

/// A validated disk session that has not yet consumed a boot attempt.
#[derive(Debug)]
pub struct BootDisk<D> {
    device: D,
    gpt: gpt::Gpt,
}

impl<D: BlockDevice> BootDisk<D> {
    pub fn open(mut device: D) -> Result<Self, OpenError<D::Error>> {
        let gpt = gpt::Gpt::read(&mut device)?;
        Ok(Self { device, gpt })
    }

    /// Commits at most one retry debit. Failure ends this disk session.
    pub fn begin_attempt(mut self) -> Result<CommittedAttempt<D>, AttemptError<D::Error>> {
        let boot = self
            .gpt
            .select()
            .map_err(|source| AttemptError::Select { source })?;
        let durability = self.gpt.commit(&mut self.device, boot.index)?;
        let private = self
            .gpt
            .private_partition()
            .map_err(|source| AttemptError::Select { source })?;
        Ok(CommittedAttempt {
            device: self.device,
            boot,
            private,
            durability,
        })
    }
}

/// Describes the completed retry write, including GRUB's inaccessible-backup case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryCommit {
    NoWrite,
    BothCopies,
    PrimaryOnly { inaccessible_backup: u64 },
}

/// Owns the selected slot after retry accounting has completed.
#[derive(Debug)]
pub struct CommittedAttempt<D> {
    device: D,
    boot: Partition,
    private: Option<Partition>,
    durability: RetryCommit,
}

impl<D: BlockDevice> CommittedAttempt<D> {
    pub fn boot_partuuid(&self) -> PartUuid {
        self.boot.uuid
    }

    pub fn boot_partition(&self) -> Partition {
        self.boot
    }

    pub fn private_partition(&self) -> Option<Partition> {
        self.private
    }

    pub fn retry_commit(&self) -> RetryCommit {
        self.durability
    }

    /// Opens BOOT once. PRIVATE is opened on its first bootconfig read.
    pub fn mount(self) -> Result<MountedAttempt<D>, FileError>
    where
        D: 'static,
    {
        MountedAttempt::new(self)
    }
}

#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum SelectError {
    #[snafu(display("No eligible Bottlerocket boot partition"))]
    NoBootSlot,
    #[snafu(display("More than one PRIVATE partition exists"))]
    AmbiguousPrivate,
}

#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum AttemptError<E: Error + 'static> {
    #[snafu(display("Cannot select a boot partition"))]
    Select { source: SelectError },
    #[snafu(display("Cannot construct safe GPT repair"))]
    Repair { source: GptFormatError },
    #[snafu(display("Cannot write GPT at block {lba}"))]
    Write { lba: u64, source: E },
    #[snafu(display("Cannot flush GPT copy at block {lba}"))]
    Flush { lba: u64, source: E },
}

#[cfg(test)]
mod tests;
