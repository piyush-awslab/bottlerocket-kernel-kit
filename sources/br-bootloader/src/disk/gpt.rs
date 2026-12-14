use super::{
    AttemptError, BlockDevice, DiskGeometry, PartUuid, Partition, RetryCommit, SelectError,
};
use alloc::vec;
use alloc::vec::Vec;
use core::error::Error;
use crc::{Crc, CRC_32_ISO_HDLC};
use snafu::Snafu;

const CRC: Crc<u32> = Crc::<u32>::new(&CRC_32_ISO_HDLC);
const HEADER_BYTES: usize = 92;
const MAX_ENTRIES_BYTES: usize = 1024 * 1024;
const MAX_ENTRIES: u32 = 4096;
const BOOT_TYPE: [u8; 16] = *b"hack the planet!";
const PRIVATE_LABEL: &str = "BOTTLEROCKET-PRIVATE";
const HEADER_CRC: usize = 16;
const CURRENT_LBA: usize = 24;
const ALTERNATE_LBA: usize = 32;
const FIRST_USABLE: usize = 40;
const LAST_USABLE: usize = 48;
const ENTRIES_LBA: usize = 72;
const ENTRY_COUNT: usize = 80;
const ENTRY_SIZE: usize = 84;
const ENTRIES_CRC: usize = 88;
const ATTRIBUTES: usize = 48;
const TRIES_SHIFT: u32 = 52;
const TRIES_MASK: u64 = 15 << TRIES_SHIFT;

#[derive(Debug, Clone)]
struct Header {
    block: Vec<u8>,
    size: usize,
    entries_bytes: usize,
    entries_blocks: u64,
    entry_size: usize,
}

impl Header {
    fn parse(block: Vec<u8>, lba: u64, geometry: DiskGeometry) -> Result<Self, GptFormatError> {
        if block.get(..8) != Some(b"EFI PART") {
            return Err(GptFormatError::Signature);
        }
        if read_u32(&block, 8) != 0x0001_0000 {
            return Err(GptFormatError::Revision);
        }
        let size = usize::try_from(read_u32(&block, 12)).map_err(|_| GptFormatError::Size)?;
        if !(HEADER_BYTES..=block.len()).contains(&size) {
            return Err(GptFormatError::Size);
        }
        let mut digest = CRC.digest();
        digest.update(&block[..HEADER_CRC]);
        digest.update(&[0; 4]);
        digest.update(&block[HEADER_CRC + 4..size]);
        if digest.finalize() != read_u32(&block, HEADER_CRC) {
            return Err(GptFormatError::HeaderCrc);
        }
        let count = read_u32(&block, ENTRY_COUNT);
        let entry_size =
            usize::try_from(read_u32(&block, ENTRY_SIZE)).map_err(|_| GptFormatError::Size)?;
        let entries_bytes = usize::try_from(count)
            .ok()
            .and_then(|count| count.checked_mul(entry_size))
            .ok_or(GptFormatError::Size)?;
        if count == 0
            || count > MAX_ENTRIES
            || entry_size < 128
            || entry_size % 128 != 0
            || entries_bytes > MAX_ENTRIES_BYTES
        {
            return Err(GptFormatError::Size);
        }
        let entries_blocks = u64::try_from(entries_bytes)
            .map_err(|_| GptFormatError::Size)?
            .div_ceil(u64::from(geometry.logical_block_bytes));
        let header = Self {
            block,
            size,
            entries_bytes,
            entries_blocks,
            entry_size,
        };
        header.check_locations(lba)?;
        Ok(header)
    }

    fn value(&self, offset: usize) -> u64 {
        read_u64(&self.block, offset)
    }

    fn set(&mut self, offset: usize, value: u64) {
        self.block[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn check_locations(&self, lba: u64) -> Result<(), GptFormatError> {
        let first = self.value(FIRST_USABLE);
        let last = self.value(LAST_USABLE);
        let current = self.value(CURRENT_LBA);
        let alternate = self.value(ALTERNATE_LBA);
        let entries = self.value(ENTRIES_LBA);
        let entries_end = entries
            .checked_add(self.entries_blocks)
            .ok_or(GptFormatError::Location)?;
        if first > last || current != lba {
            return Err(GptFormatError::Location);
        }
        let valid = if lba == 1 {
            entries > 1 && entries_end <= first && alternate > last
        } else {
            alternate == 1 && entries > last && entries_end <= current && current > last
        };
        if !valid {
            return Err(GptFormatError::Location);
        }
        Ok(())
    }

    fn checksum(&mut self, entries: &[u8]) {
        self.block[ENTRIES_CRC..ENTRIES_CRC + 4]
            .copy_from_slice(&CRC.checksum(&entries[..self.entries_bytes]).to_le_bytes());
        self.block[HEADER_CRC..HEADER_CRC + 4].fill(0);
        let crc = CRC.checksum(&self.block[..self.size]);
        self.block[HEADER_CRC..HEADER_CRC + 4].copy_from_slice(&crc.to_le_bytes());
    }

    fn agrees_with(&self, backup: &Self) -> bool {
        self.size == backup.size
            && self.value(CURRENT_LBA) == backup.value(ALTERNATE_LBA)
            && self.value(ALTERNATE_LBA) == backup.value(CURRENT_LBA)
            && self.block[FIRST_USABLE..ENTRIES_LBA] == backup.block[FIRST_USABLE..ENTRIES_LBA]
            && self.block[ENTRY_COUNT..HEADER_BYTES] == backup.block[ENTRY_COUNT..HEADER_BYTES]
    }
}

#[derive(Debug)]
struct Table {
    header: Header,
    entries: Vec<u8>,
}

impl Table {
    fn read<D: BlockDevice>(device: &mut D, header: Header) -> Result<Self, CopyError<D::Error>> {
        let geometry = device.geometry();
        let bytes = usize::try_from(header.entries_blocks)
            .ok()
            .and_then(|blocks| blocks.checked_mul(geometry.logical_block_bytes as usize))
            .ok_or(CopyError::Format {
                source: GptFormatError::Size,
            })?;
        let mut entries = vec![0; bytes];
        let lba = header.value(ENTRIES_LBA);
        check_read(geometry, lba, header.entries_blocks)?;
        device
            .read_blocks(lba, &mut entries)
            .map_err(|source| CopyError::Read { lba, source })?;
        if CRC.checksum(&entries[..header.entries_bytes]) != read_u32(&header.block, ENTRIES_CRC) {
            return Err(CopyError::Format {
                source: GptFormatError::EntriesCrc,
            });
        }
        let table = Self { header, entries };
        table
            .check_partitions()
            .map_err(|source| CopyError::Format { source })?;
        Ok(table)
    }

    fn entries(&self) -> impl Iterator<Item = (u32, &[u8])> {
        (0..read_u32(&self.header.block, ENTRY_COUNT))
            .zip(self.entries[..self.header.entries_bytes].chunks_exact(self.header.entry_size))
    }

    fn check_partitions(&self) -> Result<(), GptFormatError> {
        let mut partitions = Vec::new();
        for (index, entry) in self.entries() {
            if entry[..16] == [0; 16] {
                continue;
            }
            let first = read_u64(entry, 32);
            let last = read_u64(entry, 40);
            if first > last
                || first < self.header.value(FIRST_USABLE)
                || last > self.header.value(LAST_USABLE)
                || entry[16..32] == [0; 16]
            {
                return Err(GptFormatError::Partition { number: index + 1 });
            }
            partitions.push((first, last, index + 1));
        }
        partitions.sort_unstable();
        for adjacent in partitions.windows(2) {
            if adjacent[0].1 >= adjacent[1].0 {
                return Err(GptFormatError::Overlap {
                    number: adjacent[1].2,
                });
            }
        }
        Ok(())
    }

    fn partition(index: u32, entry: &[u8]) -> Partition {
        let mut uuid = [0; 16];
        uuid.copy_from_slice(&entry[16..32]);
        Partition {
            index,
            uuid: PartUuid(uuid),
            first_block: read_u64(entry, 32),
            last_block: read_u64(entry, 40),
        }
    }
}

#[derive(Debug)]
enum Copies {
    Both { backup: Header },
    PrimaryOnly,
    BackupOnly,
}

#[derive(Debug)]
pub(super) struct Gpt {
    table: Table,
    copies: Copies,
}

impl Gpt {
    pub(super) fn read<D: BlockDevice>(device: &mut D) -> Result<Self, OpenError<D::Error>> {
        let geometry = device.geometry();
        if !geometry.logical_block_bytes.is_power_of_two()
            || !(512..=65536).contains(&geometry.logical_block_bytes)
            || geometry.last_block < 5
            || geometry.last_block == u64::MAX
        {
            return Err(OpenError::Geometry { geometry });
        }
        let primary_header = read_header(device, 1);
        let backup_lba = match &primary_header {
            Ok(header) => header.value(ALTERNATE_LBA),
            Err(_) => geometry.last_block,
        };
        let primary = primary_header.and_then(|header| Table::read(device, header));
        let backup = read_header(device, backup_lba).and_then(|header| Table::read(device, header));
        match (primary, backup) {
            (Ok(table), Ok(backup))
                if table.header.agrees_with(&backup.header)
                    && table.entries[..table.header.entries_bytes]
                        == backup.entries[..backup.header.entries_bytes] =>
            {
                Ok(Self {
                    table,
                    copies: Copies::Both {
                        backup: backup.header,
                    },
                })
            }
            (Ok(table), _) => Ok(Self {
                table,
                copies: Copies::PrimaryOnly,
            }),
            (Err(_), Ok(table)) => Ok(Self {
                table,
                copies: Copies::BackupOnly,
            }),
            (Err(primary), Err(backup)) => Err(OpenError::NoValidGpt { primary, backup }),
        }
    }

    pub(super) fn select(&self) -> Result<Partition, SelectError> {
        let mut selected = None;
        let mut highest = 0;
        for (index, entry) in self.table.entries() {
            let attributes = read_u64(entry, ATTRIBUTES);
            let priority = (attributes >> 48) & 15;
            let tries = (attributes >> TRIES_SHIFT) & 15;
            let successful = attributes & (1 << 56) != 0;
            if entry[..16] == BOOT_TYPE && priority > highest && (tries > 0 || successful) {
                selected = Some(Table::partition(index, entry));
                highest = priority;
            }
        }
        selected.ok_or(SelectError::NoBootSlot)
    }

    pub(super) fn private_partition(&self) -> Result<Option<Partition>, SelectError> {
        let mut private = None;
        for (index, entry) in self.table.entries() {
            let label = entry[56..128]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .take_while(|unit| *unit != 0);
            if entry[..16] != [0; 16] && label.eq(PRIVATE_LABEL.encode_utf16()) {
                if private.is_some() {
                    return Err(SelectError::AmbiguousPrivate);
                }
                private = Some(Table::partition(index, entry));
            }
        }
        Ok(private)
    }

    fn repaired_headers(&self, geometry: DiskGeometry) -> Result<(Header, Header), GptFormatError> {
        let mut primary = self.table.header.clone();
        let mut backup;
        match &self.copies {
            Copies::Both { backup: original } => backup = original.clone(),
            Copies::PrimaryOnly => {
                let backup_lba = primary.value(ALTERNATE_LBA).max(geometry.last_block);
                primary.set(ALTERNATE_LBA, backup_lba);
                backup = primary.clone();
                backup.set(CURRENT_LBA, backup_lba);
                backup.set(ALTERNATE_LBA, 1);
                backup.set(
                    ENTRIES_LBA,
                    backup_lba
                        .checked_sub(primary.entries_blocks)
                        .ok_or(GptFormatError::Location)?,
                );
            }
            Copies::BackupOnly => {
                backup = primary.clone();
                primary.set(CURRENT_LBA, 1);
                primary.set(ALTERNATE_LBA, backup.value(CURRENT_LBA));
                primary.set(ENTRIES_LBA, 2);
            }
        }
        primary.check_locations(1)?;
        backup.check_locations(backup.value(CURRENT_LBA))?;
        primary.checksum(&self.table.entries);
        backup.checksum(&self.table.entries);
        Ok((primary, backup))
    }

    pub(super) fn commit<D: BlockDevice>(
        &mut self,
        device: &mut D,
        index: u32,
    ) -> Result<RetryCommit, AttemptError<D::Error>> {
        let offset = usize::try_from(index)
            .ok()
            .and_then(|index| index.checked_mul(self.table.header.entry_size))
            .and_then(|offset| offset.checked_add(ATTRIBUTES))
            .ok_or(AttemptError::Repair {
                source: GptFormatError::Size,
            })?;
        let attributes = read_u64(&self.table.entries, offset);
        let tries = (attributes >> TRIES_SHIFT) & 15;
        let (mut primary, mut backup) = self
            .repaired_headers(device.geometry())
            .map_err(|source| AttemptError::Repair { source })?;
        if tries == 0 {
            return Ok(RetryCommit::NoWrite);
        }
        if matches!(self.copies, Copies::BackupOnly) {
            write_table(device, &primary, &self.table.entries)?;
        }
        let debited = (attributes & !TRIES_MASK) | ((tries - 1) << TRIES_SHIFT);
        self.table.entries[offset..offset + 8].copy_from_slice(&debited.to_le_bytes());
        primary.checksum(&self.table.entries);
        backup.checksum(&self.table.entries);
        let backup_lba = backup.value(CURRENT_LBA);
        let durability = if backup_lba > device.geometry().last_block {
            RetryCommit::PrimaryOnly {
                inaccessible_backup: backup_lba,
            }
        } else {
            write_table(device, &backup, &self.table.entries)?;
            RetryCommit::BothCopies
        };
        write_table(device, &primary, &self.table.entries)?;
        Ok(durability)
    }
}

fn read_header<D: BlockDevice>(device: &mut D, lba: u64) -> Result<Header, CopyError<D::Error>> {
    let geometry = device.geometry();
    check_read(geometry, lba, 1)?;
    let mut block = vec![0; geometry.logical_block_bytes as usize];
    device
        .read_blocks(lba, &mut block)
        .map_err(|source| CopyError::Read { lba, source })?;
    Header::parse(block, lba, geometry).map_err(|source| CopyError::Format { source })
}

fn check_read<E: Error + 'static>(
    geometry: DiskGeometry,
    lba: u64,
    blocks: u64,
) -> Result<(), CopyError<E>> {
    if lba == 0
        || blocks == 0
        || lba
            .checked_add(blocks - 1)
            .is_none_or(|last| last > geometry.last_block)
    {
        return Err(CopyError::Inaccessible { lba });
    }
    Ok(())
}

fn write_table<D: BlockDevice>(
    device: &mut D,
    header: &Header,
    entries: &[u8],
) -> Result<(), AttemptError<D::Error>> {
    let lba = header.value(CURRENT_LBA);
    device
        .write_blocks(lba, &header.block)
        .map_err(|source| AttemptError::Write { lba, source })?;
    let entries_lba = header.value(ENTRIES_LBA);
    device
        .write_blocks(entries_lba, entries)
        .map_err(|source| AttemptError::Write {
            lba: entries_lba,
            source,
        })?;
    device
        .flush()
        .map_err(|source| AttemptError::Flush { lba, source })
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    let mut value = [0; 4];
    value.copy_from_slice(&bytes[offset..offset + 4]);
    u32::from_le_bytes(value)
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    let mut value = [0; 8];
    value.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_le_bytes(value)
}

#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum OpenError<E: Error + 'static> {
    #[snafu(display("Unsupported disk geometry {geometry:?}"))]
    Geometry { geometry: DiskGeometry },
    #[snafu(display("Neither GPT copy is valid"))]
    NoValidGpt {
        primary: CopyError<E>,
        backup: CopyError<E>,
    },
}

#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum CopyError<E: Error + 'static> {
    #[snafu(display("Cannot read GPT at block {lba}"))]
    Read { lba: u64, source: E },
    #[snafu(display("GPT block {lba} is inaccessible"))]
    Inaccessible { lba: u64 },
    #[snafu(display("Invalid GPT data"))]
    Format { source: GptFormatError },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum GptFormatError {
    #[snafu(display("Invalid GPT signature"))]
    Signature,
    #[snafu(display("Unsupported GPT revision"))]
    Revision,
    #[snafu(display("Invalid or excessive GPT size"))]
    Size,
    #[snafu(display("Invalid GPT header checksum"))]
    HeaderCrc,
    #[snafu(display("Invalid GPT entries checksum"))]
    EntriesCrc,
    #[snafu(display("Unsafe GPT metadata location"))]
    Location,
    #[snafu(display("Invalid partition {number}"))]
    Partition { number: u32 },
    #[snafu(display("Partition {number} overlaps another partition"))]
    Overlap { number: u32 },
}
