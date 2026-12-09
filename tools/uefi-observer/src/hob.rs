use alloc::vec::Vec;
use snafu::Snafu;

pub const HEADER_SIZE: usize = 56;
pub const MAX_BYTES: usize = 1024 * 1024;
const RECORD_HEADER_SIZE: usize = 8;
const END: u16 = 0xffff;
const MEMORY_ALLOCATION: u16 = 2;
const STACK_NAME: [u8; 16] = [
    0x27, 0xbf, 0xd4, 0x4e, 0x92, 0x40, 0xe9, 0x42, 0x80, 0x7d, 0x52, 0x7b, 0x1d, 0, 0xc9, 0xbd,
];

#[derive(Debug)]
pub struct Record<'a> {
    pub kind: u16,
    pub bytes: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackCandidate {
    pub base: u64,
    pub end: u64,
    pub memory_type: u32,
}

impl Record<'_> {
    pub fn stack_candidate(&self) -> Result<Option<StackCandidate>, Error> {
        if self.kind != MEMORY_ALLOCATION {
            return Ok(None);
        }
        snafu::ensure!(self.bytes.len() >= 48, InvalidRecordSnafu);
        if self.bytes.get(8..24) != Some(STACK_NAME.as_slice()) {
            return Ok(None);
        }
        let base = read_u64(self.bytes, 24)?;
        let length = read_u64(self.bytes, 32)?;
        snafu::ensure!(length != 0, InvalidAllocationSnafu);
        let end = base.checked_add(length).ok_or(Error::InvalidAllocation)?;
        let memory_type = u32::from_le_bytes(
            self.bytes
                .get(40..44)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(Error::InvalidRecord)?,
        );
        Ok(Some(StackCandidate {
            base,
            end,
            memory_type,
        }))
    }
}

pub fn parse(bytes: &[u8]) -> Result<Vec<Record<'_>>, Error> {
    snafu::ensure!(
        bytes.len() >= HEADER_SIZE && bytes.get(..4) == Some(&[1, 0, 56, 0]),
        InvalidHeaderSnafu
    );
    snafu::ensure!(bytes.len() <= MAX_BYTES, InvalidBoundSnafu);
    let mut records = Vec::new();
    let mut offset = 0usize;
    loop {
        let header = bytes
            .get(offset..)
            .and_then(|bytes| bytes.get(..RECORD_HEADER_SIZE))
            .ok_or(Error::MissingEnd)?;
        let kind = u16::from_le_bytes([header[0], header[1]]);
        let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
        snafu::ensure!(
            length >= RECORD_HEADER_SIZE && length % 8 == 0,
            InvalidRecordSnafu
        );
        let next = offset.checked_add(length).ok_or(Error::InvalidRecord)?;
        let record = Record {
            kind,
            bytes: bytes.get(offset..next).ok_or(Error::InvalidRecord)?,
        };
        record.stack_candidate()?;
        records.push(record);
        if kind == END {
            snafu::ensure!(length == RECORD_HEADER_SIZE, InvalidEndSnafu);
            return Ok(records);
        }
        offset = next;
    }
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, Error> {
    let end = offset.checked_add(8).ok_or(Error::InvalidBound)?;
    let value = bytes
        .get(offset..end)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Error::InvalidBound)?;
    Ok(u64::from_le_bytes(value))
}

#[derive(Debug, Snafu, PartialEq, Eq)]
pub enum Error {
    #[snafu(display("Invalid HOB handoff header"))]
    InvalidHeader,
    #[snafu(display("Invalid HOB list bound"))]
    InvalidBound,
    #[snafu(display("Invalid HOB record"))]
    InvalidRecord,
    #[snafu(display("Invalid stack allocation"))]
    InvalidAllocation,
    #[snafu(display("HOB list has no end marker"))]
    MissingEnd,
    #[snafu(display("Invalid HOB end marker"))]
    InvalidEnd,
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn list() -> Vec<u8> {
        let mut bytes = vec![0; 112];
        bytes[..4].copy_from_slice(&[1, 0, 56, 0]);
        bytes[48..56].copy_from_slice(&(0x1000u64 + 104).to_le_bytes());
        bytes[56..60].copy_from_slice(&[2, 0, 48, 0]);
        bytes[64..80].copy_from_slice(&STACK_NAME);
        bytes[80..88].copy_from_slice(&0x8000u64.to_le_bytes());
        bytes[88..96].copy_from_slice(&0x4000u64.to_le_bytes());
        bytes[96..100].copy_from_slice(&4u32.to_le_bytes());
        bytes[104..108].copy_from_slice(&[0xff, 0xff, 8, 0]);
        bytes
    }

    #[test]
    fn preserves_records_and_reports_only_named_stack_candidates() {
        let bytes = list();
        let records = parse(&bytes).unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].stack_candidate().unwrap(), None);
        assert_eq!(
            records[1].stack_candidate().unwrap(),
            Some(StackCandidate {
                base: 0x8000,
                end: 0xc000,
                memory_type: 4
            })
        );
        assert_eq!(records[2].stack_candidate().unwrap(), None);
        let mut other = list();
        other[64] ^= 1;
        assert_eq!(parse(&other).unwrap()[1].stack_candidate().unwrap(), None);
    }

    #[test]
    fn rejects_invalid_bounds_and_records() {
        for (offset, replacement, expected) in [
            (0, vec![0], Error::InvalidHeader),
            (58, vec![0, 0], Error::InvalidRecord),
            (58, vec![47, 0], Error::InvalidRecord),
            (58, vec![56, 0], Error::MissingEnd),
            (88, 0u64.to_le_bytes().to_vec(), Error::InvalidAllocation),
            (
                80,
                u64::MAX.to_le_bytes().to_vec(),
                Error::InvalidAllocation,
            ),
            (104, vec![0, 0], Error::MissingEnd),
        ] {
            let mut bytes = list();
            bytes[offset..offset + replacement.len()].copy_from_slice(&replacement);
            assert_eq!(parse(&bytes).unwrap_err(), expected, "offset {offset}");
        }
        let bytes = list();
        assert_eq!(parse(&bytes[..111]).unwrap_err(), Error::MissingEnd);
    }

    #[test]
    fn relocated_lists_use_record_lengths_and_the_end_marker() {
        let mut bytes = list();
        bytes[48..56].copy_from_slice(&0xfffu64.to_le_bytes());
        bytes.extend_from_slice(&[0xa5; 256]);
        let records = parse(&bytes).unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records.last().unwrap().kind, END);
        assert_eq!(records[1].stack_candidate().unwrap().unwrap().base, 0x8000);
    }
}
