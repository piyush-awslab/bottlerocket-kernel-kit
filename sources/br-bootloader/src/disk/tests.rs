use super::*;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use crc::{Crc, CRC_32_ISO_HDLC};

const BLOCK: usize = 512;
const LAST: u64 = 127;
const BOOT_TYPE: &[u8; 16] = b"hack the planet!";
const PRIVATE_TYPE: [u8; 16] = [
    0xbb, 0x08, 0x04, 0x44, 0x0b, 0xeb, 0x28, 0x43, 0xa6, 0xe5, 0xa2, 0x90, 0x38, 0xfa, 0xd7, 0x06,
];
const CRC: Crc<u32> = Crc::<u32>::new(&CRC_32_ISO_HDLC);

#[derive(Debug, Clone, Copy)]
struct IoFailure;

impl fmt::Display for IoFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("injected I/O failure")
    }
}

impl Error for IoFailure {}

#[derive(Debug, Clone)]
struct MemoryDisk {
    bytes: Vec<u8>,
    block_bytes: usize,
    last_block: u64,
    events: Vec<Option<u64>>,
    fail_event: Option<(usize, usize)>,
}

impl BlockDevice for MemoryDisk {
    type Error = IoFailure;

    fn geometry(&self) -> DiskGeometry {
        DiskGeometry {
            logical_block_bytes: self.block_bytes as u32,
            last_block: self.last_block,
        }
    }

    fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> Result<(), Self::Error> {
        let start = lba as usize * self.block_bytes;
        out.copy_from_slice(self.bytes.get(start..start + out.len()).ok_or(IoFailure)?);
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, bytes: &[u8]) -> Result<(), Self::Error> {
        assert!(lba != 0);
        assert!(bytes.len().is_multiple_of(self.block_bytes));
        let start = lba as usize * self.block_bytes;
        assert!(start + bytes.len() <= (self.last_block as usize + 1) * self.block_bytes);
        let event = self.events.len();
        self.events.push(Some(lba));
        if let Some((fail, written)) = self.fail_event {
            if fail == event {
                let written = written.min(bytes.len());
                self.bytes[start..start + written].copy_from_slice(&bytes[..written]);
                return Err(IoFailure);
            }
        }
        self.bytes[start..start + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        let event = self.events.len();
        self.events.push(None);
        if self.fail_event.is_some_and(|(fail, _)| fail == event) {
            return Err(IoFailure);
        }
        Ok(())
    }
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn get_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn checksum_header(header: &mut [u8]) {
    header[16..20].fill(0);
    let size = u32::from_le_bytes(header[12..16].try_into().unwrap()) as usize;
    put_u32(header, 16, CRC.checksum(&header[..size]));
}

fn refresh(disk: &mut MemoryDisk) {
    for (header_lba, entries_lba) in [(1, 2), (LAST as usize, LAST as usize - 1)] {
        let entries =
            &disk.bytes[entries_lba * disk.block_bytes..entries_lba * disk.block_bytes + BLOCK];
        let crc = CRC.checksum(entries);
        let header =
            &mut disk.bytes[header_lba * disk.block_bytes..(header_lba + 1) * disk.block_bytes];
        put_u32(header, 88, crc);
        checksum_header(header);
    }
}

fn flags(priority: u64, tries: u64, success: bool) -> u64 {
    (priority << 48) | (tries << 52) | (u64::from(success) << 56)
}

fn fixture(block_bytes: usize) -> MemoryDisk {
    let mut disk = MemoryDisk {
        bytes: vec![0; (LAST as usize + 1) * block_bytes],
        block_bytes,
        last_block: LAST,
        events: Vec::new(),
        fail_event: None,
    };
    for (header_lba, alternate, entries_lba) in [(1, LAST, 2), (LAST, 1, LAST - 1)] {
        let header = &mut disk.bytes
            [header_lba as usize * block_bytes..(header_lba as usize + 1) * block_bytes];
        header[..8].copy_from_slice(b"EFI PART");
        put_u32(header, 8, 0x10000);
        put_u32(header, 12, 92);
        put_u64(header, 24, header_lba);
        put_u64(header, 32, alternate);
        put_u64(header, 40, 3);
        put_u64(header, 48, LAST - 2);
        header[56..72].fill(42);
        put_u64(header, 72, entries_lba);
        put_u32(header, 80, 4);
        put_u32(header, 84, 128);
        for index in 0..3 {
            let offset = entries_lba as usize * block_bytes + index * 128;
            let entry = &mut disk.bytes[offset..offset + 128];
            entry[..16].copy_from_slice(if index == 2 { &PRIVATE_TYPE } else { BOOT_TYPE });
            entry[16..32].fill(index as u8 + 1);
            put_u64(entry, 32, 8 + index as u64 * 8);
            put_u64(entry, 40, 15 + index as u64 * 8);
            put_u64(
                entry,
                48,
                if index == 0 {
                    flags(2, 3, false)
                } else {
                    flags(1, 0, true)
                },
            );
            if index == 2 {
                for (offset, unit) in "BOTTLEROCKET-PRIVATE".encode_utf16().enumerate() {
                    entry[56 + offset * 2..58 + offset * 2].copy_from_slice(&unit.to_le_bytes());
                }
            }
        }
    }
    refresh(&mut disk);
    disk
}

fn set_flags(disk: &mut MemoryDisk, index: usize, attributes: u64) {
    for entries_lba in [2, LAST as usize - 1] {
        put_u64(
            &mut disk.bytes,
            entries_lba * disk.block_bytes + index * 128 + 48,
            attributes,
        );
    }
    refresh(disk);
}

#[test]
fn selects_all_priority_retry_success_combinations() {
    let mut disk = fixture(BLOCK);
    for left in 0..512_u64 {
        for right in 0..512_u64 {
            let lp = left & 15;
            let lt = (left >> 4) & 15;
            let ls = left & 256 != 0;
            let rp = right & 15;
            let rt = (right >> 4) & 15;
            let rs = right & 256 != 0;
            set_flags(&mut disk, 0, flags(lp, lt, ls));
            set_flags(&mut disk, 1, flags(rp, rt, rs));
            let gpt = gpt::Gpt::read(&mut disk).unwrap();
            let le = lp > 0 && (lt > 0 || ls);
            let re = rp > 0 && (rt > 0 || rs);
            let expected = if le && (!re || lp >= rp) {
                Some(1)
            } else if re {
                Some(2)
            } else {
                None
            };
            let actual = gpt.select().map(|partition| partition.number());
            match expected {
                Some(number) => assert_eq!(actual.unwrap(), number, "{left}/{right}"),
                None => assert!(
                    matches!(actual, Err(SelectError::NoBootSlot)),
                    "{left}/{right}"
                ),
            }
        }
    }
}

#[test]
fn debits_even_successful_slots_and_preserves_every_other_attribute() {
    for block_bytes in [512, 4096] {
        for tries in 0..16 {
            for successful in [false, true] {
                let mut disk = fixture(block_bytes);
                let unrelated = 0xfe00_ffff_ffff_ffff;
                let original = flags(15, tries, successful) | unrelated;
                set_flags(&mut disk, 0, original);
                let private_before =
                    disk.bytes[2 * block_bytes + 2 * 128..2 * block_bytes + 3 * 128].to_vec();
                let attempt = BootDisk::open(&mut disk).unwrap().begin_attempt().unwrap();
                let number = attempt.boot_partition().number();
                let outcome = attempt.retry_commit();
                if tries == 0 && !successful {
                    assert_eq!(number, 2);
                } else {
                    assert_eq!(number, 1);
                    let expected = if tries == 0 {
                        original
                    } else {
                        original - (1 << 52)
                    };
                    assert_eq!(get_u64(&disk.bytes, 2 * block_bytes + 48), expected);
                    assert_eq!(
                        get_u64(&disk.bytes, (LAST as usize - 1) * block_bytes + 48),
                        expected
                    );
                }
                assert_eq!(
                    disk.bytes[2 * block_bytes + 2 * 128..2 * block_bytes + 3 * 128],
                    private_before
                );
                assert_eq!(
                    outcome,
                    if tries == 0 {
                        RetryCommit::NoWrite
                    } else {
                        RetryCommit::BothCopies
                    }
                );
                assert_eq!(
                    disk.events,
                    if tries == 0 {
                        vec![]
                    } else {
                        vec![Some(LAST), Some(LAST - 1), None, Some(1), Some(2), None]
                    }
                );
            }
        }
    }
}

#[test]
fn exhausted_update_falls_back_on_the_next_boot() {
    let mut disk = fixture(BLOCK);
    set_flags(&mut disk, 0, flags(2, 1, false));
    let first = BootDisk::open(&mut disk)
        .unwrap()
        .begin_attempt()
        .unwrap()
        .boot_partition();
    let second = BootDisk::open(&mut disk)
        .unwrap()
        .begin_attempt()
        .unwrap()
        .boot_partition();
    assert_eq!((first.number(), second.number()), (1, 2));
}

#[test]
fn private_lookup_uses_the_legacy_label_and_rejects_duplicate_labels() {
    let mut disk = fixture(BLOCK);
    for entries_lba in [2, LAST as usize - 1] {
        disk.bytes[entries_lba * BLOCK + 2 * 128..entries_lba * BLOCK + 2 * 128 + 16].fill(17);
    }
    refresh(&mut disk);
    assert_eq!(
        BootDisk::open(&mut disk)
            .unwrap()
            .begin_attempt()
            .unwrap()
            .private_partition()
            .unwrap()
            .number(),
        3
    );
    for entries_lba in [2, LAST as usize - 1] {
        let base = entries_lba * BLOCK;
        let label = disk.bytes[base + 2 * 128 + 56..base + 3 * 128].to_vec();
        disk.bytes[base + 128 + 56..base + 2 * 128].copy_from_slice(&label);
    }
    refresh(&mut disk);
    disk.events.clear();
    assert!(matches!(
        BootDisk::open(&mut disk).unwrap().begin_attempt(),
        Err(AttemptError::Select {
            source: SelectError::AmbiguousPrivate
        })
    ));
    assert!(!disk.events.is_empty());
    assert_eq!(get_u64(&disk.bytes, 2 * BLOCK + 48), flags(2, 1, false));
}

#[test]
fn valid_divergent_primary_wins_and_repairs_backup() {
    let mut disk = fixture(BLOCK);
    put_u64(
        &mut disk.bytes,
        (LAST as usize - 1) * BLOCK + 128 + 48,
        flags(15, 3, false),
    );
    refresh(&mut disk);
    assert_eq!(
        BootDisk::open(&mut disk)
            .unwrap()
            .begin_attempt()
            .unwrap()
            .boot_partition()
            .number(),
        1
    );
    assert_eq!(
        disk.bytes[2 * BLOCK..3 * BLOCK],
        disk.bytes[(LAST as usize - 1) * BLOCK..LAST as usize * BLOCK]
    );
}

#[test]
fn zero_tries_never_repairs_either_damaged_copy() {
    for corrupt_lba in [1, LAST] {
        let mut disk = fixture(BLOCK);
        set_flags(&mut disk, 0, flags(2, 0, true));
        disk.bytes[corrupt_lba as usize * BLOCK] = 0;
        let before = disk.bytes.clone();
        let attempt = BootDisk::open(&mut disk).unwrap().begin_attempt().unwrap();
        assert_eq!(attempt.retry_commit(), RetryCommit::NoWrite);
        assert_eq!(disk.bytes, before);
        assert!(disk.events.is_empty());
    }
}

#[test]
fn backup_only_is_restored_before_debit_and_every_torn_write_retains_a_copy() {
    for corrupt in [None, Some(1), Some(LAST)] {
        let mut original = fixture(BLOCK);
        if let Some(lba) = corrupt {
            original.bytes[lba as usize * BLOCK] = 0;
        }
        let expected_events = if corrupt == Some(1) {
            vec![
                Some(1),
                Some(2),
                None,
                Some(LAST),
                Some(LAST - 1),
                None,
                Some(1),
                Some(2),
                None,
            ]
        } else {
            vec![Some(LAST), Some(LAST - 1), None, Some(1), Some(2), None]
        };
        let mut success = original.clone();
        BootDisk::open(&mut success)
            .unwrap()
            .begin_attempt()
            .unwrap();
        assert_eq!(success.events, expected_events);
        for event in 0..expected_events.len() {
            for partial_bytes in 0..=BLOCK {
                let mut disk = original.clone();
                disk.fail_event = Some((event, partial_bytes));
                let attempt = BootDisk::open(&mut disk).unwrap().begin_attempt();
                assert!(matches!(
                    attempt,
                    Err(AttemptError::Write { .. } | AttemptError::Flush { .. })
                ));
                drop(attempt);
                disk.fail_event = None;
                let attempt = BootDisk::open(&mut disk).unwrap().begin_attempt().unwrap();
                assert_eq!(
                    attempt.boot_partition().number(),
                    1,
                    "{corrupt:?}/{event}/{partial_bytes}"
                );
            }
        }
    }
}

#[test]
fn restored_primary_contains_the_unchanged_retry_before_backup_mutation() {
    let original = fixture(BLOCK);
    let mut disk = original.clone();
    disk.bytes[BLOCK] = 0;
    disk.fail_event = Some((3, 0));
    assert!(matches!(
        BootDisk::open(&mut disk).unwrap().begin_attempt(),
        Err(AttemptError::Write { lba: LAST, .. })
    ));
    assert_eq!(disk.bytes, original.bytes);
}

#[test]
fn debit_changes_only_retry_bits_and_gpt_checksums() {
    let mut disk = fixture(BLOCK);
    let before = disk.bytes.clone();
    BootDisk::open(&mut disk).unwrap().begin_attempt().unwrap();
    for (offset, (old, new)) in before.iter().zip(&disk.bytes).enumerate() {
        let permitted = [
            BLOCK + 16..BLOCK + 20,
            BLOCK + 88..BLOCK + 92,
            LAST as usize * BLOCK + 16..LAST as usize * BLOCK + 20,
            LAST as usize * BLOCK + 88..LAST as usize * BLOCK + 92,
            2 * BLOCK + 48..2 * BLOCK + 56,
            (LAST as usize - 1) * BLOCK + 48..(LAST as usize - 1) * BLOCK + 56,
        ]
        .iter()
        .any(|range| range.contains(&offset));
        if !permitted {
            assert_eq!(new, old, "unexpected change at byte {offset}");
        }
    }
}

#[test]
fn disk_growth_only_relocates_an_invalid_backup() {
    for corrupt_backup in [false, true] {
        let mut disk = fixture(BLOCK);
        disk.last_block = LAST + 64;
        disk.bytes.resize((disk.last_block as usize + 1) * BLOCK, 0);
        if corrupt_backup {
            disk.bytes[LAST as usize * BLOCK] = 0;
        }
        BootDisk::open(&mut disk).unwrap().begin_attempt().unwrap();
        let expected = if corrupt_backup { LAST + 64 } else { LAST };
        assert_eq!(get_u64(&disk.bytes, BLOCK + 32), expected);
        assert_eq!(disk.events[0], Some(expected));
        BootDisk::open(&mut disk).unwrap();
    }
}

#[test]
fn smaller_firmware_geometry_keeps_backup_location_and_reports_primary_only() {
    let mut disk = fixture(BLOCK);
    disk.last_block = LAST - 16;
    let attempt = BootDisk::open(&mut disk).unwrap().begin_attempt().unwrap();
    assert_eq!(
        attempt.retry_commit(),
        RetryCommit::PrimaryOnly {
            inaccessible_backup: LAST
        }
    );
    assert_eq!(disk.events, vec![Some(1), Some(2), None]);
    assert_eq!(get_u64(&disk.bytes, BLOCK + 32), LAST);
}

#[test]
fn inaccessible_backup_exception_cannot_survive_every_torn_primary_write() {
    let mut disk = fixture(BLOCK);
    disk.last_block = LAST - 16;
    disk.fail_event = Some((0, BLOCK));
    assert!(matches!(
        BootDisk::open(&mut disk).unwrap().begin_attempt(),
        Err(AttemptError::Write { lba: 1, .. })
    ));
    assert!(matches!(
        BootDisk::open(&mut disk),
        Err(OpenError::NoValidGpt { .. })
    ));
}

#[test]
fn backup_location_comes_from_valid_primary_header_even_with_bad_entries() {
    let mut disk = fixture(BLOCK);
    disk.last_block = LAST + 64;
    disk.bytes.resize((disk.last_block as usize + 1) * BLOCK, 0);
    disk.bytes[2 * BLOCK] ^= 1;
    assert_eq!(
        BootDisk::open(&mut disk)
            .unwrap()
            .begin_attempt()
            .unwrap()
            .boot_partition()
            .number(),
        1
    );
    assert_eq!(get_u64(&disk.bytes, BLOCK + 32), LAST);
}

#[test]
fn malformed_metadata_never_causes_a_write() {
    for mutation in 0..8 {
        let mut disk = fixture(BLOCK);
        for header_lba in [1, LAST as usize] {
            let header = &mut disk.bytes[header_lba * BLOCK..(header_lba + 1) * BLOCK];
            match mutation {
                0 => put_u32(header, 12, 91),
                1 => put_u32(header, 80, u32::MAX),
                2 => put_u32(header, 84, 127),
                3 => put_u64(header, 72, 0),
                4 => put_u64(header, 72, 8),
                5 => put_u64(header, 72, u64::MAX),
                6 => put_u64(header, 40, 126),
                7 => put_u64(header, 24, 0),
                _ => unreachable!(),
            }
            checksum_header(header);
        }
        assert!(
            matches!(BootDisk::open(&mut disk), Err(OpenError::NoValidGpt { .. })),
            "{mutation}"
        );
        assert!(disk.events.is_empty());
    }
    for (offset, value) in [(32, 0), (40, LAST), (32 + 128, 9)] {
        let mut disk = fixture(BLOCK);
        for entries_lba in [2, LAST as usize - 1] {
            put_u64(&mut disk.bytes, entries_lba * BLOCK + offset, value);
        }
        refresh(&mut disk);
        assert!(matches!(
            BootDisk::open(&mut disk),
            Err(OpenError::NoValidGpt { .. })
        ));
        assert!(disk.events.is_empty());
    }
}

#[test]
fn formats_installed_partition_uuid_in_linux_order() {
    let mut disk = fixture(BLOCK);
    let uuid = [
        0x67, 0x45, 0x23, 0x01, 0xab, 0x89, 0xef, 0xcd, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde,
        0xf0,
    ];
    for entries_lba in [2, LAST as usize - 1] {
        disk.bytes[entries_lba * BLOCK + 16..entries_lba * BLOCK + 32].copy_from_slice(&uuid);
    }
    refresh(&mut disk);
    let attempt = BootDisk::open(&mut disk).unwrap().begin_attempt().unwrap();
    assert_eq!(
        format!("{}", attempt.boot_partuuid()),
        "01234567-89ab-cdef-1234-56789abcdef0"
    );
}
