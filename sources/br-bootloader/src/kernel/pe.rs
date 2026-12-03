use super::{Architecture, VerifyError};
use alloc::vec::Vec;
use core::mem::{offset_of, size_of};
use core::ops::Range;
use object::pe::{
    self, ImageDataDirectory, ImageFileHeader, ImageOptionalHeader64, ImageSectionHeader,
};
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader, PeFile64};
use object::LittleEndian as LE;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use snafu::ensure;

const MAX_IMAGE_BYTES: usize = 512 * 1024 * 1024;
const MAX_SIGNATURE_BYTES: usize = 64 * 1024;
const MAX_SECTIONS: usize = 32;
const WIN_CERT_HEADER: usize = 8;

enum LinuxHeader {
    Native,
    Zboot { payload: Range<usize> },
}

#[derive(Debug)]
pub(super) struct LinuxImage<'a> {
    bytes: &'a [u8],
    hashed: Vec<Range<usize>>,
    signature: &'a [u8],
    preferred_image_base: u64,
}

#[derive(Debug)]
pub(super) struct Digests {
    pub sha256: [u8; 32],
    pub sha1: [u8; 20],
}

impl<'a> LinuxImage<'a> {
    pub fn parse(bytes: &'a [u8], architecture: Architecture) -> Result<Self, VerifyError> {
        ensure!(
            bytes.len() <= MAX_IMAGE_BYTES,
            super::verify_error::LayoutSnafu {
                reason: "image size limit"
            }
        );
        let image = PeFile64::parse(bytes).map_err(|source| VerifyError::Pe { source })?;
        let header = image.nt_headers();
        let optional = header.optional_header();
        let machine = match architecture {
            Architecture::X86_64 => pe::IMAGE_FILE_MACHINE_AMD64,
            Architecture::Aarch64 => pe::IMAGE_FILE_MACHINE_ARM64,
        };
        ensure!(
            header.file_header.machine.get(LE) == machine,
            super::verify_error::LinuxSnafu
        );
        let linux_header = linux_header(bytes, architecture)?;
        ensure!(
            optional.subsystem() == pe::IMAGE_SUBSYSTEM_EFI_APPLICATION
                && header.file_header.characteristics.get(LE) & pe::IMAGE_FILE_EXECUTABLE_IMAGE
                    != 0
                && header.file_header.characteristics.get(LE) & pe::IMAGE_FILE_DLL == 0,
            super::verify_error::LayoutSnafu {
                reason: "not an EFI executable"
            }
        );
        ensure!(
            header.file_header.pointer_to_symbol_table.get(LE) == 0,
            super::verify_error::LayoutSnafu {
                reason: "COFF symbol table is unsupported"
            }
        );
        let header_end = usize32(optional.size_of_headers())?;
        let section_count = image.section_table().len();
        ensure!(
            (1..=MAX_SECTIONS).contains(&section_count),
            super::verify_error::LayoutSnafu {
                reason: "section count"
            }
        );
        let nt_offset = usize32(image.dos_header().nt_headers_offset())?;
        let optional_offset = add(nt_offset, size_of::<u32>() + size_of::<ImageFileHeader>())?;
        let section_offset = add(
            optional_offset,
            usize::from(header.file_header.size_of_optional_header.get(LE)),
        )?;
        let section_end = add(
            section_offset,
            section_count
                .checked_mul(size_of::<ImageSectionHeader>())
                .ok_or(layout("section table overflow"))?,
        )?;
        ensure!(
            nt_offset >= size_of::<pe::ImageDosHeader>()
                && section_end <= header_end
                && header_end <= bytes.len(),
            super::verify_error::LayoutSnafu {
                reason: "header bounds"
            }
        );
        let file_alignment = optional.file_alignment();
        let section_alignment = optional.section_alignment();
        ensure!(
            file_alignment.is_power_of_two()
                && (512..=65536).contains(&file_alignment)
                && section_alignment.is_power_of_two()
                && section_alignment >= file_alignment
                && optional.size_of_headers().is_multiple_of(file_alignment)
                && (optional.size_of_image().is_multiple_of(section_alignment)
                    || matches!(linux_header, LinuxHeader::Zboot { .. })
                        && optional.size_of_image().is_multiple_of(file_alignment)),
            super::verify_error::LayoutSnafu {
                reason: "PE alignment"
            }
        );
        let directory = image
            .data_directory(pe::IMAGE_DIRECTORY_ENTRY_SECURITY)
            .ok_or(layout("missing certificate directory"))?;
        let certificate_start = usize32(directory.virtual_address.get(LE))?;
        let certificate_size = usize32(directory.size.get(LE))?;
        ensure!(
            certificate_start.is_multiple_of(8)
                && (WIN_CERT_HEADER..=MAX_SIGNATURE_BYTES).contains(&certificate_size)
                && add(certificate_start, certificate_size)? == bytes.len(),
            super::verify_error::LayoutSnafu {
                reason: "certificate table bounds"
            }
        );
        let mut sections: Vec<_> = image.section_table().iter().collect();
        sections.sort_unstable_by_key(|section| section.pointer_to_raw_data.get(LE));
        let mut ranges = Vec::with_capacity(section_count + 4);
        let checksum = add(
            optional_offset,
            offset_of!(ImageOptionalHeader64, check_sum),
        )?;
        let security = add(
            add(optional_offset, size_of::<ImageOptionalHeader64>())?,
            pe::IMAGE_DIRECTORY_ENTRY_SECURITY * size_of::<ImageDataDirectory>(),
        )?;
        let after_security = add(security, size_of::<ImageDataDirectory>())?;
        ensure!(
            after_security <= section_offset && after_security <= header_end,
            super::verify_error::LayoutSnafu {
                reason: "certificate directory location"
            }
        );
        ranges.extend([
            0..checksum,
            add(checksum, size_of::<u32>())?..security,
            after_security..header_end,
        ]);
        let mut raw_end = header_end;
        let mut virtual_ranges = Vec::with_capacity(section_count);
        let mut entry_is_code = false;
        for section in sections {
            let start = usize32(section.pointer_to_raw_data.get(LE))?;
            let size = usize32(section.size_of_raw_data.get(LE))?;
            if size != 0 {
                // Contiguous sections give firmware and Authenticode one interpretation of every byte.
                ensure!(
                    start == raw_end
                        && section
                            .pointer_to_raw_data
                            .get(LE)
                            .is_multiple_of(file_alignment)
                        && section
                            .size_of_raw_data
                            .get(LE)
                            .is_multiple_of(file_alignment),
                    super::verify_error::LayoutSnafu {
                        reason: "noncontiguous or unaligned raw section"
                    }
                );
                raw_end = add(start, size)?;
                ensure!(
                    raw_end <= certificate_start,
                    super::verify_error::LayoutSnafu {
                        reason: "section overlaps certificate table"
                    }
                );
                ranges.push(start..raw_end);
            }
            let va = section.virtual_address.get(LE);
            let virtual_size = section
                .virtual_size
                .get(LE)
                .max(section.size_of_raw_data.get(LE));
            let end = va
                .checked_add(virtual_size)
                .ok_or(layout("virtual section overflow"))?;
            ensure!(
                va >= optional.size_of_headers()
                    && va.is_multiple_of(section_alignment)
                    && end <= optional.size_of_image(),
                super::verify_error::LayoutSnafu {
                    reason: "virtual section bounds"
                }
            );
            virtual_ranges.push(va..end);
            let backed_end = va
                .checked_add(section.size_of_raw_data.get(LE))
                .ok_or(layout("entry point overflow"))?;
            if (va..backed_end).contains(&optional.address_of_entry_point())
                && section.characteristics.get(LE) & pe::IMAGE_SCN_MEM_EXECUTE != 0
            {
                entry_is_code = true;
            }
        }
        virtual_ranges.sort_unstable_by_key(|range| range.start);
        ensure!(
            virtual_ranges.windows(2).all(|pair| match pair {
                [left, right] => left.end <= right.start,
                _ => false,
            }) && entry_is_code,
            super::verify_error::LayoutSnafu {
                reason: "overlapping virtual sections or invalid entry point"
            }
        );
        ensure!(
            raw_end <= certificate_start,
            super::verify_error::LayoutSnafu {
                reason: "certificate overlaps headers"
            }
        );
        if let LinuxHeader::Zboot { payload } = linux_header {
            ensure!(
                payload.start >= header_end && payload.end <= raw_end,
                super::verify_error::LayoutSnafu {
                    reason: "zboot payload outside sections"
                }
            );
        }
        ranges.push(raw_end..certificate_start);
        let certificate = bytes
            .get(certificate_start..)
            .ok_or(layout("certificate table"))?;
        let length = usize32(le_u32(certificate, 0)?)?;
        ensure!(
            length >= WIN_CERT_HEADER
                && length <= certificate_size
                && add(length, 7)? & !7 == certificate_size
                && le_u16(certificate, 4)? == 0x0200
                && le_u16(certificate, 6)? == 0x0002,
            super::verify_error::LayoutSnafu {
                reason: "expected one PKCS7 WIN_CERTIFICATE"
            }
        );
        ensure!(
            certificate
                .get(length..)
                .ok_or(layout("certificate padding"))?
                .iter()
                .all(|byte| *byte == 0),
            super::verify_error::LayoutSnafu {
                reason: "certificate padding"
            }
        );
        let signature = certificate
            .get(WIN_CERT_HEADER..length)
            .ok_or(layout("certificate payload"))?;
        Ok(Self {
            bytes,
            hashed: ranges,
            signature,
            preferred_image_base: optional.image_base(),
        })
    }

    pub fn preferred_image_base(&self) -> u64 {
        self.preferred_image_base
    }

    pub fn signature(&self) -> &'a [u8] {
        self.signature
    }

    pub fn digests(&self) -> Result<Digests, VerifyError> {
        let mut sha256 = Sha256::new();
        let mut sha1 = Sha1::new();
        for range in &self.hashed {
            let bytes = self.bytes.get(range.clone()).ok_or(layout("hash range"))?;
            sha256.update(bytes);
            sha1.update(bytes);
        }
        Ok(Digests {
            sha256: sha256.finalize().into(),
            sha1: sha1.finalize().into(),
        })
    }
}

fn linux_header(bytes: &[u8], architecture: Architecture) -> Result<LinuxHeader, VerifyError> {
    let valid = match architecture {
        Architecture::X86_64 => {
            bytes.get(0x1fe..0x200) == Some(b"\x55\xaa")
                && bytes.get(0x202..0x206) == Some(b"HdrS")
                && le_u16(bytes, 0x206)? >= 0x020c
                && le_u16(bytes, 0x236)? & 1 != 0
        }
        Architecture::Aarch64 => {
            bytes.get(0x38..0x3c) == Some(b"ARM\x64")
                && bytes
                    .get(0x10..0x18)
                    .is_some_and(|size| size.iter().any(|byte| *byte != 0))
        }
    };
    if valid {
        return Ok(LinuxHeader::Native);
    }
    ensure!(
        architecture == Architecture::Aarch64
            && bytes.get(..8) == Some(b"MZ\0\0zimg")
            && bytes.get(16..24) == Some(&[0; 8])
            && bytes.get(24..56).is_some_and(|compression| {
                compression
                    .strip_prefix(b"zstd\0")
                    .or_else(|| compression.strip_prefix(b"zstd22\0"))
                    .is_some_and(|padding| padding.iter().all(|byte| *byte == 0))
            })
            && matches!(le_u32(bytes, 0x38)?, 0 | 0x8182_23cd),
        super::verify_error::LinuxSnafu
    );
    let start = usize32(le_u32(bytes, 8)?)?;
    let length = usize32(le_u32(bytes, 12)?)?;
    let end = add(start, length)?;
    ensure!(
        start >= 64
            && length >= 4
            && end <= bytes.len()
            && bytes.get(start..add(start, 4)?) == Some(b"\x28\xb5\x2f\xfd"),
        super::verify_error::LayoutSnafu {
            reason: "invalid zboot payload"
        }
    );
    Ok(LinuxHeader::Zboot {
        payload: start..end,
    })
}

fn layout(reason: &'static str) -> VerifyError {
    VerifyError::Layout { reason }
}
fn add(left: usize, right: usize) -> Result<usize, VerifyError> {
    left.checked_add(right).ok_or(layout("offset overflow"))
}
fn usize32(value: u32) -> Result<usize, VerifyError> {
    usize::try_from(value).map_err(|_| layout("offset exceeds address space"))
}
fn le_u16(bytes: &[u8], offset: usize) -> Result<u16, VerifyError> {
    let bytes = bytes
        .get(offset..add(offset, 2)?)
        .ok_or(layout("truncated field"))?;
    Ok(u16::from_le_bytes(
        bytes.try_into().map_err(|_| layout("u16 field"))?,
    ))
}
fn le_u32(bytes: &[u8], offset: usize) -> Result<u32, VerifyError> {
    let bytes = bytes
        .get(offset..add(offset, 4)?)
        .ok_or(layout("truncated field"))?;
    Ok(u32::from_le_bytes(
        bytes.try_into().map_err(|_| layout("u32 field"))?,
    ))
}
