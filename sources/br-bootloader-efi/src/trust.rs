//! Signed, fixed-capacity public trust sections patched before PE signing.
use alloc::vec::Vec;
use core::ptr;
use snafu::Snafu;

const CAPACITY: usize = 16 * 1024;
#[used]
#[link_section = ".brcfg"]
static CONFIG_KEY: [u8; CAPACITY + 4] = [0; CAPACITY + 4];
#[used]
#[link_section = ".brvend"]
static VENDOR_CERTIFICATE: [u8; CAPACITY + 4] = [0; CAPACITY + 4];
#[used]
#[link_section = ".brboot"]
static BOOT_METADATA: [u8; 16] = *b"BRBOOT\0\0\x01\0\0\0\0\0\0\0";

#[derive(Debug)]
pub struct Trust {
    pub config_key: Vec<u8>,
    pub vendor_certificate: Vec<u8>,
}
impl Trust {
    pub fn embedded() -> Result<Self, Error> {
        let metadata = read_section(&BOOT_METADATA);
        snafu::ensure!(metadata == b"BRBOOT\0\0\x01\0\0\0\0\0\0\0", MetadataSnafu);
        Ok(Self {
            config_key: payload(".brcfg", &CONFIG_KEY)?,
            vendor_certificate: payload(".brvend", &VENDOR_CERTIFICATE)?,
        })
    }
}
fn read_section(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .map(|byte| {
            // SAFETY: This is live static storage. Volatile reads observe post-link key patches.
            unsafe { ptr::read_volatile(byte) }
        })
        .collect()
}
fn payload(name: &'static str, section: &[u8; CAPACITY + 4]) -> Result<Vec<u8>, Error> {
    let bytes = read_section(section);
    let length = u32::from_le_bytes(
        bytes
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .ok_or(Error::Section { name })?,
    );
    let length = usize::try_from(length).map_err(|_| Error::Section { name })?;
    snafu::ensure!(length > 0 && length <= CAPACITY, SectionSnafu { name });
    Ok(bytes
        .get(4..4 + length)
        .ok_or(Error::Section { name })?
        .to_vec())
}
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum Error {
    #[snafu(display("Invalid signed loader metadata"))]
    Metadata,
    #[snafu(display("Missing or invalid public trust section {name}"))]
    Section { name: &'static str },
}
use error::{MetadataSnafu, SectionSnafu};
