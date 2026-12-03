//! Authenticate Linux PE images against the embedded vendor root and firmware dbx.

mod certificate;
mod dbx;
mod pe;
mod signed;

use alloc::vec::Vec;
use sha2::{Digest, Sha256};
use snafu::Snafu;

/// Linux architectures supported by the loader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Architecture {
    X86_64,
    Aarch64,
}

/// An owned Linux image whose executable bytes and signing chain were verified.
#[derive(Debug)]
pub struct VerifiedKernel {
    bytes: Vec<u8>,
    sha256: [u8; 32],
    authenticode_sha256: [u8; 32],
    preferred_image_base: u64,
    architecture: Architecture,
}

impl VerifiedKernel {
    /// Authenticate one kernel using the loader's embedded root and current firmware dbx.
    ///
    /// Revocation determines continued trust; untrusted firmware wall-clock time does not.
    pub fn verify(
        bytes: Vec<u8>,
        vendor_der: &[u8],
        dbx: &[u8],
        architecture: Architecture,
    ) -> Result<Self, VerifyError> {
        let image = pe::LinuxImage::parse(&bytes, architecture)?;
        let digests = image.digests()?;
        let preferred_image_base = image.preferred_image_base();
        let chain = signed::verify(image.signature(), &digests.sha256, vendor_der)?;
        dbx::check(dbx, &digests, &chain)?;
        let sha256 = Sha256::digest(&bytes).into();
        Ok(Self {
            bytes,
            sha256,
            authenticode_sha256: digests.sha256,
            preferred_image_base,
            architecture,
        })
    }

    /// Borrow the exact verified file for firmware loading.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Return the complete-file digest that binds a firmware grant to these bytes.
    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// Return the authenticated PE image digest for the firmware measurement.
    pub fn authenticode_sha256(&self) -> &[u8; 32] {
        &self.authenticode_sha256
    }

    /// Return the PE image base requested by this verified image.
    pub fn preferred_image_base(&self) -> u64 {
        self.preferred_image_base
    }

    /// Return the verified Linux architecture.
    pub fn architecture(&self) -> Architecture {
        self.architecture
    }
}

/// A kernel cannot be authorized under the supported boot signature contract.
#[derive(Debug, Snafu)]
#[snafu(module, visibility(pub(super)))]
pub enum VerifyError {
    #[snafu(display("Failed to parse the kernel PE image"))]
    Pe { source: object::read::Error },
    #[snafu(display("Invalid kernel PE layout: {reason}"))]
    Layout { reason: &'static str },
    #[snafu(display("Image is not a supported Linux EFI kernel"))]
    Linux,
    #[snafu(display("Failed to decode kernel signature DER"))]
    Der { source: DerError },
    #[snafu(display("Unsupported Authenticode encoding: {reason}"))]
    Authenticode { reason: &'static str },
    #[snafu(display("Kernel Authenticode digest does not match"))]
    Digest,
    #[snafu(display("Invalid kernel signing certificate: {reason}"))]
    Certificate { reason: &'static str },
    #[snafu(display("Unsupported critical certificate extension {oid}"))]
    CriticalExtension { oid: const_oid::ObjectIdentifier },
    #[snafu(display("Failed to decode the kernel signing RSA key"))]
    RsaKey { source: rsa::Error },
    #[snafu(display("Kernel signature does not verify"))]
    Signature { source: rsa::Error },
    #[snafu(display("Malformed firmware dbx signature list"))]
    Dbx,
    #[snafu(display("Unsupported firmware dbx signature type {guid:02x?}"))]
    DbxType { guid: [u8; 16] },
    #[snafu(display("Kernel or its signing certificate is revoked by firmware dbx"))]
    Revoked,
}

/// Preserve the DER error on no_std targets where der 0.7 lacks core::error::Error.
#[derive(Debug)]
pub struct DerError(der::Error);

impl From<der::Error> for DerError {
    fn from(error: der::Error) -> Self {
        Self(error)
    }
}

impl core::fmt::Display for DerError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(&self.0, formatter)
    }
}

impl core::error::Error for DerError {}

#[cfg(test)]
mod tests;
