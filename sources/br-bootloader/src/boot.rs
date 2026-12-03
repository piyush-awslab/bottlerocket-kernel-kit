//! Owns one retry commitment and the authenticated payload read from that slot.

use crate::{
    auth,
    disk::{self, BlockDevice, BootDisk, BootFile, Partition, RetryCommit},
    kernel::{self, Architecture, VerifiedKernel},
};
use alloc::{string::String, vec::Vec};
use bottlerocket_boot_policy::{BootUuid, Config};
use snafu::Snafu;

/// Public trust material contained within the firmware-authenticated loader.
#[derive(Debug, Clone, Copy)]
pub struct Trust<'a> {
    pub config_key: &'a [u8],
    pub vendor_certificate: &'a [u8],
}

/// All authenticated and mutable inputs owned until Linux takes over.
#[derive(Debug)]
pub struct BootPayload {
    kernel: VerifiedKernel,
    command_line: String,
    bootconfig: Option<Vec<u8>>,
    boot_partition: Partition,
    retry_commit: RetryCommit,
}

impl BootPayload {
    pub fn kernel(&self) -> &VerifiedKernel {
        &self.kernel
    }

    pub fn command_line(&self) -> &str {
        &self.command_line
    }

    pub fn bootconfig(&self) -> Option<&[u8]> {
        self.bootconfig.as_deref()
    }

    pub fn boot_partition(&self) -> Partition {
        self.boot_partition
    }

    pub fn retry_commit(&self) -> RetryCommit {
        self.retry_commit
    }
}

/// Consume one selected attempt, authenticate it, and retain its exact payload.
pub fn load_payload<D: BlockDevice + 'static>(
    disk: BootDisk<D>,
    trust: Trust<'_>,
    dbx: &[u8],
    architecture: Architecture,
) -> Result<BootPayload, LoadError<D::Error>> {
    let attempt = disk
        .begin_attempt()
        .map_err(|source| LoadError::Attempt { source })?;
    let boot_partition = attempt.boot_partition();
    let retry_commit = attempt.retry_commit();
    let mut files = attempt
        .mount()
        .map_err(|source| LoadError::Files { source })?;
    let config = files
        .read_boot(BootFile::Config)
        .map_err(|source| LoadError::Files { source })?;
    let signature = files
        .read_boot(BootFile::ConfigSignature)
        .map_err(|source| LoadError::Files { source })?;
    auth::ConfigKey::from_openpgp(trust.config_key)
        .and_then(|key| key.verify(&config, &signature))
        .map_err(|source| LoadError::Authentication { source })?;
    let policy = Config::parse(&config).map_err(|source| LoadError::Policy { source })?;
    let command_line = policy
        .command_line(BootUuid::from_gpt_bytes(boot_partition.uuid().gpt_bytes()))
        .map_err(|source| LoadError::Policy { source })?;
    let bytes = files
        .read_boot(BootFile::Kernel)
        .map_err(|source| LoadError::Files { source })?;
    let kernel = VerifiedKernel::verify(bytes, trust.vendor_certificate, dbx, architecture)
        .map_err(|source| LoadError::Kernel { source })?;
    let bootconfig = if policy.uses_bootconfig() {
        files
            .read_bootconfig()
            .map_err(|source| LoadError::Files { source })?
    } else {
        None
    };
    Ok(BootPayload {
        kernel,
        command_line,
        bootconfig,
        boot_partition,
        retry_commit,
    })
}

#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum LoadError<E: core::error::Error + 'static> {
    #[snafu(display("Cannot commit selected boot attempt"))]
    Attempt { source: disk::AttemptError<E> },
    #[snafu(display("Cannot read selected boot files"))]
    Files { source: disk::FileError },
    #[snafu(display("Boot policy signature rejected"))]
    Authentication { source: auth::Error },
    #[snafu(display("Unsupported signed boot policy"))]
    Policy {
        source: bottlerocket_boot_policy::Error,
    },
    #[snafu(display("Linux kernel rejected"))]
    Kernel { source: kernel::VerifyError },
}
