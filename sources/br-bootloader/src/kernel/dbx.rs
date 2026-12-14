use super::certificate::{self, Chain};
use super::pe::Digests;
use super::VerifyError;
use der::Encode;
use sha2::{Digest, Sha256, Sha384, Sha512};
use snafu::ensure;

const LIST_HEADER_BYTES: usize = 28;
const OWNER_BYTES: usize = 16;
const EFI_TIME_BYTES: usize = 16;
const MAX_DBX_BYTES: usize = 16 * 1024 * 1024;
const SHA256: [u8; 16] = [
    0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
];
const SHA1: [u8; 16] = [
    0x12, 0xa5, 0x6c, 0x82, 0x10, 0xcf, 0xc9, 0x4a, 0xb1, 0x87, 0xbe, 0x01, 0x49, 0x66, 0x31, 0xbd,
];
const X509: [u8; 16] = [
    0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
];
const X509_SHA256: [u8; 16] = [
    0x92, 0xa4, 0xd2, 0x3b, 0xc0, 0x96, 0x79, 0x40, 0xb4, 0x20, 0xfc, 0xf9, 0x8e, 0xf1, 0x03, 0xed,
];
const X509_SHA384: [u8; 16] = [
    0x6e, 0x87, 0x76, 0x70, 0xc2, 0x80, 0xe6, 0x4e, 0xaa, 0xd2, 0x28, 0xb3, 0x49, 0xa6, 0x86, 0x5b,
];
const X509_SHA512: [u8; 16] = [
    0x63, 0xbf, 0x6d, 0x44, 0x02, 0x25, 0xda, 0x4c, 0xbc, 0xfa, 0x24, 0x65, 0xd2, 0xb0, 0xfe, 0x9d,
];

#[derive(Debug)]
struct CertificateHashes {
    sha256: [u8; 32],
    sha384: [u8; 48],
    sha512: [u8; 64],
}

pub(super) fn check(mut dbx: &[u8], image: &Digests, chain: &Chain<'_>) -> Result<(), VerifyError> {
    ensure!(dbx.len() <= MAX_DBX_BYTES, super::verify_error::DbxSnafu);
    let mut hashes = alloc::vec::Vec::with_capacity(chain.certificates().len());
    for &certificate in chain.certificates() {
        let tbs = certificate
            .tbs_certificate
            .to_der()
            .map_err(|source| VerifyError::Der {
                source: source.into(),
            })?;
        hashes.push(CertificateHashes {
            sha256: Sha256::digest(&tbs).into(),
            sha384: Sha384::digest(&tbs).into(),
            sha512: Sha512::digest(&tbs).into(),
        });
    }
    while !dbx.is_empty() {
        let header = dbx.get(..LIST_HEADER_BYTES).ok_or(VerifyError::Dbx)?;
        let guid: [u8; 16] = header
            .get(..16)
            .ok_or(VerifyError::Dbx)?
            .try_into()
            .map_err(|_| VerifyError::Dbx)?;
        let list_size = field(header, 16)?;
        let header_size = field(header, 20)?;
        let signature_size = field(header, 24)?;
        ensure!(
            list_size >= LIST_HEADER_BYTES && header_size == 0 && signature_size > OWNER_BYTES,
            super::verify_error::DbxSnafu
        );
        let list = dbx
            .get(LIST_HEADER_BYTES..list_size)
            .ok_or(VerifyError::Dbx)?;
        ensure!(
            !list.is_empty() && list.len().is_multiple_of(signature_size),
            super::verify_error::DbxSnafu
        );
        let expected = match guid {
            SHA256 => Some(32),
            SHA1 => Some(20),
            X509 => None,
            X509_SHA256 => Some(32 + EFI_TIME_BYTES),
            X509_SHA384 => Some(48 + EFI_TIME_BYTES),
            X509_SHA512 => Some(64 + EFI_TIME_BYTES),
            _ => return Err(VerifyError::DbxType { guid }),
        };
        ensure!(
            expected.is_none_or(|size| signature_size == OWNER_BYTES + size),
            super::verify_error::DbxSnafu
        );
        for entry in list.chunks_exact(signature_size) {
            let data = entry.get(OWNER_BYTES..).ok_or(VerifyError::Dbx)?;
            let revoked = match guid {
                SHA256 => data == image.sha256,
                SHA1 => data == image.sha1,
                X509 => {
                    let revoked = certificate::decode(data)?;
                    chain.certificates().iter().any(|&certificate| {
                        certificate == &revoked
                            || certificate.tbs_certificate.subject_public_key_info
                                == revoked.tbs_certificate.subject_public_key_info
                    })
                }
                // Without a trusted timestamp, every matching TBS entry is an unconditional revocation.
                X509_SHA256 => hashes
                    .iter()
                    .any(|hash| data.get(..32) == Some(hash.sha256.as_slice())),
                X509_SHA384 => hashes
                    .iter()
                    .any(|hash| data.get(..48) == Some(hash.sha384.as_slice())),
                X509_SHA512 => hashes
                    .iter()
                    .any(|hash| data.get(..64) == Some(hash.sha512.as_slice())),
                _ => return Err(VerifyError::DbxType { guid }),
            };
            ensure!(!revoked, super::verify_error::RevokedSnafu);
        }
        dbx = dbx.get(list_size..).ok_or(VerifyError::Dbx)?;
    }
    Ok(())
}

fn field(bytes: &[u8], offset: usize) -> Result<usize, VerifyError> {
    let end = offset.checked_add(4).ok_or(VerifyError::Dbx)?;
    let bytes = bytes.get(offset..end).ok_or(VerifyError::Dbx)?;
    let value = u32::from_le_bytes(bytes.try_into().map_err(|_| VerifyError::Dbx)?);
    usize::try_from(value).map_err(|_| VerifyError::Dbx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::tests::{SIGNER, VENDOR, X86};
    use crate::kernel::{Architecture, VerifiedKernel};
    use alloc::vec::Vec;

    fn list(guid: [u8; 16], data: &[u8]) -> Vec<u8> {
        let mut bytes = guid.to_vec();
        bytes.extend_from_slice(
            &u32::try_from(LIST_HEADER_BYTES + OWNER_BYTES + data.len())
                .unwrap()
                .to_le_bytes(),
        );
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(
            &u32::try_from(OWNER_BYTES + data.len())
                .unwrap()
                .to_le_bytes(),
        );
        bytes.extend_from_slice(&[0; OWNER_BYTES]);
        bytes.extend_from_slice(data);
        bytes
    }

    #[test]
    fn rejects_image_hashes_and_signer_or_root_certificates() {
        let image = crate::kernel::pe::LinuxImage::parse(X86, Architecture::X86_64).unwrap();
        let digests = image.digests().unwrap();
        for dbx in [
            list(SHA256, &digests.sha256),
            list(SHA1, &digests.sha1),
            list(X509, SIGNER),
            list(X509, VENDOR),
        ] {
            assert!(matches!(
                VerifiedKernel::verify(X86.to_vec(), VENDOR, &dbx, Architecture::X86_64),
                Err(VerifyError::Revoked)
            ));
        }
    }

    #[test]
    fn rejects_all_supported_tbs_hashes_even_with_future_revocation_time() {
        for certificate in [SIGNER, VENDOR] {
            let certificate = certificate::decode(certificate).unwrap();
            let tbs = certificate.tbs_certificate.to_der().unwrap();
            let cases = [
                (X509_SHA256, Sha256::digest(&tbs).to_vec()),
                (X509_SHA384, Sha384::digest(&tbs).to_vec()),
                (X509_SHA512, Sha512::digest(&tbs).to_vec()),
            ];
            for (guid, mut digest) in cases {
                digest.extend_from_slice(&[0xff; EFI_TIME_BYTES]);
                let dbx = list(guid, &digest);
                assert!(
                    matches!(
                        VerifiedKernel::verify(X86.to_vec(), VENDOR, &dbx, Architecture::X86_64),
                        Err(VerifyError::Revoked)
                    ),
                    "GUID {guid:02x?}"
                );
            }
        }
    }

    #[test]
    fn allows_nonmatching_revocations() {
        let mut dbx = list(SHA256, &[0xff; 32]);
        dbx.extend(list(SHA1, &[0xff; 20]));
        dbx.extend(list(X509, include_bytes!("fixtures/other.der")));
        dbx.extend(list(X509_SHA256, &[0xff; 48]));
        dbx.extend(list(X509_SHA384, &[0xff; 64]));
        dbx.extend(list(X509_SHA512, &[0xff; 80]));
        VerifiedKernel::verify(X86.to_vec(), VENDOR, &dbx, Architecture::X86_64).unwrap();
    }

    #[test]
    fn rejects_unknown_and_malformed_revocations() {
        assert!(matches!(
            VerifiedKernel::verify(
                X86.to_vec(),
                VENDOR,
                &list([0xff; 16], &[0; 32]),
                Architecture::X86_64
            ),
            Err(VerifyError::DbxType { .. })
        ));
        let valid = list(SHA256, &[0xff; 32]);
        for end in 1..valid.len() {
            assert!(
                matches!(
                    VerifiedKernel::verify(
                        X86.to_vec(),
                        VENDOR,
                        &valid[..end],
                        Architecture::X86_64
                    ),
                    Err(VerifyError::Dbx)
                ),
                "length {end}"
            );
        }
        for (offset, value) in [
            (16, 0),
            (16, u32::MAX),
            (20, 1),
            (24, 0),
            (24, 16),
            (24, u32::MAX),
        ] {
            let mut invalid = valid.clone();
            invalid[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            assert!(
                matches!(
                    VerifiedKernel::verify(X86.to_vec(), VENDOR, &invalid, Architecture::X86_64),
                    Err(VerifyError::Dbx)
                ),
                "offset {offset}, value {value}"
            );
        }
    }
}
