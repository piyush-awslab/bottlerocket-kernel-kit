use super::VerifyError;
use alloc::vec::Vec;
use const_oid::{AssociatedOid, ObjectIdentifier};
use der::asn1::UintRef;
use der::{Decode, Encode, Sequence, Tag, Tagged};
use rsa::{traits::PublicKeyParts, BoxedUint, PublicKey};
use sha2::{Sha256, Sha384, Sha512};
use snafu::ensure;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier,
};
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate;

pub(super) const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
pub(super) const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const RSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const RSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
const CODE_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3");
const MAX_CERTIFICATE_BYTES: usize = 16 * 1024;

#[derive(Debug)]
pub(super) struct Chain<'a> {
    certificates: [&'a Certificate; 2],
    signer_key: PublicKey,
}

impl<'a> Chain<'a> {
    pub(super) fn new(
        signer: &'a Certificate,
        vendor: &'a Certificate,
    ) -> Result<Self, VerifyError> {
        let vendor_key = validate(vendor, Role::Vendor)?;
        let signer_key = validate(signer, Role::Signer)?;
        ensure!(
            vendor.tbs_certificate.issuer == vendor.tbs_certificate.subject,
            super::verify_error::CertificateSnafu {
                reason: "vendor root is not self-issued"
            }
        );
        verify_signature(vendor, &vendor_key)?;
        ensure!(
            signer.tbs_certificate.issuer == vendor.tbs_certificate.subject,
            super::verify_error::CertificateSnafu {
                reason: "signer issuer does not match vendor root"
            }
        );
        verify_signature(signer, &vendor_key)?;
        let signer_authority = extension::<AuthorityKeyIdentifier>(signer)?;
        let vendor_subject = extension::<SubjectKeyIdentifier>(vendor)?;
        if let Some(authority) = signer_authority {
            if let Some(identifier) = authority.key_identifier {
                ensure!(
                    vendor_subject
                        .as_ref()
                        .is_some_and(|subject| subject.0 == identifier),
                    super::verify_error::CertificateSnafu {
                        reason: "authority key identifier mismatch"
                    }
                );
            }
            ensure!(
                authority.authority_cert_issuer.is_none()
                    && authority.authority_cert_serial_number.is_none(),
                super::verify_error::CertificateSnafu {
                    reason: "authority issuer and serial constraints are unsupported"
                }
            );
        }
        Ok(Self {
            certificates: [signer, vendor],
            signer_key,
        })
    }

    pub(super) fn certificates(&self) -> &[&'a Certificate; 2] {
        &self.certificates
    }

    pub(super) fn signer_key(&self) -> &PublicKey {
        &self.signer_key
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Vendor,
    Signer,
}

pub(super) fn decode(bytes: &[u8]) -> Result<Certificate, VerifyError> {
    ensure!(
        bytes.len() <= MAX_CERTIFICATE_BYTES,
        super::verify_error::CertificateSnafu {
            reason: "certificate size limit"
        }
    );
    Certificate::from_der(bytes).map_err(|source| VerifyError::Der {
        source: source.into(),
    })
}

fn validate(certificate: &Certificate, role: Role) -> Result<PublicKey, VerifyError> {
    let tbs = &certificate.tbs_certificate;
    ensure!(
        tbs.issuer_unique_id.is_none() && tbs.subject_unique_id.is_none(),
        super::verify_error::CertificateSnafu {
            reason: "unique identifiers are unsupported"
        }
    );
    ensure!(
        tbs.validity.not_before.to_unix_duration() <= tbs.validity.not_after.to_unix_duration(),
        super::verify_error::CertificateSnafu {
            reason: "reversed validity period"
        }
    );
    if let Some(extensions) = &tbs.extensions {
        ensure!(
            extensions.len() <= 16,
            super::verify_error::CertificateSnafu {
                reason: "extension count"
            }
        );
        let mut seen = Vec::with_capacity(extensions.len());
        for extension in extensions {
            ensure!(
                !seen.contains(&extension.extn_id),
                super::verify_error::CertificateSnafu {
                    reason: "duplicate extension"
                }
            );
            seen.push(extension.extn_id);
            let understood = [
                BasicConstraints::OID,
                KeyUsage::OID,
                ExtendedKeyUsage::OID,
                SubjectKeyIdentifier::OID,
                AuthorityKeyIdentifier::OID,
            ];
            ensure!(
                !extension.critical || understood.contains(&extension.extn_id),
                super::verify_error::CriticalExtensionSnafu {
                    oid: extension.extn_id
                }
            );
        }
    }
    let constraints = extension::<BasicConstraints>(certificate)?;
    match role {
        Role::Vendor => ensure!(
            constraints.is_some_and(|constraints| constraints.ca),
            super::verify_error::CertificateSnafu {
                reason: "vendor certificate is not a CA"
            }
        ),
        Role::Signer => ensure!(
            constraints.is_none_or(
                |constraints| !constraints.ca && constraints.path_len_constraint.is_none()
            ),
            super::verify_error::CertificateSnafu {
                reason: "signer is a CA"
            }
        ),
    }
    if let Some(usage) = extension::<KeyUsage>(certificate)? {
        let permitted = match role {
            Role::Vendor => usage.key_cert_sign(),
            Role::Signer => usage.digital_signature() && !usage.key_cert_sign(),
        };
        ensure!(
            permitted,
            super::verify_error::CertificateSnafu {
                reason: "key usage forbids signing"
            }
        );
    }
    let extended = extension::<ExtendedKeyUsage>(certificate)?;
    ensure!(
        match role {
            Role::Vendor => extended.is_none_or(|usage| usage.0.contains(&CODE_SIGNING)),
            Role::Signer => extended.is_some_and(|usage| usage.0.contains(&CODE_SIGNING)),
        },
        super::verify_error::CertificateSnafu {
            reason: "code signing extended key usage is absent or forbidden"
        }
    );
    extension::<SubjectKeyIdentifier>(certificate)?;
    extension::<AuthorityKeyIdentifier>(certificate)?;
    public_key(certificate)
}

fn extension<T: for<'a> Decode<'a> + AssociatedOid>(
    certificate: &Certificate,
) -> Result<Option<T>, VerifyError> {
    certificate
        .tbs_certificate
        .extensions
        .as_ref()
        .and_then(|extensions| {
            extensions
                .iter()
                .find(|extension| extension.extn_id == T::OID)
        })
        .map(|extension| {
            T::from_der(extension.extn_value.as_bytes()).map_err(|source| VerifyError::Der {
                source: source.into(),
            })
        })
        .transpose()
}

pub(super) fn algorithm(algorithm: &AlgorithmIdentifierOwned, oid: ObjectIdentifier) -> bool {
    algorithm.oid == oid
        && algorithm
            .parameters
            .as_ref()
            .is_none_or(|parameters| parameters.tag() == Tag::Null && parameters.value().is_empty())
}

#[derive(Debug, Sequence)]
struct RsaPublicKey<'a> {
    modulus: UintRef<'a>,
    exponent: UintRef<'a>,
}

pub(super) fn public_key(certificate: &Certificate) -> Result<PublicKey, VerifyError> {
    let info = &certificate.tbs_certificate.subject_public_key_info;
    ensure!(
        algorithm(&info.algorithm, RSA),
        super::verify_error::CertificateSnafu {
            reason: "unsupported public key algorithm"
        }
    );
    let encoded = info
        .subject_public_key
        .as_bytes()
        .ok_or(VerifyError::Certificate {
            reason: "public key has unused bits",
        })?;
    let key = RsaPublicKey::from_der(encoded).map_err(|source| VerifyError::Der {
        source: source.into(),
    })?;
    ensure!(
        (256..=512).contains(&key.modulus.as_bytes().len()) && key.exponent.as_bytes() == [1, 0, 1],
        super::verify_error::CertificateSnafu {
            reason: "RSA key must be 2048 to 4096 bits with exponent 65537"
        }
    );
    let key = PublicKey::new(
        BoxedUint::from_be_slice_vartime(key.modulus.as_bytes()),
        BoxedUint::from_be_slice_vartime(key.exponent.as_bytes()),
    )
    .map_err(|source| VerifyError::RsaKey { source })?;
    ensure!(
        key.n().bit_width() >= 2048,
        super::verify_error::CertificateSnafu {
            reason: "RSA modulus is smaller than 2048 bits"
        }
    );
    Ok(key)
}

fn verify_signature(certificate: &Certificate, issuer: &PublicKey) -> Result<(), VerifyError> {
    ensure!(
        certificate.signature_algorithm == certificate.tbs_certificate.signature,
        super::verify_error::CertificateSnafu {
            reason: "unsupported or inconsistent certificate signature algorithm"
        }
    );
    let tbs = certificate
        .tbs_certificate
        .to_der()
        .map_err(|source| VerifyError::Der {
            source: source.into(),
        })?;
    let signature = certificate
        .signature
        .as_bytes()
        .ok_or(VerifyError::Certificate {
            reason: "signature has unused bits",
        })?;
    let verified = if algorithm(&certificate.signature_algorithm, RSA_SHA256) {
        issuer.pkcs1v15_verify::<Sha256>(&tbs, signature)
    } else if algorithm(&certificate.signature_algorithm, RSA_SHA384) {
        issuer.pkcs1v15_verify::<Sha384>(&tbs, signature)
    } else if algorithm(&certificate.signature_algorithm, RSA_SHA512) {
        issuer.pkcs1v15_verify::<Sha512>(&tbs, signature)
    } else {
        return Err(VerifyError::Certificate {
            reason: "unsupported certificate signature algorithm",
        });
    };
    verified.map_err(|source| VerifyError::Signature { source })
}
