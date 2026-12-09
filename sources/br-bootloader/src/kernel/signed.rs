use super::certificate::{self, Chain, RSA, SHA256};
use super::pe::Digests;
use super::{dbx, VerifyError};
use cms::cert::CertificateChoices;
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{SignedData, SignerIdentifier, SignerInfo};
use const_oid::ObjectIdentifier;
use der::asn1::OctetString;
use der::{Any, Decode, Encode, Reader, Sequence, SliceReader};
use sha2::{Digest, Sha256};
use snafu::ensure;
use x509_cert::spki::AlgorithmIdentifierOwned;

const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const INDIRECT_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.2.1.4");
const PE_IMAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.2.1.15");
const CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const SIGNING_TIME: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.5");
const SMIME_CAPABILITIES: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.15");

#[derive(Debug, Sequence)]
struct IndirectData {
    image: ImageData,
    digest: DigestInfo,
}

#[derive(Debug, Sequence)]
struct ImageData {
    kind: ObjectIdentifier,
    value: Any,
}

#[derive(Debug, Sequence)]
struct DigestInfo {
    algorithm: AlgorithmIdentifierOwned,
    digest: OctetString,
}

pub(super) fn verify(
    signature: &[u8],
    image: &Digests,
    vendor_der: &[u8],
    dbx: &[u8],
) -> Result<(), VerifyError> {
    let mut reader = SliceReader::new(signature).map_err(der_error)?;
    let content = ContentInfo::decode(&mut reader).map_err(der_error)?;
    let remaining = reader.remaining_len();
    // pesign includes up to seven alignment bytes in WIN_CERTIFICATE.dwLength.
    ensure!(
        remaining <= der::Length::from(7u8)
            && reader
                .read_slice(remaining)
                .map_err(der_error)?
                .iter()
                .all(|byte| *byte == 0),
        super::verify_error::AuthenticodeSnafu {
            reason: "trailing certificate data"
        }
    );
    ensure!(
        content.content_type == SIGNED_DATA,
        super::verify_error::AuthenticodeSnafu {
            reason: "not SignedData"
        }
    );
    let signed = content
        .content
        .decode_as::<SignedData>()
        .map_err(der_error)?;
    ensure!(
        signed.version == CmsVersion::V1 && signed.crls.is_none(),
        super::verify_error::AuthenticodeSnafu {
            reason: "unsupported SignedData version or CRL"
        }
    );
    let [digest_algorithm] = signed.digest_algorithms.as_slice() else {
        return Err(unsupported("expected one digest algorithm"));
    };
    ensure!(
        certificate::algorithm(digest_algorithm, SHA256),
        super::verify_error::AuthenticodeSnafu {
            reason: "digest algorithm is not SHA256"
        }
    );
    ensure!(
        signed.encap_content_info.econtent_type == INDIRECT_DATA,
        super::verify_error::AuthenticodeSnafu {
            reason: "not PE indirect data"
        }
    );
    let encapsulated = signed
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or(unsupported("missing indirect data"))?;
    let indirect = encapsulated
        .decode_as::<IndirectData>()
        .map_err(der_error)?;
    ensure!(
        indirect.image.kind == PE_IMAGE
            && certificate::algorithm(&indirect.digest.algorithm, SHA256),
        super::verify_error::AuthenticodeSnafu {
            reason: "unsupported indirect data"
        }
    );
    ensure!(
        indirect.digest.digest.as_bytes() == image.sha256,
        super::verify_error::DigestSnafu
    );
    let [signer] = signed.signer_infos.0.as_slice() else {
        return Err(unsupported("expected one signer"));
    };
    ensure!(
        signer.version == CmsVersion::V1
            && certificate::algorithm(&signer.digest_alg, SHA256)
            && certificate::algorithm(&signer.signature_algorithm, RSA)
            && signer.unsigned_attrs.is_none(),
        super::verify_error::AuthenticodeSnafu {
            reason: "unsupported signer algorithm, version, or unsigned attributes"
        }
    );
    let attributes = signed_attributes(signer, encapsulated.value())?;
    let vendor = certificate::decode(vendor_der)?;
    let certificates = signed
        .certificates
        .as_ref()
        .ok_or(unsupported("missing signer certificate"))?;
    ensure!(
        (1..=2).contains(&certificates.0.len()),
        super::verify_error::AuthenticodeSnafu {
            reason: "expected signer and optional vendor root"
        }
    );
    let SignerIdentifier::IssuerAndSerialNumber(identity) = &signer.sid else {
        return Err(unsupported("unsupported signer identifier"));
    };
    let mut matching = None;
    for choice in certificates.0.iter() {
        let CertificateChoices::Certificate(certificate) = choice else {
            return Err(unsupported("unsupported certificate choice"));
        };
        if certificate.tbs_certificate.issuer == identity.issuer
            && certificate.tbs_certificate.serial_number == identity.serial_number
        {
            ensure!(
                matching.is_none(),
                super::verify_error::AuthenticodeSnafu {
                    reason: "ambiguous signer certificate"
                }
            );
            matching = Some(certificate);
        } else {
            ensure!(
                certificate == &vendor,
                super::verify_error::AuthenticodeSnafu {
                    reason: "unrelated certificate or unsupported intermediate"
                }
            );
        }
    }
    let signer_certificate = matching.ok_or(unsupported("signer identity has no certificate"))?;
    let chain = Chain::new(signer_certificate, &vendor)?;
    chain
        .signer_key()
        .pkcs1v15_verify::<Sha256>(&attributes, signer.signature.as_bytes())
        .map_err(|source| VerifyError::Signature { source })?;
    dbx::check(dbx, image, &chain)
}

fn signed_attributes(
    signer: &SignerInfo,
    content: &[u8],
) -> Result<alloc::vec::Vec<u8>, VerifyError> {
    let attributes = signer
        .signed_attrs
        .as_ref()
        .ok_or(unsupported("missing signed attributes"))?;
    ensure!(
        (2..=4).contains(&attributes.len()),
        super::verify_error::AuthenticodeSnafu {
            reason: "signed attribute count"
        }
    );
    let mut seen = alloc::vec::Vec::with_capacity(attributes.len());
    for attribute in attributes.iter() {
        ensure!(
            !seen.contains(&attribute.oid),
            super::verify_error::AuthenticodeSnafu {
                reason: "duplicate signed attribute"
            }
        );
        seen.push(attribute.oid);
        let [value] = attribute.values.as_slice() else {
            return Err(unsupported("expected one signed attribute value"));
        };
        match attribute.oid {
            CONTENT_TYPE => ensure!(
                value.decode_as::<ObjectIdentifier>().map_err(der_error)? == INDIRECT_DATA,
                super::verify_error::AuthenticodeSnafu {
                    reason: "signed content type mismatch"
                }
            ),
            MESSAGE_DIGEST => ensure!(
                value
                    .decode_as::<OctetString>()
                    .map_err(der_error)?
                    .as_bytes()
                    == Sha256::digest(content).as_slice(),
                super::verify_error::DigestSnafu
            ),
            SIGNING_TIME => {
                x509_cert::time::Time::from_der(&value.to_der().map_err(der_error)?)
                    .map_err(der_error)?;
            }
            SMIME_CAPABILITIES => {
                value
                    .decode_as::<alloc::vec::Vec<Any>>()
                    .map_err(der_error)?;
            }
            _ => return Err(unsupported("unsupported signed attribute")),
        }
    }
    ensure!(
        seen.contains(&CONTENT_TYPE) && seen.contains(&MESSAGE_DIGEST),
        super::verify_error::AuthenticodeSnafu {
            reason: "required signed attributes are absent"
        }
    );
    attributes.to_der().map_err(der_error)
}

fn der_error(source: der::Error) -> VerifyError {
    VerifyError::Der {
        source: source.into(),
    }
}
fn unsupported(reason: &'static str) -> VerifyError {
    VerifyError::Authenticode { reason }
}
