use super::{Architecture, VerifiedKernel, VerifyError};
use alloc::vec::Vec;
use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::SignedData;
use der::{Decode, Encode, SliceReader};
use object::pe::{ImageDataDirectory, ImageFileHeader, ImageOptionalHeader64};
use object::read::pe::{ImageNtHeaders, PeFile64};
use object::LittleEndian as LE;
use sha2::{Digest, Sha256};

pub(super) const X86: &[u8] = include_bytes!("fixtures/x86_64.efi");
pub(super) const ARM: &[u8] = include_bytes!("fixtures/aarch64.efi");
pub(super) const VENDOR: &[u8] = include_bytes!("fixtures/vendor.der");
pub(super) const SIGNER: &[u8] = include_bytes!("fixtures/signer.der");
const OTHER_VENDOR: &[u8] = include_bytes!("fixtures/other.der");

#[test]
fn authenticates_both_architectures() {
    for (bytes, architecture, base) in [
        (X86, Architecture::X86_64, 0x400000),
        (ARM, Architecture::Aarch64, 0x80000),
    ] {
        let verified = VerifiedKernel::verify(bytes.to_vec(), VENDOR, &[], architecture).unwrap();
        assert_eq!(verified.bytes(), bytes);
        assert_eq!(verified.architecture(), architecture);
        assert_eq!(verified.preferred_image_base(), base);
        assert_eq!(
            verified.sha256().as_slice(),
            Sha256::digest(bytes).as_slice()
        );
    }
}

fn zboot_fixture(compression: &[u8], magic: u32) -> Vec<u8> {
    let mut bytes = ARM.to_vec();
    bytes[..0x3c].fill(0);
    bytes[..8].copy_from_slice(b"MZ\0\0zimg");
    bytes[8..12].copy_from_slice(&1024u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&512u32.to_le_bytes());
    bytes[24..24 + compression.len()].copy_from_slice(compression);
    bytes[0x38..0x3c].copy_from_slice(&magic.to_le_bytes());
    bytes[1024..1028].copy_from_slice(b"\x28\xb5\x2f\xfd");
    let pe = PeFile64::parse(ARM).unwrap();
    let optional =
        pe.dos_header().nt_headers_offset() as usize + 4 + core::mem::size_of::<ImageFileHeader>();
    let size = optional + core::mem::offset_of!(ImageOptionalHeader64, size_of_image);
    bytes[size..size + 4].copy_from_slice(&4608u32.to_le_bytes());
    bytes
}

#[test]
fn recognizes_zboot_layout_without_bypassing_authentication() {
    for (compression, magic) in [(b"zstd".as_slice(), 0x8182_23cd), (b"zstd22", 0)] {
        let bytes = zboot_fixture(compression, magic);
        super::pe::LinuxImage::parse(&bytes, Architecture::Aarch64).unwrap();
        assert!(matches!(
            VerifiedKernel::verify(bytes, VENDOR, &[], Architecture::Aarch64),
            Err(VerifyError::Digest)
        ));
    }
}

#[test]
fn rejects_zboot_payloads_outside_sections() {
    for (start, length) in [(512u32, 512u32), (1024, 513), (1024, 0), (1024, u32::MAX)] {
        let mut bytes = zboot_fixture(b"zstd", 0x8182_23cd);
        bytes[8..12].copy_from_slice(&start.to_le_bytes());
        bytes[12..16].copy_from_slice(&length.to_le_bytes());
        bytes[start as usize..start as usize + 4].copy_from_slice(b"\x28\xb5\x2f\xfd");
        assert!(matches!(
            super::pe::LinuxImage::parse(&bytes, Architecture::Aarch64),
            Err(VerifyError::Layout { .. })
        ));
    }
}

#[test]
fn rejects_unknown_zboot_headers_and_native_partial_image_size() {
    for (offset, value) in [(4, b'x'), (16, 1), (24, b'x'), (55, 1), (56, 1)] {
        let mut bytes = zboot_fixture(b"zstd", 0x8182_23cd);
        bytes[offset] = value;
        assert!(matches!(
            super::pe::LinuxImage::parse(&bytes, Architecture::Aarch64),
            Err(VerifyError::Linux)
        ));
    }
    let mut bytes = zboot_fixture(b"zstd", 0x8182_23cd);
    bytes[..0x3c].copy_from_slice(&ARM[..0x3c]);
    assert!(matches!(
        super::pe::LinuxImage::parse(&bytes, Architecture::Aarch64),
        Err(VerifyError::Layout { .. })
    ));
}

#[test]
fn authenticates_rsa_sha384_and_sha512_certificate_chains() {
    for (image, vendor) in [
        (
            include_bytes!("fixtures/x86_64-sha384.efi").as_slice(),
            include_bytes!("fixtures/vendor-sha384.der").as_slice(),
        ),
        (
            include_bytes!("fixtures/x86_64-sha512.efi").as_slice(),
            include_bytes!("fixtures/vendor-sha512.der").as_slice(),
        ),
    ] {
        VerifiedKernel::verify(image.to_vec(), vendor, &[], Architecture::X86_64).unwrap();
    }
}

#[test]
fn rejects_other_architecture_and_non_linux_image() {
    let application = include_bytes!("fixtures/efi-app.efi");
    assert!(matches!(
        VerifiedKernel::verify(application.to_vec(), VENDOR, &[], Architecture::X86_64),
        Err(VerifyError::Linux)
    ));
    assert!(matches!(
        VerifiedKernel::verify(X86.to_vec(), VENDOR, &[], Architecture::Aarch64),
        Err(VerifyError::Linux)
    ));
    let mut image = X86.to_vec();
    image[0x202..0x206].fill(0);
    assert!(matches!(
        VerifiedKernel::verify(image, VENDOR, &[], Architecture::X86_64),
        Err(VerifyError::Linux)
    ));
    let mut image = ARM.to_vec();
    image[0x38..0x3c].fill(0);
    assert!(matches!(
        VerifiedKernel::verify(image, VENDOR, &[], Architecture::Aarch64),
        Err(VerifyError::Linux)
    ));
}

#[test]
fn rejects_changed_executable_and_wrong_vendor() {
    let mut image = X86.to_vec();
    image[1024] ^= 1;
    assert!(matches!(
        VerifiedKernel::verify(image, VENDOR, &[], Architecture::X86_64),
        Err(VerifyError::Digest)
    ));
    assert!(matches!(
        VerifiedKernel::verify(X86.to_vec(), OTHER_VENDOR, &[], Architecture::X86_64),
        Err(VerifyError::Certificate { .. }) | Err(VerifyError::Signature { .. })
    ));
}

#[test]
fn checksum_is_excluded_from_authenticode_but_bound_by_grant() {
    let original = VerifiedKernel::verify(X86.to_vec(), VENDOR, &[], Architecture::X86_64).unwrap();
    let mut changed = X86.to_vec();
    let pe = PeFile64::parse(X86).unwrap();
    let optional =
        pe.dos_header().nt_headers_offset() as usize + 4 + core::mem::size_of::<ImageFileHeader>();
    changed[optional + core::mem::offset_of!(ImageOptionalHeader64, check_sum)] ^= 1;
    let changed = VerifiedKernel::verify(changed, VENDOR, &[], Architecture::X86_64).unwrap();
    assert_ne!(original.sha256(), changed.sha256());
    assert_eq!(
        original.authenticode_sha256(),
        changed.authenticode_sha256()
    );
    assert_eq!(
        original.preferred_image_base(),
        changed.preferred_image_base()
    );
}

#[test]
fn rejects_truncated_images_without_panicking() {
    for end in 0..X86.len() {
        assert!(
            VerifiedKernel::verify(X86[..end].to_vec(), VENDOR, &[], Architecture::X86_64).is_err(),
            "length {end}"
        );
    }
}

#[test]
fn rejects_overflow_overlap_and_noncode_entrypoint() {
    let pe = PeFile64::parse(X86).unwrap();
    let optional =
        pe.dos_header().nt_headers_offset() as usize + 4 + core::mem::size_of::<ImageFileHeader>();
    let section = optional
        + usize::from(
            pe.nt_headers()
                .file_header()
                .size_of_optional_header
                .get(LE),
        );
    let cases = [
        (
            section + core::mem::offset_of!(object::pe::ImageSectionHeader, pointer_to_raw_data),
            0u32,
        ),
        (
            section + core::mem::offset_of!(object::pe::ImageSectionHeader, size_of_raw_data),
            u32::MAX,
        ),
        (
            section + core::mem::offset_of!(object::pe::ImageSectionHeader, virtual_address),
            u32::MAX,
        ),
        (
            optional + core::mem::offset_of!(ImageOptionalHeader64, address_of_entry_point),
            0,
        ),
        (
            optional + core::mem::offset_of!(ImageOptionalHeader64, size_of_headers),
            u32::MAX,
        ),
    ];
    for (offset, value) in cases {
        let mut bytes = X86.to_vec();
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        assert!(
            matches!(
                VerifiedKernel::verify(bytes, VENDOR, &[], Architecture::X86_64),
                Err(VerifyError::Layout { .. })
            ),
            "offset {offset}"
        );
    }
}

pub(super) fn modify_signature(mut bytes: Vec<u8>, edit: impl FnOnce(&mut SignedData)) -> Vec<u8> {
    let pe = PeFile64::parse(bytes.as_slice()).unwrap();
    let directory = pe
        .data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_SECURITY)
        .unwrap();
    let start = directory.virtual_address.get(LE) as usize;
    let optional =
        pe.dos_header().nt_headers_offset() as usize + 4 + core::mem::size_of::<ImageFileHeader>();
    let security = optional
        + core::mem::size_of::<ImageOptionalHeader64>()
        + object::pe::IMAGE_DIRECTORY_ENTRY_SECURITY * core::mem::size_of::<ImageDataDirectory>();
    let mut reader = SliceReader::new(&bytes[start + 8..]).unwrap();
    let mut content = ContentInfo::decode(&mut reader).unwrap();
    let mut signed = content.content.decode_as::<SignedData>().unwrap();
    edit(&mut signed);
    content.content = der::Any::from_der(&signed.to_der().unwrap()).unwrap();
    let signature = content.to_der().unwrap();
    let length = signature.len() + 8;
    let padded = (length + 7) & !7;
    bytes.truncate(start);
    bytes[security + 4..security + 8].copy_from_slice(&(padded as u32).to_le_bytes());
    bytes.extend_from_slice(&(length as u32).to_le_bytes());
    bytes.extend_from_slice(&0x0200u16.to_le_bytes());
    bytes.extend_from_slice(&0x0002u16.to_le_bytes());
    bytes.extend_from_slice(&signature);
    bytes.resize(start + padded, 0);
    bytes
}

pub(super) fn modify_certificate(
    bytes: Vec<u8>,
    edit: impl FnOnce(&mut x509_cert::Certificate),
) -> Vec<u8> {
    modify_signature(bytes, |signed| {
        let mut certificates: Vec<_> = signed
            .certificates
            .as_ref()
            .unwrap()
            .0
            .iter()
            .cloned()
            .collect();
        let [CertificateChoices::Certificate(certificate)] = certificates.as_mut_slice() else {
            panic!("fixture must have one X509 certificate");
        };
        edit(certificate);
        signed.certificates.as_mut().unwrap().0 = certificates.try_into().unwrap();
    })
}

#[test]
fn rejects_signer_identity_and_signature_substitution() {
    let identity = modify_signature(X86.to_vec(), |signed| {
        let mut signer = signed.signer_infos.0.as_slice()[0].clone();
        let cms::signed_data::SignerIdentifier::IssuerAndSerialNumber(identity) = &mut signer.sid
        else {
            panic!("issuer fixture");
        };
        identity.serial_number = x509_cert::serial_number::SerialNumber::new(&[0x7f]).unwrap();
        signed.signer_infos.0 = alloc::vec![signer].try_into().unwrap();
    });
    assert!(matches!(
        VerifiedKernel::verify(identity, VENDOR, &[], Architecture::X86_64),
        Err(VerifyError::Authenticode { .. })
    ));
    let changed = modify_signature(X86.to_vec(), |signed| {
        let mut signer = signed.signer_infos.0.as_slice()[0].clone();
        let mut signature = signer.signature.as_bytes().to_vec();
        signature[0] ^= 1;
        signer.signature = der::asn1::OctetString::new(signature).unwrap();
        signed.signer_infos.0 = alloc::vec![signer].try_into().unwrap();
    });
    assert!(matches!(
        VerifiedKernel::verify(changed, VENDOR, &[], Architecture::X86_64),
        Err(VerifyError::Signature { .. })
    ));
}

#[test]
fn rejects_missing_and_duplicate_signed_attributes() {
    let content_type = const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
    let missing = modify_signature(X86.to_vec(), |signed| {
        let mut signer = signed.signer_infos.0.as_slice()[0].clone();
        let attributes: Vec<_> = signer
            .signed_attrs
            .as_ref()
            .unwrap()
            .iter()
            .filter(|attribute| attribute.oid != content_type)
            .cloned()
            .collect();
        signer.signed_attrs = Some(attributes.try_into().unwrap());
        signed.signer_infos.0 = alloc::vec![signer].try_into().unwrap();
    });
    assert!(matches!(
        VerifiedKernel::verify(missing, VENDOR, &[], Architecture::X86_64),
        Err(VerifyError::Authenticode { .. })
    ));
    let duplicate = modify_signature(X86.to_vec(), |signed| {
        let mut signer = signed.signer_infos.0.as_slice()[0].clone();
        let mut attributes: Vec<_> = signer
            .signed_attrs
            .as_ref()
            .unwrap()
            .iter()
            .cloned()
            .collect();
        let mut duplicate = attributes
            .iter()
            .find(|attribute| attribute.oid == content_type)
            .unwrap()
            .clone();
        duplicate.values =
            alloc::vec![der::Any::from_der(&[0x06, 0x03, 0x2a, 0x03, 0x04]).unwrap()]
                .try_into()
                .unwrap();
        attributes.retain(|attribute| {
            attribute.oid != const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.15")
        });
        attributes.push(duplicate);
        signer.signed_attrs = Some(attributes.try_into().unwrap());
        signed.signer_infos.0 = alloc::vec![signer].try_into().unwrap();
    });
    assert!(matches!(
        VerifiedKernel::verify(duplicate, VENDOR, &[], Architecture::X86_64),
        Err(VerifyError::Authenticode { .. })
    ));
}

#[test]
fn rejects_certificate_usage_and_unknown_critical_constraints() {
    let cases = [
        (
            const_oid::ObjectIdentifier::new_unwrap("2.5.29.15"),
            alloc::vec![0x03, 0x02, 0x01, 0x06],
        ),
        (
            const_oid::ObjectIdentifier::new_unwrap("2.5.29.37"),
            alloc::vec![0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
        ),
        (
            const_oid::ObjectIdentifier::new_unwrap("2.5.29.19"),
            alloc::vec![0x30, 0x03, 0x01, 0x01, 0xff],
        ),
    ];
    for (oid, encoded) in cases {
        let changed = modify_certificate(X86.to_vec(), |certificate| {
            let extension = certificate
                .tbs_certificate
                .extensions
                .as_mut()
                .unwrap()
                .iter_mut()
                .find(|extension| extension.extn_id == oid)
                .unwrap();
            extension.extn_value = der::asn1::OctetString::new(encoded).unwrap();
        });
        assert!(
            matches!(
                VerifiedKernel::verify(changed, VENDOR, &[], Architecture::X86_64),
                Err(VerifyError::Certificate { .. })
            ),
            "extension {oid}"
        );
    }
    let changed = modify_certificate(X86.to_vec(), |certificate| {
        certificate
            .tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .push(x509_cert::ext::Extension {
                extn_id: const_oid::ObjectIdentifier::new_unwrap("1.2.3.4"),
                critical: true,
                extn_value: der::asn1::OctetString::new([0x05, 0x00]).unwrap(),
            });
    });
    assert!(matches!(
        VerifiedKernel::verify(changed, VENDOR, &[], Architecture::X86_64),
        Err(VerifyError::CriticalExtension { .. })
    ));
}

#[test]
fn rejects_modified_certificate_signature() {
    let changed = modify_certificate(X86.to_vec(), |certificate| {
        let mut signature = certificate.signature.as_bytes().unwrap().to_vec();
        signature[0] ^= 1;
        certificate.signature = der::asn1::BitString::from_bytes(&signature).unwrap();
    });
    assert!(matches!(
        VerifiedKernel::verify(changed, VENDOR, &[], Architecture::X86_64),
        Err(VerifyError::Signature { .. })
    ));
}
