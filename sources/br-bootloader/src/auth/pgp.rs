use super::Error;
use alloc::vec;
use rsa::{traits::PublicKeyParts, BoxedUint, Pkcs1v15Sign, PublicKey};
use sha2::{Digest, Sha256, Sha384, Sha512};

const MAX_PACKET_BYTES: usize = 16 * 1024;

/// The RSA policy-signing key embedded in the authenticated loader.
#[derive(Debug)]
pub struct ConfigKey(PublicKey);

impl ConfigKey {
    /// Decode the primary public-key packet from a trusted OpenPGP export.
    pub fn from_openpgp(bytes: &[u8]) -> Result<Self, Error> {
        let mut packets = Cursor(bytes);
        let (kind, body) = packets.packet()?;
        if kind != 6 {
            return Err(Error::PgpAlgorithm);
        }
        let mut key = Cursor(body);
        if key.byte()? != 4 {
            return Err(Error::PgpAlgorithm);
        }
        key.take(4)?;
        if key.byte()? != 1 {
            return Err(Error::PgpAlgorithm);
        }
        let modulus = key.mpi()?;
        let exponent = key.mpi()?;
        if !key.0.is_empty() {
            return Err(Error::PgpPacket);
        }
        let key = PublicKey::new(
            BoxedUint::from_be_slice_vartime(modulus),
            BoxedUint::from_be_slice_vartime(exponent),
        )
        .map_err(|source| Error::RsaKey { source })?;
        Ok(Self(key))
    }

    /// Verify an RSA binary-document detached signature over the exact file.
    pub fn verify(&self, document: &[u8], signature: &[u8]) -> Result<(), Error> {
        let mut packets = Cursor(signature);
        let (kind, body) = packets.packet()?;
        if kind != 2 || !packets.0.is_empty() {
            return Err(Error::PgpPacket);
        }
        let mut packet = Cursor(body);
        if packet.byte()? != 4 || packet.byte()? != 0 || packet.byte()? != 1 {
            return Err(Error::PgpAlgorithm);
        }
        let hash = packet.byte()?;
        let hashed_bytes = usize::from(packet.u16()?);
        subpackets(packet.take(hashed_bytes)?)?;
        let signed_len = body.len() - packet.0.len();
        let unhashed_bytes = usize::from(packet.u16()?);
        subpackets(packet.take(unhashed_bytes)?)?;
        let prefix = packet.take(2)?;
        let mpi = packet.mpi()?;
        if !packet.0.is_empty() || mpi.len() > self.0.size() {
            return Err(Error::PgpPacket);
        }
        let mut rsa_signature = vec![0; self.0.size()];
        let start = rsa_signature.len() - mpi.len();
        rsa_signature[start..].copy_from_slice(mpi);
        let length = u32::try_from(signed_len).map_err(|_| Error::PgpPacket)?;
        let mut trailer = [4, 0xff, 0, 0, 0, 0];
        trailer[2..].copy_from_slice(&length.to_be_bytes());
        let signed_header = body.get(..signed_len).ok_or(Error::PgpPacket)?;
        match hash {
            8 => self.verify_hash::<Sha256>(
                document,
                signed_header,
                &trailer,
                prefix,
                &rsa_signature,
            ),
            9 => self.verify_hash::<Sha384>(
                document,
                signed_header,
                &trailer,
                prefix,
                &rsa_signature,
            ),
            10 => self.verify_hash::<Sha512>(
                document,
                signed_header,
                &trailer,
                prefix,
                &rsa_signature,
            ),
            _ => Err(Error::PgpAlgorithm),
        }
    }

    fn verify_hash<D: Digest + rsa::signature::digest::const_oid::AssociatedOid>(
        &self,
        document: &[u8],
        header: &[u8],
        trailer: &[u8],
        prefix: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        let mut digest = D::new();
        digest.update(document);
        digest.update(header);
        digest.update(trailer);
        let digest = digest.finalize();
        if digest.get(..2) != Some(prefix) {
            return Err(Error::Digest);
        }
        self.0
            .verify(Pkcs1v15Sign::new::<D>(), &digest, signature)
            .map_err(|source| Error::Signature { source })
    }
}

fn subpackets(bytes: &[u8]) -> Result<(), Error> {
    let mut packets = Cursor(bytes);
    while !packets.0.is_empty() {
        let length = packets.new_length()?;
        let mut packet = Cursor(packets.take(length)?);
        let kind = packet.byte()?;
        if kind & 0x80 != 0 {
            match kind & 0x7f {
                2 if packet.0.len() == 4 => {}
                16 if packet.0.len() == 8 => {}
                33 if packet.0.len() == 21 && packet.0.first() == Some(&4) => {}
                kind => return Err(Error::PgpCritical { kind }),
            }
        }
    }
    Ok(())
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.0.split_at_checked(length).ok_or(Error::PgpPacket)?;
        self.0 = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, Error> {
        let (&value, tail) = self.0.split_first().ok_or(Error::PgpPacket)?;
        self.0 = tail;
        Ok(value)
    }

    fn u16(&mut self) -> Result<u16, Error> {
        let bytes = self.take(2)?.try_into().map_err(|_| Error::PgpPacket)?;
        Ok(u16::from_be_bytes(bytes))
    }

    fn u32(&mut self) -> Result<usize, Error> {
        let bytes = self.take(4)?.try_into().map_err(|_| Error::PgpPacket)?;
        usize::try_from(u32::from_be_bytes(bytes)).map_err(|_| Error::PgpPacket)
    }

    fn new_length(&mut self) -> Result<usize, Error> {
        match self.byte()? {
            short @ 0..=191 => Ok(usize::from(short)),
            first @ 192..=223 => {
                Ok((usize::from(first) - 192) * 256 + usize::from(self.byte()?) + 192)
            }
            255 => self.u32(),
            _ => Err(Error::PgpPacket),
        }
    }

    fn packet(&mut self) -> Result<(u8, &'a [u8]), Error> {
        if self.0.len() > MAX_PACKET_BYTES {
            return Err(Error::PgpPacket);
        }
        let tag = self.byte()?;
        if tag & 0x80 == 0 {
            return Err(Error::PgpPacket);
        }
        let (kind, length) = if tag & 0x40 != 0 {
            (tag & 0x3f, self.new_length()?)
        } else {
            let length = match tag & 3 {
                0 => usize::from(self.byte()?),
                1 => usize::from(self.u16()?),
                2 => self.u32()?,
                _ => return Err(Error::PgpPacket),
            };
            ((tag >> 2) & 0xf, length)
        };
        Ok((kind, self.take(length)?))
    }

    fn mpi(&mut self) -> Result<&'a [u8], Error> {
        let bits = usize::from(self.u16()?);
        if bits == 0 || bits > 8192 {
            return Err(Error::PgpPacket);
        }
        let value = self.take(bits.div_ceil(8))?;
        let first = value.first().ok_or(Error::PgpPacket)?;
        let actual_bits = value.len() * 8 - first.leading_zeros() as usize;
        if actual_bits != bits {
            return Err(Error::PgpPacket);
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = include_bytes!("fixtures/config-key.pgp");
    const CONFIG: &[u8] = include_bytes!("fixtures/grub.cfg");
    const SIGNATURE: &[u8] = include_bytes!("fixtures/grub.cfg.sig");

    #[test]
    fn verifies_the_image_builders_detached_signature() {
        ConfigKey::from_openpgp(KEY)
            .unwrap()
            .verify(CONFIG, SIGNATURE)
            .unwrap();
    }

    #[test]
    fn refuses_changes_to_signed_policy_and_signature() {
        let key = ConfigKey::from_openpgp(KEY).unwrap();
        for offset in 0..CONFIG.len() {
            let mut changed = CONFIG.to_vec();
            changed[offset] ^= 1;
            assert!(
                key.verify(&changed, SIGNATURE).is_err(),
                "config byte {offset}"
            );
        }
        let mut changed = SIGNATURE.to_vec();
        *changed.last_mut().unwrap() ^= 1;
        assert!(matches!(
            key.verify(CONFIG, &changed),
            Err(Error::Signature { .. })
        ));
        let mut appended = SIGNATURE.to_vec();
        appended.extend_from_slice(SIGNATURE);
        assert!(matches!(
            key.verify(CONFIG, &appended),
            Err(Error::PgpPacket)
        ));
    }

    #[test]
    fn refuses_every_truncation() {
        let key = ConfigKey::from_openpgp(KEY).unwrap();
        for length in 0..SIGNATURE.len() {
            assert!(key.verify(CONFIG, &SIGNATURE[..length]).is_err());
        }
    }

    #[test]
    fn rejects_malformed_packet_boundaries() {
        for bytes in [
            &[][..],
            &[0][..],
            &[0xc2, 224][..],
            &[0xc2, 255, 255, 255, 255, 255][..],
            &[0x8b][..],
            &[0x89, 0, 2, 1][..],
        ] {
            assert!(matches!(Cursor(bytes).packet(), Err(Error::PgpPacket)));
        }
    }

    #[test]
    fn rejects_noncanonical_mpis() {
        for bytes in [&[0, 0][..], &[0, 8, 0x7f][..], &[0, 9, 0, 0xff][..]] {
            assert!(matches!(Cursor(bytes).mpi(), Err(Error::PgpPacket)));
        }
    }

    #[test]
    fn rejects_unknown_critical_signature_semantics() {
        assert!(matches!(
            subpackets(&[1, 0x80 | 42]),
            Err(Error::PgpCritical { kind: 42 })
        ));
        assert!(subpackets(&[1, 42]).is_ok());
    }
}
