//! Signature checks for the immutable boot policy and Linux image.

mod pgp;

pub use pgp::ConfigKey;

use snafu::Snafu;

/// A boot artifact failed authentication or used an unsupported encoding.
#[derive(Debug, Snafu)]
pub enum Error {
    #[snafu(display("Malformed OpenPGP packet"))]
    PgpPacket,
    #[snafu(display("Unsupported OpenPGP key or signature"))]
    PgpAlgorithm,
    #[snafu(display("Unsupported critical OpenPGP signature subpacket {kind}"))]
    PgpCritical { kind: u8 },
    #[snafu(display("Invalid RSA public key: {source}"))]
    RsaKey { source: rsa::Error },
    #[snafu(display("Boot artifact signature does not verify: {source}"))]
    Signature { source: rsa::Error },
    #[snafu(display("Boot artifact digest does not match"))]
    Digest,
}
