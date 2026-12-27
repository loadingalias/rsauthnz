//! The fingerprint of a key of an agent or a CLI, which the tests compute with no code of the library.

/// The COSE Key Thumbprint of the composite ML-DSA-65 + ECDSA P-256 key `public` (RFC 9679, section 3): the SHA-256
/// digest of the CBOR map of its key type AKP (7), its algorithm (-55, the draft value), and its 2,017 bytes. RFC 9964,
/// section 6, names these three members.
pub(crate) fn thumbprint(public: &[u8; 2017]) -> [u8; 32] {
    const HEAD: [u8; 10] = [0xa3, 0x01, 0x07, 0x03, 0x38, 0x36, 0x20, 0x59, 0x07, 0xe1];
    rscrypto::Sha256::digest(&[&HEAD[..], public].concat())
}
