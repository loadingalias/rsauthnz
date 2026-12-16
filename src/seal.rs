//! The site seal. The record key includes its kind. Its version changes on each replacement.

use alloc::boxed::Box;
use alloc::vec;
use rscrypto::aead::{Nonce192, expert::AeadWithNonce};
use rscrypto::{ChaCha20Rng, SecretVec, XChaCha20Poly1305, XChaCha20Poly1305Key};

use crate::cbor::Value;
use crate::clear::cleared;
use crate::id::AuthorityVersion;
use crate::passkey::encode;
use crate::store::Record;
use crate::transition::Key;

#[derive(Debug)]
pub(crate) struct SiteSeal(XChaCha20Poly1305);

fn binding(key: &Key, version: &AuthorityVersion) -> Box<[u8]> {
    encode(&Value::Array(vec![Value::Bytes(key.as_bytes()), version.to_cbor()]))
}

impl SiteSeal {
    pub(crate) fn new(key: [u8; 32]) -> Self {
        Self(XChaCha20Poly1305::new(&XChaCha20Poly1305Key::from_bytes(key)))
    }

    pub(crate) fn seal(
        &self,
        key: &Key,
        version: &AuthorityVersion,
        plain: &SecretVec,
        random: &mut ChaCha20Rng,
    ) -> Option<Box<[u8]>> {
        cleared(|| {
            let mut nonce = [0; Nonce192::LENGTH];
            random.fill_bytes(&mut nonce);
            let len = plain
                .len()
                .checked_add(Nonce192::LENGTH + XChaCha20Poly1305::TAG_SIZE)?;
            let mut data = vec![0; len];
            let (prefix, out) = data.split_at_mut(Nonce192::LENGTH);
            prefix.copy_from_slice(&nonce);
            self.0
                .encrypt(
                    &Nonce192::from_bytes(nonce),
                    &binding(key, version),
                    plain.as_bytes(),
                    out,
                )
                .ok()?;
            Some(data.into_boxed_slice())
        })
    }

    pub(crate) fn open(&self, key: &Key, record: &Record) -> Option<SecretVec> {
        cleared(|| {
            let (nonce, body) = record.data.split_first_chunk::<{ Nonce192::LENGTH }>()?;
            let len = body.len().checked_sub(XChaCha20Poly1305::TAG_SIZE)?;
            SecretVec::try_fill_with(len, |out| {
                self.0
                    .decrypt(&Nonce192::from_bytes(*nonce), &binding(key, &record.version), body, out)
            })
            .ok()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::{Authority, Id};
    use crate::store::Kind;

    #[test]
    fn a_sealed_record_cannot_move_to_another_key_or_version() {
        let seal = SiteSeal::new([3; 32]);
        let mut random = ChaCha20Rng::from_seed([7; 32]);
        let key = Kind::ProviderTokens.key(&[1; 64]).unwrap();
        let version = |n| AuthorityVersion::new(Id::<Authority>::new("site", "example").unwrap(), &[n]).unwrap();
        let plain = SecretVec::from_vec(b"kept grant".to_vec());
        let mut record = Record {
            version: version(1),
            end: None,
            data: seal.seal(&key, &version(1), &plain, &mut random).unwrap(),
        };
        assert_eq!(seal.open(&key, &record).unwrap().as_bytes(), b"kept grant");
        let other = Kind::ProviderTokens.key(&[2; 64]).unwrap();
        assert!(seal.open(&other, &record).is_none());
        record.version = version(2);
        assert!(seal.open(&key, &record).is_none());
    }
}
