//! A custody of the tests in memory.

use std::sync::Mutex;

use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{self, Custody, Handle, KeyId, Operation, Report};
use rscrypto::{ChaCha20Rng, SecretBytes};

/// A custody that holds secrets in memory and no key.
#[derive(Default)]
pub(crate) struct Vault(pub(crate) Mutex<Vec<(KeyId, [u8; 32])>>);

impl Custody for Vault {
    fn report(&self) -> Report {
        Report {
            owner: "the memory of the test",
            plaintext: "the test",
            zeroization: "none",
            recovery: "none",
            isolation: custody::Isolation::User,
        }
    }

    fn enroll<'a>(&'a self, _: KeyId, _: Algorithm, _: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async { Err(custody::Error::Algorithm) })
    }

    fn rotate<'a>(&'a self, _: &'a Handle, _: KeyId, _: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async { Err(custody::Error::Algorithm) })
    }

    fn sign<'a>(&'a self, _: &'a Handle, _: Algorithm, _: &'a [u8], _: &'a mut ChaCha20Rng) -> Operation<'a, Vec<u8>> {
        Box::pin(async { Err(custody::Error::Algorithm) })
    }

    fn delete(&self, _: KeyId) -> Operation<'_, ()> {
        Box::pin(async { Err(custody::Error::Unknown) })
    }

    fn key<'a>(&'a self, _: KeyId, _: Algorithm, _: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async { Err(custody::Error::Algorithm) })
    }

    fn secret<'a>(&'a self, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, SecretBytes<32>> {
        Box::pin(async move {
            let mut secrets = self.0.lock().expect("the vault");
            if !secrets.iter().any(|(held, _)| *held == id) {
                let mut secret = [0; 32];
                random.fill_bytes(&mut secret);
                secrets.push((id, secret));
            }
            let (_, secret) = secrets.iter().find(|(held, _)| *held == id).expect("the secret");
            Ok(SecretBytes::new(*secret))
        })
    }
}
