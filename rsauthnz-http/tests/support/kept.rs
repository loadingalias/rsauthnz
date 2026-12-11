//! A custody that keeps the default seal, such as a custody of a Secure Enclave: its keys cannot leave it.

use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody, FileCustody, Handle, KeyId, Operation, Report};
use rscrypto::{ChaCha20Rng, SecretBytes};

/// The custody `0`, with no seal: a move leaves each of its keys behind.
pub(crate) struct Kept(pub(crate) FileCustody);

impl Custody for Kept {
    fn report(&self) -> Report {
        self.0.report()
    }

    fn enroll<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        self.0.enroll(id, algorithm, random)
    }

    fn rotate<'a>(&'a self, from: &'a Handle, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        self.0.rotate(from, id, random)
    }

    fn sign<'a>(
        &'a self,
        handle: &'a Handle,
        algorithm: Algorithm,
        message: &'a [u8],
        random: &'a mut ChaCha20Rng,
    ) -> Operation<'a, Vec<u8>> {
        self.0.sign(handle, algorithm, message, random)
    }

    fn delete(&self, id: KeyId) -> Operation<'_, ()> {
        self.0.delete(id)
    }

    fn secret<'a>(&'a self, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, SecretBytes<32>> {
        self.0.secret(id, random)
    }

    fn key<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        self.0.key(id, algorithm, random)
    }
}
