//! A custody that keeps the default seal, such as a custody of a Secure Enclave: its keys cannot leave it.

use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody, Error, FileCustody, Handle, KeyId, Report};
use rscrypto::{ChaCha20Rng, SecretBytes};

/// The custody `0`, with no seal: a move leaves each of its keys behind.
pub(crate) struct Kept(pub(crate) FileCustody);

impl Custody for Kept {
    fn report(&self) -> Report {
        self.0.report()
    }

    fn enroll(&self, id: KeyId, algorithm: Algorithm, random: &mut ChaCha20Rng) -> Result<Handle, Error> {
        self.0.enroll(id, algorithm, random)
    }

    fn rotate(&self, from: &Handle, id: KeyId, random: &mut ChaCha20Rng) -> Result<Handle, Error> {
        self.0.rotate(from, id, random)
    }

    fn sign(
        &self,
        handle: &Handle,
        algorithm: Algorithm,
        message: &[u8],
        random: &mut ChaCha20Rng,
    ) -> Result<Vec<u8>, Error> {
        self.0.sign(handle, algorithm, message, random)
    }

    fn delete(&self, id: KeyId) -> Result<(), Error> {
        self.0.delete(id)
    }

    fn secret(&self, id: KeyId, random: &mut ChaCha20Rng) -> Result<SecretBytes<32>, Error> {
        self.0.secret(id, random)
    }

    fn key(&self, id: KeyId, algorithm: Algorithm, random: &mut ChaCha20Rng) -> Result<Handle, Error> {
        self.0.key(id, algorithm, random)
    }
}
