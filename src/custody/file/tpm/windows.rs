//! The P-256 half of a TPM key on Windows: a key of the Microsoft Platform Crypto Provider, which the key file names by
//! its tag.

use alloc::vec::Vec;

use rscrypto::ChaCha20Rng;
use rscrypto::auth::EcdsaP256Signature;
use rscrypto::expert::MlDsa65EcdsaP256PendingSignature;

use super::super::ncrypt::{self, Kind, Provider};
use crate::custody::{Error, KeyId};

/// The most bytes of the part of a key file that names the P-256 half: its tag.
pub(super) const PART_MAX: usize = 16;

/// The manufacturer ID of the TPM that the provider gives, as the text of up to four letters, such as `AMZN`.
pub(super) fn vendor() -> Result<[u8; 4], Error> {
    let text = Provider::open(ncrypt::PLATFORM)?.text("PCP_TPM_MANUFACTURER_ID")?;
    let mut vendor = [0; 4];
    (text.len() <= 4).ok_or(Error::Mismatch)?;
    vendor.iter_mut().zip(text.bytes()).for_each(|(out, byte)| *out = byte);
    Ok(vendor)
}

/// A new P-256 half under a new tag: the part of the key file that names it, and the half.
pub(super) fn make(random: &mut ChaCha20Rng) -> Result<(Vec<u8>, Half), Error> {
    let tag = KeyId::random(random);
    let key = Provider::open(ncrypt::PLATFORM)?.make(Kind::EcdsaP256, tag, 0)?;
    Ok((tag.to_bytes().to_vec(), Half(key)))
}

/// The P-256 half that the part `part` of a key file names.
pub(super) fn open(part: &[u8]) -> Result<Half, Error> {
    Ok(Half(
        Provider::open(ncrypt::PLATFORM)?.key(Kind::EcdsaP256, tag(part)?)?,
    ))
}

/// Deletes the P-256 half that the part `part` of a key file names. A half that the provider does not have is deleted.
pub(super) fn remove(part: &[u8]) -> Result<(), Error> {
    Provider::open(ncrypt::PLATFORM)?.remove(&[Kind::EcdsaP256], tag(part)?)
}

/// The tag in the part `part` of a key file.
fn tag(part: &[u8]) -> Result<KeyId, Error> {
    Ok(KeyId::from_bytes(part.try_into().map_err(|_| Error::Mismatch)?))
}

/// The P-256 half of a key: a key of the provider in the TPM.
#[derive(Debug)]
pub(super) struct Half(ncrypt::Key);

impl Half {
    /// The public key, in the uncompressed SEC 1 form.
    pub(super) fn public(&self) -> Result<Vec<u8>, Error> {
        self.0.public()
    }

    /// The P-256 half of the composite of `pending`, which the TPM signs.
    pub(super) fn sign(&self, pending: &MlDsa65EcdsaP256PendingSignature) -> Result<EcdsaP256Signature, Error> {
        self.0.ecdsa_half(pending)
    }
}
