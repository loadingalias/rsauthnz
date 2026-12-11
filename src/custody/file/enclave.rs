//! The hardware-bound hybrid custody of macOS: the P-256 half of each composite key in the Secure Enclave.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use std::io::Read;
use std::path::PathBuf;

use rscrypto::auth::{EcdsaP256PublicKey, EcdsaP256Signature, MlDsa65EcdsaP256, MlDsa65EcdsaP256PublicKey};
use rscrypto::expert::MlDsa65EcdsaP256PendingSignature;
use rscrypto::{ChaCha20Rng, SecretBytes};

use super::{FileCustody, checked};
use crate::clear::cleared;
use crate::crypto::secret::SecretKey;
use crate::crypto::{Algorithm, Verifier};
use crate::custody::macos::EnclaveKey;
use crate::custody::{Custody, Error, Handle, Isolation, Item, KeyId, Operation, Recipient, Report, Sealed};

/// The most bytes of the wrapped form of an enclave key. The Secure Enclave of macOS 27 gives 324.
const WRAPPED_MAX: usize = 1_024;

/// The hardware-bound hybrid custody of macOS: the P-256 half of each ML-DSA-65 + ECDSA P-256 key in the Secure
/// Enclave of this Mac, and the ML-DSA-65 half in a key file. Available with the feature `native-custody`, on macOS.
///
/// The enclave makes the P-256 half and never gives it. It gives only a wrapped form of the key, which only the enclave
/// of this Mac opens. So the custody needs no keychain item, no code signature, and no entitlement, and each process of
/// the user can use its keys with no dialog, from the first unlock after a start of the Mac. Each key is one file in the
/// directory, named by the key ID and `.enclave`: the PKCS #8 encoding of the ML-DSA-65 half, then the wrapped form.
/// The file has the permissions and the checks of a [`FileCustody`] file, and each secret ([`Custody::secret`]) is a
/// [`FileCustody`] secret in the same directory.
///
/// A signature has two halves over one composite message: the ML-DSA-65 half in process memory, and the P-256 half in
/// the enclave. Then the custody verifies the composite before it gives it. A key cannot leave the custody, so a move
/// leaves it behind ([`Error::Bound`]), and the destination makes a new one ([`crate::export`]). A secret moves.
///
/// ```
/// use rsauthnz::crypto::Algorithm;
/// use rsauthnz::custody::{Custody, EnclaveCustody, Handle, Isolation, KeyId};
/// use rsauthnz::limits::{Limits, SignatureBudget};
/// use rscrypto::ChaCha20Rng;
///
/// # fn ready<T>(future: impl Future<Output = T>) -> T {
/// #     let core::task::Poll::Ready(output) = core::pin::pin!(future).poll(&mut core::task::Context::from_waker(core::task::Waker::noop())) else { unreachable!() };
/// #     output
/// # }
/// # ready(async {
/// let dir = std::env::temp_dir().join(format!("rsauthnz-enclave-example-{}", std::process::id()));
/// std::fs::create_dir(&dir)?;
/// // Only for this example: take the seed from the entropy source of the host.
/// let mut random = ChaCha20Rng::from_seed([7; 32]);
///
/// let custody = EnclaveCustody::open(&dir, Isolation::User)?;
/// let id = KeyId::random(&mut random);
/// let enrolled = custody.enroll(id, Algorithm::MlDsa65EcdsaP256, &mut random).await?;
/// let handle = Handle::new(enrolled.id(), enrolled.algorithm(), &enrolled.public_key())?;
///
/// let signature = custody.sign(&handle, Algorithm::MlDsa65EcdsaP256, b"message", &mut random).await?;
/// let mut budget = SignatureBudget::new(&Limits::default());
/// assert_eq!(handle.verify(b"message", &signature, &mut budget), Ok(true));
///
/// custody.delete(id).await?;
/// std::fs::remove_dir(&dir)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// # })?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct EnclaveCustody {
    files: FileCustody,
}

impl EnclaveCustody {
    /// The report of each enclave custody: the custody of each half.
    pub const REPORT: Report = Report {
        owner: "The P-256 half: the Secure Enclave of this Mac, which never gives the key. The ML-DSA-65 half and each \
                secret: a file of the OS user account that runs the process. Only that account can read it.",
        plaintext: "The P-256 half: never outside the Secure Enclave. The ML-DSA-65 half and each secret: in process \
                    memory during one operation only. Swap space and a core dump can hold them.",
        zeroization: "rscrypto clears the ML-DSA-65 half in memory after each operation. Delete removes the key file, \
                      which holds the one wrapped form of the P-256 half, but the storage device can keep its blocks.",
        recovery: "None. The P-256 half never leaves this Mac: a move leaves the key behind, and the destination makes a \
                   new one. Enroll a new key, and register it with the authority.",
        isolation: Isolation::User,
    };

    /// Opens the custody of the keys in `dir`, which the caller selects.
    ///
    /// Cost class: [`External`](crate::limits::Class::External).
    ///
    /// # Errors
    ///
    /// [`Error::Isolation`] if `required` is stronger than [`Isolation::User`], before the custody reads the storage.
    /// [`Error::Storage`] if `dir` is not a directory.
    pub fn open(dir: impl Into<PathBuf>, required: Isolation) -> Result<Self, Error> {
        Self::REPORT.require(required)?;
        Ok(Self {
            files: FileCustody::open(dir, required)?,
        })
    }

    /// The path of the key file of `id`.
    fn path(&self, id: KeyId) -> PathBuf {
        self.files.dir.join(alloc::format!("{id}.enclave"))
    }

    /// The ML-DSA-65 half and the enclave key of the key file of `id`, after the checks of the file.
    fn read(&self, id: KeyId) -> Result<(SecretKey, EnclaveKey), Error> {
        let mut file = checked(&self.path(id))?;
        let half = Algorithm::MlDsa65.pkcs8_len().ok_or(Error::Algorithm)?;
        let wrapped = usize::try_from(file.metadata()?.len())
            .ok()
            .and_then(|len| len.checked_sub(half))
            .filter(|wrapped| (1..=WRAPPED_MAX).contains(wrapped))
            .ok_or(Error::Mismatch)?;
        let key = SecretKey::read(Algorithm::MlDsa65, |out| file.read_exact(out))?;
        let mut bytes = vec![0; wrapped];
        file.read_exact(&mut bytes)?;
        Ok((key, EnclaveKey::open(&bytes)?))
    }

    /// The halves of the key of `handle`, after a check that they make its public key.
    fn load(&self, handle: &Handle) -> Result<(SecretKey, EnclaveKey), Error> {
        let (key, enclave) = self.read(handle.id())?;
        (verifier(&key, &enclave)? == handle.key).ok_or(Error::Mismatch)?;
        Ok((key, enclave))
    }

    /// A new key: the PKCS #8 encoding of a new ML-DSA-65 half, and the wrapped form of a new enclave key. Gives the two
    /// parts of its key file and `random` to `store`, and then the verifier of the key.
    fn make(
        random: &mut ChaCha20Rng,
        store: impl FnOnce(&[&[u8]], &mut ChaCha20Rng) -> Result<(), Error>,
    ) -> Result<Verifier, Error> {
        let enclave = EnclaveKey::new()?;
        cleared(|| {
            let (key, _) = SecretKey::generate(Algorithm::MlDsa65, random)?;
            store(&[&key.to_pkcs8()?, enclave.wrapped()?.bytes()], random)?;
            verifier(&key, &enclave)
        })
    }
}

/// The verifier of the composite of the ML-DSA-65 half `key` and the P-256 half `enclave`.
fn verifier(key: &SecretKey, enclave: &EnclaveKey) -> Result<Verifier, Error> {
    let SecretKey::MlDsa65(key) = key else {
        return Err(Error::Mismatch);
    };
    let ecdsa = EcdsaP256PublicKey::from_sec1_bytes(&enclave.public()?).map_err(|_| Error::Mismatch)?;
    let public = MlDsa65EcdsaP256PublicKey::from_components(key.public_key(), &ecdsa);
    Ok(Verifier::MlDsa65EcdsaP256(Box::new(public)))
}

impl Custody for EnclaveCustody {
    fn report(&self) -> Report {
        Self::REPORT
    }

    fn enroll<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async move {
            (algorithm == Algorithm::MlDsa65EcdsaP256).ok_or(Error::Algorithm)?;
            let key = Self::make(random, |parts, _| self.files.create(&self.path(id), parts))?;
            Ok(Handle { id, key })
        })
    }

    fn rotate<'a>(&'a self, from: &'a Handle, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async move {
            self.load(from)?;
            self.enroll(id, from.algorithm(), random).await
        })
    }

    fn sign<'a>(
        &'a self,
        handle: &'a Handle,
        algorithm: Algorithm,
        message: &'a [u8],
        random: &'a mut ChaCha20Rng,
    ) -> Operation<'a, Vec<u8>> {
        Box::pin(async move {
            let Verifier::MlDsa65EcdsaP256(public) = &handle.key else {
                return Err(Error::Algorithm);
            };
            (algorithm == Algorithm::MlDsa65EcdsaP256).ok_or(Error::Algorithm)?;
            cleared(|| {
                let (key, enclave) = self.load(handle)?;
                let SecretKey::MlDsa65(key) = key else {
                    return Err(Error::Mismatch);
                };
                // COSE and JOSE sign with the empty context, as the software custody does.
                let pending = MlDsa65EcdsaP256PendingSignature::new(message, &[]).map_err(|_| Error::Crypto)?;
                let ml_dsa = key.sign_with(pending.representative(), MlDsa65EcdsaP256::LABEL, |out| {
                    random.fill_bytes(out);
                    Ok(())
                });
                let ml_dsa = ml_dsa.map_err(|_| Error::Crypto)?;
                let ecdsa = enclave.sign(pending.representative())?;
                let ecdsa = EcdsaP256Signature::from_der(ecdsa.bytes()).map_err(|_| Error::Crypto)?;
                let signature = pending.finish(public, &ml_dsa, &ecdsa).map_err(|_| Error::Mismatch)?;
                Ok(signature.as_bytes().to_vec())
            })
        })
    }

    fn delete(&self, id: KeyId) -> Operation<'_, ()> {
        Box::pin(async move {
            std::fs::remove_file(self.path(id)).map_err(super::unknown)?;
            super::os::sync_dir(&self.files.dir)
        })
    }

    fn secret<'a>(&'a self, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, SecretBytes<32>> {
        self.files.secret(id, random)
    }

    /// Opens the key file of `id`, or makes a key and links the key file to its file, as [`FileCustody`] makes a key.
    fn key<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async move {
            (algorithm == Algorithm::MlDsa65EcdsaP256).ok_or(Error::Algorithm)?;
            match self.read(id) {
                Err(Error::Unknown) => {}
                opened => {
                    return opened.and_then(|(key, enclave)| {
                        Ok(Handle {
                            id,
                            key: verifier(&key, &enclave)?,
                        })
                    });
                }
            }
            Self::make(random, |parts, random| {
                self.files.link_new(&self.path(id), random, parts)
            })?;
            let (key, enclave) = self.read(id)?;
            Ok(Handle {
                id,
                key: verifier(&key, &enclave)?,
            })
        })
    }

    /// Seals a secret as [`FileCustody`] does. A key refuses with [`Error::Bound`]: its P-256 half cannot leave the
    /// enclave.
    fn seal<'a>(
        &'a self,
        id: KeyId,
        item: Item,
        to: &'a Recipient,
        random: &'a mut ChaCha20Rng,
    ) -> Operation<'a, Sealed> {
        match item {
            Item::Secret => self.files.seal(id, item, to, random),
            Item::Key(_) => Box::pin(async { Err(Error::Bound) }),
        }
    }

    /// Opens a secret as [`FileCustody`] does. A key refuses with [`Error::Bound`]: the enclave takes no key.
    fn open<'a>(&'a self, sealed: &'a Sealed, with: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, ()> {
        match sealed.item() {
            Item::Secret => self.files.open(sealed, with, random),
            Item::Key(_) => Box::pin(async { Err(Error::Bound) }),
        }
    }
}

#[cfg(test)]
mod tests;
