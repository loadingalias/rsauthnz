//! The OS-vault custody of Windows: each key under DPAPI-NG in a key file of the file custody.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use std::io::Read;
use std::path::PathBuf;

use rscrypto::{ChaCha20Rng, SecretBytes};

use super::{FileCustody, checked, dpapi};
use crate::clear::cleared;
use crate::crypto::secret::SecretKey;
use crate::crypto::{self, Algorithm};
use crate::custody::{Custody, Error, Handle, Isolation, Item, KeyId, Operation, Recipient, Report, Sealed};

/// The most bytes of one DPAPI-NG blob: the PKCS #8 encoding of the largest key, and the envelope of DPAPI-NG.
const BLOB_MAX: usize = 16 * 1024;

/// The algorithms whose keys CNG cannot hold: CNG has no EdDSA and no SLH-DSA, so DPAPI-NG protects their PKCS #8.
const VAULTED: [Algorithm; 3] = [
    Algorithm::MlDsa65Ed25519,
    Algorithm::SlhDsaSha2_128s,
    Algorithm::Ed25519,
];

/// The OS-vault custody of Windows: the PKCS #8 encoding of each key under DPAPI-NG, protected to the OS user account
/// that runs the process. Available with the feature `native-custody`, on Windows.
///
/// It holds the keys that CNG cannot hold: [`Algorithm::MlDsa65Ed25519`], [`Algorithm::SlhDsaSha2_128s`], and
/// [`Algorithm::Ed25519`], because CNG has no EdDSA and no SLH-DSA. Each other algorithm refuses with
/// [`Error::Algorithm`]. Each key is one file in the directory, named by the key ID and `.dpapi`: the DPAPI-NG blob of
/// the key under the descriptor `LOCAL=user`. A secret ([`Custody::secret`]) is the blob of its 32 bytes, named by its
/// ID and `.secret.dpapi`. The file has the permissions and the checks of a [`FileCustody`] file, so a key file that
/// another account can read refuses. Windows protects the blob with a key of the user, so a copy of the file opens
/// for no other user and on no other host.
///
/// The custody holds no key between operations. Each operation opens the blob into memory of the process, reads the
/// key from it, and clears that memory before its free. rscrypto signs in the process and clears its copy of the key.
///
/// DPAPI-NG opens the key of the user only in a logon that holds the credentials of the user: an interactive logon, a
/// Windows service account, or a scheduled task that runs with a password. A logon with no such credentials, such as a
/// session of OpenSSH with a public key, refuses each operation with [`Error::Vault`], for example `-2146893772`
/// (`NTE_ENCRYPTION_FAILURE`) at an enroll.
#[derive(Debug)]
pub struct CngCustody {
    files: FileCustody,
}

impl CngCustody {
    /// The report of each CNG custody.
    pub const REPORT: Report = Report {
        owner: "A key file of the OS user account that runs the process, which holds the key under DPAPI-NG \
                (LOCAL=user). Only that account can read the file, and only that account on this host opens the blob.",
        plaintext: "In process memory during one operation only. Windows enforces the process boundary: another \
                    process of the same user can open the blob. Swap space and a core dump can hold the key.",
        zeroization: "The custody clears each buffer that DPAPI-NG gives before its free, and rscrypto clears its copy \
                      of the key after each operation. Delete removes the key file, but the storage device can keep \
                      its blocks.",
        recovery: "None. A key moves only through a seal to another custody. Enroll a new key, and register it with \
                   the authority.",
        isolation: Isolation::User,
    };

    /// Opens the custody of the key files in `dir`, which the caller selects.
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

    /// The path of the file of `item` of `id`.
    fn path(&self, id: KeyId, item: Item) -> PathBuf {
        match item {
            Item::Key(_) => self.files.dir.join(alloc::format!("{id}.dpapi")),
            Item::Secret => self.files.dir.join(alloc::format!("{id}.secret.dpapi")),
        }
    }

    /// The plaintext of the file of `item` of `id`, after the checks of the file, in memory that clears itself.
    fn read(&self, id: KeyId, item: Item) -> Result<dpapi::Block, Error> {
        let mut file = checked(&self.path(id, item))?;
        let len = usize::try_from(file.metadata()?.len())
            .ok()
            .filter(|len| (1..=BLOB_MAX).contains(len))
            .ok_or(Error::Mismatch)?;
        let mut blob = vec![0; len];
        file.read_exact(&mut blob)?;
        dpapi::unprotect(&blob)
    }

    /// The key of `algorithm` in the file of `id`.
    fn read_key(&self, id: KeyId, algorithm: Algorithm) -> Result<SecretKey, Error> {
        VAULTED.contains(&algorithm).ok_or(Error::Algorithm)?;
        let plain = self.read(id, Item::Key(algorithm))?;
        (Some(plain.bytes().len()) == algorithm.pkcs8_len()).ok_or(Error::Mismatch)?;
        SecretKey::from_pkcs8(algorithm, plain.bytes())
    }

    /// The secret in the file of `id`.
    fn read_secret(&self, id: KeyId) -> Result<SecretBytes<32>, Error> {
        let plain = self.read(id, Item::Secret)?;
        let bytes: &[u8; 32] = plain.bytes().try_into().map_err(|_| Error::Mismatch)?;
        let Ok(secret) = SecretBytes::try_fill_with(|out| {
            out.copy_from_slice(bytes);
            Ok::<_, !>(())
        });
        Ok(secret)
    }

    /// The key of `handle`, after a check that it holds the public key of the handle.
    fn load(&self, handle: &Handle) -> Result<SecretKey, Error> {
        let key = self.read_key(handle.id(), handle.algorithm())?;
        key.matches(&handle.key).ok_or(Error::Mismatch)?;
        Ok(key)
    }

    /// A new key of `algorithm`: its DPAPI-NG blob and its handle of `id`.
    fn make(id: KeyId, algorithm: Algorithm, random: &mut ChaCha20Rng) -> Result<(Vec<u8>, Handle), Error> {
        VAULTED.contains(&algorithm).ok_or(Error::Algorithm)?;
        cleared(|| {
            let (key, public) = SecretKey::generate(algorithm, random)?;
            let blob = dpapi::protect(key.to_pkcs8()?.as_bytes())?;
            Ok((blob, Handle { id, key: public }))
        })
    }
}

impl Custody for CngCustody {
    fn report(&self) -> Report {
        Self::REPORT
    }

    fn enroll<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async move {
            let (blob, handle) = Self::make(id, algorithm, random)?;
            self.files.create(&self.path(id, Item::Key(algorithm)), &[&blob])?;
            Ok(handle)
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
            (algorithm == handle.algorithm()).ok_or(Error::Algorithm)?;
            cleared(|| self.load(handle)?.sign(message, random))
        })
    }

    fn delete(&self, id: KeyId) -> Operation<'_, ()> {
        Box::pin(async move {
            // The item of the path does not name the file of a key, so any algorithm names it.
            std::fs::remove_file(self.path(id, Item::Key(Algorithm::Ed25519))).map_err(super::unknown)?;
            super::os::sync_dir(&self.files.dir)
        })
    }

    /// Opens the blob of the secret `id`, or protects a new secret and links its file, as [`FileCustody`] makes a
    /// secret.
    fn secret<'a>(&'a self, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, SecretBytes<32>> {
        Box::pin(async move {
            match self.read_secret(id) {
                Err(Error::Unknown) => {}
                opened => return opened,
            }
            let blob = cleared(|| {
                let Ok(secret) = SecretBytes::<32>::try_fill_with(|out| {
                    random.fill_bytes(out);
                    Ok::<_, !>(())
                });
                dpapi::protect(secret.as_bytes())
            })?;
            self.files.link_new(&self.path(id, Item::Secret), random, &[&blob])?;
            self.read_secret(id)
        })
    }

    /// Opens the key file of `id`, or protects a new key and links its key file, as [`FileCustody`] makes a key.
    fn key<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async move {
            match self.read_key(id, algorithm) {
                Err(Error::Unknown) => {}
                opened => {
                    return opened.map(|key| Handle {
                        id,
                        key: key.verifier(),
                    });
                }
            }
            let (blob, _) = Self::make(id, algorithm, random)?;
            self.files
                .link_new(&self.path(id, Item::Key(algorithm)), random, &[&blob])?;
            let key = self.read_key(id, algorithm)?;
            Ok(Handle {
                id,
                key: key.verifier(),
            })
        })
    }

    fn seal<'a>(
        &'a self,
        id: KeyId,
        item: Item,
        to: &'a Recipient,
        random: &'a mut ChaCha20Rng,
    ) -> Operation<'a, Sealed> {
        Box::pin(async move {
            cleared(|| match item {
                Item::Key(algorithm) => Sealed::seal(
                    id,
                    item,
                    self.read_key(id, algorithm)?.to_pkcs8()?.as_bytes(),
                    to,
                    random,
                ),
                Item::Secret => Sealed::seal(id, item, self.read_secret(id)?.as_bytes(), to, random),
            })
        })
    }

    /// Protects the opened key or secret and links its file, as [`Custody::secret`] makes a secret. A link never
    /// replaces a file, so the file holds the opened key only if it is new or a repeat wrote it.
    fn open<'a>(&'a self, sealed: &'a Sealed, with: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, ()> {
        Box::pin(async move {
            cleared(|| {
                let plain = sealed.open(&self.read_secret(with)?)?;
                let (id, item) = (sealed.id(), sealed.item());
                if let Item::Key(algorithm) = item {
                    VAULTED.contains(&algorithm).ok_or(Error::Algorithm)?;
                    SecretKey::from_pkcs8(algorithm, plain.as_bytes())?;
                }
                let blob = dpapi::protect(plain.as_bytes())?;
                self.files.link_new(&self.path(id, item), random, &[&blob])?;
                // Digests, so the time of the compare tells nothing of the stored key.
                let stored = crypto::sha256(self.read(id, item)?.bytes());
                (stored == crypto::sha256(plain.as_bytes())).ok_or(Error::Exists)
            })
        })
    }
}

#[cfg(test)]
mod tests;
