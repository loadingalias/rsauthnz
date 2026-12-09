//! The native software custody: one key file for each key, under OS file permissions.

#[cfg(target_os = "macos")]
mod enclave;
#[cfg_attr(unix, path = "unix.rs")]
#[cfg_attr(windows, path = "windows.rs")]
mod os;

#[cfg(target_os = "macos")]
pub use enclave::EnclaveCustody;

use alloc::vec::Vec;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::PathBuf;

use rscrypto::{ChaCha20Rng, SecretBytes};

use super::{Custody, Error, Handle, Isolation, Item, KeyId, Recipient, Report, Sealed};
use crate::clear::cleared;
use crate::crypto::secret::SecretKey;
use crate::crypto::{self, Algorithm};

/// The software custody of the key files in one directory. Available with the feature `native-custody`, on Linux,
/// macOS, and Windows.
///
/// Each key is one file in the directory: the PKCS #8 encoding of the composite key, named by the key ID and
/// `.key`. A secret ([`Custody::secret`]) is one file of 32 bytes, named by its ID and `.secret`. A crash while the
/// custody makes a secret can leave a file that ends in `.draft`, which no operation reads: delete it. Only the OS user
/// account that runs the process can read a file of the custody. On Linux and macOS, the file has the mode
/// `0600` and no extended ACL entry. On Windows, the user is its owner, and its DACL is protected and allows only
/// the user. Each operation checks these permissions, and it refuses a key file that another account can read. It
/// also refuses a link at the path, and a file of another owner. On Linux and macOS it refuses a FIFO or a device at
/// the path with no wait, and on Windows each other reparse point, such as the placeholder of a sync service.
///
/// The custody holds no key between operations. Each operation reads the key file into memory, checks that it holds
/// the key of the handle, signs, and then clears the key. Thus a key that one custody deletes refuses in each
/// custody.
///
/// ```
/// use rsauthnz::crypto::Algorithm;
/// use rsauthnz::custody::{Custody, FileCustody, Handle, Isolation, KeyId};
/// use rsauthnz::limits::{Limits, SignatureBudget};
/// use rscrypto::ChaCha20Rng;
///
/// let dir = std::env::temp_dir().join(format!("rsauthnz-custody-example-{}", std::process::id()));
/// std::fs::create_dir(&dir)?;
/// // Only for this example: take the seed from the entropy source of the host.
/// let mut random = ChaCha20Rng::from_seed([7; 32]);
///
/// let custody = FileCustody::open(&dir, Isolation::User)?;
/// // Draw the key ID, and record it before the enroll. After a lost response, delete the ID and enroll again.
/// let id = KeyId::random(&mut random);
/// let enrolled = custody.enroll(id, Algorithm::MlDsa65EcdsaP256, &mut random)?;
/// // Store the ID, the algorithm, and the public key. They make the handle again after a restart.
/// let handle = Handle::new(enrolled.id(), enrolled.algorithm(), &enrolled.public_key())?;
///
/// let signature = custody.sign(&handle, Algorithm::MlDsa65EcdsaP256, b"message", &mut random)?;
/// let mut budget = SignatureBudget::new(&Limits::default());
/// assert_eq!(handle.verify(b"message", &signature, &mut budget), Ok(true));
///
/// custody.delete(id)?;
/// std::fs::remove_dir(&dir)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct FileCustody {
    dir: PathBuf,
}

impl FileCustody {
    /// The report of each file custody.
    pub const REPORT: Report = Report {
        owner: "A key file of the OS user account that runs the process. Only that account can read it.",
        plaintext: "In process memory during one operation only. Swap space and a core dump can hold it.",
        zeroization: "rscrypto clears the key in memory after each operation. Delete removes the key file, \
                      but the storage device can keep its blocks.",
        recovery: "None. Enroll a new key, and register it with the authority.",
        isolation: Isolation::User,
    };

    /// Opens the custody of the key files in `dir`, which the caller selects.
    ///
    /// Cost class: [`External`](crate::limits::Class::External).
    ///
    /// # Errors
    ///
    /// [`Error::Isolation`] if `required` is stronger than [`Isolation::User`], before the custody reads the
    /// storage. [`Error::Storage`] if `dir` is not a directory.
    pub fn open(dir: impl Into<PathBuf>, required: Isolation) -> Result<Self, Error> {
        Self::REPORT.require(required)?;
        let dir = dir.into();
        if !fs::metadata(&dir)?.is_dir() {
            return Err(Error::Storage(ErrorKind::NotADirectory));
        }
        Ok(Self { dir })
    }

    /// The path of the key file of `id`.
    fn path(&self, id: KeyId) -> PathBuf {
        self.dir.join(alloc::format!("{id}.key"))
    }

    /// The path of the file of the secret `id`.
    fn secret_path(&self, id: KeyId) -> PathBuf {
        self.dir.join(alloc::format!("{id}.secret"))
    }

    /// The secret in the file `path`, after the checks of its file: the permissions and the length.
    fn open_secret(path: &std::path::Path) -> Result<SecretBytes<32>, Error> {
        let mut file = checked(path)?;
        (file.metadata()?.len() == 32).ok_or(Error::Mismatch)?;
        cleared(|| SecretBytes::try_fill_with(|out| file.read_exact(out))).map_err(Error::from)
    }

    /// The key of `handle`, after the checks of its file: the permissions, the length, the algorithm, and the
    /// public key.
    fn load(&self, handle: &Handle) -> Result<SecretKey, Error> {
        let key = self.read_key(handle.id(), handle.algorithm())?;
        key.matches(&handle.key).ok_or(Error::Mismatch)?;
        Ok(key)
    }

    /// The key of `algorithm` in the file of `id`, after the checks of the file: the permissions and the length.
    fn read_key(&self, id: KeyId, algorithm: Algorithm) -> Result<SecretKey, Error> {
        let mut file = checked(&self.path(id))?;
        let len = algorithm.pkcs8_len().ok_or(Error::Algorithm)?;
        (usize::try_from(file.metadata()?.len()) == Ok(len)).ok_or(Error::Mismatch)?;
        SecretKey::read(algorithm, |out| file.read_exact(out))
    }

    /// Makes the file `path` with the bytes of `parts`, durable before it returns. [`Error::Exists`] if the file exists.
    fn create(&self, path: &std::path::Path, parts: &[&[u8]]) -> Result<(), Error> {
        let mut file = os::create(path).map_err(|error| match error.kind() {
            ErrorKind::AlreadyExists => Error::Exists,
            kind => Error::Storage(kind),
        })?;
        if let Err(error) = os::check(&file) {
            fs::remove_file(path)?;
            return Err(error);
        }
        for part in parts {
            file.write_all(part)?;
        }
        file.sync_all()?;
        os::sync_dir(&self.dir)
    }

    /// Writes the bytes of `parts` to a file of a random name, and then links the file `path` to it. A link never
    /// replaces a file, so of two processes that make the file at one time, the first link wins, and a reader never
    /// sees a part of it.
    fn link_new(&self, path: &std::path::Path, random: &mut ChaCha20Rng, parts: &[&[u8]]) -> Result<(), Error> {
        let draft = self.dir.join(alloc::format!("{}.draft", KeyId::random(random)));
        let written = (|| {
            let mut file = os::create(&draft)?;
            os::check(&file)?;
            for part in parts {
                file.write_all(part)?;
            }
            file.sync_all()?;
            // Windows links a file that no handle holds.
            drop(file);
            match fs::hard_link(&draft, path) {
                Err(error) if error.kind() != ErrorKind::AlreadyExists => Err(Error::from(error)),
                _ => Ok(()),
            }
        })();
        let removed = fs::remove_file(&draft);
        written?;
        removed?;
        os::sync_dir(&self.dir)
    }
}

impl Custody for FileCustody {
    fn report(&self) -> Report {
        Self::REPORT
    }

    fn enroll(&self, id: KeyId, algorithm: Algorithm, random: &mut ChaCha20Rng) -> Result<Handle, Error> {
        let (der, public) = cleared(|| {
            let (key, public) = SecretKey::generate(algorithm, random)?;
            Ok::<_, Error>((key.to_pkcs8()?, public))
        })?;
        self.create(&self.path(id), &[&der])?;
        Ok(Handle { id, key: public })
    }

    fn rotate(&self, from: &Handle, id: KeyId, random: &mut ChaCha20Rng) -> Result<Handle, Error> {
        self.load(from)?;
        self.enroll(id, from.algorithm(), random)
    }

    fn sign(
        &self,
        handle: &Handle,
        algorithm: Algorithm,
        message: &[u8],
        random: &mut ChaCha20Rng,
    ) -> Result<Vec<u8>, Error> {
        (algorithm == handle.algorithm()).ok_or(Error::Algorithm)?;
        cleared(|| self.load(handle)?.sign(message, random))
    }

    fn delete(&self, id: KeyId) -> Result<(), Error> {
        fs::remove_file(self.path(id)).map_err(unknown)?;
        os::sync_dir(&self.dir)
    }

    /// Writes a new secret to a file of a random name, and then links the file of the secret to it. A link never
    /// replaces a file, so two processes that make the secret at one time keep the secret of the first link, and a
    /// reader never sees a part of a secret.
    fn secret(&self, id: KeyId, random: &mut ChaCha20Rng) -> Result<SecretBytes<32>, Error> {
        let path = self.secret_path(id);
        match Self::open_secret(&path) {
            Err(Error::Unknown) => {}
            opened => return opened,
        }
        cleared(|| {
            let secret = SecretBytes::<32>::try_fill_with(|out| {
                random.fill_bytes(out);
                Ok::<_, !>(())
            });
            let Ok(secret) = secret;
            self.link_new(&path, random, &[secret.as_bytes()])
        })?;
        Self::open_secret(&path)
    }

    /// Opens the key file of `id`, or writes a new key to a file of a random name and links the key file to it, as
    /// [`Custody::secret`] makes a secret.
    fn key(&self, id: KeyId, algorithm: Algorithm, random: &mut ChaCha20Rng) -> Result<Handle, Error> {
        match self.read_key(id, algorithm) {
            Err(Error::Unknown) => {}
            opened => {
                return opened.map(|key| Handle {
                    id,
                    key: key.verifier(),
                });
            }
        }
        cleared(|| {
            let (key, _) = SecretKey::generate(algorithm, random)?;
            self.link_new(&self.path(id), random, &[&key.to_pkcs8()?])
        })?;
        let key = self.read_key(id, algorithm)?;
        Ok(Handle {
            id,
            key: key.verifier(),
        })
    }

    fn seal(&self, id: KeyId, item: Item, to: &Recipient, random: &mut ChaCha20Rng) -> Result<Sealed, Error> {
        cleared(|| match item {
            Item::Key(algorithm) => Sealed::seal(
                id,
                item,
                self.read_key(id, algorithm)?.to_pkcs8()?.as_bytes(),
                to,
                random,
            ),
            Item::Secret => Sealed::seal(
                id,
                item,
                Self::open_secret(&self.secret_path(id))?.as_bytes(),
                to,
                random,
            ),
        })
    }

    /// Links the file of the key or the secret to a file of a random name, as [`Custody::secret`] makes a secret. A link
    /// never replaces a file, so the file holds the opened key only if it is new or a repeat wrote it.
    fn open(&self, sealed: &Sealed, with: KeyId, random: &mut ChaCha20Rng) -> Result<(), Error> {
        cleared(|| {
            let plain = sealed.open(&Self::open_secret(&self.secret_path(with))?)?;
            let id = sealed.id();
            let stored = match sealed.item() {
                Item::Key(algorithm) => {
                    SecretKey::from_pkcs8(algorithm, plain.as_bytes())?;
                    self.link_new(&self.path(id), random, &[plain.as_bytes()])?;
                    crypto::sha256(self.read_key(id, algorithm)?.to_pkcs8()?.as_bytes())
                }
                Item::Secret => {
                    let path = self.secret_path(id);
                    self.link_new(&path, random, &[plain.as_bytes()])?;
                    crypto::sha256(Self::open_secret(&path)?.as_bytes())
                }
            };
            // Digests, so the time of the compare tells nothing of the stored key.
            (stored == crypto::sha256(plain.as_bytes())).ok_or(Error::Exists)
        })
    }
}

/// The file `path` for a read, after the checks of its permissions. The open follows no link, and a link at the path is
/// no key file of the user.
fn checked(path: &std::path::Path) -> Result<fs::File, Error> {
    let file = os::open(path).map_err(|error| match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Error::Permissions,
        _ => unknown(error),
    })?;
    os::check(&file)?;
    Ok(file)
}

/// The refusal of an operation on a key file: [`Error::Unknown`] if the file does not exist.
fn unknown(error: std::io::Error) -> Error {
    match error.kind() {
        ErrorKind::NotFound => Error::Unknown,
        kind => Error::Storage(kind),
    }
}

#[cfg(test)]
mod tests;
