//! The OS-vault custody of Windows: each key of ML-DSA-65 + ECDSA P-256 as two native keys of CNG, and each other key
//! under DPAPI-NG in a key file of the file custody.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use std::io::Read;
use std::path::PathBuf;

use rscrypto::{ChaCha20Rng, SecretBytes};

use super::ncrypt::{self, Kind, Provider};
use super::{FileCustody, checked, dpapi};
use crate::clear::cleared;
use crate::crypto::secret::SecretKey;
use crate::crypto::{self, Algorithm, Verifier};
use crate::custody::{Custody, Error, Handle, Isolation, Item, KeyId, Operation, Recipient, Report, Sealed};

/// The most bytes of one DPAPI-NG blob: the PKCS #8 encoding of the largest key, and the envelope of DPAPI-NG.
const BLOB_MAX: usize = 16 * 1024;

/// The algorithms whose keys CNG cannot hold: CNG has no EdDSA and no SLH-DSA, so DPAPI-NG protects their PKCS #8.
const VAULTED: [Algorithm; 3] = [
    Algorithm::MlDsa65Ed25519,
    Algorithm::SlhDsaSha2_128s,
    Algorithm::Ed25519,
];

/// The two keys of the provider that make a native key: its ML-DSA-65 half and its P-256 half.
const NATIVE: [Kind; 2] = [Kind::MlDsa65, Kind::EcdsaP256];

/// The bytes of the key file of a native key: its provider ID.
const TAG: u64 = 16;

/// The OS-vault custody of Windows: each key of the OS user account that runs the process, as native keys of CNG or
/// under DPAPI-NG. Available with the feature `native-custody`, on Windows.
///
/// A key of [`Algorithm::MlDsa65EcdsaP256`] is two native keys of the Microsoft Software Key Storage Provider: its
/// ML-DSA-65 half and its P-256 half. The provider never gives a private key. The custody requires VBS for new keys
/// when the provider can isolate both halves with VBS. The provider names them `rsauthnz-<tag>-ml-dsa-65` and
/// `rsauthnz-<tag>-p-256`. The tag is 16 random bytes in hexadecimal, so two custodies of one user never share a key.
/// The custody signs each half in the provider, and
/// rscrypto verifies the composite before the custody gives it. Such a key cannot leave the custody, so a move leaves
/// it behind ([`Error::Bound`]), and the destination makes a new one ([`crate::export`]).
///
/// The keys that CNG cannot hold are under DPAPI-NG: [`Algorithm::MlDsa65Ed25519`], [`Algorithm::SlhDsaSha2_128s`],
/// and [`Algorithm::Ed25519`], because CNG has no EdDSA and no SLH-DSA. Each other algorithm refuses with
/// [`Error::Algorithm`]. Each key is one file in the directory, named by the key ID and `.cng`: the 16 bytes of the tag
/// of a native key, or the DPAPI-NG blob of the PKCS #8 encoding under the descriptor `LOCAL=user`. A secret
/// ([`Custody::secret`]) is the blob of its 32 bytes, named by its ID and `.secret.cng`. The file has the permissions
/// and the checks of a [`FileCustody`] file, so a key file that another account can read refuses. Windows protects the
/// blob with a key of the user, so a copy of the file opens for no other user and on no other host.
///
/// The custody holds no key between operations. Each operation of a DPAPI-NG key opens the blob into memory of the
/// process, reads the key from it, and clears that memory before its free. rscrypto signs in the process and clears its
/// copy of the key.
///
/// DPAPI-NG and the provider open the keys of the user only in a logon that holds the credentials of the user: an
/// interactive logon, a Windows service account, or a scheduled task that runs with a password. A logon with no such
/// credentials, such as a session of OpenSSH with a public key, refuses with [`Error::Vault`]: an enroll of a native
/// key with `-2146893808` (`NTE_PERM`), and an enroll of each other key with `-2146893772` (`NTE_ENCRYPTION_FAILURE`).
#[derive(Debug)]
pub struct CngCustody {
    files: FileCustody,
    /// Whether VBS isolates each new native key: both required-VBS creates of `open` succeeded.
    vbs: bool,
}

impl CngCustody {
    /// The report of a CNG custody on a host where VBS does not isolate a new native key.
    pub const REPORT: Report = Self::report(
        "Each new key of ML-DSA-65 + ECDSA P-256: in the key isolation process of the provider, never in this \
         process. An existing key keeps the isolation of its creation. Each other key: in process memory during one \
         operation only. Another process of the same user can sign with a native key and open a blob. Swap space and \
         a core dump can hold a key of a blob.",
    );
    /// The report of a CNG custody on a host where VBS isolates each new native key.
    pub const VBS_REPORT: Report = Self::report(
        "Each new key of ML-DSA-65 + ECDSA P-256: in the VBS isolation of the provider, never in this process or in \
         the key isolation process. An existing key keeps the isolation of its creation. Each other key: in process \
         memory during one operation only. Another process of the same user can sign with a native key and open a \
         blob. Swap space and a core dump can hold a key of a blob.",
    );

    /// The report of a CNG custody whose keys have the plaintext lifetime `plaintext`.
    const fn report(plaintext: &'static str) -> Report {
        Report {
            owner: "Each key of ML-DSA-65 + ECDSA P-256: two keys of the Microsoft Software Key Storage Provider for \
                    the OS user account that runs the process, which the provider never gives. Each other key: a key \
                    file of that account, which holds the key under DPAPI-NG (LOCAL=user). Only that account can read \
                    the file, and only that account on this host opens the blob.",
            plaintext,
            zeroization: "The custody clears each buffer that DPAPI-NG gives before its free, and rscrypto clears its \
                          copy of the key after each operation. Delete removes the keys of the provider and the key \
                          file, but the storage device can keep their blocks.",
            recovery: "None. A native key cannot leave the provider: a move leaves it behind, and the destination \
                       makes a new one. Each other key moves only through a seal to another custody. Enroll a new key, \
                       and register it with the authority.",
            isolation: Isolation::User,
        }
    }

    /// Opens the custody of the key files in `dir`, which the caller selects. The provider makes the two keys of an
    /// enroll with VBS required, then deletes them. The report states VBS only if both creates succeed.
    ///
    /// Cost class: [`External`](crate::limits::Class::External).
    ///
    /// # Errors
    ///
    /// [`Error::Isolation`] if `required` is stronger than [`Isolation::User`], before the custody reads the storage.
    /// [`Error::Storage`] if `dir` is not a directory. [`Error::Vault`] if the provider refuses a delete, or refuses a
    /// create with a code other than `NTE_VBS_UNAVAILABLE` or `NTE_NOT_SUPPORTED`.
    pub fn open(dir: impl Into<PathBuf>, required: Isolation) -> Result<Self, Error> {
        Self::REPORT.require(required)?;
        let files = FileCustody::open(dir, required)?;
        // Windows documents no query of the VBS protection of a key, so only a required-VBS create shows it. An
        // ephemeral key can have VBS where a persisted key needs a TPM, so the probe makes the keys of an enroll.
        let provider = Provider::open(ncrypt::SOFTWARE)?;
        let tag = KeyId::random(&mut crate::random::system());
        let made = NATIVE.map(|kind| provider.make(kind, tag, ncrypt::REQUIRE_VBS).map(drop));
        provider.remove(&NATIVE, tag)?;
        let vbs = made.into_iter().try_fold(true, |vbs, made| match made {
            Ok(()) => Ok(vbs),
            Err(Error::Vault(ncrypt::VBS_UNAVAILABLE | ncrypt::NOT_SUPPORTED)) => Ok(false),
            Err(error) => Err(error),
        })?;
        Ok(Self { files, vbs })
    }

    /// The path of the file of `item` of `id`. Each key of an ID has one path, so an ID names one key.
    fn path(&self, id: KeyId, item: Item) -> PathBuf {
        match item {
            Item::Key(_) => self.files.dir.join(alloc::format!("{id}.cng")),
            Item::Secret => self.files.dir.join(alloc::format!("{id}.secret.cng")),
        }
    }

    /// The provider ID in the key file of the native key `id`, after the checks of the file.
    fn tag(&self, id: KeyId) -> Result<KeyId, Error> {
        let mut file = checked(&self.path(id, Item::Key(Algorithm::MlDsa65EcdsaP256)))?;
        (file.metadata()?.len() == TAG).ok_or(Error::Mismatch)?;
        let mut tag = [0; 16];
        file.read_exact(&mut tag)?;
        Ok(KeyId::from_bytes(tag))
    }

    /// The two keys of the provider of the native key `id`.
    fn native(&self, id: KeyId) -> Result<[ncrypt::Key; 2], Error> {
        let (tag, provider) = (self.tag(id)?, Provider::open(ncrypt::SOFTWARE)?);
        Ok([provider.key(Kind::MlDsa65, tag)?, provider.key(Kind::EcdsaP256, tag)?])
    }

    /// The verifier of the native key `id`.
    fn native_verifier(&self, id: KeyId) -> Result<Verifier, Error> {
        let [ml_dsa, ecdsa] = self.native(id)?;
        ncrypt::verifier(&ml_dsa, &ecdsa)
    }

    /// A new native key: two new keys of the provider under a new provider ID, which `store` writes to the key file.
    /// A refusal deletes the keys of the provider. Gives the provider ID and the verifier.
    fn make_native(
        &self,
        random: &mut ChaCha20Rng,
        store: impl FnOnce(&[u8], &mut ChaCha20Rng) -> Result<(), Error>,
    ) -> Result<(KeyId, Verifier), Error> {
        let tag = KeyId::random(random);
        let provider = Provider::open(ncrypt::SOFTWARE)?;
        // The report states VBS only for a key that VBS isolates, so a key without VBS refuses where it states VBS.
        let flags = if self.vbs { ncrypt::REQUIRE_VBS } else { 0 };
        let made = match NATIVE.map(|kind| provider.make(kind, tag, flags)) {
            [Ok(ml_dsa), Ok(ecdsa)] => ncrypt::verifier(&ml_dsa, &ecdsa),
            [Err(error), _] | [_, Err(error)] => Err(error),
        };
        match made.and_then(|key| store(&tag.to_bytes(), random).map(|()| key)) {
            Ok(key) => Ok((tag, key)),
            // A refusal of the delete comes first: it leaves keys in the provider that no key file names.
            Err(error) => provider.remove(&NATIVE, tag).and(Err(error)),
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

    /// The key of `handle` under DPAPI-NG, after a check that it holds the public key of the handle.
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
        if self.vbs { Self::VBS_REPORT } else { Self::REPORT }
    }

    fn enroll<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async move {
            let path = self.path(id, Item::Key(algorithm));
            if algorithm == Algorithm::MlDsa65EcdsaP256 {
                let (_, key) = self.make_native(random, |tag, _| self.files.create(&path, &[tag]))?;
                return Ok(Handle { id, key });
            }
            let (blob, handle) = Self::make(id, algorithm, random)?;
            self.files.create(&path, &[&blob])?;
            Ok(handle)
        })
    }

    fn rotate<'a>(&'a self, from: &'a Handle, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async move {
            if from.algorithm() == Algorithm::MlDsa65EcdsaP256 {
                (self.native_verifier(from.id())? == from.key).ok_or(Error::Mismatch)?;
            } else {
                self.load(from)?;
            }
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
            if algorithm == Algorithm::MlDsa65EcdsaP256 {
                let [ml_dsa, ecdsa] = self.native(handle.id())?;
                return super::composite(&handle.key, message, |pending| {
                    Ok((ml_dsa.ml_dsa_half(pending)?, ecdsa.ecdsa_half(pending)?))
                });
            }
            cleared(|| self.load(handle)?.sign(message, random))
        })
    }

    /// Deletes the keys of the provider of a native key, and then the key file. A file of another length holds a
    /// DPAPI-NG blob and names no key of the provider.
    fn delete(&self, id: KeyId) -> Operation<'_, ()> {
        Box::pin(async move {
            // The item of the path does not name the file of a key, so any algorithm names it.
            let path = self.path(id, Item::Key(Algorithm::MlDsa65EcdsaP256));
            match self.tag(id) {
                Ok(tag) => Provider::open(ncrypt::SOFTWARE)?.remove(&NATIVE, tag)?,
                Err(Error::Unknown) => return Err(Error::Unknown),
                Err(_) => {}
            }
            std::fs::remove_file(path).map_err(super::unknown)?;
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

    /// Opens the key file of `id`, or makes a new key and links its key file, as [`FileCustody`] makes a key. Of two
    /// processes that make a native key at one time, the first link wins, and the other deletes its keys of the
    /// provider.
    fn key<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async move {
            if algorithm == Algorithm::MlDsa65EcdsaP256 {
                match self.native_verifier(id) {
                    Err(Error::Unknown) => {}
                    opened => return opened.map(|key| Handle { id, key }),
                }
                let path = self.path(id, Item::Key(algorithm));
                let (tag, _) = self.make_native(random, |tag, random| self.files.link_new(&path, random, &[tag]))?;
                if self.tag(id)? != tag {
                    Provider::open(ncrypt::SOFTWARE)?.remove(&NATIVE, tag)?;
                }
                return Ok(Handle {
                    id,
                    key: self.native_verifier(id)?,
                });
            }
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
            (item != Item::Key(Algorithm::MlDsa65EcdsaP256)).ok_or(Error::Bound)?;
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
    /// replaces a file, so the file holds the opened key only if it is new or a repeat wrote it. A key of ML-DSA-65 +
    /// ECDSA P-256 refuses with [`Error::Bound`]: the provider takes no key.
    fn open<'a>(&'a self, sealed: &'a Sealed, with: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, ()> {
        Box::pin(async move {
            (sealed.item() != Item::Key(Algorithm::MlDsa65EcdsaP256)).ok_or(Error::Bound)?;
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
