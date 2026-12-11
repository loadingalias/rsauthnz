//! The OS-vault custody of macOS: one item of the login keychain for each key.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rscrypto::{ChaCha20Rng, SecretBytes};

use super::macos as sys;
use super::{Custody, Error, Handle, Isolation, Item, KeyId, Operation, Recipient, Report, Sealed};
use crate::clear::cleared;
use crate::crypto::secret::SecretKey;
use crate::crypto::{self, Algorithm};

/// The custody of keys in the login keychain of macOS. Available with the feature `native-custody`, on macOS.
///
/// Each key is one generic-password item of the login keychain of the OS user account that runs the process:
/// `~/Library/Keychains/login.keychain-db`. Each operation names that keychain, so another default keychain or another
/// keychain of the search list takes no part. Its service is the service of the custody, its account is the key ID,
/// and its data is the PKCS #8 encoding of the composite key. A secret ([`Custody::secret`]) is one item whose account
/// is its ID and `.secret`, and whose data is its 32 bytes. The item does not synchronize through iCloud. macOS encrypts the keychain with a key from the login
/// password of the user. No hardware keeps the key: the custody reads the key into process memory to sign.
///
/// macOS gives an item without a dialog only to the program that made it. Another program, or a build of the program
/// with another code signature, gets the item only after the user allows it in a dialog. Thus sign the program with a
/// stable identity, so that an update keeps its access. A locked keychain also shows a dialog. In a session that
/// cannot show a dialog, such as an SSH session, the operation refuses with [`Error::Vault`].
///
/// The custody holds no key between operations. Each operation reads the item, checks that it holds the key of the
/// handle, signs, and then clears the key. macOS gives the item in memory of its own, and rscrypto reads the key from
/// it in place. The custody releases that memory before it signs, but it cannot clear it. Enroll writes the encoding
/// into memory that CoreFoundation owns and clears when it frees it.
///
/// ```
/// use rsauthnz::crypto::Algorithm;
/// use rsauthnz::custody::{Custody, Handle, Isolation, KeyId, KeychainCustody};
/// use rsauthnz::limits::{Limits, SignatureBudget};
/// use rscrypto::ChaCha20Rng;
///
/// # fn ready<T>(future: impl Future<Output = T>) -> T {
/// #     let core::task::Poll::Ready(output) = core::pin::pin!(future).poll(&mut core::task::Context::from_waker(core::task::Waker::noop())) else { unreachable!() };
/// #     output
/// # }
/// # ready(async {
/// // Name the keys of the application with a service, such as its bundle ID. Only for this example: the process ID
/// // keeps the items of each run apart.
/// let service = format!("com.example.rsauthnz-example.{}", std::process::id());
/// // Only for this example: take the seed from the entropy source of the host.
/// let mut random = ChaCha20Rng::from_seed([7; 32]);
///
/// let custody = KeychainCustody::open(service, Isolation::User)?;
/// // Draw the key ID, and record it before the enroll. After a lost response, delete the ID and enroll again.
/// let id = KeyId::random(&mut random);
/// let enrolled = custody.enroll(id, Algorithm::MlDsa65EcdsaP256, &mut random).await?;
/// // Store the ID, the algorithm, and the public key. They make the handle again after a restart.
/// let handle = Handle::new(enrolled.id(), enrolled.algorithm(), &enrolled.public_key())?;
///
/// let signature = custody.sign(&handle, Algorithm::MlDsa65EcdsaP256, b"message", &mut random).await?;
/// let mut budget = SignatureBudget::new(&Limits::default());
/// assert_eq!(handle.verify(b"message", &signature, &mut budget), Ok(true));
///
/// custody.delete(id).await?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// # })?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct KeychainCustody {
    service: String,
}

impl KeychainCustody {
    /// The report of each Keychain custody.
    pub const REPORT: Report = Report {
        owner: "An item of the login keychain of the OS user account that runs the process. macOS gives it to another \
                program, or to a build of the program with another code signature, only after the user allows it in \
                a dialog.",
        plaintext: "macOS decrypts the item and gives it to the process for one operation. In process memory during \
                    that operation only. Swap space and a core dump can hold it.",
        zeroization: "rscrypto clears its copy of the key after each operation. macOS frees its copy of the item, \
                      which the custody cannot clear. Delete removes the item. A backup of the login keychain keeps \
                      the item, encrypted.",
        recovery: "None. Enroll a new key, and register it with the authority.",
        isolation: Isolation::User,
    };

    /// Opens the custody of the keychain items of `service`, which the caller selects.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). The custody does no keychain work until an operation.
    ///
    /// # Errors
    ///
    /// [`Error::Isolation`] if `required` is stronger than [`Isolation::User`].
    pub fn open(service: impl Into<String>, required: Isolation) -> Result<Self, Error> {
        Self::REPORT.require(required)?;
        Ok(Self {
            service: service.into(),
        })
    }

    /// The key of `handle`, after the checks of its item: the length, the algorithm, and the public key. rscrypto
    /// reads the key from the memory of macOS in place, so the custody makes no other copy of the encoding.
    fn load(&self, handle: &Handle) -> Result<SecretKey, Error> {
        let len = handle.algorithm().pkcs8_len().ok_or(Error::Algorithm)?;
        // The item releases its data at the end of the block, before the signature work.
        let key = {
            let item = sys::copy(&self.service, &account(handle.id()))?;
            let der = item.bytes();
            (der.len() == len).ok_or(Error::Mismatch)?;
            SecretKey::from_pkcs8(handle.algorithm(), der)?
        };
        key.matches(&handle.key).ok_or(Error::Mismatch)?;
        Ok(key)
    }
}

impl Custody for KeychainCustody {
    fn report(&self) -> Report {
        Self::REPORT
    }

    fn enroll<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async move {
            let (data, public) = cleared(|| {
                let (key, public) = SecretKey::generate(algorithm, random)?;
                // The encoding goes straight into the data of the item, which CoreFoundation owns and clears.
                Ok::<_, Error>((sys::Secret::new(key.len(), |out| key.write_pkcs8(out))?, public))
            })?;
            sys::add(&self.service, &account(id), data)?;
            Ok(Handle { id, key: public })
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
        Box::pin(async move { sys::delete(&self.service, &account(id)) })
    }

    /// Adds an item with a new key. The keychain adds one item of an account, so a caller that adds second reads the
    /// item of the first.
    fn key<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async move {
            match self.enroll(id, algorithm, random).await {
                Err(Error::Exists) => {}
                made => return made,
            }
            let len = algorithm.pkcs8_len().ok_or(Error::Algorithm)?;
            let key = cleared(|| {
                let item = sys::copy(&self.service, &account(id))?;
                let der = item.bytes();
                (der.len() == len).ok_or(Error::Mismatch)?;
                SecretKey::from_pkcs8(algorithm, der)
            })?;
            Ok(Handle {
                id,
                key: key.verifier(),
            })
        })
    }

    /// Adds an item with a new secret. The keychain adds one item of an account, so a caller that adds second reads the
    /// item of the first.
    fn secret<'a>(&'a self, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, SecretBytes<32>> {
        Box::pin(async move {
            let account = item_account(id, Item::Secret);
            cleared(|| {
                let data = sys::Secret::new(32, |out| {
                    random.fill_bytes(out);
                    Ok(())
                })?;
                match sys::add(&self.service, &account, data) {
                    Ok(()) | Err(Error::Exists) => {}
                    Err(error) => return Err(error),
                }
                self.read_secret(&account)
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
            cleared(|| {
                Sealed::seal(
                    id,
                    item,
                    sys::copy(&self.service, &item_account(id, item))?.bytes(),
                    to,
                    random,
                )
            })
        })
    }

    /// Adds an item with the opened key or secret. The keychain adds one item of an account, so the item holds the
    /// opened key only if it is new or a repeat added it.
    fn open<'a>(&'a self, sealed: &'a Sealed, with: KeyId, _random: &'a mut ChaCha20Rng) -> Operation<'a, ()> {
        Box::pin(async move {
            cleared(|| {
                let plain = sealed.open(&self.read_secret(&item_account(with, Item::Secret))?)?;
                if let Item::Key(algorithm) = sealed.item() {
                    SecretKey::from_pkcs8(algorithm, plain.as_bytes())?;
                }
                let account = item_account(sealed.id(), sealed.item());
                let data = sys::Secret::new(plain.len(), |out| {
                    out.copy_from_slice(plain.as_bytes());
                    Ok(())
                })?;
                match sys::add(&self.service, &account, data) {
                    // Digests, so the time of the compare tells nothing of the stored key.
                    Err(Error::Exists) => {
                        let stored = crypto::sha256(sys::copy(&self.service, &account)?.bytes());
                        (stored == crypto::sha256(plain.as_bytes())).ok_or(Error::Exists)
                    }
                    added => added,
                }
            })
        })
    }
}

impl KeychainCustody {
    /// The secret of the item of `account`, after the check of its length.
    fn read_secret(&self, account: &str) -> Result<SecretBytes<32>, Error> {
        let item = sys::copy(&self.service, account)?;
        let bytes = item.bytes();
        (bytes.len() == 32).ok_or(Error::Mismatch)?;
        let Ok(secret) = SecretBytes::try_fill_with(|out| {
            out.copy_from_slice(bytes);
            Ok::<_, !>(())
        });
        Ok(secret)
    }
}

/// The account of the key item of `id`: the text form of the key ID.
fn account(id: KeyId) -> String {
    format!("{id}")
}

/// The account of the item `item` of `id`: the account of a key, or the text form of the ID and `.secret`.
fn item_account(id: KeyId, item: Item) -> String {
    match item {
        Item::Key(_) => account(id),
        Item::Secret => format!("{id}.secret"),
    }
}

#[cfg(test)]
mod tests;
