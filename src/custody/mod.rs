//! Custody: narrow enroll, sign, verify, rotate, and delete operations over keys that the application never holds, and
//! one operation that opens or makes the site secret of [`crate::auth`] ([`Custody::secret`]).
//!
//! The application keeps a [`Handle`]: the ID, the algorithm, and the public key of one key. A handle holds no
//! secret, and it is not a permission. A [`Custody`] holds the secret key and signs with it. Its [`Report`] states
//! the owner of the key, the lifetime of the plaintext key, the zeroization, the recovery path, and the
//! [`Isolation`] that the OS enforces. A custody refuses a caller that requires more isolation than it gives.
//!
//! The contract is portable, so a host, such as a browser application, can supply its own custody. With the feature
//! `native-custody`, on Linux, macOS, and Windows, `FileCustody` keeps each key in a key file under OS file
//! permissions. On macOS, `KeychainCustody` keeps each key in the login keychain. A custody holds the composite keys,
//! [`Algorithm::MlDsa65Ed25519`] and [`Algorithm::MlDsa65EcdsaP256`], and the trust-root keys of
//! [`Algorithm::SlhDsaSha2_128s`], which sign issuer keys. It also holds the keys of a client of another service, such
//! as an OpenID provider ([`crate::oidc`]), which verifies no composite: [`Algorithm::MlDsa65`], and the classical
//! [`Algorithm::Es256`] and [`Algorithm::Ed25519`]. Only the caller selects a classical key, for a service that
//! verifies nothing else.
//!
//! Each operation gives a future ([`Operation`]), and the host runs it. A native custody does its work at the first
//! poll, also the commands of a TPM, on the thread that polls it. A custody of a key service or an HSM does its network
//! I/O in the future, with no blocked thread.
//!
//! Each random value comes from the seeded [`ChaCha20Rng`] of the caller: the key ID, each key, and the randomness
//! of each signature. The signing is hedged: rscrypto takes fresh randomness from the generator for each signature.
//!
//! A move of an authority ([`crate::export`]) carries each key and secret that can leave its custody:
//! [`Custody::seal`] seals it to the [`Recipient`] of the destination custody, and [`Custody::open`] keeps it there
//! under its ID. The seal is HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)) in Base mode under the X-Wing
//! KEM (ML-KEM-768 + X25519), HKDF-SHA256, and ChaCha20-Poly1305. A key that cannot leave its custody, such as a key of
//! a Secure Enclave, stays behind.
//!
//! [`ChaCha20Rng`]: rscrypto::ChaCha20Rng

#[cfg(all(feature = "native-custody", any(target_os = "linux", target_os = "macos", windows)))]
mod file;
#[cfg(all(feature = "native-custody", target_os = "macos"))]
mod keychain;
#[cfg(all(feature = "native-custody", target_os = "macos"))]
mod macos;

use alloc::alloc::Global;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::pin::Pin;
use std::io;

use rscrypto::{
    ChaCha20Rng, HpkeSuite, HpkeXWingHkdfSha256ChaCha20Poly1305 as Hpke, SecretBytes, SecretVec, XWingCiphertext,
    XWingEncapsulationKey,
};

#[cfg(all(feature = "native-custody", windows))]
pub use file::CngCustody;
#[cfg(all(feature = "native-custody", target_os = "macos"))]
pub use file::EnclaveCustody;
#[cfg(all(feature = "native-custody", any(target_os = "linux", target_os = "macos", windows)))]
pub use file::FileCustody;
#[cfg(all(feature = "native-custody", any(target_os = "linux", windows)))]
pub use file::TpmCustody;
#[cfg(all(feature = "native-custody", target_os = "macos"))]
pub use keychain::KeychainCustody;

use crate::clear::cleared;
use crate::cose::{Key, PublicKey, TrustedKey};
use crate::crypto::{self, Algorithm, Verifier};
use crate::limits::{Limit, SignatureBudget};
use crate::transition::{Recover, Recovery};

/// The future of one custody operation. A native custody gives a future that is ready at its first poll, after its
/// work on the thread that polls it. A custody that does network I/O, such as a key service, waits in the future and
/// blocks no thread.
pub type Operation<'a, T> = Pin<Box<dyn Future<Output = Result<T, Error>> + Send + 'a>>;

/// The operations of a custody. The trait is object safe, so a host can supply its custody as `&dyn Custody`.
///
/// Each operation gives a future ([`Operation`]), and the crate runs no executor: the host runs the future, as it runs
/// each future of a storage binding. A custody that only computes writes each operation as
/// `Box::pin(async move { … })` with no `await`. A native custody of this crate does its slow work, such as the commands
/// of a TPM, at the first poll, so a host runs it on its blocking service. A custody that a host supplies can move its
/// slow work to that service in its future.
///
/// A lost response is an unknown outcome, and so is a future that the caller drops before it is ready. Thus the caller
/// draws each [`KeyId`] and records it before it enrolls the key. After a lost response, it deletes that ID and enrolls
/// again. A custody never retries an operation. A custody that cannot serve now gives [`Error::Unavailable`].
///
/// This custody signs in a key service. `Service` is the client of the application for that service:
///
/// ```
/// use core::future::Future;
/// use core::pin::Pin;
///
/// use rsauthnz::crypto::Algorithm;
/// use rsauthnz::custody::{Custody, Error, Handle, Isolation, KeyId, Operation, Report};
/// use rscrypto::{ChaCha20Rng, SecretBytes};
///
/// /// The client of the application for its key service. A call waits for the network, and it gives `None` when the
/// /// service does not answer in time.
/// trait Service: Send + Sync {
///     fn sign<'a>(&'a self, key: KeyId, message: &'a [u8]) -> Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send + 'a>>;
/// }
///
/// struct ServiceCustody<S>(S);
///
/// impl<S: Service> Custody for ServiceCustody<S> {
///     fn report(&self) -> Report {
///         // State the guarantees of your own service.
///         Report {
///             owner: "the key service",
///             plaintext: "none in this process",
///             zeroization: "the key service",
///             recovery: "the key service",
///             isolation: Isolation::User,
///         }
///     }
///
///     fn sign<'a>(
///         &'a self,
///         handle: &'a Handle,
///         algorithm: Algorithm,
///         message: &'a [u8],
///         _random: &'a mut ChaCha20Rng,
///     ) -> Operation<'a, Vec<u8>> {
///         Box::pin(async move {
///             if algorithm != handle.algorithm() {
///                 return Err(Error::Algorithm);
///             }
///             // The wait blocks no thread. A service that does not answer cannot serve now: the caller tries again.
///             self.0.sign(handle.id(), message).await.ok_or(Error::Unavailable)
///         })
///     }
///
///     // Each other operation has the same form.
/// #   fn enroll<'a>(&'a self, _: KeyId, _: Algorithm, _: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
/// #       Box::pin(async { Err(Error::Unavailable) })
/// #   }
/// #   fn rotate<'a>(&'a self, _: &'a Handle, _: KeyId, _: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
/// #       Box::pin(async { Err(Error::Unavailable) })
/// #   }
/// #   fn delete(&self, _: KeyId) -> Operation<'_, ()> {
/// #       Box::pin(async { Err(Error::Unavailable) })
/// #   }
/// #   fn secret<'a>(&'a self, _: KeyId, _: &'a mut ChaCha20Rng) -> Operation<'a, SecretBytes<32>> {
/// #       Box::pin(async { Err(Error::Unavailable) })
/// #   }
/// #   fn key<'a>(&'a self, _: KeyId, _: Algorithm, _: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
/// #       Box::pin(async { Err(Error::Unavailable) })
/// #   }
/// }
/// # /// A service that answers each call at once with `answer`.
/// # struct Fixed(Option<Vec<u8>>);
/// # impl Service for Fixed {
/// #     fn sign<'a>(&'a self, _: KeyId, _: &'a [u8]) -> Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send + 'a>> {
/// #         Box::pin(async { self.0.clone() })
/// #     }
/// # }
/// # fn ready<T>(future: impl Future<Output = T>) -> T {
/// #     let core::task::Poll::Ready(output) = core::pin::pin!(future).poll(&mut core::task::Context::from_waker(core::task::Waker::noop())) else { unreachable!() };
/// #     output
/// # }
/// # let handle = Handle::new(KeyId::from_bytes([1; 16]), Algorithm::Ed25519, &[2; 32])?;
/// # let mut random = rsauthnz::random::system();
/// # let served = ServiceCustody(Fixed(Some(vec![4; 64])));
/// # assert_eq!(ready(served.sign(&handle, Algorithm::Ed25519, b"message", &mut random)), Ok(vec![4; 64]));
/// # let down = ServiceCustody(Fixed(None));
/// # assert_eq!(ready(down.sign(&handle, Algorithm::Ed25519, b"message", &mut random)), Err(Error::Unavailable));
/// # assert_eq!(ready(down.sign(&handle, Algorithm::Es256, b"message", &mut random)), Err(Error::Algorithm));
/// # Ok::<(), Error>(())
/// ```
pub trait Custody: Send + Sync {
    /// The guarantees of the custody.
    fn report(&self) -> Report;

    /// Makes a key of `algorithm` with the ID `id`, and gives its handle. The key is durable before the handle
    /// returns.
    ///
    /// Cost class: [`External`](crate::limits::Class::External).
    ///
    /// # Errors
    ///
    /// [`Error::Algorithm`] if the custody holds no keys of `algorithm`. [`Error::Exists`] if a key has the ID
    /// already. [`Error::Storage`], [`Error::Vault`], and [`Error::Crypto`] if the storage, the OS vault, or rscrypto
    /// refuses.
    fn enroll<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle>;

    /// Makes the successor of the key of `from`: a key of the same algorithm with the ID `id`. The key of `from`
    /// stays until the caller deletes it, after the authority commits the successor.
    ///
    /// Cost class: [`External`](crate::limits::Class::External).
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`], [`Error::Mismatch`], [`Error::Permissions`], [`Error::Storage`], and [`Error::Vault`] for
    /// the key of `from`, as [`Self::sign`] gives them. Then the errors of [`Self::enroll`].
    fn rotate<'a>(&'a self, from: &'a Handle, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle>;

    /// The signature of `message` by the key of `handle`, with the algorithm `algorithm`.
    ///
    /// Cost class: [`External`](crate::limits::Class::External).
    ///
    /// # Errors
    ///
    /// [`Error::Algorithm`] if `algorithm` is not the algorithm of `handle`. [`Error::Unknown`] if the custody has
    /// no key with the ID of `handle`. [`Error::Mismatch`] if the key with that ID does not match `handle`.
    /// [`Error::Permissions`] if another account can read the key. [`Error::Storage`], [`Error::Vault`], and
    /// [`Error::Crypto`] if the storage, the OS vault, or rscrypto refuses.
    fn sign<'a>(
        &'a self,
        handle: &'a Handle,
        algorithm: Algorithm,
        message: &'a [u8],
        random: &'a mut ChaCha20Rng,
    ) -> Operation<'a, Vec<u8>>;

    /// Deletes the key with the ID `id`. Then each handle of the key refuses.
    ///
    /// Cost class: [`External`](crate::limits::Class::External).
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`] if the custody has no key with the ID. [`Error::Storage`] or [`Error::Vault`] if the storage
    /// or the OS vault refuses.
    fn delete(&self, id: KeyId) -> Operation<'_, ()>;

    /// The secret of 32 bytes with the ID `id`. The custody opens it, or it makes it from `random` when it has none.
    /// The secret is durable before it returns, and two callers that make it at one time get one secret. Thus a repeat
    /// after a lost response opens the same secret, and the operation has no unknown outcome. The caller derives its
    /// keys from the secret and never stores it ([`crate::auth`]).
    ///
    /// Cost class: [`External`](crate::limits::Class::External).
    ///
    /// # Errors
    ///
    /// [`Error::Mismatch`] if the item of `id` is not a secret of 32 bytes. [`Error::Permissions`] if another account
    /// can read it. [`Error::Storage`] and [`Error::Vault`] if the storage or the OS vault refuses.
    fn secret<'a>(&'a self, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, SecretBytes<32>>;

    /// The handle of the key with the ID `id`. The custody opens the key, or it makes a key of `algorithm` from
    /// `random` when it has none. The key is durable before it returns, and two callers that make it at one time get
    /// one key. Thus a repeat after a lost response opens the same key, and the operation has no unknown outcome. An
    /// [`Auth`](crate::auth::Auth) keeps its issuer key this way ([`crate::auth::issuer_key`]).
    ///
    /// Cost class: [`External`](crate::limits::Class::External).
    ///
    /// # Errors
    ///
    /// [`Error::Algorithm`] if the custody makes no key of `algorithm`. [`Error::Mismatch`] if the item of `id` is not
    /// a key of `algorithm`. [`Error::Permissions`] if another account can read it. [`Error::Storage`] and
    /// [`Error::Vault`] if the storage or the OS vault refuses.
    fn key<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle>;

    /// The recipient of the keys of a move into the custody: the X-Wing public key of the secret `id`, which the custody
    /// opens or makes as [`Self::secret`] does. Give it to the source of the move over a channel that an attacker cannot
    /// change.
    ///
    /// Cost class: [`External`](crate::limits::Class::External).
    ///
    /// # Errors
    ///
    /// The errors of [`Self::secret`].
    fn recipient<'a>(&'a self, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, Recipient> {
        Box::pin(async move {
            let secret = self.secret(id, random).await?;
            Ok(cleared(|| {
                Recipient(Hpke::derive_keypair_in(secret.as_bytes(), Global).encapsulation_key())
            }))
        })
    }

    /// The key or the secret `item` with the ID `id`, sealed to `to` for a move. The key stays in the custody too.
    ///
    /// Cost class: [`External`](crate::limits::Class::External).
    ///
    /// # Errors
    ///
    /// [`Error::Bound`] if the key cannot leave the custody: the default. Then the move names the key, and the
    /// destination makes a new one ([`crate::export`]). The errors of [`Self::sign`] for a key, and of [`Self::secret`] for a secret.
    fn seal<'a>(
        &'a self,
        _id: KeyId,
        _item: Item,
        _to: &'a Recipient,
        _random: &'a mut ChaCha20Rng,
    ) -> Operation<'a, Sealed> {
        Box::pin(async { Err(Error::Bound) })
    }

    /// Opens `sealed` with the secret of the recipient `with` ([`Self::recipient`]), and keeps its key or secret under
    /// its ID. A repeat after a lost response gives `Ok` again with no change.
    ///
    /// Cost class: [`External`](crate::limits::Class::External).
    ///
    /// # Errors
    ///
    /// [`Error::Bound`] if the custody takes no key: the default. [`Error::Recipient`] if `sealed` was sealed to another
    /// recipient, or changed. [`Error::Exists`] if another key or secret has its ID. [`Error::Unknown`] if the custody
    /// has no secret `with`. [`Error::Storage`] and [`Error::Vault`] if the storage or the OS vault refuses.
    fn open<'a>(&'a self, _sealed: &'a Sealed, _with: KeyId, _random: &'a mut ChaCha20Rng) -> Operation<'a, ()> {
        Box::pin(async { Err(Error::Bound) })
    }
}

/// A custody that several owners share, such as the custody of the site secret and of the issuer key of an
/// [`Auth`](crate::auth::Auth).
impl<C: Custody + ?Sized> Custody for alloc::sync::Arc<C> {
    fn report(&self) -> Report {
        (**self).report()
    }

    fn enroll<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        (**self).enroll(id, algorithm, random)
    }

    fn rotate<'a>(&'a self, from: &'a Handle, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        (**self).rotate(from, id, random)
    }

    fn sign<'a>(
        &'a self,
        handle: &'a Handle,
        algorithm: Algorithm,
        message: &'a [u8],
        random: &'a mut ChaCha20Rng,
    ) -> Operation<'a, Vec<u8>> {
        (**self).sign(handle, algorithm, message, random)
    }

    fn delete(&self, id: KeyId) -> Operation<'_, ()> {
        (**self).delete(id)
    }

    fn secret<'a>(&'a self, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, SecretBytes<32>> {
        (**self).secret(id, random)
    }

    fn key<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        (**self).key(id, algorithm, random)
    }

    fn recipient<'a>(&'a self, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, Recipient> {
        (**self).recipient(id, random)
    }

    fn seal<'a>(
        &'a self,
        id: KeyId,
        item: Item,
        to: &'a Recipient,
        random: &'a mut ChaCha20Rng,
    ) -> Operation<'a, Sealed> {
        (**self).seal(id, item, to, random)
    }

    fn open<'a>(&'a self, sealed: &'a Sealed, with: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, ()> {
        (**self).open(sealed, with, random)
    }
}

/// The ID of a key in a custody: 16 random bytes. Its text form is 32 lowercase hexadecimal digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyId([u8; 16]);

impl KeyId {
    /// A new ID from `random`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn random(random: &mut ChaCha20Rng) -> Self {
        let mut id = [0; 16];
        random.fill_bytes(&mut id);
        Self(id)
    }

    /// The ID with the bytes `bytes`, for an ID that the application stored.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The bytes of the ID.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 16] {
        self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// The handle of a key in a custody: its ID, its algorithm, and its public key. It holds no secret.
#[derive(Clone, PartialEq, Eq)]
pub struct Handle {
    id: KeyId,
    key: Verifier,
}

impl Handle {
    /// The handle of the key `id` of `algorithm` with the public key `public`. An application uses it for a
    /// handle that it stored, and a host custody uses it for each key that it makes.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). A P-256 key checks its point.
    ///
    /// # Errors
    ///
    /// [`Error::Algorithm`] if a custody holds no key of `algorithm`: ES384, RS256, or PS256. [`Error::Mismatch`] if
    /// `public` is not a public key of `algorithm`.
    pub fn new(id: KeyId, algorithm: Algorithm, public: &[u8]) -> Result<Self, Error> {
        let held = !matches!(algorithm, Algorithm::Es384 | Algorithm::Rs256 | Algorithm::Ps256);
        held.ok_or(Error::Algorithm)?;
        Ok(Self {
            id,
            key: Verifier::from_bytes(algorithm, public).ok_or(Error::Mismatch)?,
        })
    }

    /// The ID of the key.
    #[must_use]
    pub const fn id(&self) -> KeyId {
        self.id
    }

    /// The algorithm of the key.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.key.algorithm()
    }

    /// The public key: the encoding of the LAMPS draft for a composite key (the `pub` of its `COSE_Key`), PK.seed then
    /// PK.root for an SLH-DSA key, the encoding of FIPS 204 for an ML-DSA-65 key, the 32 bytes of an Ed25519 key, and
    /// the uncompressed SEC1 point of a P-256 key.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.key.to_bytes()
    }

    /// The fingerprint of the key: the base64url text of its COSE Key Thumbprint ([`TrustedKey::kid`]). The approval page
    /// of an agent or a CLI shows the same text, so a program prints it and the person compares the two. A key with no
    /// trusted key ([`Self::trusted`]) gives the SHA-256 digest of its public key.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One SHA-256 digest.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        crypto::digest_text(&self.thumbprint())
    }

    /// The digest of [`Self::fingerprint`].
    pub(crate) fn thumbprint(&self) -> [u8; 32] {
        self.trusted()
            .map_or_else(|| crypto::sha256(&self.public_key()), |key| *key.kid())
    }

    /// Whether `signature` is a valid signature of `message` by the key, with the empty context. The check first
    /// charges `budget` with one check for each component: two for a composite key, and one for an SLH-DSA key.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify).
    ///
    /// # Errors
    ///
    /// [`Limit::SignatureChecks`] if `budget` has less than the checks of the key. Then the check does no signature
    /// work.
    pub fn verify(&self, message: &[u8], signature: &[u8], budget: &mut SignatureBudget) -> Result<bool, Limit> {
        self.key.verify(message, signature, budget)
    }

    /// The trusted key of the public key, which checks the artifacts that the key signs, or `None` for a key that
    /// signs no artifact of this crate: an SLH-DSA key, and the key of a client of another service.
    #[must_use]
    pub fn trusted(&self) -> Option<TrustedKey> {
        let bytes = self.key.to_bytes();
        let public = match self.algorithm() {
            Algorithm::MlDsa65Ed25519 => bytes.as_slice().try_into().map(PublicKey::MlDsa65Ed25519).ok(),
            Algorithm::MlDsa65EcdsaP256 => bytes.as_slice().try_into().map(PublicKey::MlDsa65EcdsaP256).ok(),
            _ => None,
        };
        let key = public.map(|public| Key {
            kid: None,
            alg: None,
            public,
        });
        // `Handle::new` made the same verifier from the same bytes, so a composite key gives its trusted key.
        key.and_then(|key| TrustedKey::new(self.algorithm(), &key).ok())
    }
}

impl fmt::Debug for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handle")
            .field("id", &self.id)
            .field("algorithm", &self.algorithm())
            .finish()
    }
}

/// What a custody holds under one ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Item {
    /// A key of the algorithm, in its PKCS #8 encoding.
    Key(Algorithm),
    /// A secret of 32 bytes ([`Custody::secret`]).
    Secret,
}

impl Item {
    /// The bytes of the item, or `None` for an algorithm whose keys no custody holds.
    const fn len(self) -> Option<usize> {
        match self {
            Self::Key(algorithm) => algorithm.pkcs8_len(),
            Self::Secret => Some(32),
        }
    }

    /// The number of the item in a record: 0 for a secret, and the number of the algorithm of a key.
    pub(crate) const fn number(self) -> u64 {
        match self {
            Self::Key(algorithm) => algorithm.number(),
            Self::Secret => 0,
        }
    }

    /// The item of the number `number` of a record.
    pub(crate) fn from_number(number: u64) -> Option<Self> {
        match number {
            0 => Some(Self::Secret),
            number => Algorithm::from_number(number).map(Self::Key),
        }
    }
}

/// The `info` of each seal: the name and the version of its form.
const SEAL_INFO: &[u8] = b"rsauthnz.custody.seal.1";

/// The key that receives the keys of a move: an X-Wing public key. It holds no secret.
#[derive(Clone, PartialEq, Eq)]
pub struct Recipient(XWingEncapsulationKey);

impl Recipient {
    /// The recipient of the 1,216 bytes `bytes` of [`Self::as_bytes`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Mismatch`] if `bytes` is not an X-Wing public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        XWingEncapsulationKey::try_from_slice(bytes)
            .map(Self)
            .map_err(|_| Error::Mismatch)
    }

    /// The bytes of the public key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Recipient").finish_non_exhaustive()
    }
}

/// A key or a secret of a custody, sealed to a [`Recipient`]. Its associated data names its ID and its item, so it opens
/// only as that key. It holds no plaintext.
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed {
    id: KeyId,
    item: Item,
    encapsulation: Box<XWingCiphertext>,
    ciphertext: Box<[u8]>,
}

impl Sealed {
    /// Seals `plaintext`, the bytes of the key or the secret `item` with the ID `id`, to `to`. A custody calls it in its
    /// [`Custody::seal`].
    ///
    /// Cost class: [`External`](crate::limits::Class::External).
    ///
    /// # Errors
    ///
    /// [`Error::Algorithm`] if no custody holds keys of the algorithm of `item`, [`Error::Mismatch`] if `plaintext` does
    /// not have the length of `item`, and [`Error::Crypto`] if rscrypto refuses.
    pub fn seal(
        id: KeyId,
        item: Item,
        plaintext: &[u8],
        to: &Recipient,
        random: &mut ChaCha20Rng,
    ) -> Result<Self, Error> {
        (plaintext.len() == item.len().ok_or(Error::Algorithm)?).ok_or(Error::Mismatch)?;
        let mut ciphertext = vec![0; plaintext.len() + Hpke::TAG_SIZE].into_boxed_slice();
        let encapsulation = Hpke::seal(
            &to.0.prepare(),
            SEAL_INFO,
            &aad(id, item),
            plaintext,
            &mut ciphertext,
            |out| {
                random.fill_bytes(out);
                Ok(())
            },
        )
        .map_err(|_| Error::Crypto)?;
        Ok(Self {
            id,
            item,
            encapsulation: Box::new(encapsulation),
            ciphertext,
        })
    }

    /// The key or the secret, opened with `secret`, the secret of its recipient, into memory that clears itself when it
    /// drops. A custody calls it in its [`Custody::open`], in a frame that it clears.
    ///
    /// Cost class: [`External`](crate::limits::Class::External).
    ///
    /// # Errors
    ///
    /// [`Error::Recipient`] if the key was sealed to another recipient, or it changed.
    pub fn open(&self, secret: &SecretBytes<32>) -> Result<SecretVec, Error> {
        let key = Hpke::derive_keypair_in(secret.as_bytes(), Global);
        let len = self.ciphertext.len().saturating_sub(Hpke::TAG_SIZE);
        SecretVec::try_fill_with(len, |out| {
            let aad = aad(self.id, self.item);
            Hpke::open(&self.encapsulation, &key, SEAL_INFO, &aad, &self.ciphertext, out)
        })
        .map_err(|_| Error::Recipient)
    }

    /// The ID of the key.
    #[must_use]
    pub const fn id(&self) -> KeyId {
        self.id
    }

    /// The item of the key.
    #[must_use]
    pub const fn item(&self) -> Item {
        self.item
    }

    /// The encapsulation and the ciphertext, for the stream of a move.
    pub(crate) fn parts(&self) -> (&[u8], &[u8]) {
        (self.encapsulation.as_bytes(), &self.ciphertext)
    }

    /// The sealed key of `parts` from the stream of a move, or `None` if a part does not have its length.
    pub(crate) fn from_parts(id: KeyId, item: Item, encapsulation: &[u8], ciphertext: &[u8]) -> Option<Self> {
        (ciphertext.len() == item.len()?.checked_add(Hpke::TAG_SIZE)?).then_some(())?;
        Some(Self {
            id,
            item,
            encapsulation: Box::new(XWingCiphertext::try_from_slice(encapsulation).ok()?),
            ciphertext: ciphertext.into(),
        })
    }
}

impl fmt::Debug for Sealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealed")
            .field("id", &self.id)
            .field("item", &self.item)
            .finish_non_exhaustive()
    }
}

/// The associated data of the seal of the item `item` with the ID `id`: the ID, then the number of the item.
fn aad(id: KeyId, item: Item) -> [u8; 24] {
    let mut aad = [0; 24];
    aad[..16].copy_from_slice(&id.0);
    aad[16..].copy_from_slice(&item.number().to_be_bytes());
    aad
}

/// The isolation of a key: the boundary that the OS enforces around it. A later variant is stronger.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Isolation {
    /// The OS user account. Another account cannot read the key. Each process of the same account can, and so can
    /// an administrator or root.
    User,
    /// The process. A hostile process of the same account cannot read the key or sign with it.
    Process,
}

/// The guarantees of a custody. A custody that the host supplies states its own values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    /// The owner of the key at rest.
    pub owner: &'static str,
    /// The lifetime of the plaintext key in memory.
    pub plaintext: &'static str,
    /// What clears the key from memory and from storage.
    pub zeroization: &'static str,
    /// The recovery path after the loss of a key.
    pub recovery: &'static str,
    /// The boundary that the OS enforces.
    pub isolation: Isolation,
}

impl Report {
    /// Refuses a caller that requires more isolation than the custody gives.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Isolation`] if `required` is stronger than [`Self::isolation`].
    pub fn require(&self, required: Isolation) -> Result<(), Error> {
        (required <= self.isolation).ok_or(Error::Isolation)
    }
}

/// The refusal of a custody operation. It holds no key byte and no path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The custody cannot give the isolation that the caller requires. Use a custody whose report gives it.
    Isolation,
    /// The custody holds no keys of the algorithm, or the algorithm is not that of the handle.
    Algorithm,
    /// The custody has no key with the ID: the key was deleted, or another custody holds it.
    Unknown,
    /// A key with the ID exists. Delete it, or draw another ID.
    Exists,
    /// The stored key does not match the handle: it has another public key, or it is damaged. Delete it, and enroll
    /// a new key.
    Mismatch,
    /// Another account can read or change the stored key, or the custody cannot read its permissions. Delete the key,
    /// and enroll a new key.
    Permissions,
    /// The storage refused the operation, with the kind of the OS error.
    Storage(io::ErrorKind),
    /// The OS vault refused the operation, with its status code: an `OSStatus` of the macOS keychain, the code of a
    /// refusal of the Secure Enclave, such as `-3` (`TKErrorCodeCorruptedData`) for a wrapped key of another Mac, or
    /// the `SECURITY_STATUS` of DPAPI-NG on Windows, such as the refusal of a changed blob.
    Vault(i32),
    /// rscrypto refused to make the key or the signature.
    Crypto,
    /// The key cannot leave or enter the custody, such as a key of a Secure Enclave. It stays behind in a move, and its
    /// records follow their recovery ([`crate::export`]).
    Bound,
    /// The sealed key was sealed to another recipient, or it changed. Seal it again to the recipient of this custody.
    Recipient,
    /// The custody cannot serve now, such as a key service that is busy or that the network does not reach. The
    /// operation changed nothing that a new attempt does not find: try the request again later.
    Unavailable,
    /// The host does not give the custody the hardware that it needs, such as a TPM: the host has none, or the OS does
    /// not give it to the process. The custody makes no software key in its place. Use another custody.
    Hardware,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Isolation => f.write_str("the custody cannot give the required isolation"),
            Self::Algorithm => f.write_str("the custody holds no key of this algorithm"),
            Self::Unknown => f.write_str("the custody has no key with this ID"),
            Self::Exists => f.write_str("a key with this ID exists"),
            Self::Mismatch => f.write_str("the stored key does not match the handle"),
            Self::Permissions => f.write_str("another account can read or change the stored key"),
            Self::Storage(kind) => write!(f, "the storage refused the operation: {kind}"),
            Self::Vault(code) => write!(f, "the OS vault refused the operation: status {code}"),
            Self::Crypto => f.write_str("rscrypto refused the operation"),
            Self::Bound => f.write_str("the key cannot leave or enter the custody"),
            Self::Recipient => f.write_str("the key was sealed to another recipient, or it changed"),
            Self::Unavailable => f.write_str("the custody cannot serve now"),
            Self::Hardware => f.write_str("the host does not give the custody its hardware"),
        }
    }
}

impl core::error::Error for Error {}

impl Recover for Error {
    /// [`Recovery::Wait`] for a custody that cannot serve now, and [`Recovery::Refuse`] for each other refusal: the
    /// same request refuses again until the host changes the custody or the key.
    fn recovery(&self) -> Recovery {
        match self {
            Self::Unavailable => Recovery::Wait,
            _ => Recovery::Refuse,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Storage(error.kind())
    }
}
