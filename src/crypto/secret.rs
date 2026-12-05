//! The secret keys of the native custody binding: the only secret keys of the core.
//!
//! rscrypto builds each composite, ML-DSA-65, and SLH-DSA key in place in its allocation, and it clears the key when
//! the key drops. rscrypto has no in-place constructor of an Ed25519 or a P-256 key pair, so this module builds those
//! by value in [`cleared`], which zeroes the stack copies, and moves them to a box that clears the key when it drops.
//! Signing reads the key in place. An import reads the PKCS #8 encoding in place, and an export writes it into memory
//! that clears itself when it drops. Thus each copy of a key is in an owner that clears it, and an import or an export
//! holds the encoding and the key together for that one call.

use alloc::alloc::Global;
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use std::io::{self, ErrorKind};

use rscrypto::auth::{
    EcdsaP256Keypair, EcdsaP256SecretKey, Ed25519Keypair, Ed25519SecretKey, MlDsa65, MlDsa65EcdsaP256,
    MlDsa65EcdsaP256SecretKey, MlDsa65Ed25519, MlDsa65Ed25519SecretKey, MlDsa65SecretKey, SlhDsaSha2_128s,
    SlhDsaSha2_128sSecretKey,
};
use rscrypto::{ChaCha20Rng, SecretVec, SecretVecConstructionError};

use super::{Algorithm, Verifier};
use crate::clear::cleared;
use crate::custody::Error;

/// A secret key in custody memory: a composite key, an SLH-DSA trust-root key, or the ML-DSA-65, Ed25519, or P-256
/// key of a client of another service, such as an OpenID provider ([`crate::oidc`]).
pub(crate) enum SecretKey {
    MlDsa65Ed25519(Box<MlDsa65Ed25519SecretKey>),
    MlDsa65EcdsaP256(Box<MlDsa65EcdsaP256SecretKey>),
    SlhDsaSha2_128s(Box<SlhDsaSha2_128sSecretKey>),
    MlDsa65(Box<MlDsa65SecretKey>),
    Ed25519(Box<Ed25519Keypair>),
    Es256(Box<EcdsaP256Keypair>),
}

impl SecretKey {
    /// A new key of `algorithm` from the randomness of `random`, with its public key.
    ///
    /// # Errors
    ///
    /// [`Error::Algorithm`] if custody holds no key of `algorithm`. [`Error::Crypto`] if rscrypto refuses.
    pub(crate) fn generate(algorithm: Algorithm, random: &mut ChaCha20Rng) -> Result<(Self, Verifier), Error> {
        let mut fill = |out: &mut [u8]| random.fill_bytes(out);
        match algorithm {
            Algorithm::MlDsa65Ed25519 => MlDsa65Ed25519::generate_keypair_in(
                |out| {
                    let _: () = fill(out);
                    Ok(())
                },
                Global,
            )
            .map(|(public, key)| (Self::MlDsa65Ed25519(key), Verifier::MlDsa65Ed25519(Box::new(public))))
            .map_err(|_| Error::Crypto),
            Algorithm::MlDsa65EcdsaP256 => MlDsa65EcdsaP256::generate_keypair_in(
                |out| {
                    let _: () = fill(out);
                    Ok(())
                },
                Global,
            )
            .map(|(public, key)| {
                (
                    Self::MlDsa65EcdsaP256(key),
                    Verifier::MlDsa65EcdsaP256(Box::new(public)),
                )
            })
            .map_err(|_| Error::Crypto),
            Algorithm::SlhDsaSha2_128s => SlhDsaSha2_128s::generate_keypair_in(
                |out| {
                    let _: () = fill(out);
                    Ok(())
                },
                Global,
            )
            .map(|(public, key)| (Self::SlhDsaSha2_128s(key), Verifier::SlhDsaSha2_128s(public)))
            .map_err(|_| Error::Crypto),
            Algorithm::MlDsa65 => MlDsa65::generate_keypair_in(
                |out| {
                    let _: () = fill(out);
                    Ok(())
                },
                Global,
            )
            .map(|(public, key)| (Self::MlDsa65(key), Verifier::MlDsa65(Box::new(public))))
            .map_err(|_| Error::Crypto),
            Algorithm::Ed25519 => Ok(cleared(|| {
                let secret = Ed25519SecretKey::generate(|out| random.fill_bytes(out));
                Self::ed25519(secret)
            })),
            Algorithm::Es256 => cleared(|| {
                let secret = EcdsaP256SecretKey::generate(|out| random.fill_bytes(out)).map_err(|_| Error::Crypto)?;
                Ok(Self::es256(secret))
            }),
            Algorithm::Es384 | Algorithm::Rs256 | Algorithm::Ps256 => Err(Error::Algorithm),
        }
    }

    /// The Ed25519 key of `secret` in its box, with its public key. Call it in [`cleared`].
    fn ed25519(secret: Ed25519SecretKey) -> (Self, Verifier) {
        let pair = Box::new(Ed25519Keypair::from_secret_key(secret));
        let public = Verifier::Ed25519(pair.public_key());
        (Self::Ed25519(pair), public)
    }

    /// The P-256 key of `secret` in its box, with its public key. Call it in [`cleared`].
    fn es256(secret: EcdsaP256SecretKey) -> (Self, Verifier) {
        let pair = Box::new(EcdsaP256Keypair::from_secret_key(secret));
        let public = Verifier::Es256(Box::new(pair.public_key()));
        (Self::Es256(pair), public)
    }

    /// The length of the PKCS #8 encoding of a key of `algorithm`, or `None` if custody holds no key of `algorithm`.
    /// An SLH-DSA key has the form of RFC 9909: 84 bytes.
    pub(crate) const fn pkcs8_len(algorithm: Algorithm) -> Option<usize> {
        match algorithm {
            Algorithm::MlDsa65Ed25519 => Some(MlDsa65Ed25519SecretKey::PKCS8_DER_LENGTH),
            Algorithm::MlDsa65EcdsaP256 => Some(MlDsa65EcdsaP256SecretKey::PKCS8_DER_LENGTH),
            Algorithm::SlhDsaSha2_128s => Some(SlhDsaSha2_128sSecretKey::PKCS8_DER_LENGTH),
            Algorithm::MlDsa65 => Some(MlDsa65SecretKey::PKCS8_DER_LENGTH),
            Algorithm::Ed25519 => Some(Ed25519SecretKey::PKCS8_DER_LENGTH),
            Algorithm::Es256 => Some(EcdsaP256SecretKey::PKCS8_DER_LENGTH),
            Algorithm::Es384 | Algorithm::Rs256 | Algorithm::Ps256 => None,
        }
    }

    /// The key of `algorithm` whose PKCS #8 encoding `read` writes into a buffer of [`Self::pkcs8_len`] bytes. The
    /// buffer is memory that rscrypto clears when it drops.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] if the allocator or `read` refuses, and the errors of [`Self::from_pkcs8`].
    pub(crate) fn read(algorithm: Algorithm, read: impl FnOnce(&mut [u8]) -> io::Result<()>) -> Result<Self, Error> {
        let len = Self::pkcs8_len(algorithm).ok_or(Error::Algorithm)?;
        let der = SecretVec::try_fill_with(len, read).map_err(|error| match error {
            SecretVecConstructionError::Allocation(_) => Error::Storage(ErrorKind::OutOfMemory),
            SecretVecConstructionError::Fill(error) => error.into(),
        })?;
        Self::from_pkcs8(algorithm, &der)
    }

    /// The key of `algorithm` with the PKCS #8 encoding `der`, which it reads in place. The encoding must name
    /// `algorithm`, so a stored key never selects an algorithm.
    ///
    /// # Errors
    ///
    /// [`Error::Algorithm`] if custody holds no key of `algorithm`. [`Error::Mismatch`] if `der` is not a key of
    /// `algorithm`.
    pub(crate) fn from_pkcs8(algorithm: Algorithm, der: &[u8]) -> Result<Self, Error> {
        let key = match algorithm {
            Algorithm::MlDsa65Ed25519 => MlDsa65Ed25519SecretKey::from_pkcs8_der_in(der, Global)
                .map(Self::MlDsa65Ed25519)
                .ok(),
            Algorithm::MlDsa65EcdsaP256 => MlDsa65EcdsaP256SecretKey::from_pkcs8_der_in(der, Global)
                .map(Self::MlDsa65EcdsaP256)
                .ok(),
            Algorithm::SlhDsaSha2_128s => SlhDsaSha2_128sSecretKey::from_pkcs8_der_in(der, Global)
                .map(Self::SlhDsaSha2_128s)
                .ok(),
            Algorithm::MlDsa65 => MlDsa65SecretKey::from_pkcs8_der_in(der, Global).map(Self::MlDsa65).ok(),
            Algorithm::Ed25519 => cleared(|| {
                Ed25519SecretKey::from_pkcs8_der(der)
                    .ok()
                    .map(|secret| Self::ed25519(secret).0)
            }),
            Algorithm::Es256 => cleared(|| {
                EcdsaP256SecretKey::from_pkcs8_der(der)
                    .ok()
                    .map(|secret| Self::es256(secret).0)
            }),
            Algorithm::Es384 | Algorithm::Rs256 | Algorithm::Ps256 => {
                return Err(Error::Algorithm);
            }
        };
        key.ok_or(Error::Mismatch)
    }

    /// Writes the PKCS #8 encoding of the key into `out`, which has the [`Self::pkcs8_len`] of its algorithm.
    ///
    /// # Errors
    ///
    /// [`Error::Mismatch`] if `out` has another length.
    pub(crate) fn write_pkcs8(&self, out: &mut [u8]) -> Result<(), Error> {
        match self {
            Self::MlDsa65Ed25519(key) => key.to_pkcs8_der_into(out.try_into().map_err(|_| Error::Mismatch)?),
            Self::MlDsa65EcdsaP256(key) => key.to_pkcs8_der_into(out.try_into().map_err(|_| Error::Mismatch)?),
            Self::SlhDsaSha2_128s(key) => key.to_pkcs8_der_into(out.try_into().map_err(|_| Error::Mismatch)?),
            Self::MlDsa65(key) => key.to_pkcs8_der_into(out.try_into().map_err(|_| Error::Mismatch)?),
            Self::Ed25519(pair) => pair
                .secret_key()
                .to_pkcs8_der_into(out.try_into().map_err(|_| Error::Mismatch)?),
            Self::Es256(pair) => pair
                .secret_key()
                .to_pkcs8_der_into(out.try_into().map_err(|_| Error::Mismatch)?),
        }
        Ok(())
    }

    /// The length of the PKCS #8 encoding of the key.
    pub(crate) const fn len(&self) -> usize {
        match self {
            Self::MlDsa65Ed25519(_) => MlDsa65Ed25519SecretKey::PKCS8_DER_LENGTH,
            Self::MlDsa65EcdsaP256(_) => MlDsa65EcdsaP256SecretKey::PKCS8_DER_LENGTH,
            Self::SlhDsaSha2_128s(_) => SlhDsaSha2_128sSecretKey::PKCS8_DER_LENGTH,
            Self::MlDsa65(_) => MlDsa65SecretKey::PKCS8_DER_LENGTH,
            Self::Ed25519(_) => Ed25519SecretKey::PKCS8_DER_LENGTH,
            Self::Es256(_) => EcdsaP256SecretKey::PKCS8_DER_LENGTH,
        }
    }

    /// The PKCS #8 encoding of the key, in memory that rscrypto clears when it drops.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] with [`ErrorKind::OutOfMemory`] if the allocator refuses the memory.
    pub(crate) fn to_pkcs8(&self) -> Result<SecretVec, Error> {
        SecretVec::try_fill_with(self.len(), |out| self.write_pkcs8(out)).map_err(|error| match error {
            SecretVecConstructionError::Allocation(_) => Error::Storage(ErrorKind::OutOfMemory),
            SecretVecConstructionError::Fill(error) => error,
        })
    }

    /// The public key of this key.
    pub(crate) fn verifier(&self) -> Verifier {
        match self {
            Self::MlDsa65Ed25519(key) => Verifier::MlDsa65Ed25519(Box::new(key.public_key())),
            Self::MlDsa65EcdsaP256(key) => Verifier::MlDsa65EcdsaP256(Box::new(key.public_key())),
            Self::SlhDsaSha2_128s(key) => Verifier::SlhDsaSha2_128s(key.public_key().clone()),
            Self::MlDsa65(key) => Verifier::MlDsa65(Box::new(key.public_key().clone())),
            Self::Ed25519(pair) => Verifier::Ed25519(pair.public_key()),
            Self::Es256(pair) => Verifier::Es256(Box::new(pair.public_key())),
        }
    }

    /// Whether `public` is the public key of this key.
    pub(crate) fn matches(&self, public: &Verifier) -> bool {
        match (self, public) {
            (Self::MlDsa65Ed25519(key), Verifier::MlDsa65Ed25519(public)) => key.public_key() == **public,
            (Self::MlDsa65EcdsaP256(key), Verifier::MlDsa65EcdsaP256(public)) => key.public_key() == **public,
            (Self::SlhDsaSha2_128s(key), Verifier::SlhDsaSha2_128s(public)) => key.public_key() == public,
            (Self::MlDsa65(key), Verifier::MlDsa65(public)) => key.public_key() == &**public,
            (Self::Ed25519(pair), Verifier::Ed25519(public)) => pair.public_key() == *public,
            (Self::Es256(pair), Verifier::Es256(public)) => pair.public_key() == **public,
            _ => false,
        }
    }

    /// The signature of `message`. The signing is hedged with the randomness of `random`, and it uses the empty
    /// context, as COSE and JOSE require. An Ed25519 signature is deterministic, and a P-256 signature is `r || s`, as
    /// JOSE requires. An SLH-DSA signature is about 2.5 million SHA-256 compressions: a root signs rarely.
    ///
    /// # Errors
    ///
    /// [`Error::Crypto`] if rscrypto refuses.
    pub(crate) fn sign(&self, message: &[u8], random: &mut ChaCha20Rng) -> Result<Vec<u8>, Error> {
        let mut fill = |out: &mut [u8]| random.fill_bytes(out);
        match self {
            Self::MlDsa65Ed25519(key) => key
                .sign_with(message, &[], |out| {
                    let _: () = fill(out);
                    Ok(())
                })
                .map(|signature| signature.as_bytes().to_vec())
                .map_err(|_| Error::Crypto),
            Self::MlDsa65EcdsaP256(key) => key
                .sign_with(message, &[], |out| {
                    let _: () = fill(out);
                    Ok(())
                })
                .map(|signature| signature.as_bytes().to_vec())
                .map_err(|_| Error::Crypto),
            Self::SlhDsaSha2_128s(key) => {
                let mut signature = vec![0; SlhDsaSha2_128s::SIGNATURE_LENGTH];
                let out = signature.as_mut_slice().try_into().map_err(|_| Error::Crypto)?;
                key.sign_with(
                    message,
                    &[],
                    |out| {
                        let _: () = fill(out);
                        Ok(())
                    },
                    out,
                )
                .map_err(|_| Error::Crypto)?;
                Ok(signature)
            }
            Self::MlDsa65(key) => key
                .sign_with(message, &[], |out| {
                    let _: () = fill(out);
                    Ok(())
                })
                .map(|signature| signature.as_bytes().to_vec())
                .map_err(|_| Error::Crypto),
            Self::Ed25519(pair) => Ok(pair.sign(message).to_bytes().to_vec()),
            Self::Es256(pair) => pair
                .try_sign_blinded_with(message, |out| {
                    let _: () = fill(out);
                    Ok::<_, !>(())
                })
                .map(|signature| signature.as_bytes().to_vec())
                .map_err(|_| Error::Crypto),
        }
    }
}
