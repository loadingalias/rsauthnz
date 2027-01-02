//! Signature profiles, and the facade of [rscrypto]: the only module of the core that calls its signatures,
//! digests, and secret keys. Other modules use only its random generator.
//!
//! [`Algorithm`] is the registry of the trusted signature profiles, and [`Algorithm::report`] gives the guarantee of
//! each profile. The default profile is composite ML-DSA-65 + ECDSA P-256. SLH-DSA-SHA2-128s is the trust-root profile.
//! Each signature check of the crate goes through one function, which charges a [`SignatureBudget`] before its work.
//! Each digest goes through one SHA-256 function, and each keyed digest of a recovery code through one keyed BLAKE3
//! function.
//!
//! [RFC 10073] defines both composite signatures. Verification requires valid ML-DSA and classical components.
//! JOSE and COSE use an empty context. The Ed25519 profile follows [draft 06]. [Draft 07] keeps the P-256 profile.
//!
//! ```
//! use rsauthnz::crypto::{Algorithm, Authentication, Registration};
//!
//! let report = Algorithm::default().report();
//! assert_eq!(report.authentication, Authentication::Hybrid);
//! // IANA has not assigned the composite COSE identifiers yet.
//! assert_eq!(report.registration, Registration::Draft);
//! // A classical profile is never reported as post-quantum.
//! assert_eq!(Algorithm::Ed25519.report().authentication, Authentication::Classical);
//! // The trust-root profile has no COSE identifier yet.
//! assert_eq!(Algorithm::SlhDsaSha2_128s.report().cose, None);
//! ```
//!
//! [rscrypto]: https://crates.io/crates/rscrypto
//! [RFC 10073]: https://www.rfc-editor.org/rfc/rfc10073.html
//! [draft 06]: https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs-06
//! [Draft 07]: https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs-07

#[cfg(all(feature = "native-custody", any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) mod secret;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rscodec::DitUnknown;
use rscodec::base64::Profile::Url;
use rscodec::hex;
use rscrypto::auth::{
    EcdsaP256PublicKey, EcdsaP256SecretKey, EcdsaP256Signature, EcdsaP384PublicKey, EcdsaP384Signature,
    Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, MlDsa65EcdsaP256PublicKey, MlDsa65EcdsaP256SecretKey,
    MlDsa65EcdsaP256Signature, MlDsa65Ed25519PublicKey, MlDsa65Ed25519SecretKey, MlDsa65Ed25519Signature,
    MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, SlhDsaSha2_128s, SlhDsaSha2_128sPublicKey,
    SlhDsaSha2_128sSecretKey,
};
use rscrypto::{
    ChaCha20Rng, HmacSha256, HmacSha256Tag, RsaPkcs1v15Profile, RsaPssProfile, RsaPublicKey, RsaPublicKeyPolicy,
    SecretBytes, SecretString,
};

use crate::clear::cleared;
use crate::limits::{Limit, SignatureBudget};

/// Draft 06 used -59 for ML-DSA-65 + Ed25519. Draft 07 omits this profile.
const ML_DSA_65_ED25519_DRAFT: i64 = -59;

/// Drafts 06 and 07 request -55 for ML-DSA-65 + ECDSA P-256. IANA lists it as unassigned.
const ML_DSA_65_ECDSA_P256_DRAFT: i64 = -55;

/// The most bits of the modulus of an RSA key of [`Algorithm::Rs256`] and [`Algorithm::Ps256`].
const RSA_MODULUS_BITS_MAX: usize = 4096;

/// The characters of a secret of [`secret_text`].
pub(crate) const SECRET_CHARS: usize = 43;

/// A trusted signature profile: the algorithm of a trusted key. A trusted profile fixes the algorithm, so input never
/// selects one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// Ed25519 (COSE algorithm -19, [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864)). A classical profile.
    Ed25519,
    /// ECDSA with P-256 and SHA-256 (COSE algorithm -7). A classical profile. IANA marks -7 deprecated since
    /// [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864), which assigns ESP256 (-9). This profile keeps -7, because it
    /// serves a verifier that supports nothing else.
    Es256,
    /// ECDSA with P-384 and SHA-384 (X.509 `ecdsa-with-SHA384`, [RFC 5758](https://www.rfc-editor.org/rfc/rfc5758)).
    /// A classical profile that only verifies the certificates of other issuers, such as the Sigstore certificate
    /// authority. No credential of this crate, no custody key, and no COSE or JOSE form has it.
    Es384,
    /// RSASSA-PKCS1-v1_5 with SHA-256 (COSE algorithm -257), with a modulus of 2,048 to 4,096 bits and the exponent
    /// 65,537. A classical profile that only verifies: the passkeys of some authenticators, such as Windows Hello, use
    /// it. No credential of this crate and no custody key has it.
    Rs256,
    /// RSASSA-PSS with SHA-256, MGF1 with SHA-256, and a salt of 32 bytes (COSE algorithm -37, JOSE `PS256`), with the
    /// key of [`Self::Rs256`]. A classical profile that only verifies: provider ID tokens use it. No credential of this
    /// crate and no custody key has it.
    Ps256,
    /// ML-DSA-65 (COSE algorithm -49, [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)), for a verifier that
    /// supports ML-DSA but not the composite.
    MlDsa65,
    /// Composite ML-DSA-65 + Ed25519 (`id-MLDSA65-Ed25519-SHA512`, X.509 OID 1.3.6.1.5.5.7.6.48), only when the
    /// caller selects it. The JOSE and COSE composite draft gives it no identifier since its revision 07.
    MlDsa65Ed25519,
    /// Composite ML-DSA-65 + ECDSA P-256 (`id-MLDSA65-ECDSA-P256-SHA512`, X.509 OID 1.3.6.1.5.5.7.6.45): the default
    /// profile. Its P-256 half can be in a Secure Enclave, a TPM, or StrongBox. ECDSA signatures are malleable, so a
    /// signature of this profile has two valid forms: no key or identifier of this crate derives from its bytes.
    #[default]
    MlDsa65EcdsaP256,
    /// SLH-DSA-SHA2-128s ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)), pure, with the empty context: the
    /// trust-root profile. A root signs issuer keys, not credentials. Its security rests only on SHA-256. It is in NIST
    /// security category 1, below the category 3 of ML-DSA-65. The profile has no COSE identifier yet.
    SlhDsaSha2_128s,
}

impl Algorithm {
    /// Each algorithm of the registry.
    pub(crate) const ALL: [Self; 9] = [
        Self::Ed25519,
        Self::Es256,
        Self::Es384,
        Self::Rs256,
        Self::Ps256,
        Self::MlDsa65,
        Self::MlDsa65Ed25519,
        Self::MlDsa65EcdsaP256,
        Self::SlhDsaSha2_128s,
    ];

    /// The report of the profile.
    #[must_use]
    pub const fn report(&self) -> Report {
        let (cose, registration, authentication) = match self {
            Self::Ed25519 => (Some(-19), Registration::Assigned, Authentication::Classical),
            Self::Es256 => (Some(-7), Registration::Assigned, Authentication::Classical),
            // IANA assigned -35, but this crate verifies ES384 only in X.509. Thus COSE names no identifier for it.
            Self::Es384 => (None, Registration::Assigned, Authentication::Classical),
            Self::Rs256 => (Some(-257), Registration::Assigned, Authentication::Classical),
            Self::Ps256 => (Some(-37), Registration::Assigned, Authentication::Classical),
            Self::MlDsa65 => (Some(-49), Registration::Assigned, Authentication::PostQuantum),
            Self::MlDsa65Ed25519 => (
                Some(ML_DSA_65_ED25519_DRAFT),
                Registration::Draft,
                Authentication::Hybrid,
            ),
            Self::MlDsa65EcdsaP256 => (
                Some(ML_DSA_65_ECDSA_P256_DRAFT),
                Registration::Draft,
                Authentication::Hybrid,
            ),
            // draft-ietf-cose-sphincs-plus-11 requests -51, but IANA assigned -51 to ESP384 (RFC 9864). Thus this crate
            // uses no value until IANA assigns one.
            Self::SlhDsaSha2_128s => (None, Registration::Draft, Authentication::PostQuantum),
        };
        Report {
            cose,
            registration,
            authentication,
        }
    }

    /// The signature primitives of the profile: one, or the two components of a composite, the post-quantum one
    /// first. A retirement names a primitive ([`crate::retire`]).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn primitives(self) -> &'static [Primitive] {
        match self {
            Self::Ed25519 => &[Primitive::Ed25519],
            Self::Es256 => &[Primitive::EcdsaP256],
            Self::Es384 => &[Primitive::EcdsaP384],
            Self::Rs256 | Self::Ps256 => &[Primitive::Rsa],
            Self::MlDsa65 => &[Primitive::MlDsa65],
            Self::MlDsa65Ed25519 => &[Primitive::MlDsa65, Primitive::Ed25519],
            Self::MlDsa65EcdsaP256 => &[Primitive::MlDsa65, Primitive::EcdsaP256],
            Self::SlhDsaSha2_128s => &[Primitive::SlhDsaSha2_128s],
        }
    }

    /// The number of the profile in a record.
    pub(crate) const fn number(self) -> u64 {
        match self {
            Self::Ed25519 => 1,
            Self::Es256 => 2,
            Self::Es384 => 3,
            Self::Rs256 => 4,
            Self::Ps256 => 5,
            Self::MlDsa65 => 6,
            Self::MlDsa65Ed25519 => 7,
            Self::MlDsa65EcdsaP256 => 8,
            Self::SlhDsaSha2_128s => 9,
        }
    }

    /// The length of the PKCS #8 encoding of a key of the profile, or `None` if custody holds no key of it. An SLH-DSA
    /// key has the form of RFC 9909: 84 bytes.
    pub(crate) const fn pkcs8_len(self) -> Option<usize> {
        match self {
            Self::MlDsa65Ed25519 => Some(MlDsa65Ed25519SecretKey::PKCS8_DER_LENGTH),
            Self::MlDsa65EcdsaP256 => Some(MlDsa65EcdsaP256SecretKey::PKCS8_DER_LENGTH),
            Self::SlhDsaSha2_128s => Some(SlhDsaSha2_128sSecretKey::PKCS8_DER_LENGTH),
            Self::MlDsa65 => Some(MlDsa65SecretKey::PKCS8_DER_LENGTH),
            Self::Ed25519 => Some(Ed25519SecretKey::PKCS8_DER_LENGTH),
            Self::Es256 => Some(EcdsaP256SecretKey::PKCS8_DER_LENGTH),
            Self::Es384 | Self::Rs256 | Self::Ps256 => None,
        }
    }

    /// The profile of the number `number` of a record, or `None` for another number.
    pub(crate) fn from_number(number: u64) -> Option<Self> {
        Self::ALL.into_iter().find(|algorithm| algorithm.number() == number)
    }

    /// The signature checks of one signature: one for each component.
    const fn checks(self) -> usize {
        match self {
            Self::Ed25519
            | Self::Es256
            | Self::Es384
            | Self::Rs256
            | Self::Ps256
            | Self::MlDsa65
            | Self::SlhDsaSha2_128s => 1,
            Self::MlDsa65Ed25519 | Self::MlDsa65EcdsaP256 => 2,
        }
    }

    /// The most bytes of one signature.
    pub(crate) const fn signature_bytes_max(self) -> usize {
        match self {
            Self::Ed25519 => Ed25519Signature::LENGTH,
            Self::Es256 => EcdsaP256Signature::LENGTH,
            Self::Es384 => EcdsaP384Signature::LENGTH,
            Self::Rs256 | Self::Ps256 => RSA_MODULUS_BITS_MAX / 8,
            Self::MlDsa65 => MlDsa65Signature::LENGTH,
            Self::MlDsa65Ed25519 => MlDsa65Ed25519Signature::LENGTH,
            Self::MlDsa65EcdsaP256 => MlDsa65EcdsaP256Signature::MAX_LENGTH,
            Self::SlhDsaSha2_128s => SlhDsaSha2_128s::SIGNATURE_LENGTH,
        }
    }
}

/// The facts of a signature profile, for evidence, audit, and diagnostics.
///
/// The report gives only the authentication of a signature. It says nothing about key exchange. The evidence of the
/// transport gives the key exchange as a separate guarantee, so a post-quantum signature over a classical key
/// exchange is not post-quantum end to end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Report {
    /// The COSE algorithm identifier, or `None` if this crate uses no COSE identifier for the profile yet.
    pub cose: Option<i64>,
    /// The registration of a COSE identifier for the profile.
    pub registration: Registration,
    /// The authentication that a valid signature gives.
    pub authentication: Authentication,
}

/// The registration of a COSE algorithm identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Registration {
    /// IANA assigned the identifier.
    Assigned,
    /// The profile has no IANA assignment. An identifier from a particular draft can require peer agreement.
    Draft,
}

/// The authentication that a valid signature of a profile gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authentication {
    /// A post-quantum signature and a classical signature over the same message. The signature verifies only if both
    /// components verify, so a forgery must break both algorithms.
    Hybrid,
    /// A post-quantum signature only: ML-DSA-65 or SLH-DSA.
    PostQuantum,
    /// A classical signature only. It gives no post-quantum authentication.
    Classical,
}

/// A signature primitive of the registry: a profile alone, or a component of a composite ([`Algorithm::primitives`]).
/// An operator retires a primitive when it breaks ([`crate::retire`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Primitive {
    /// Ed25519.
    Ed25519,
    /// ECDSA with P-256.
    EcdsaP256,
    /// ECDSA with P-384.
    EcdsaP384,
    /// RSA, with each padding of the registry.
    Rsa,
    /// ML-DSA-65.
    MlDsa65,
    /// SLH-DSA-SHA2-128s.
    SlhDsaSha2_128s,
}

impl Primitive {
    /// Each primitive of the registry.
    pub const ALL: [Self; 6] = [
        Self::Ed25519,
        Self::EcdsaP256,
        Self::EcdsaP384,
        Self::Rsa,
        Self::MlDsa65,
        Self::SlhDsaSha2_128s,
    ];

    /// The name of the primitive in a page or a log: `ed25519`, `ecdsa-p256`, `ecdsa-p384`, `rsa`, `ml-dsa-65`, or
    /// `slh-dsa-sha2-128s`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::EcdsaP256 => "ecdsa-p256",
            Self::EcdsaP384 => "ecdsa-p384",
            Self::Rsa => "rsa",
            Self::MlDsa65 => "ml-dsa-65",
            Self::SlhDsaSha2_128s => "slh-dsa-sha2-128s",
        }
    }

    /// Whether the primitive gives post-quantum authentication.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn post_quantum(self) -> bool {
        matches!(self, Self::MlDsa65 | Self::SlhDsaSha2_128s)
    }

    /// The number of the primitive in a record.
    pub(crate) const fn number(self) -> u64 {
        match self {
            Self::Ed25519 => 1,
            Self::EcdsaP256 => 2,
            Self::EcdsaP384 => 3,
            Self::Rsa => 4,
            Self::MlDsa65 => 5,
            Self::SlhDsaSha2_128s => 6,
        }
    }

    /// The primitive of the number `number` of a record, or `None` for another number.
    pub(crate) fn from_number(number: u64) -> Option<Self> {
        Self::ALL.into_iter().find(|primitive| primitive.number() == number)
    }
}

/// A public key that verifies the signatures of one algorithm.
#[derive(Clone)]
pub(crate) enum Verifier {
    Ed25519(Ed25519PublicKey),
    Es256(Box<EcdsaP256PublicKey>),
    Es384(Box<EcdsaP384PublicKey>),
    Rs256(Box<RsaPublicKey>),
    Ps256(Box<RsaPublicKey>),
    MlDsa65(Box<MlDsa65PublicKey>),
    MlDsa65Ed25519(Box<MlDsa65Ed25519PublicKey>),
    MlDsa65EcdsaP256(Box<MlDsa65EcdsaP256PublicKey>),
    SlhDsaSha2_128s(SlhDsaSha2_128sPublicKey),
}

impl Verifier {
    /// The Ed25519 key with the encoded point `x`.
    pub(crate) fn ed25519(x: &[u8; 32]) -> Self {
        Self::Ed25519(Ed25519PublicKey::from_bytes(*x))
    }

    /// The P-256 key with the coordinates `x` and `y`, or `None` if the point is not on the curve.
    pub(crate) fn es256(x: &[u8; 32], y: &[u8; 32]) -> Option<Self> {
        let mut sec1 = [0x04; EcdsaP256PublicKey::SEC1_LENGTH];
        sec1[1..33].copy_from_slice(x);
        sec1[33..].copy_from_slice(y);
        let key = EcdsaP256PublicKey::from_sec1_bytes(&sec1).ok()?;
        Some(Self::Es256(Box::new(key)))
    }

    /// The RSA key with the modulus `n` and the exponent `e`, each as an unsigned big-endian integer, or `None` if the
    /// modulus does not have 2,048 to 4,096 bits or the exponent is not 65,537 in its shortest form.
    pub(crate) fn rs256(n: &[u8], e: &[u8]) -> Option<Self> {
        rsa(n, e).map(Self::Rs256)
    }

    /// The RSA key with the modulus `n` and the exponent `e` for PS256, as for [`Self::rs256`].
    pub(crate) fn ps256(n: &[u8], e: &[u8]) -> Option<Self> {
        rsa(n, e).map(Self::Ps256)
    }

    /// The ML-DSA-65 key with the encoding `public`.
    pub(crate) fn ml_dsa_65(public: &[u8; 1952]) -> Self {
        Self::MlDsa65(Box::new(MlDsa65PublicKey::from_bytes(*public)))
    }

    /// The ML-DSA-65 + Ed25519 key with the encoding `public`. rscrypto accepts each encoding of this length.
    pub(crate) fn ml_dsa_65_ed25519(public: &[u8; 1984]) -> Option<Self> {
        let key = MlDsa65Ed25519PublicKey::from_bytes(public).ok()?;
        Some(Self::MlDsa65Ed25519(Box::new(key)))
    }

    /// The ML-DSA-65 + ECDSA P-256 key with the encoding `public`, or `None` if the P-256 point is not on the curve.
    pub(crate) fn ml_dsa_65_ecdsa_p256(public: &[u8; 2017]) -> Option<Self> {
        let key = MlDsa65EcdsaP256PublicKey::from_bytes(public).ok()?;
        Some(Self::MlDsa65EcdsaP256(Box::new(key)))
    }

    /// The SLH-DSA-SHA2-128s key with the encoding `public`: PK.seed, then PK.root.
    pub(crate) fn slh_dsa_sha2_128s(public: &[u8; 32]) -> Self {
        Self::SlhDsaSha2_128s(SlhDsaSha2_128sPublicKey::from_bytes(*public))
    }

    /// The key of `algorithm` with the encoding `public` of [`Self::to_bytes`], or `None` if `public` is not a key of
    /// `algorithm`. An RSA key has no such encoding here: `None`.
    pub(crate) fn from_bytes(algorithm: Algorithm, public: &[u8]) -> Option<Self> {
        match algorithm {
            Algorithm::Ed25519 => public.try_into().ok().map(Self::ed25519),
            Algorithm::Es256 => {
                let (&[0x04], point) = public.split_first_chunk::<1>()? else {
                    return None;
                };
                let (x, y) = point.split_first_chunk::<32>()?;
                Self::es256(x, y.try_into().ok()?)
            }
            Algorithm::Es384 => {
                // Only the uncompressed point, so that `to_bytes` gives the same bytes. rscrypto checks the curve.
                (public.len() == EcdsaP384PublicKey::SEC1_LENGTH && public.first() == Some(&0x04)).then_some(())?;
                let key = EcdsaP384PublicKey::from_sec1_bytes(public).ok()?;
                Some(Self::Es384(Box::new(key)))
            }
            Algorithm::MlDsa65 => public.try_into().ok().map(Self::ml_dsa_65),
            Algorithm::MlDsa65Ed25519 => public.try_into().ok().and_then(Self::ml_dsa_65_ed25519),
            Algorithm::MlDsa65EcdsaP256 => public.try_into().ok().and_then(Self::ml_dsa_65_ecdsa_p256),
            Algorithm::SlhDsaSha2_128s => public.try_into().ok().map(Self::slh_dsa_sha2_128s),
            Algorithm::Rs256 | Algorithm::Ps256 => None,
        }
    }

    /// The encoding of the key: the 32 bytes of an Ed25519 key, the uncompressed SEC1 point of a P-256 or P-384 key,
    /// the `RSAPublicKey` DER of an RSA key, the encoding of FIPS 204 or of the LAMPS draft for an ML-DSA-65 or
    /// composite key, and PK.seed then PK.root for an SLH-DSA key.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(key) => key.as_bytes().to_vec(),
            Self::Es256(key) => key.to_sec1_bytes().to_vec(),
            Self::Es384(key) => key.to_sec1_bytes().to_vec(),
            Self::Rs256(key) | Self::Ps256(key) => key.to_pkcs1_der(),
            Self::MlDsa65(key) => key.as_bytes().to_vec(),
            Self::MlDsa65Ed25519(key) => key.to_bytes().to_vec(),
            Self::MlDsa65EcdsaP256(key) => key.to_bytes().to_vec(),
            Self::SlhDsaSha2_128s(key) => key.as_bytes().to_vec(),
        }
    }

    /// The algorithm of the key.
    pub(crate) const fn algorithm(&self) -> Algorithm {
        match self {
            Self::Ed25519(_) => Algorithm::Ed25519,
            Self::Es256(_) => Algorithm::Es256,
            Self::Es384(_) => Algorithm::Es384,
            Self::Rs256(_) => Algorithm::Rs256,
            Self::Ps256(_) => Algorithm::Ps256,
            Self::MlDsa65(_) => Algorithm::MlDsa65,
            Self::MlDsa65Ed25519(_) => Algorithm::MlDsa65Ed25519,
            Self::MlDsa65EcdsaP256(_) => Algorithm::MlDsa65EcdsaP256,
            Self::SlhDsaSha2_128s(_) => Algorithm::SlhDsaSha2_128s,
        }
    }

    /// Whether `signature` is a valid signature over `message` in the form of WebAuthn and X.509: as [`Self::verify`],
    /// but an ECDSA signature is the DER `Ecdsa-Sig-Value`, and not `r || s`.
    pub(crate) fn verify_der(
        &self,
        message: &[u8],
        signature: &[u8],
        budget: &mut SignatureBudget,
    ) -> Result<bool, Limit> {
        let mut raw = [0; EcdsaP384Signature::LENGTH];
        let len = match self {
            Self::Es256(_) => EcdsaP256Signature::from_der(signature).map(|signature| {
                raw[..EcdsaP256Signature::LENGTH].copy_from_slice(signature.as_bytes());
                EcdsaP256Signature::LENGTH
            }),
            Self::Es384(_) => EcdsaP384Signature::from_der(signature).map(|signature| {
                raw.copy_from_slice(signature.as_bytes());
                EcdsaP384Signature::LENGTH
            }),
            _ => return self.verify(message, signature, budget),
        };
        // A signature that is not canonical DER becomes no signature, which the check refuses after its charge.
        self.verify(message, len.map_or(&[][..], |len| &raw[..len]), budget)
    }

    /// Whether `signature` is a valid signature over `message`. ML-DSA-65, the composites, and SLH-DSA use the empty
    /// context.
    ///
    /// The check first charges `budget` with its cost: one check for each component. If the budget has less, the
    /// check refuses with [`Limit::SignatureChecks`] and does no signature work.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8], budget: &mut SignatureBudget) -> Result<bool, Limit> {
        budget.charge(self.algorithm().checks())?;
        Ok(match self {
            Self::Ed25519(key) => <[u8; 64]>::try_from(signature)
                .is_ok_and(|signature| key.verify(message, &Ed25519Signature::from_bytes(signature)).is_ok()),
            Self::Es256(key) => <[u8; 64]>::try_from(signature)
                .ok()
                .and_then(|signature| EcdsaP256Signature::from_bytes(signature).ok())
                .is_some_and(|signature| key.verify(message, &signature).is_ok()),
            Self::Es384(key) => <[u8; 96]>::try_from(signature)
                .ok()
                .and_then(|signature| EcdsaP384Signature::from_bytes(signature).ok())
                .is_some_and(|signature| key.verify(message, &signature).is_ok()),
            Self::Rs256(key) => key
                .verify_pkcs1v15(RsaPkcs1v15Profile::Sha256, message, signature)
                .is_ok(),
            Self::Ps256(key) => key.verify_pss(RsaPssProfile::Sha256, message, signature).is_ok(),
            Self::MlDsa65(key) => MlDsa65Signature::try_from_slice(signature)
                .is_ok_and(|signature| key.verify(message, &signature).is_ok()),
            Self::MlDsa65Ed25519(key) => MlDsa65Ed25519Signature::try_from_slice(signature)
                .is_ok_and(|signature| key.verify(message, &signature).is_ok()),
            Self::MlDsa65EcdsaP256(key) => MlDsa65EcdsaP256Signature::try_from_slice(signature)
                .is_ok_and(|signature| key.verify(message, &signature).is_ok()),
            Self::SlhDsaSha2_128s(key) => key.verify(message, signature).is_ok(),
        })
    }
}

/// The RSA key with the modulus `n` and the exponent `e`, each as an unsigned big-endian integer, or `None` if the
/// modulus does not have 2,048 to 4,096 bits or the exponent is not 65,537 in its shortest form.
fn rsa(n: &[u8], e: &[u8]) -> Option<Box<RsaPublicKey>> {
    (e == [1, 0, 1]).then_some(())?;
    let policy = RsaPublicKeyPolicy::MODULUS_2048_TO_8192.with_max_modulus_bits(RSA_MODULUS_BITS_MAX);
    RsaPublicKey::from_modulus_exponent_with_policy(n, 65_537, &policy)
        .ok()
        .map(Box::new)
}

/// The HMAC-SHA256 tag of `data` under `key`.
pub(crate) fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    HmacSha256::mac(key, data).to_bytes()
}

/// Whether `tag` is the HMAC-SHA256 tag of `data` under `key`. The comparison takes the same time for each tag.
pub(crate) fn hmac_sha256_verify(key: &[u8; 32], data: &[u8], tag: &[u8; 32]) -> bool {
    HmacSha256::verify_tag(key, data, &HmacSha256Tag::from_bytes(*tag)).is_ok()
}

/// The SHA-256 digest of `message`.
pub(crate) fn sha256(message: &[u8]) -> [u8; 32] {
    rscrypto::Sha256::digest(message)
}

/// The lowercase hexadecimal digits of `digest`, as for a file.
pub(crate) fn digest_hex(digest: &[u8; 32]) -> String {
    let mut text = vec![0; 64];
    hex::encode(digest, &mut text).expect("64 digits hold the text of 32 bytes");
    String::from_utf8(text).expect("hexadecimal digits are ASCII")
}

/// The base64url text of `digest`, such as the fingerprint of a key.
pub(crate) fn digest_text(digest: &[u8; 32]) -> String {
    let mut text = [0; 43];
    let text = Url
        .encode(digest, &mut text)
        .expect("32 bytes have 43 base64url characters");
    core::str::from_utf8(text).expect("base64url is ASCII").into()
}

/// The digest of the base64url text `text` ([`digest_text`]), or `None` for another text.
pub(crate) fn digest_from_text(text: &str) -> Option<[u8; 32]> {
    let mut digest = [0; 32];
    let decoded = Url.decode(text.as_bytes(), &mut digest).ok()?.len();
    (decoded == digest.len()).then_some(digest)
}

/// A new secret from `random`, the base64url text of 32 random bytes, and the SHA-256 digest of the text. The encoding
/// has data-independent timing.
pub(crate) fn secret_text(random: &mut ChaCha20Rng) -> Result<(SecretString, [u8; 32]), DitUnknown> {
    let Ok(bytes) = SecretBytes::<32>::try_fill_with(|bytes| {
        random.fill_bytes(bytes);
        Ok::<_, !>(())
    });
    let mut text = vec![0; SECRET_CHARS];
    rscodec::with_dit(|dit| Url.encode_secret(dit, bytes.as_bytes(), &mut text).map(drop))?
        .expect("43 characters hold 32 bytes");
    let digest = cleared(|| sha256(&text));
    let text = String::from_utf8(text).expect("base64url is ASCII");
    Ok((SecretString::from_string(text), digest))
}

/// The SHA-256 digest of the concatenation of `parts`, with no buffer that holds it. Thus a part can be a secret: the
/// hasher clears its state when it drops.
pub(crate) fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = rscrypto::Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize()
}

/// The SHA-256 digest of a stream of parts, such as the records of one kind of an authority export, with no buffer that
/// holds the stream.
#[derive(Clone)]
pub(crate) struct Sha256(rscrypto::Sha256);

impl Sha256 {
    /// The digest of no part.
    pub(crate) fn new() -> Self {
        Self(rscrypto::Sha256::new())
    }

    /// Adds `part` to the stream.
    pub(crate) fn update(&mut self, part: &[u8]) {
        self.0.update(part);
    }

    /// The digest of the parts so far.
    pub(crate) fn finish(&self) -> [u8; 32] {
        self.0.finalize()
    }
}

impl core::fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Sha256")
    }
}

/// The keyed BLAKE3 digest of the concatenation of `parts` under `key`, with no buffer that holds it. Thus a part can
/// be a secret: the hasher clears its state when it drops.
pub(crate) fn blake3_keyed(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    use rscrypto::Digest as _;

    let mut hasher = rscrypto::Blake3::new_keyed(key);
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize()
}

/// Whether two digests of 32 bytes are equal. The comparison takes the same time for each pair.
pub(crate) fn digest_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    rscrypto::Blake3KeyedHash::from_bytes(*a)
        .ct_eq(&rscrypto::Blake3KeyedHash::from_bytes(*b))
        .declassify()
}

/// Two keys are equal when their algorithms and their public keys are equal.
impl PartialEq for Verifier {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Ed25519(a), Self::Ed25519(b)) => a.as_bytes() == b.as_bytes(),
            (Self::Es256(a), Self::Es256(b)) => a.to_sec1_bytes() == b.to_sec1_bytes(),
            (Self::Es384(a), Self::Es384(b)) => a.to_sec1_bytes() == b.to_sec1_bytes(),
            (Self::Rs256(a), Self::Rs256(b)) | (Self::Ps256(a), Self::Ps256(b)) => a.modulus() == b.modulus(),
            (Self::MlDsa65(a), Self::MlDsa65(b)) => a == b,
            (Self::MlDsa65Ed25519(a), Self::MlDsa65Ed25519(b)) => a == b,
            (Self::MlDsa65EcdsaP256(a), Self::MlDsa65EcdsaP256(b)) => a == b,
            (Self::SlhDsaSha2_128s(a), Self::SlhDsaSha2_128s(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for Verifier {}

#[cfg(test)]
mod tests;
