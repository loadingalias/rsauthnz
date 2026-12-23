//! The DPoP proof of [RFC 9449]: a JWT that a client signs with its own key for each request, with the public key in
//! its header. [`Proof::check`] checks a proof for one request, and gives the JWK SHA-256 thumbprint of its key
//! ([RFC 7638]), the digest of its `jti`, and its time. A token binds the key by that thumbprint (`cnf.jkt`).
//!
//! The header must have `typ` `dpop+jwt`, an `alg` of [`ALGORITHMS`], and a public `jwk` of the type of `alg`. A header
//! that names a key URL, carries a certificate, or has `crit` or `b64` refuses, and so does a private member of the
//! key. The claims must have a `jti`, the method of the request in `htm`, its URI with no query and no fragment in
//! `htu`, an `iat` in the window of [`AGE_MAX`] and [`SKEW`], and for a request with an access token, the SHA-256 digest
//! of the token in `ath`. The check gives no evidence: the one use of the `jti` is the duty of the caller, such as the
//! replay insert of the bearer bridge ([`crate::bridge`]).
//!
//! [RFC 9449]: https://www.rfc-editor.org/rfc/rfc9449
//! [RFC 7638]: https://www.rfc-editor.org/rfc/rfc7638

use alloc::format;
use alloc::string::String;
use core::fmt;
use core::time::Duration;

use rscodec::base64::Profile::Url;
use rscodec::json::{self, Profile::IJson, Slot, Str};

use rscrypto::ChaCha20Rng;

use super::{CLAIMS, Jwk, SLOTS, base64url, names, required};
use crate::crypto::{self, Algorithm};
use crate::custody::{self, Custody, Handle};
use crate::limits::SignatureBudget;
use crate::time::{Reading, TimeError};

/// The JOSE algorithms of a proof: ES256, Ed25519 with its names of RFC 9864 and RFC 8037, and ML-DSA-65 (RFC 9964).
/// A proof of ES256 or Ed25519 gives no post-quantum guarantee.
pub const ALGORITHMS: [&str; 4] = ["ES256", "Ed25519", "EdDSA", "ML-DSA-65"];

/// The longest time from the `iat` of a proof to its use.
pub const AGE_MAX: Duration = Duration::from_secs(60);

/// The most time by which the clock of a client can run ahead of the clock of the server, and by which a proof can
/// arrive after [`AGE_MAX`].
pub const SKEW: Duration = Duration::from_secs(30);

/// Whether a proof issued at `issued` is in the window at the latest time `latest`: not later than `latest` plus
/// [`SKEW`], and less than [`AGE_MAX`] plus [`SKEW`] before it. The proof of a workload key request uses it too.
pub(crate) fn fresh(issued: Duration, latest: Duration) -> bool {
    issued <= latest.saturating_add(SKEW) && latest < issued.saturating_add(AGE_MAX).saturating_add(SKEW)
}

/// The most bytes of a `jti`.
pub const JTI_BYTES_MAX: usize = 256;

/// The most bytes of a proof: a JWS whose header holds an ML-DSA-65 key and whose signature is of ML-DSA-65.
pub const PROOF_BYTES_MAX: usize = super::TOKEN_BYTES_MAX;

/// The `typ` of a proof.
const TYP: &str = "dpop+jwt";

/// The limits of the header of a proof: the header of a JWS with a key in `jwk`. The longest key is an ML-DSA-65 key,
/// whose `pub` has 2,603 characters.
const PROOF_HEADER: json::Limits = json::Limits {
    input_bytes_max: 8 * 1024,
    depth_max: 2,
    string_bytes_max: 4096,
    members_max: 16,
    elements_max: 16,
    number_digits_max: 32,
};

/// A checked DPoP proof: the JWK SHA-256 thumbprint of its key, the SHA-256 digest of its `jti`, and its `iat`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    thumbprint: [u8; 32],
    jti: [u8; 32],
    issued: Duration,
}

impl Proof {
    /// Checks the proof `proof`, the value of the `DPoP` field of a request with the method `method` to `uri`, at the
    /// reading `now`: its header, its signature by the key of its header, and its claims. `uri` has no query and no
    /// fragment. `token` is the access token of the request, which `ath` must bind, or `None` at the token endpoint.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One signature check, after the checks of the header.
    ///
    /// # Errors
    ///
    /// [`Error::Size`] for a proof longer than [`PROOF_BYTES_MAX`]. [`Error::Header`] for a header that is not of a
    /// proof: another `typ`, a key URL, a certificate, `crit`, or `b64`. [`Error::Algorithm`] for an `alg` that is not
    /// of [`ALGORITHMS`], [`Error::Key`] for a `jwk` that is not a public key of the type of `alg`, and
    /// [`Error::Signature`] if the signature does not verify, or its check passes the limits of `budget`.
    /// [`Error::Claims`] for a missing claim or a claim of another type, [`Error::Method`] and [`Error::Uri`] for
    /// another request, [`Error::Window`] for an `iat` outside the window, and [`Error::TokenHash`] for an `ath` that
    /// is missing or binds another token. [`Error::Time`] for a reading with no bound, and [`Error::Malformed`] for
    /// each other difference from the compact serialization.
    pub fn check(
        proof: &str,
        method: &str,
        uri: &str,
        token: Option<&str>,
        now: Reading,
        budget: &mut SignatureBudget,
    ) -> Result<Self, Error> {
        (proof.len() <= PROOF_BYTES_MAX).ok_or(Error::Size)?;
        let (input, signature) = proof.rsplit_once('.').ok_or(Error::Malformed)?;
        let (header, payload) = input.split_once('.').ok_or(Error::Malformed)?;
        (!payload.contains('.')).ok_or(Error::Malformed)?;
        let header = base64url(header.as_bytes()).map_err(|_| Error::Malformed)?;
        let mut scratch = [Slot::EMPTY; SLOTS];
        let read = json::read(&header, &PROOF_HEADER, IJson, &mut scratch, |reader| {
            let (mut alg, mut typ, mut jwk, mut refused) = (None, None, None, false);
            let mut members = reader.value().members()?;
            while let Some((name, value)) = members.next()? {
                if name == "alg" {
                    alg = Some(value.str()?);
                } else if name == "typ" {
                    typ = Some(value.str()?);
                } else if name == "jwk" {
                    jwk = Some(Jwk::read(value)?);
                } else if super::REFUSED.iter().any(|member| name == *member) {
                    value.skip()?;
                    refused = true;
                }
            }
            Ok((alg, typ, jwk, refused))
        });
        let (alg, typ, jwk, refused) = read.map_err(|_| Error::Malformed)?;
        (!refused && typ.is_some_and(|typ| typ == TYP)).ok_or(Error::Header)?;
        let alg = alg.ok_or(Error::Algorithm)?;
        let algorithm = [Algorithm::Es256, Algorithm::Ed25519, Algorithm::MlDsa65]
            .into_iter()
            .find(|algorithm| names(*algorithm, alg))
            .ok_or(Error::Algorithm)?;
        let jwk = jwk.ok_or(Error::Key)?;
        let (_, key) = jwk.key(algorithm, "sig").map_err(|_| Error::Key)?.ok_or(Error::Key)?;
        let thumbprint = thumbprint(&jwk, algorithm)?;
        let signature = base64url(signature.as_bytes()).map_err(|_| Error::Malformed)?;
        key.verify(input.as_bytes(), &signature, budget)
            .map_err(|_| Error::Signature)?;
        let claims = base64url(payload.as_bytes()).map_err(|_| Error::Malformed)?;
        let checked = Claims::read(&claims)?.check(method, uri, token, now)?;
        Ok(Self {
            thumbprint,
            jti: checked.0,
            issued: checked.1,
        })
    }

    /// The JWK SHA-256 thumbprint of the key of the proof (RFC 7638): the `jkt` of a token that the key binds.
    #[must_use]
    pub const fn thumbprint(&self) -> &[u8; 32] {
        &self.thumbprint
    }

    /// The SHA-256 digest of the `jti` of the proof, which names the proof in a replay record.
    #[must_use]
    pub const fn jti(&self) -> &[u8; 32] {
        &self.jti
    }

    /// The `iat` of the proof, as the time since the Unix epoch.
    #[must_use]
    pub const fn issued(&self) -> Duration {
        self.issued
    }
}

/// The JWK SHA-256 thumbprint of `jwk`, a key of `algorithm` (RFC 7638): the digest of the JSON object of its
/// required members in lexicographic order, with no space. Each base64url member is in its canonical text.
fn thumbprint(jwk: &Jwk<'_>, algorithm: Algorithm) -> Result<[u8; 32], Error> {
    let member = |member: Option<Str<'_>>| -> Result<Vec<u8>, Error> {
        let mut buffer = [0; 4096];
        let text = member.ok_or(Error::Key)?.decode(&mut buffer).map_err(|_| Error::Key)?;
        base64url(text.as_bytes()).map_err(|_| Error::Key)
    };
    let public = match algorithm {
        Algorithm::Es256 => [&[0x04][..], &member(jwk.x)?, &member(jwk.y)?].concat(),
        Algorithm::Ed25519 => member(jwk.x)?,
        _ => member(jwk.public)?,
    };
    let required = required(algorithm, &public).ok_or(Error::Key)?;
    Ok(crypto::sha256(required.as_bytes()))
}

/// Only a resource request binds an access token.
pub(crate) struct Target<'a> {
    pub(crate) method: &'a str,
    pub(crate) uri: &'a str,
    pub(crate) ath: Option<&'a str>,
}

/// The DPoP proof of the key of `handle` in `custody`, with the JOSE name `name`, for `target` at `now`. Its
/// header holds the public key, and its claims a random `jti`, `htm`, `htu` (`uri` with no query and no fragment),
/// `iat`, and `nonce` when the server gave one. A request with no access token has no `ath`.
///
/// # Errors
///
/// [`Error::Time`] for a reading with no bound, and [`Error::Custody`] if the custody refuses the signature.
pub(crate) async fn sign(
    custody: &dyn Custody,
    handle: &Handle,
    name: &str,
    target: Target<'_>,
    nonce: Option<&str>,
    now: Reading,
    random: &mut ChaCha20Rng,
) -> Result<String, Error> {
    let jwk = required(handle.algorithm(), &handle.public_key()).ok_or(Error::Algorithm)?;
    let header = format!(r#"{{"alg":"{name}","typ":"{TYP}","jwk":{jwk}}}"#);
    let jti = super::jti(random);
    let iat = now.estimate().as_secs();
    let htu = target.uri.split(['?', '#']).next().unwrap_or_default();
    let claims = super::object(PROOF_BYTES_MAX, |claims| {
        claims.member("jti").str(&jti)?;
        claims.member("htm").str(target.method)?;
        if let Some(ath) = target.ath {
            claims.member("ath").str(ath)?;
        }
        claims.member("htu").str(htu)?;
        claims.member("iat").u64(iat)?;
        nonce.map_or(Ok(()), |nonce| claims.member("nonce").str(nonce))
    })
    .map_err(|_| Error::Size)?;
    super::sign_with(custody, handle, &header, claims.as_bytes(), random)
        .await
        .map_err(Error::Custody)
}

/// The claims of a proof that the check reads.
#[derive(Default)]
struct Claims {
    jti: Option<String>,
    htm: Option<String>,
    htu: Option<String>,
    iat: Option<u64>,
    ath: Option<String>,
}

impl Claims {
    /// Reads the claims of the JSON object `claims`. A claim of another type refuses.
    fn read(claims: &[u8]) -> Result<Self, Error> {
        let mut scratch = [Slot::EMPTY; SLOTS];
        let read = json::read(claims, &CLAIMS, IJson, &mut scratch, |reader| {
            let mut found = Self::default();
            let mut members = reader.value().members()?;
            while let Some((name, value)) = members.next()? {
                let slot = [
                    ("jti", &mut found.jti),
                    ("htm", &mut found.htm),
                    ("htu", &mut found.htu),
                    ("ath", &mut found.ath),
                ]
                .into_iter()
                .find(|(known, _)| name == *known);
                if let Some((_, slot)) = slot {
                    let text = value.str()?;
                    let mut buffer = alloc::vec![0; text.len()];
                    *slot = Some(text.decode(&mut buffer)?.into());
                } else if name == "iat" {
                    found.iat = Some(value.number()?.to_u64()?);
                }
            }
            Ok(found)
        });
        read.map_err(|_| Error::Claims)
    }

    /// Checks the claims for a request with `method` to `uri` and `token` at `now`, and gives the digest of `jti` and
    /// the time of `iat`.
    fn check(self, method: &str, uri: &str, token: Option<&str>, now: Reading) -> Result<([u8; 32], Duration), Error> {
        let (Some(jti), Some(htm), Some(htu), Some(iat)) = (self.jti, self.htm, self.htu, self.iat) else {
            return Err(Error::Claims);
        };
        (1..=JTI_BYTES_MAX).contains(&jti.len()).ok_or(Error::Claims)?;
        (htm == method).ok_or(Error::Method)?;
        // RFC 9449, section 4.3: the URI of the request, with no query and no fragment.
        let target = htu.split(['?', '#']).next().unwrap_or_default();
        (target == uri).ok_or(Error::Uri)?;
        let issued = Duration::from_secs(iat);
        fresh(issued, now.latest()?).ok_or(Error::Window)?;
        if let Some(token) = token {
            let digest = crypto::sha256(token.as_bytes());
            let mut expected = [0; 43];
            let expected = Url.encode(&digest, &mut expected).map_err(|_| Error::TokenHash)?;
            (self.ath.as_deref().map(str::as_bytes) == Some(&*expected)).ok_or(Error::TokenHash)?;
        }
        Ok((crypto::sha256(jti.as_bytes()), issued))
    }
}

/// The cause of a refused proof. For each refusal, the recovery is a new proof, or no request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The proof is longer than [`PROOF_BYTES_MAX`].
    Size,
    /// The proof is not in the compact serialization, or a part is not JSON or base64url.
    Malformed,
    /// The header is not of a proof: its `typ` is not `dpop+jwt`, or it names a key URL, carries a certificate, or has
    /// `crit` or `b64`.
    Header,
    /// The `alg` is not one of [`ALGORITHMS`].
    Algorithm,
    /// The `jwk` is missing, has a private member, or is not a public key of the type of `alg`.
    Key,
    /// The signature does not verify with the key of the header.
    Signature,
    /// A claim is missing or has another type, or the `jti` is longer than [`JTI_BYTES_MAX`].
    Claims,
    /// The `htm` is not the method of the request.
    Method,
    /// The `htu` is not the URI of the request.
    Uri,
    /// The `iat` is outside the window: later than the reading plus [`SKEW`], or [`AGE_MAX`] plus [`SKEW`] before it.
    Window,
    /// The `ath` is missing, or is not the digest of the access token of the request.
    TokenHash,
    /// The reading has no bound.
    Time(TimeError),
    /// The custody refused the signature of a proof. The error gives the cause.
    Custody(custody::Error),
}

crate::store::converts!(Error: Time(TimeError), Custody(custody::Error));

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Size => f.write_str("the DPoP proof is too long"),
            Self::Malformed => f.write_str("the DPoP proof is not a compact JWS"),
            Self::Header => f.write_str("the header is not of a DPoP proof"),
            Self::Algorithm => f.write_str("the DPoP proof has an algorithm that the server does not accept"),
            Self::Key => f.write_str("the DPoP proof has no public key of its algorithm"),
            Self::Signature => f.write_str("the signature of the DPoP proof does not verify"),
            Self::Claims => f.write_str("a claim of the DPoP proof is missing or not valid"),
            Self::Method => f.write_str("the DPoP proof is of another method"),
            Self::Uri => f.write_str("the DPoP proof is of another URI"),
            Self::Window => f.write_str("the DPoP proof is too old or from the future"),
            Self::TokenHash => f.write_str("the DPoP proof does not bind the access token"),
            Self::Time(error) => write!(f, "the time refused: {error}"),
            Self::Custody(error) => write!(f, "the custody refused the signature of the DPoP proof: {error}"),
        }
    }
}

impl core::error::Error for Error {}
