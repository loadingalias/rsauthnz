//! Native agent possession on one established connection. The verifier creates a fresh
//! [`Challenge`] for initial authentication and for each renewal. The agent signs [`to_be_signed`]
//! once with its composite key. The verifier consumes the challenge on the connection that received the proof.
//! Check each action with [`crate::authz::check_agent`] and keep the evidence on that connection alone.

use core::fmt;
use core::time::Duration;

use rscrypto::ChaCha20Rng;

use crate::clear::cleared;
use crate::cose::TrustedKey;
use crate::credential::{self, Subject, Verified};
use crate::crypto::{Authentication, sha256, sha256_parts};
use crate::evidence::Evidence;
use crate::id::{Id, Purpose};
use crate::limits::SignatureBudget;
use crate::time::{Reading, TimeError};
use crate::transition::{Recover, Recovery};

/// The TLS 1.3 regular exporter label for this version of the native session profile.
pub const LABEL: &[u8] = b"EXPERIMENTAL-rsauthnz-native-session-v1";
/// The largest supported composite signature. Bound the received proof to this size before buffering it.
pub const PROOF_BYTES_MAX: usize = credential::SIGNATURE_BYTES_MAX;
/// The regular exporter output. The owner clears the bytes when it drops.
pub type Material = rscrypto::SecretBytes<32>;

/// The key exchange that the transport negotiated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyExchange {
    /// X25519 with ML-KEM-768.
    X25519MlKem768,
    /// Classical X25519. The native agent profile requires the hybrid exchange.
    X25519,
}

/// The peer certificate algorithm that authenticated the handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerAuthentication {
    /// ECDSA with P-256.
    EcdsaP256,
    /// ECDSA with P-384.
    EcdsaP384,
    /// Ed25519.
    Ed25519,
    /// RSA.
    Rsa,
    /// Pure ML-DSA-44.
    MlDsa44,
    /// Pure ML-DSA-65.
    MlDsa65,
    /// Pure ML-DSA-87.
    MlDsa87,
}

/// Negotiated transport evidence. The agent signature has its own algorithm in [`Session::evidence`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Negotiated {
    /// The negotiated key exchange.
    pub exchange: KeyExchange,
    /// How this end authenticated its peer at the handshake, or `None` for a peer without a certificate.
    pub peer: Option<PeerAuthentication>,
}

/// The trusted transport boundary. Each call reads one actual connection.
pub trait Connection {
    /// Derives [`LABEL`] with exactly `context` from the completed handshake's regular exporter.
    /// Returns the negotiated facts from that same connection. A binding refuses early data,
    /// an incomplete handshake, a failed transport, and a local close. An authenticated peer
    /// half-close permits derivation while this end can still send.
    ///
    /// # Errors
    ///
    /// [`Error::Unavailable`] for missing qualified evidence and [`Error::Closed`] when derivation has ended.
    fn export(&self, context: &[u8; 32]) -> Result<(Negotiated, Material), Error>;
}

/// A single outstanding proof on the verifier's connection. Only the verifier can create this value.
pub struct Challenge<'a> {
    profile: Id<Purpose>,
    instance: [u8; 32],
    until: Duration,
    previous: Option<&'a Session>,
}

impl Challenge<'_> {
    /// Creates a fresh instance for the locally configured `profile`, valid before the Unix deadline `until`.
    /// Keep the challenge on this connection. Send only [`Self::instance`] to the agent.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One draw of 32 bytes.
    #[must_use]
    pub fn new(profile: Id<Purpose>, until: Duration, random: &mut ChaCha20Rng) -> Self {
        let mut instance = [0; 32];
        random.fill_bytes(&mut instance);
        Self {
            profile,
            instance,
            until,
            previous: None,
        }
    }

    /// The public instance that the agent binds into its proof.
    #[must_use]
    pub const fn instance(&self) -> &[u8; 32] {
        &self.instance
    }

    /// Consumes this instance and verifies a complete `proof` against the exact `credential`.
    /// Pass the connection on which the verifier issued the challenge and received the proof.
    /// A renewal requires a new challenge. Keep the resulting session with the same principal and connection.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One exporter call and one composite verification.
    ///
    /// # Errors
    ///
    /// Refuses a late or unbounded reading, an incompatible credential or transport, and an invalid signature.
    pub fn verify(
        self,
        connection: &impl Connection,
        credential: &Verified<'_, '_>,
        proof: &[u8],
        now: Reading,
        budget: &mut SignatureBudget,
    ) -> Result<Session, Error> {
        (now.latest().map_err(Error::Time)? < self.until).ok_or(Error::Expired)?;
        (proof.len() <= PROOF_BYTES_MAX).ok_or(credential::Error::Size)?;
        let claims = credential.claims();
        let Subject::Agent { agent, owner, .. } = &claims.subject else {
            return Err(Error::Profile);
        };
        (claims.purpose == crate::grant::purpose()).ok_or(Error::Profile)?;
        if let Some(session) = self.previous {
            let prior = session.evidence.artifact().ok_or(Error::Profile)?.claims();
            (prior.issuer == claims.issuer && prior.audience == claims.audience &&
                matches!(&prior.subject, Subject::Agent { agent: id, owner: human, .. } if id == agent && human == owner))
                .ok_or(Error::Profile)?;
        }
        let (evidence, negotiated) = credential.proved(now, |key| {
            let (statement, negotiated) = bound(connection, &self.profile, &self.instance, credential.artifact(), key)?;
            key.verify(&statement, proof, budget).map_err(credential::Error::from)?;
            Ok::<_, Error>(negotiated)
        })?;
        Ok(Session {
            evidence,
            negotiated,
            profile: self.profile,
        })
    }
}

impl fmt::Debug for Challenge<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Challenge")
            .field("profile", &self.profile)
            .field("until", &self.until)
            .finish_non_exhaustive()
    }
}

/// The bytes that the agent signs with `key` for the verifier's `instance` on this connection.
/// Use the configured profile and the exact credential bytes that the agent presents.
/// Send the detached composite signature as the proof.
///
/// Cost class: [`Verify`](crate::limits::Class::Verify). One bounded credential hash and one exporter call.
///
/// # Errors
///
/// Refuses an oversized credential, a non-composite key, and a connection without a qualified exporter.
pub fn to_be_signed(
    connection: &impl Connection,
    profile: &Id<Purpose>,
    instance: &[u8; 32],
    credential: &[u8],
    key: &TrustedKey,
) -> Result<[u8; 32], Error> {
    bound(connection, profile, instance, credential, key).map(|(statement, _)| statement)
}

fn bound(
    connection: &impl Connection,
    profile: &Id<Purpose>,
    instance: &[u8; 32],
    credential: &[u8],
    key: &TrustedKey,
) -> Result<([u8; 32], Negotiated), Error> {
    (credential.len() <= credential::MAX_BYTES).ok_or(credential::Error::Size)?;
    (key.algorithm().report().authentication == Authentication::Hybrid).ok_or(Error::Profile)?;
    // Each binary field has 32 bytes. The final field is the canonical namespace:value of a purpose.
    let context = sha256_parts(&[
        b"rsauthnz.native.context.1\0",
        &sha256(credential),
        key.kid(),
        instance,
        profile.namespace().as_bytes(),
        b":",
        profile.value().as_bytes(),
    ]);
    cleared(|| {
        let (negotiated, material) = connection.export(&context)?;
        (negotiated.exchange == KeyExchange::X25519MlKem768).ok_or(Error::Profile)?;
        let statement = sha256_parts(&[b"rsauthnz.native.proof.1\0", &context, material.as_bytes()]);
        Ok((statement, negotiated))
    })
}

/// Evidence of the agent and of the transport that carried its proof.
#[derive(Debug)]
pub struct Session {
    evidence: Evidence,
    negotiated: Negotiated,
    profile: Id<Purpose>,
}

impl Session {
    /// Issues a fresh challenge for the same profile, issuer, audience, agent, and owner on this connection.
    /// The agent can present a new credential. Replace the session only after the new proof verifies.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One draw of 32 bytes.
    #[must_use]
    pub fn renewal(&self, until: Duration, random: &mut ChaCha20Rng) -> Challenge<'_> {
        Challenge {
            previous: Some(self),
            ..Challenge::new(self.profile.clone(), until, random)
        }
    }

    /// The agent evidence for [`crate::authz::check_agent`]. Check current authority at each operation.
    #[must_use]
    pub const fn evidence(&self) -> &Evidence {
        &self.evidence
    }

    /// The key exchange and peer certificate authentication of the verifier's connection.
    #[must_use]
    pub const fn negotiated(&self) -> Negotiated {
        self.negotiated
    }
}

/// Why a native session proof cannot establish the agent on this connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The handshake or regular exporter is unavailable.
    Unavailable,
    /// The connection can no longer derive exporter material.
    Closed,
    /// The key, subject, purpose, or negotiated exchange does not meet the native profile.
    Profile,
    /// The latest possible verification time reached the instance deadline.
    Expired,
    /// The verifier could not bound the current time.
    Time(TimeError),
    /// The credential or its proof failed verification.
    Credential(credential::Error),
}

impl From<credential::Error> for Error {
    fn from(error: credential::Error) -> Self {
        Self::Credential(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("the connection has no regular exporter"),
            Self::Closed => f.write_str("the connection can no longer derive exporter material"),
            Self::Profile => f.write_str("the native session profile does not match"),
            Self::Expired => f.write_str("the authentication instance expired"),
            Self::Time(error) => error.fmt(f),
            Self::Credential(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for Error {}

impl Recover for Error {
    fn recovery(&self) -> Recovery {
        Recovery::Refuse
    }
}
