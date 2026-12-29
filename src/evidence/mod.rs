//! Authentication evidence: the facts that one authentication proved, and no others.
//!
//! [`Evidence`] records the principal, the method, the time, and each property that the
//! authentication established: user verification, phishing resistance, recovery, a device or
//! hardware binding of the key, and the authentication of the signature: hybrid, post-quantum, or
//! classical. Evidence of a credential also keeps the credential: its verified claims and the digest
//! of its signed content ([`Artifact`]). Evidence of a passkey also keeps the backup state that its
//! authenticator reports ([`Backup`]), which proves no binding. It has no strength score, and a
//! recovery never records phishing resistance. Only the verifiers of this crate make evidence, so a
//! caller cannot mark an unverified claim as proved.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use crate::cbor::Value;
use crate::credential::{Claims, Serial, Subject};
use crate::crypto::{Algorithm, Authentication, Primitive};
use crate::id::{Action, Id, IdError, Principal, Resource};
use crate::store::driver::Stamp;
use crate::time::{Reading, ReadingSource};
use crate::transition::Key;

/// The name of the stored form of evidence. Each change of the form gets a new name. After the first release, the
/// reader keeps each released form.
const FORM: &str = "rsauthnz.evidence.8";

/// The facts that one authentication proved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    subject: Principal,
    method: Method,
    time: Reading,
    user_verified: bool,
    phishing_resistant: bool,
    binding: Option<Binding>,
    /// The algorithm of the signature that proved the principal.
    algorithm: Option<Algorithm>,
    /// The authentication that the signature gives: the report of the algorithm, which a check narrows to the
    /// authentication of the components that no retirement refuses.
    authentication: Option<Authentication>,
    /// The credential of the authentication, or `None` when it used no credential.
    pub(crate) artifact: Option<Artifact>,
    /// The backup state that the authenticator of a passkey reports, or `None` for another method.
    pub(crate) backup: Option<Backup>,
    /// Whether the signature counter of a passkey did not increase: a possible clone of the credential.
    pub(crate) possible_clone: bool,
}

/// The credential that an authentication used: its verified claims, the key that proved its possession, or none for a
/// bearer token, the SHA-256 digest of its signed content, and the end of its authority. The claims hold the issuer, the
/// audience, the purpose, the serial, the validity interval, and the owner and the grant revision of an agent. The
/// evidence of a short secret has the credential of the signed request that got it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    pub(crate) claims: Claims,
    /// The COSE Key Thumbprint of the `cnf` key, which signed the proof of possession, or `None` for a bearer token,
    /// whose request proved no key.
    pub(crate) confirmation: Option<[u8; 32]>,
    pub(crate) digest: [u8; 32],
    /// The end of the credential, or the end of the other issuer key that verified it when that is earlier. For a
    /// short secret, the end of the secret.
    pub(crate) end: Duration,
    /// The algorithm of the issuer key that verified the credential.
    pub(crate) algorithm: Algorithm,
    /// The COSE Key Thumbprint of the issuer key that verified the credential: the retired set can name it
    /// ([`Retired::issuer_accepts`](crate::retire::Retired::issuer_accepts)).
    pub(crate) issuer: [u8; 32],
    /// The short secret of [`Method::Secret`], or `None` for each other method.
    pub(crate) secret: Option<Secret>,
}

/// The short secret that authenticated an agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Secret {
    /// The key of its record.
    pub(crate) record: Key,
    /// Each resource and action that it serves.
    pub(crate) permissions: Vec<(Id<Resource>, Id<Action>)>,
}

impl Artifact {
    /// The verified claims of the credential.
    #[must_use]
    pub const fn claims(&self) -> &Claims {
        &self.claims
    }

    /// The COSE Key Thumbprint of the issuer key that verified the credential.
    #[must_use]
    pub const fn issuer_key(&self) -> &[u8; 32] {
        &self.issuer
    }

    /// The SHA-256 digest of the signed content of the credential: its COSE `Sig_structure`, with no signature. One
    /// issued credential has one digest, also when its signature has two valid forms, as an ECDSA signature has.
    #[must_use]
    pub const fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// The end of the authority of the credential, as the time since the Unix epoch: the end of the credential, or the
    /// end of the other issuer key that verified it ([`Profile::with_key`](crate::credential::Profile::with_key))
    /// when that is earlier. For [`Method::Secret`], the end of the secret, which can be after the end of the credential.
    #[must_use]
    pub const fn end(&self) -> Duration {
        self.end
    }
}

/// How the authentication proved the principal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Method {
    /// A WebAuthn passkey assertion.
    Passkey,
    /// A sign-in at an external identity provider.
    Provider,
    /// A one-use recovery value. The authentication is a recovery.
    Recovery,
    /// A one-use bootstrap value of an authority.
    Bootstrap,
    /// A signature with an enrolled key that proves its possession, such as the key of a native
    /// CLI, a workload, or an agent.
    KeyPossession,
    /// A bearer token of the bearer bridge ([`crate::bridge`]): the request holds the token and proves no key.
    Bearer,
    /// A short secret of an enrolled agent ([`Grants::secret`](crate::grant::Grants::secret)): the request holds the
    /// secret and proves no key.
    Secret,
}

impl Method {
    /// The authentication that this method gives with a signature of `algorithm`. A request with a short secret has no
    /// signature, so the signature that got the secret gives it none.
    fn authentication(self, algorithm: Option<Algorithm>) -> Option<Authentication> {
        algorithm
            .filter(|_| self != Self::Secret)
            .map(|algorithm| algorithm.report().authentication)
    }
}

/// Where the key of the authentication lives, when the authentication proved it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Binding {
    /// The key cannot leave one device.
    Device,
    /// The key is in hardware that refuses to export it, such as a TPM, a secure enclave, or a
    /// security key.
    Hardware,
}

/// The backup state of a passkey that its authenticator reports: the BE (backup eligible) and BS
/// (backup state) flags of WebAuthn Level 3. No attestation signs them, and the key of the
/// passkey can be outside any authenticator, so they prove no [`Binding`]. Use them as a signal,
/// for example to offer a second passkey to an account whose only passkey is on one device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Backup {
    /// The authenticator reports that it cannot back up the credential (BE is 0).
    SingleDevice,
    /// The authenticator can back up the credential and reports no backup (BE is 1, BS is 0).
    Eligible,
    /// The authenticator reports a backup of the credential (BE and BS are 1), as a synchronized
    /// passkey has.
    BackedUp,
}

impl Evidence {
    /// Makes the evidence of one authentication. `phishing_resistant` is true when the proof binds
    /// the origin, as a passkey assertion does; the evidence of a recovery drops it.
    /// `algorithm` is the algorithm of the signature that proved the principal.
    pub(crate) fn new(
        subject: Principal,
        method: Method,
        time: Reading,
        user_verified: bool,
        phishing_resistant: bool,
        binding: Option<Binding>,
        algorithm: Option<Algorithm>,
    ) -> Self {
        Self {
            subject,
            method,
            time,
            user_verified,
            phishing_resistant: phishing_resistant && method != Method::Recovery,
            binding,
            algorithm,
            authentication: method.authentication(algorithm),
            artifact: None,
            backup: None,
            possible_clone: false,
        }
    }

    /// The evidence of the short secret `secret`, which ends at `end`, of the agent whose signed request gave this
    /// evidence. It keeps the time, the algorithm, and the credential of the request, so each check of the secret reads
    /// what a check of the request reads. `None` for the evidence of another method: only a signature gets a secret.
    pub(crate) fn short(&self, secret: &Secret, end: Duration) -> Option<Self> {
        let artifact = self.artifact.clone().filter(|_| self.method == Method::KeyPossession)?;
        let mut short = Self::new(
            self.subject.clone(),
            Method::Secret,
            self.time,
            false,
            false,
            None,
            self.algorithm,
        );
        short.artifact = Some(Artifact {
            end,
            secret: Some(secret.clone()),
            ..artifact
        });
        Some(short)
    }

    /// The principal that the authentication proved.
    #[must_use]
    pub const fn subject(&self) -> &Principal {
        &self.subject
    }

    /// The method of the authentication.
    #[must_use]
    pub const fn method(&self) -> Method {
        self.method
    }

    /// The physical time of the authentication. For a short secret, the time of the signed request that got it.
    #[must_use]
    pub const fn time(&self) -> Reading {
        self.time
    }

    /// Whether the authenticator verified its user, for example with a PIN or a biometric.
    #[must_use]
    pub const fn user_verified(&self) -> bool {
        self.user_verified
    }

    /// Whether the proof binds the origin, so a phishing site could not use it. A recovery is never
    /// phishing resistant.
    #[must_use]
    pub const fn phishing_resistant(&self) -> bool {
        self.phishing_resistant
    }

    /// Whether the authentication is a recovery.
    #[must_use]
    pub fn recovery(&self) -> bool {
        self.method == Method::Recovery
    }

    /// The binding of the key, or `None` when the authentication did not prove one.
    #[must_use]
    pub const fn binding(&self) -> Option<Binding> {
        self.binding
    }

    /// The authentication of the signature that proved the principal, or `None` when the request has
    /// no signature of the principal, as for a recovery value or a short secret. A classical signature gives
    /// no post-quantum authentication. Post-quantum key exchange is a separate guarantee of the
    /// transport. After a retirement of one component of a composite, a check gives the remaining
    /// guarantee, such as [`Authentication::PostQuantum`] ([`crate::retire`]).
    #[must_use]
    pub const fn authentication(&self) -> Option<Authentication> {
        self.authentication
    }

    /// The algorithm of the signature that proved the principal, or `None` when this crate verified
    /// no signature of the principal, as for a recovery value. For a short secret, the algorithm of the signed request
    /// that got it.
    #[must_use]
    pub const fn algorithm(&self) -> Option<Algorithm> {
        self.algorithm
    }

    /// Checks the algorithm of the signature that proved the principal, and the issuer key of its
    /// credential, against `retired`, and narrows the authentication to the remaining guarantee.
    /// `established` is the time at which the signature established a stored authority, such as a
    /// session, or `None` for a signature that the caller verified now.
    pub(crate) fn retirement(
        &mut self,
        retired: &crate::retire::Retired,
        established: Option<Duration>,
    ) -> Result<(), Primitive> {
        self.authentication = self.remaining(retired, established)?;
        Ok(())
    }

    /// The authentication that remains under `retired`, as [`Self::retirement`] checks it, with no change of the
    /// evidence.
    pub(crate) fn remaining(
        &self,
        retired: &crate::retire::Retired,
        established: Option<Duration>,
    ) -> Result<Option<Authentication>, Primitive> {
        if let Some(artifact) = &self.artifact {
            retired.check(artifact.algorithm, None)?;
        }
        let remaining = self
            .algorithm
            .map(|algorithm| retired.check(algorithm, established))
            .transpose()?;
        Ok(remaining.filter(|_| self.method != Method::Secret))
    }

    /// The backup state that the authenticator of a passkey reports, or `None` for another method.
    /// It proves no binding of the key: [`Self::binding`] of a passkey is `None`.
    #[must_use]
    pub const fn backup(&self) -> Option<Backup> {
        self.backup
    }

    /// Whether the signature counter of the passkey did not increase, with a nonzero counter on either side: the
    /// credential can be cloned, the authenticator can be faulty, or two sign-ins can have committed out of order. The
    /// signal locks nothing out. The policy of the application decides the response.
    #[must_use]
    pub const fn possible_clone(&self) -> bool {
        self.possible_clone
    }

    /// The credential of the authentication, or `None` when it used no credential, as for a passkey assertion.
    #[must_use]
    pub const fn artifact(&self) -> Option<&Artifact> {
        self.artifact.as_ref()
    }

    /// The end of the authority of the evidence, as the time since the Unix epoch: the end of its credential
    /// ([`Artifact::end`]), or `None` for evidence with no credential. A check of the evidence is not valid at this
    /// time and after it.
    #[must_use]
    pub fn expires(&self) -> Option<Duration> {
        self.artifact.as_ref().map(|artifact| artifact.end)
    }

    /// The canonical CBOR form: the array `["rsauthnz.evidence.8", subject, method, time, user
    /// verified, phishing resistant, binding, algorithm, artifact, backup, possible clone]`. The
    /// name gives the version of the form. The method, the binding,
    /// the algorithm, and the backup state are numbers, with `null` for no binding, for no
    /// algorithm, and for no backup state. The time is
    /// `[estimate, bound, source, relative bound]`: the estimate of the Unix time as `[seconds, nanoseconds]`, the
    /// bound in the same form or `null` when it is unknown, the source as a number, and the bound of a measured
    /// reading relative to its reference in the same form, or `null` for another reading. The artifact
    /// is `null`, or `[issuer, audience, subject, owner, revision, purpose, serial, not before,
    /// expires, confirmation, digest, end, algorithm, issuer key, secret]`, with `null` for no owner, for no grant
    /// revision, and for no start, each time as `[seconds, nanoseconds]`, and the algorithm of the issuer key as a
    /// number. The confirmation is the COSE Key Thumbprint of the `cnf` key, or `null` for a bearer token, and the
    /// issuer key is the COSE Key Thumbprint of the issuer key that verified the credential. The secret is `null`, or
    /// `[key of its record, [[resource, action], ...]]` for a short secret.
    #[must_use]
    pub fn to_cbor(&self) -> Value<'_> {
        Value::Array(vec![
            Value::Text(FORM),
            self.subject.to_cbor(),
            Value::Unsigned(match self.method {
                Method::Passkey => 1,
                Method::Provider => 2,
                Method::Recovery => 3,
                Method::Bootstrap => 4,
                Method::KeyPossession => 5,
                Method::Bearer => 6,
                Method::Secret => 7,
            }),
            reading_to_cbor(self.time),
            Value::Bool(self.user_verified),
            Value::Bool(self.phishing_resistant),
            match self.binding {
                None => Value::Null,
                Some(Binding::Device) => Value::Unsigned(1),
                Some(Binding::Hardware) => Value::Unsigned(2),
            },
            self.algorithm
                .map_or(Value::Null, |algorithm| Value::Unsigned(algorithm.number())),
            self.artifact.as_ref().map_or(Value::Null, |artifact| {
                let Artifact {
                    claims,
                    confirmation,
                    digest,
                    end,
                    algorithm,
                    issuer,
                    secret,
                } = artifact;
                let (owner, revision) = match &claims.subject {
                    Subject::Agent { owner, revision, .. } => (owner.to_cbor(), revision.to_cbor()),
                    Subject::Human(_) | Subject::Workload(_) => (Value::Null, Value::Null),
                };
                Value::Array(vec![
                    claims.issuer.to_cbor(),
                    claims.audience.to_cbor(),
                    claims.subject.to_cbor(),
                    owner,
                    revision,
                    claims.purpose.to_cbor(),
                    claims.serial.0.to_cbor(),
                    claims.not_before.map_or(Value::Null, duration_to_cbor),
                    duration_to_cbor(claims.expires),
                    confirmation
                        .as_ref()
                        .map_or(Value::Null, |confirmation| Value::Bytes(confirmation)),
                    Value::Bytes(digest),
                    duration_to_cbor(*end),
                    Value::Unsigned(algorithm.number()),
                    Value::Bytes(issuer),
                    secret.as_ref().map_or(Value::Null, |secret| {
                        let permissions = secret.permissions.iter();
                        let permissions = permissions
                            .map(|(resource, action)| Value::Array(vec![resource.to_cbor(), action.to_cbor()]));
                        Value::Array(vec![
                            Value::Bytes(secret.record.as_bytes()),
                            Value::Array(permissions.collect()),
                        ])
                    }),
                ])
            }),
            match self.backup {
                None => Value::Null,
                Some(Backup::SingleDevice) => Value::Unsigned(1),
                Some(Backup::Eligible) => Value::Unsigned(2),
                Some(Backup::BackedUp) => Value::Unsigned(3),
            },
            Value::Bool(self.possible_clone),
        ])
    }

    /// Reads the canonical CBOR form of evidence that this crate wrote, for example from the storage
    /// of a session. A storage binding outside this crate never rebuilds evidence: it stores the
    /// encoded bytes of [`Self::to_cbor`] as opaque bytes and gives them back, and this crate reads
    /// them.
    ///
    /// # Errors
    ///
    /// [`EvidenceError::Subject`] for a subject that is not a principal, and [`EvidenceError::Form`]
    /// for each other difference from the canonical form, also a form with another name or with no
    /// name, a recovery that records phishing resistance, and a short secret of another method.
    pub(crate) fn from_cbor(value: &Value<'_>) -> Result<Self, EvidenceError> {
        let Value::Array(items) = value else {
            return Err(EvidenceError::Form);
        };
        let [
            Value::Text(FORM),
            subject,
            Value::Unsigned(method),
            time,
            Value::Bool(user_verified),
            Value::Bool(phishing_resistant),
            binding,
            algorithm,
            artifact,
            backup,
            Value::Bool(possible_clone),
        ] = items.as_slice()
        else {
            return Err(EvidenceError::Form);
        };
        let method = match method {
            1 => Method::Passkey,
            2 => Method::Provider,
            3 => Method::Recovery,
            4 => Method::Bootstrap,
            5 => Method::KeyPossession,
            6 => Method::Bearer,
            7 => Method::Secret,
            _ => return Err(EvidenceError::Form),
        };
        let binding = match binding {
            Value::Null => None,
            Value::Unsigned(1) => Some(Binding::Device),
            Value::Unsigned(2) => Some(Binding::Hardware),
            _ => return Err(EvidenceError::Form),
        };
        let algorithm = match algorithm {
            Value::Null => None,
            Value::Unsigned(number) => Some(Algorithm::from_number(*number).ok_or(EvidenceError::Form)?),
            _ => return Err(EvidenceError::Form),
        };
        let backup = match backup {
            Value::Null => None,
            Value::Unsigned(1) => Some(Backup::SingleDevice),
            Value::Unsigned(2) => Some(Backup::Eligible),
            Value::Unsigned(3) => Some(Backup::BackedUp),
            _ => return Err(EvidenceError::Form),
        };
        if *phishing_resistant && method == Method::Recovery {
            return Err(EvidenceError::Form);
        }
        let artifact = match artifact {
            Value::Null => None,
            artifact => Some(artifact_from_cbor(artifact).ok_or(EvidenceError::Form)?),
        };
        let secret = artifact.as_ref().is_some_and(|artifact| artifact.secret.is_some());
        (secret == (method == Method::Secret)).ok_or(EvidenceError::Form)?;
        Ok(Self {
            subject: Principal::from_cbor(subject).map_err(EvidenceError::Subject)?,
            method,
            time: reading_from_cbor(time).ok_or(EvidenceError::Form)?,
            user_verified: *user_verified,
            phishing_resistant: *phishing_resistant,
            binding,
            algorithm,
            authentication: method.authentication(algorithm),
            artifact,
            backup,
            possible_clone: *possible_clone,
        })
    }
}

/// Reads the form of an artifact of [`Evidence::to_cbor`].
fn artifact_from_cbor(value: &Value<'_>) -> Option<Artifact> {
    let Value::Array(items) = value else {
        return None;
    };
    let [
        issuer,
        audience,
        subject,
        owner,
        revision,
        purpose,
        serial,
        not_before,
        expires,
        confirmation,
        Value::Bytes(digest),
        end,
        Value::Unsigned(algorithm),
        Value::Bytes(issuer_key),
        secret,
    ] = items.as_slice()
    else {
        return None;
    };
    let subject = match (Principal::from_cbor(subject).ok()?, owner, revision) {
        (Principal::Human(human), Value::Null, Value::Null) => Subject::Human(human),
        (Principal::Workload(workload), Value::Null, Value::Null) => Subject::Workload(workload),
        (Principal::Agent(agent), owner, revision) => Subject::Agent {
            agent,
            owner: Id::from_cbor(owner).ok()?,
            revision: Stamp::from_cbor(revision)?,
        },
        _ => return None,
    };
    let mut claims = Claims::new(
        Id::from_cbor(issuer).ok()?,
        Id::from_cbor(audience).ok()?,
        subject,
        Id::from_cbor(purpose).ok()?,
        Serial(Stamp::from_cbor(serial)?),
        duration_from_cbor(expires)?,
    );
    claims.not_before = match not_before {
        Value::Null => None,
        not_before => Some(duration_from_cbor(not_before)?),
    };
    let secret = match secret {
        Value::Null => None,
        secret => Some(secret_from_cbor(secret)?),
    };
    let end = duration_from_cbor(end)?;
    (end <= claims.expires || secret.is_some()).then_some(())?;
    Some(Artifact {
        claims,
        confirmation: match confirmation {
            Value::Null => None,
            Value::Bytes(confirmation) => Some((*confirmation).try_into().ok()?),
            _ => return None,
        },
        digest: (*digest).try_into().ok()?,
        end,
        algorithm: Algorithm::from_number(*algorithm)?,
        issuer: (*issuer_key).try_into().ok()?,
        secret,
    })
}

/// Reads the form of a short secret of [`Evidence::to_cbor`].
fn secret_from_cbor(value: &Value<'_>) -> Option<Secret> {
    let Value::Array(items) = value else {
        return None;
    };
    let [Value::Bytes(record), Value::Array(permissions)] = items.as_slice() else {
        return None;
    };
    let permissions = permissions.iter().map(|permission| {
        let Value::Array(permission) = permission else {
            return None;
        };
        let [resource, action] = permission.as_slice() else {
            return None;
        };
        Some((Id::from_cbor(resource).ok()?, Id::from_cbor(action).ok()?))
    });
    Some(Secret {
        record: Key::new(record).ok()?,
        permissions: permissions.collect::<Option<_>>()?,
    })
}

/// The cause of refused evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceError {
    /// The subject is not a valid principal.
    Subject(IdError),
    /// The CBOR form is not the canonical form of evidence.
    Form,
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Subject(error) => write!(f, "the subject of the evidence is not valid: {error}"),
            Self::Form => f.write_str("the CBOR form is not evidence"),
        }
    }
}

impl core::error::Error for EvidenceError {}

/// The CBOR form of a reading. A source that this crate does not know is `null`, which does not
/// read back. A later `rstypes` can add such a source.
fn reading_to_cbor(reading: Reading) -> Value<'static> {
    Value::Array(vec![
        duration_to_cbor(reading.estimate()),
        reading.bound().map_or(Value::Null, duration_to_cbor),
        match reading.source() {
            ReadingSource::SystemClock => Value::Unsigned(1),
            ReadingSource::Caller => Value::Unsigned(2),
            ReadingSource::PtpClock => Value::Unsigned(3),
            ReadingSource::NtpServer => Value::Unsigned(4),
            _ => Value::Null,
        },
        reading.relative_bound().map_or(Value::Null, duration_to_cbor),
    ])
}

fn reading_from_cbor(value: &Value<'_>) -> Option<Reading> {
    let Value::Array(items) = value else {
        return None;
    };
    let [estimate, bound, Value::Unsigned(source), relative] = items.as_slice() else {
        return None;
    };
    let source = match source {
        1 => ReadingSource::SystemClock,
        2 => ReadingSource::Caller,
        3 => ReadingSource::PtpClock,
        4 => ReadingSource::NtpServer,
        _ => return None,
    };
    let estimate = duration_from_cbor(estimate)?;
    let bound = match bound {
        Value::Null => None,
        bound => Some(duration_from_cbor(bound)?),
    };
    Some(match relative {
        Value::Null => Reading::new(estimate, bound, source),
        relative => {
            let relative = duration_from_cbor(relative)?;
            // The bound of a measured reading is its relative bound plus the error of its reference.
            let error = match bound {
                Some(bound) => Some(bound.checked_sub(relative)?),
                None => None,
            };
            Reading::measured(estimate, relative, error, source)
        }
    })
}

/// `[seconds, nanoseconds]`.
fn duration_to_cbor(duration: Duration) -> Value<'static> {
    Value::Array(vec![
        Value::Unsigned(duration.as_secs()),
        Value::Unsigned(u64::from(duration.subsec_nanos())),
    ])
}

fn duration_from_cbor(value: &Value<'_>) -> Option<Duration> {
    let Value::Array(items) = value else {
        return None;
    };
    let [Value::Unsigned(seconds), Value::Unsigned(nanos)] = items.as_slice() else {
        return None;
    };
    let nanos = u32::try_from(*nanos).ok().filter(|&nanos| nanos < 1_000_000_000)?;
    Some(Duration::new(*seconds, nanos))
}

#[cfg(test)]
mod tests;
