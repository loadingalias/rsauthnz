//! Hosted bootstrap: a hosted agent asks for its enrollment with the identity of its workload, in place of a pasted
//! secret. The human owner still approves, and only the approval names the owner.
//!
//! A CI job makes a new key in each run, so its owner approves the workload one time in place of each key
//! ([`Standing`]). The approval makes one agent with one grant and no key of its own. Each run then gets a credential of
//! that agent for its own key, with a token of its platform for that key ([`Platform::attest`]).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use rscodec::base64::Profile::Url;
use rscrypto::ChaCha20Rng;

use super::{Agents, Error, Failure, Holder, Identity, KEY_BYTES, Route, name_valid, workload_form};
use crate::account::Fresh;
use crate::authz::Policy;
use crate::cbor::{self, Value};
use crate::credential::{self, Subject};
use crate::crypto;
use crate::grant::{Draft, Grant};
use crate::id::Principal;
use crate::jose::{self, Jwt};
use crate::limits::SignatureBudget;
use crate::store::Store;
use crate::store::driver::{Driver, Plan};
use crate::text;
use crate::time::Reading;
use crate::transition::{OperationId, Proposal};
use crate::trust::{KeySet, View};

/// The most bytes of each text of a [`Workload`]: the most bytes of a SPIFFE ID.
pub const WORKLOAD_BYTES_MAX: usize = 2048;

/// The most claims of a [`Workload`].
pub const CLAIMS_MAX: usize = 8;

/// The end of each part of a subject or a claim of a workload.
const SEPARATORS: [char; 3] = [':', '/', '@'];

/// The action of the audit record of a standing approval.
const WORKLOAD: &str = "agent.workload";

/// The first item of the challenge of a proof of a workload credential.
const CHALLENGE_FORM: &str = "rsauthnz.agent.bootstrap.1";

/// How a token of a [`Platform`] binds to the key of the agent that presents it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Binding {
    /// The audience of the token is the audience of the platform, `#`, and the base64url of the SHA-256 fingerprint of
    /// the agent key ([`Self::audience`]). So a stolen token labels only the key that it names. SPIRE, the metadata
    /// server of Google Cloud, and GitHub Actions give a token for the audience that the caller names.
    Key,
    /// The audience of the token is the audience of the platform. A stolen token labels each key until the token
    /// ends. Use it only for a platform that fixes the audience, such as a managed identity of Azure or a projected
    /// service account token of Kubernetes. It serves no standing approval ([`Standing`]), where no person sees the key.
    Bearer,
}

impl Binding {
    /// The audience of a token of the agent with the key `key`, for a platform with the audience `audience`. The agent
    /// asks its platform for a token with this audience.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn audience(self, audience: &str, key: &[u8; KEY_BYTES]) -> String {
        match self {
            Self::Key => {
                let mut fingerprint = [0; 43];
                let fingerprint = Url
                    .encode(&crypto::sha256(key), &mut fingerprint)
                    .expect("32 bytes have 43 base64url characters");
                let fingerprint = core::str::from_utf8(fingerprint).expect("base64url is ASCII");
                [audience, "#", fingerprint].concat()
            }
            Self::Bearer => audience.into(),
        }
    }
}

/// An outside issuer of workload identity tokens that the host configures, such as a SPIFFE trust domain or a cloud
/// OpenID Connect issuer: its fetched key set, and the binding of its tokens. A host with more than one platform selects
/// the platform of a request itself, for example by the address of the request.
#[derive(Debug)]
pub struct Platform {
    /// The key set of the issuer. Its profile fixes the algorithm, the kind, the issuer, and the audience of the
    /// tokens: [`jose::Kind::Svid`] with the SPIFFE ID of the trust domain for a JWT-SVID, or [`jose::Kind::Jwt`] with
    /// the `iss` of a cloud identity token. The audience names this authority.
    pub keys: KeySet,
    /// The binding of the tokens of the issuer to the agent key.
    pub binding: Binding,
}

impl Platform {
    /// The workload of the token `token` of the agent with the key `key`, at `now`. The fresh key set checks the token
    /// ([`jose::Profile::verify_jwt`]) for the audience of the binding. The workload is the issuer of the profile and
    /// the `sub` of the token. Each other claim gives nothing, also a claim that names a person, such as `email`: the
    /// owner comes only from the approval.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One signature check.
    ///
    /// # Errors
    ///
    /// [`Error::Trust`] if the key set is missing or stale, or the reading refuses. [`Error::Token`] for each refusal
    /// of the token, such as [`jose::Error::Expired`], [`jose::Error::Issuer`] for a token of another issuer or trust
    /// domain, and [`jose::Error::Audience`] for a token of another key. [`Error::Workload`] if the issuer or `sub` is
    /// longer than [`WORKLOAD_BYTES_MAX`] or fails the [text check](crate::text::check).
    pub fn verify(&self, token: &str, key: &[u8; KEY_BYTES], now: Reading) -> Result<Workload, Error> {
        let (issuer, jwt) = self.check(token, key, now)?;
        let subject = jwt.claims().sub.as_deref().ok_or(Error::Token(jose::Error::Claims))?;
        Workload::new(issuer, subject, &[])
    }

    /// The run of a workload with the key `key` and the token `token` for that key, at `now`: the check of
    /// [`Self::verify`]. It gives a credential only of an agent whose owner approved the workload of the token
    /// ([`Standing`], [`Grants::credential`](crate::grant::Grants::credential)).
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One signature check.
    ///
    /// # Errors
    ///
    /// [`Error::Trust`] and [`Error::Token`] as for [`Self::verify`]. [`Error::Workload`] for a platform of
    /// [`Binding::Bearer`]: its token names no key, so a stolen one would serve the key of the thief with no prompt.
    pub fn attest<'a>(&self, token: &str, key: &'a [u8; KEY_BYTES], now: Reading) -> Result<Run<'a>, Error> {
        (self.binding == Binding::Key).ok_or(Error::Workload)?;
        let (issuer, token) = self.check(token, key, now)?;
        let issuer = issuer.into();
        Ok(Run { key, issuer, token })
    }

    /// The issuer of the platform, and the checked token `token` of the agent with the key `key`, at `now`.
    fn check(&self, token: &str, key: &[u8; KEY_BYTES], now: Reading) -> Result<(&str, Jwt), Error> {
        let profile = self.keys.view(now)?;
        let audience = self.binding.audience(profile.audience(), key);
        Ok((profile.issuer(), profile.verify_jwt_to(token, &audience, now)?))
    }

    /// Whether the platform serves the runs of a workload of `issuer` ([`Self::attest`]).
    pub(crate) fn serves(&self, issuer: &str) -> bool {
        self.binding == Binding::Key && self.keys.profile().issuer() == issuer
    }

    /// Whether the claims of `token`, before a check, name the issuer of the platform. It selects the platform of a
    /// token: [`Self::verify`] checks it.
    pub(crate) fn is_issuer_of(&self, token: &str) -> bool {
        self.keys.profile().is_issuer_of(token)
    }
}

/// The workload of a hosted agent: verified at its enrollment request ([`Platform::verify`],
/// [`Workload::credential`]), or as its owner approved it for each run ([`Standing`]). It names no owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Workload {
    issuer: Box<str>,
    subject: Box<str>,
    claims: Vec<(Box<str>, Box<str>)>,
}

impl Workload {
    /// The workload of the workload credential `credential` of this library, with the proof `proof` by its `cnf` key
    /// of the challenge of the agent key `key` ([`Self::challenge`]), at `now`. `profile` is the profile of the issuer
    /// of the fresh snapshot `view` for the audience of this authority: `view.issuer(&authority)` and
    /// [`Issuer::profile`](crate::workload::Issuer::profile). The snapshot refuses a credential that a rotation, a
    /// recovery, or a revocation ended. The workload is the issuer and the workload of the credential.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The signature checks of the credential and of the proof,
    /// each within the limits of `profile`.
    ///
    /// # Errors
    ///
    /// [`Error::Credential`] for each refusal of the credential or the proof ([`credential::Verified::possession`]),
    /// and [`Error::Admission`] if the snapshot does not admit the credential.
    pub fn credential(
        view: &View<'_>,
        profile: &credential::Profile,
        credential: &[u8],
        proof: &[u8],
        key: &[u8; KEY_BYTES],
        now: Reading,
    ) -> Result<Self, Error> {
        let limits = profile.limits();
        let verified = profile.verify(credential, now, &mut SignatureBudget::new(&limits))?;
        view.admits(&verified).map_err(|_| Error::Admission)?;
        verified.possession(proof, &Self::challenge(key), now, &mut SignatureBudget::new(&limits))?;
        let claims = verified.claims();
        let Subject::Workload(workload) = &claims.subject else {
            return Err(Error::Admission);
        };
        Self::new(&claims.issuer.to_string(), &workload.to_string(), &[])
    }

    /// The challenge that the proof of a workload credential binds for the agent key `key`
    /// ([`credential::ProofDraft::new`]): the canonical CBOR form `["rsauthnz.agent.bootstrap.1", fingerprint]`, with
    /// the SHA-256 fingerprint of the key. So the proof starts the enrollment of that key only.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn challenge(key: &[u8; KEY_BYTES]) -> Vec<u8> {
        cbor::form([Value::Text(CHALLENGE_FORM), Value::Bytes(&crypto::sha256(key))]).into_vec()
    }

    /// The issuer: the SPIFFE ID of a trust domain, the `iss` of a token, or the authority of a workload credential.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The subject: the SPIFFE ID of a JWT-SVID, the `sub` of a token, or the workload of a workload credential.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The other claims of each token of a standing approval, each with its text ([`Standing::claims`]). A verified
    /// workload has none.
    #[must_use]
    pub fn claims(&self) -> &[(Box<str>, Box<str>)] {
        &self.claims
    }

    /// The workload of `issuer`, `subject`, and `claims` of a new request or a new approval. A page shows it, so each
    /// text passes the [text check](crate::text::check) and the bounds of [`Self::stored`].
    fn new(issuer: &str, subject: &str, claims: &[(String, String)]) -> Result<Self, Error> {
        let claims = claims
            .iter()
            .map(|(name, text)| (name.as_str().into(), text.as_str().into()))
            .collect();
        let workload = Self::stored(issuer, subject, claims).ok_or(Error::Workload)?;
        workload
            .texts()
            .all(|text| text::check(text).is_ok())
            .ok_or(Error::Workload)?;
        Ok(workload)
    }

    /// The workload of `issuer`, `subject`, and `claims` of a record: at most [`CLAIMS_MAX`] claims, and each text
    /// within [`WORKLOAD_BYTES_MAX`]. The text check ran before the write.
    pub(super) fn stored(issuer: &str, subject: &str, claims: Vec<(Box<str>, Box<str>)>) -> Option<Self> {
        let workload = Self {
            issuer: issuer.into(),
            subject: subject.into(),
            claims,
        };
        let bounded = |text: &str| (1..=WORKLOAD_BYTES_MAX).contains(&text.len());
        (workload.claims.len() <= CLAIMS_MAX && workload.texts().all(bounded)).then_some(workload)
    }

    /// The issuer, the subject, and the name and the text of each claim.
    fn texts(&self) -> impl Iterator<Item = &str> {
        let claims = self.claims.iter().flat_map(|(name, text)| [&**name, &**text]);
        [&*self.issuer, &*self.subject].into_iter().chain(claims)
    }
}

/// The standing approval of a workload by its owner ([`Agents::workload`]). Each run of the workload then gets a
/// credential of one agent under one grant, with its own key and no other prompt.
///
/// The subject and the text of each claim are exact. A text that ends in `*` names each text with that start, because a
/// CI platform puts the branch or the tag at the end. So `octo/app/.github/workflows/release.yml@*` names one workflow
/// file at each ref. The start has two parts or more, each with a `:`, `/`, or `@` at its end: `octo/app*` would also
/// name `octo/app-other`, and `repo:*` would name each repository of GitHub.
#[derive(Clone, Copy, Debug)]
pub struct Standing<'a> {
    /// The name of the agent, which passes the [text check](crate::text::check).
    pub name: &'a str,
    /// The issuer of a platform of [`Binding::Key`]: the `iss` of its tokens, or the SPIFFE ID of its trust domain.
    pub issuer: &'a str,
    /// The `sub` of the tokens of the workload.
    pub subject: &'a str,
    /// Each other claim that a token must have as a string, with its text. At most [`CLAIMS_MAX`].
    pub claims: &'a [(String, String)],
    /// The grant of the agent.
    pub draft: Draft<'a>,
}

impl Agents {
    /// Proposes the standing approval `standing` of a workload by its owner, the account of `fresh`. One commit writes
    /// a new agent with no key of its own ([`Holder::Workload`]), its entry under the owner, and its grant: the
    /// permissions of the draft that `policy` permits the owner now. The commit reads the session of the verification,
    /// the anchor of the agents of the owner, the policy version, and each record that the decision read. The owner
    /// changes the grant, and ends the agent, as for each other agent.
    ///
    /// Put the identifier of the agent into the workload: each run names it in its request for a credential
    /// ([`Grants::credential`](crate::grant::Grants::credential)). The operation identity is new. After a lost response,
    /// the owner looks for the agent in the list of its agents.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One policy decision for each permission, one anchor lookup,
    /// and the commit.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] for a name that fails its check. [`Error::Workload`] for a text that is empty, longer than
    /// [`WORKLOAD_BYTES_MAX`], fails the text check, or has a `*` that [`Standing`] does not permit, and for more than
    /// [`CLAIMS_MAX`] claims. [`Error::Keyless`] for a draft with an allowance. [`Error::Grant`] for each refusal of the
    /// grant ([`Grants::decide`](crate::grant::Grants::decide)). [`Error::Time`] for a reading with no bound,
    /// [`Error::Driver`] if the driver does not serve, [`Error::Transition`] for the proposal, and [`Failure::Store`] if
    /// a read fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "the store, the verification, the approval, the policy, the time, the random source, and the counter are each one input of one approval"
    )]
    pub async fn workload<S: Store>(
        &self,
        store: &mut S,
        fresh: &Fresh,
        standing: &Standing<'_>,
        policy: &(impl Policy + ?Sized),
        now: Reading,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan, Grant), Failure<S::Error>> {
        name_valid(standing.name)?;
        standing.draft.allowance.is_none().ok_or(Error::Keyless)?;
        let mut texts = standing.claims.iter().map(|(_, text)| text.as_str());
        let valid = |text: &str| match text.split_once('*') {
            Some((start, rest)) => {
                rest.is_empty() && start.ends_with(SEPARATORS) && start.matches(SEPARATORS).count() > 1
            }
            None => true,
        };
        (valid(standing.subject) && texts.all(valid)).ok_or(Error::Workload)?;
        let workload = Workload::new(standing.issuer, standing.subject, standing.claims)?;
        let owner = fresh.account();
        let decided = self.grants().decide(store, owner, &standing.draft, policy, now).await?;
        let anchor = self.anchor(store, owner, driver).await?;
        let agent = self.new_agent(random);
        let digest = crypto::sha256(&cbor::form([workload_form(Some(&workload))]));
        let request = Value::Array(vec![agent.to_cbor(), Value::Bytes(&digest)]);
        let actor = Principal::Human(owner.clone());
        let mut proposal = self.proposal(OperationId::random(random), actor, WORKLOAD, request, now)?;
        fresh.gate(&mut proposal)?;
        let identity = Identity {
            agent,
            owner: owner.clone(),
            holder: Holder::Workload,
            name: standing.name.into(),
            workload: Some(workload),
            created: Duration::from_secs(now.estimate().as_secs()),
            generation: 1,
            version: self.version(1, &digest),
            anchor: anchor.version().clone(),
            end: None,
        };
        self.bind(&mut proposal, &identity, Route::Workload, &anchor)?;
        let grant = self
            .first(store, owner, &identity.agent, &decided, now, driver, &mut proposal)
            .await?;
        Ok((proposal, Plan::default(), grant))
    }
}

/// One run of a workload: its key, and its checked token for that key ([`Platform::attest`]).
#[derive(Debug)]
pub struct Run<'a> {
    key: &'a [u8; KEY_BYTES],
    issuer: Box<str>,
    token: Jwt,
}

impl Run<'_> {
    /// The key of the run, if its token has the issuer, the subject, and each claim of the approved workload
    /// `approved`.
    pub(crate) fn key(&self, approved: &Workload) -> Option<&[u8; KEY_BYTES]> {
        let covers = |approved: &str, text: &str| match approved.strip_suffix('*') {
            Some(start) => text.starts_with(start),
            None => approved == text,
        };
        let subject = self.token.claims().sub.as_deref();
        let same = self.issuer == approved.issuer
            && subject.is_some_and(|subject| covers(&approved.subject, subject))
            && approved.claims.iter().all(|(name, text)| {
                let claim = self.token.claim(name);
                claim.is_some_and(|claim| covers(text, &claim))
            });
        same.then_some(self.key)
    }
}

/// The workload identity in the enrollment request of a hosted agent ([`super::Enrollment`]). `Debug` does not show a
/// token.
pub enum Bootstrap {
    /// A JWT workload identity token: a JWT-SVID or a cloud identity token. [`Platform::verify`] checks it.
    Token(String),
    /// A workload credential of this library, and the proof of its `cnf` key. [`Workload::credential`] checks them.
    Credential {
        /// The workload credential.
        credential: Vec<u8>,
        /// The proof of possession of its `cnf` key.
        proof: Vec<u8>,
    },
}

impl fmt::Debug for Bootstrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Token(_) => f.write_str("Token(..)"),
            Self::Credential { credential, proof } => f
                .debug_struct("Credential")
                .field("credential_bytes", &credential.len())
                .field("proof_bytes", &proof.len())
                .finish(),
        }
    }
}
