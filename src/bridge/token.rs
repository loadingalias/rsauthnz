//! The token endpoint: the exchange of an authorization code, or of a refresh token, for an access token and a new
//! refresh token, and the release of both after their commit.
//!
//! Each approval has one refresh family: one record at the digest of a random family identifier, which holds the client
//! agent and the generation of its current refresh token. A refresh token is the base64url text of its head, the family
//! identifier and the generation, and of the HMAC-SHA256 tag of the refresh key of the bridge over the head. The store
//! holds no token and no digest of a token. Each refresh checks the tag first. Then it reads the family at its version
//! and writes it again at the next generation, in the commit of the access token, so two refreshes with one token
//! commit at most once.
//!
//! A token of an earlier generation is a reuse (RFC 9700, section 4.14.2). Its tag proves that a client held it, so it
//! revokes the client agent and its grant, as a second use of a code does. Thus a thief who refreshes before the client
//! does not keep the grant: the next refresh of the client revokes it. A text with a wrong tag revokes nothing. The
//! family ends at the grant deadline, and each refresh reads the current grant, so a refresh after a revocation
//! refuses.
//!
//! A reference token ([`Format::Reference`]) is the base64url text of a random handle of 32 bytes. Its record holds the
//! claims of the token at the digest of the handle until its end. Introspection ([`Bridge::introspect`]) reads it and
//! the current grant for the resource that authenticates with its secret.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use rscodec::base64::Profile::{Standard, Url};
use rscodec::json;
use rscrypto::{ChaCha20Rng, SecretBytes, SecretString, SecretVec};

use super::authorize::{Code, code_key, digest, grant_failure};
use super::{
    ASSERTION_TYPE, Bridge, CLIENT_NAMESPACE, Client, Document, Error, Failure, Format, JWT_BEARER, PREAPPROVE,
    REQUEST_BYTES_MAX, Resource, URI_BYTES_MAX, details, details_bytes, encode, named, purpose, write_details,
};
use crate::agent::{self, Anchor, Identity};
use crate::authz::{self, Policy};
use crate::cbor::Value;
use crate::clear::cleared;
use crate::cose::TrustedKey;
use crate::credential::{self, Claims, Issuance, Release, Serial, Subject};
use crate::custody::Handle;
use crate::form;
use crate::grant::{self, Grant, Permission};
use crate::id::{Action, Agent, Audience, Authority, AuthorityVersion, Human, Id, Principal, Resource as ResourceId};
use crate::jose::dpop;
use crate::limits::SignatureBudget;
use crate::oidc::{CLOCK_SKEW_MAX, IdJag};
use crate::store::driver::{Driver, Plan, Stamp};
use crate::store::{Insert, Kind, Store};
use crate::time::{Reading, TimeError};
use crate::transition::{Audit, Change, Dependency, Key, OperationId, Outcome, Proposal};
use crate::{crypto, jose};

/// The actions of the audit records of an exchange, of a refresh, and of a second use of a code or a refresh token.
const TOKEN: &str = "bridge.token";
const REFRESH: &str = "bridge.refresh";
const REUSE: &str = "bridge.reuse";

/// The domains of the operation identities of an exchange and of a second use of a code or a refresh token.
const TOKEN_FORM: &str = "rsauthnz.bridge.token.1";
/// The domain of the operation identity of a token from an ID-JAG, and of the share of its replay record.
const ID_JAG_FORM: &str = "rsauthnz.bridge.id-jag.1";
const REUSE_FORM: &str = "rsauthnz.bridge.reuse.1";

/// The name of the form of a refresh family record, and the domain of its key.
const FAMILY_FORM: &str = "rsauthnz.bridge.refresh.1";

/// The domain of the tag of a refresh token.
const TAG_FORM: &str = "rsauthnz.bridge.refresh-token.1";

/// The bytes of the identifier of a refresh family.
const FAMILY_BYTES: usize = 16;

/// The bytes of the head of a refresh token: the family identifier and the generation, big-endian.
const HEAD_BYTES: usize = FAMILY_BYTES + 8;

/// The bytes of a refresh token: the head and the tag.
const REFRESH_BYTES: usize = HEAD_BYTES + 32;

/// The characters of the base64url text of a refresh token.
const REFRESH_CHARS: usize = 75;

/// The name of the form of a reference token record, and the domain of its key.
const REFERENCE_FORM: &str = "rsauthnz.bridge.reference.1";

/// The bytes of the handle of a reference token, and the characters of its base64url text.
const HANDLE_BYTES: usize = 32;
const HANDLE_CHARS: usize = 43;

/// The characters of an introspection secret: the base64url text of 32 random bytes ([`introspection_secret`]).
pub const INTROSPECTION_CHARS: usize = 43;

/// The most characters of the `Authorization` field of an introspection request: `Basic `, then the base64 text of the
/// form encoding of a resource URI, a colon, and a secret.
const BASIC_CHARS_MAX: usize = 6 + 4 * (3 * URI_BYTES_MAX + 1 + INTROSPECTION_CHARS).div_ceil(3);

/// A refresh token in its own allocation that clears, so a move of a pending token moves the box, never the bytes of
/// the token.
type RefreshToken = Box<SecretBytes<REFRESH_BYTES>>;

/// What a token request gives ([`Bridge::exchange`]).
#[derive(Debug)]
pub enum Exchange {
    /// The code is valid. Custody signs the token ([`Pending::to_be_signed`]), and the commit of its proposal releases
    /// it.
    Issue(Box<Pending>),
    /// The code is valid, and the resource takes reference tokens, which custody does not sign. Commit the proposal
    /// with the plan, and give its outcome to [`Awaiting::release`].
    Reference(Box<Proposal>, Plan, Box<Awaiting>),
    /// The code or a refresh token of an earlier generation was used before. The proposal revokes the client agent and
    /// its grant: commit it, then answer the client with the error, [`Error::Code`] or [`Error::Refresh`].
    Reused(Box<Proposal>, Plan, Error),
}

/// The bytes that custody signs for one format.
enum Unsigned {
    /// A native credential.
    Native(credential::Draft),
    /// The JWS signing input of a JWT access token, the issuer key, and the issuance record of its serial.
    Jwt {
        input: String,
        key: TrustedKey,
        issuance: Issuance,
    },
}

/// An access token that custody did not sign yet, and the proposal of its exchange.
pub struct Pending {
    unsigned: Unsigned,
    proposal: Proposal,
    serial: Serial,
    issued: Duration,
    expires: Duration,
    format: Format,
    scope: String,
    details: Vec<(String, Vec<String>)>,
    refresh: Option<RefreshToken>,
    bound: bool,
    plan: Plan,
}

impl Pending {
    /// The bytes that custody signs with the issuer key: the `Sig_structure` of a native token, or the JWS signing
    /// input of a JWT.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn to_be_signed(&self) -> Vec<u8> {
        match &self.unsigned {
            Unsigned::Native(draft) => draft.to_be_signed(),
            Unsigned::Jwt { input, .. } => input.as_bytes().to_vec(),
        }
    }

    /// Verifies `signature`, the signature of custody over [`Self::to_be_signed`], with the issuer key, and puts the
    /// token into the proposal. Submit the proposal with the [`Plan`], and give the outcome of its commit to
    /// [`Awaiting::release`]. The check charges `budget`.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify).
    ///
    /// # Errors
    ///
    /// [`Error::Credential`] if the signature does not verify with the issuer key, or if the check costs more than
    /// `budget` has, and [`Error::Transition`] if the proposal refuses the token.
    pub fn finish(self, signature: &[u8], budget: &mut SignatureBudget) -> Result<(Proposal, Plan, Awaiting), Error> {
        let Self {
            unsigned,
            mut proposal,
            serial,
            issued,
            expires,
            format,
            scope,
            details,
            refresh,
            bound,
            plan,
        } = self;
        let prepared = match unsigned {
            Unsigned::Native(draft) => draft.finish(signature, budget).map_err(Error::Credential)?,
            Unsigned::Jwt { input, key, issuance } => {
                key.verify(input.as_bytes(), signature, budget)
                    .map_err(|error| Error::Credential(credential::Error::Cose(error)))?;
                issuance.prepared(jose::compact(&input, signature).into_bytes())
            }
        };
        let awaiting = credential::Awaiting::new(&proposal, &prepared, serial, issued, expires);
        proposal.prepare(prepared).map_err(Error::Transition)?;
        let awaiting = Awaiting {
            awaiting,
            format,
            issued,
            scope,
            details,
            refresh,
            bound,
        };
        Ok((proposal, plan, awaiting))
    }
}

impl fmt::Debug for Pending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pending")
            .field("format", &self.format)
            .field("serial", &self.serial)
            .field("issued", &self.issued)
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

/// An access token whose exchange waits for its commit. It holds the digest of its access token, and its new refresh
/// token in memory that clears, which only the accepted commit releases.
#[derive(Debug)]
pub struct Awaiting {
    awaiting: credential::Awaiting,
    format: Format,
    issued: Duration,
    scope: String,
    details: Vec<(String, Vec<String>)>,
    refresh: Option<RefreshToken>,
    bound: bool,
}

impl Awaiting {
    /// The token that the accepted commit of the exchange releases, with its refresh token. Each other outcome gives no
    /// token.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// The errors of [`credential::Awaiting::release`]. After [`Release::Unknown`], answer the client with
    /// [`Error::Code`]: a second exchange of the code revokes its grant, so the client asks the human again.
    pub fn release(self, outcome: Outcome) -> Result<Token, Release> {
        let released = self.awaiting.release(outcome)?;
        let access = match self.format {
            Format::Native => {
                let bytes = released.as_bytes();
                let mut out = vec![
                    0;
                    Url.encoded_len(bytes.len())
                        .expect("a credential has at most 8,192 bytes")
                ];
                let len = Url
                    .encode(bytes, &mut out)
                    .expect("the buffer has the encoded length")
                    .len();
                out.truncate(len);
                String::from_utf8(out).expect("base64url is ASCII")
            }
            // The receipt released the bytes of this exchange, which hold a compact JWT or the text of a handle.
            Format::Jwt | Format::Reference { .. } => {
                String::from_utf8(released.as_bytes().to_vec()).map_err(|_| Release::Operation)?
            }
        };
        Ok(Token {
            access,
            issued: self.issued,
            expires: released.expires(),
            scope: self.scope,
            details: self.details,
            refresh: self.refresh,
            bound: self.bound,
        })
    }
}

/// An access token that a commit released: the text of the token, its validity, what its grant holds, and the next
/// refresh token. `Debug` never shows a token.
pub struct Token {
    access: String,
    issued: Duration,
    expires: Duration,
    scope: String,
    details: Vec<(String, Vec<String>)>,
    refresh: Option<RefreshToken>,
    /// Whether a DPoP key binds the token (RFC 9449), so its type is `DPoP`.
    bound: bool,
}

impl Token {
    /// The text of the token: the base64url text of a native credential, or the compact JWT.
    #[must_use]
    pub fn access_token(&self) -> &str {
        &self.access
    }

    /// The end of the token, as the time since the Unix epoch.
    #[must_use]
    pub const fn expires(&self) -> Duration {
        self.expires
    }

    /// The JSON body of the token response (RFC 6749, section 5.1): `access_token`, `token_type` `Bearer`, or `DPoP`
    /// for a token that a DPoP key binds (RFC 9449),
    /// `expires_in` in whole seconds from the issue, `refresh_token` when the grant gives one, `scope` when a scope
    /// value names a granted action, and the granted `authorization_details` (RFC 9396). Send it with `Cache-Control: no-store`. The
    /// refresh token is written with the secret kernels of rscodec, with data-independent timing.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Dit`] if this build on this CPU cannot write the refresh token with data-independent timing.
    pub fn json(&self) -> Result<Vec<u8>, Error> {
        let bytes = 256 + self.access.len() + REFRESH_CHARS + 6 * self.scope.len() + details_bytes(&self.details);
        let mut out = vec![0; bytes];
        let len = rscodec::with_dit(|dit| {
            json::write(&mut out, |place| {
                place.object(|body| {
                    body.member("access_token").str(&self.access)?;
                    body.member("token_type")
                        .str(if self.bound { "DPoP" } else { "Bearer" })?;
                    body.member("expires_in")
                        .u64(self.expires.saturating_sub(self.issued).as_secs())?;
                    if let Some(refresh) = &self.refresh {
                        body.member("refresh_token").base64url_secret(dit, refresh.as_bytes())?;
                    }
                    if !self.scope.is_empty() {
                        body.member("scope").str(&self.scope)?;
                    }
                    write_details(body.member("authorization_details"), &self.details)
                })
            })
            .expect("the body fits its buffer")
        })
        .map_err(|_| Error::Dit)?;
        out.truncate(len);
        Ok(out)
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Token")
            .field("len", &self.access.len())
            .field("expires", &self.expires)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// The client agent of a code or of a refresh family: its client, the agent, and its owner.
#[derive(Clone, Copy)]
struct Party<'a> {
    client: &'a str,
    agent: &'a Id<Agent>,
    owner: &'a Id<Human>,
}

/// A refresh family record: `["rsauthnz.bridge.refresh.1", client, agent, owner, generation, jkt]`, with the
/// generation of the current refresh token, and the JWK SHA-256 thumbprint of the DPoP key that binds the family, or
/// empty bytes.
struct Family {
    client: Box<str>,
    agent: Id<Agent>,
    owner: Id<Human>,
    generation: u64,
    jkt: Option<[u8; 32]>,
}

impl Family {
    /// The record form.
    fn form(&self) -> Box<[u8]> {
        encode(&[
            Value::Text(FAMILY_FORM),
            Value::Text(&self.client),
            self.agent.to_cbor(),
            self.owner.to_cbor(),
            Value::Unsigned(self.generation),
            Value::Bytes(self.jkt.as_ref().map_or(&[][..], |jkt| &jkt[..])),
        ])
        .into_boxed_slice()
    }

    /// The family of the record form `data` within `limits`, or `None` for another form.
    fn parse(data: &[u8], limits: crate::limits::Limits) -> Option<Self> {
        let value = crate::cbor::decode(data, limits).ok()?;
        let Value::Array(items) = &value else {
            return None;
        };
        let [
            Value::Text(FAMILY_FORM),
            Value::Text(client),
            agent,
            owner,
            Value::Unsigned(generation),
            Value::Bytes(jkt),
        ] = items.as_slice()
        else {
            return None;
        };
        let jkt = match jkt {
            [] => None,
            jkt => Some((*jkt).try_into().ok()?),
        };
        Some(Self {
            client: (*client).into(),
            agent: Id::from_cbor(agent).ok()?,
            owner: Id::from_cbor(owner).ok()?,
            generation: *generation,
            jkt,
        })
    }

    /// The client agent of the family.
    fn holder(&self) -> Party<'_> {
        Party {
            client: &self.client,
            agent: &self.agent,
            owner: &self.owner,
        }
    }

    /// The version of the record under `authority`: the generation, then the digest of the form. Thus each version is
    /// unique.
    fn version(&self, authority: &Id<Authority>) -> AuthorityVersion {
        let digest = crypto::sha256(&self.form());
        AuthorityVersion::new(
            authority.clone(),
            &[self.generation.to_be_bytes().as_slice(), &digest].concat(),
        )
        .expect("a coordinate of 40 bytes is valid")
    }
}

/// The inputs of a pre-approval ([`Bridge::preapproved`]): the client, the owner, the ID-JAG, the ceiling of the
/// permissions that its issuer can pre-approve, the resource, and the anchor of the agents of the owner.
#[derive(Clone, Copy)]
struct Preapproval<'a> {
    client: &'a Client,
    owner: &'a Id<Human>,
    id_jag: &'a IdJag,
    ceiling: &'a [Permission],
    resource: &'a Resource,
    anchor: &'a Anchor,
}

impl Bridge {
    /// Answers the token request `body`, the form body of a `POST` to the token endpoint, with an access token that the
    /// issuer key `issuer` signs in custody, and a new refresh token. The body is form encoding within
    /// [`REQUEST_BYTES_MAX`], and the client is a configured client. Its grant type is `authorization_code` or
    /// `refresh_token`.
    ///
    /// For `authorization_code`, the code is open: a code that was used gives [`Exchange::Reused`]. Then the code is of
    /// the client, `redirect_uri` is the redirect URI of the code, and the digest of the code verifier is the code
    /// challenge (RFC 7636). The proposal writes the code again as used, and makes the refresh family of the client
    /// agent. Its operation identity is a digest of the code, so two exchanges of one code commit at most once.
    ///
    /// For `refresh_token`, the tag of the refresh token verifies with the refresh key of the bridge, and its family is
    /// an open family of the client. A token of an earlier generation gives [`Exchange::Reused`], which revokes the
    /// client agent and its grant. The proposal reads the family at its version and writes it again at the next
    /// generation, so two refreshes with one token commit at most once.
    ///
    /// Then, for each grant type: the client agent and its grant are current, the grant deadline did not pass, and the
    /// grant binds the version of `policy`. The resource is `resource`, which must be an audience of the grant, or the
    /// only audience of the grant. The token names the authority, the audience of the resource, the client agent, its
    /// owner, and the revision of its grant, with the purpose [`purpose`] and no `cnf` key. It ends at the earlier of
    /// [`grant::LIFETIME_DEFAULT`] after its issue and the grant deadline. `driver` gives its serial, and `random` the
    /// identifier of a new refresh family and the operation identity of a refresh. The proposal reads the identity, the grant, and the policy version, and writes the issuance
    /// record of the token. Its audit names the agent and its owner.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One HMAC-SHA256 tag of a refresh token, one keyed lookup,
    /// one read of two keys, and the commit.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`], [`Error::GrantType`], and [`Error::Client`] for the request. [`Error::Code`],
    /// [`Error::Redirect`], [`Error::Verifier`] for a code, [`Error::Refresh`] for a refresh token that is not the
    /// current token of an open family of the client, also for a wrong tag, and [`Error::Target`] for the resource. [`Error::Grant`] with
    /// [`grant::Error::NotEnrolled`] or [`grant::Error::NoGrant`] if a revocation ended the client agent or its grant,
    /// [`grant::Error::Expired`] after the grant deadline, and [`grant::Error::Policy`] for another policy version.
    /// [`Error::Credential`] if `issuer` signs no credential, [`Error::Jwt`] if its algorithm has no JOSE name,
    /// [`Error::Dit`] if this CPU cannot handle a refresh token with data-independent timing, [`Error::Record`] for a
    /// record with no valid form, [`Error::Time`] for a reading with no bound, [`Error::Driver`] if the driver gives no
    /// serial, [`Error::Transition`] for the proposal, and [`Failure::Store`] if a read fails. For DPoP,
    /// [`Error::Binding`] if the family binds another key or the request proves none, and [`Error::ProofUsed`] for a
    /// proof from before the replay floor.
    ///
    /// `proof` is the DPoP proof of the request (RFC 9449), which the caller checked for `POST` to the URI of the token
    /// endpoint with no access token ([`dpop::Proof::check`]). Its key then binds the token (`cnf.jkt`, `token_type`
    /// `DPoP`), and for a code, the refresh family too: each refresh of that family needs a proof of the same key. The
    /// commit inserts the record of the proof, so a proof serves one token request.
    ///
    /// `document` is the metadata document of a client that is not configured ([`Self::document_url`]). A client with
    /// keys, of [`Authentication::PrivateKeyJwt`](super::Authentication::PrivateKeyJwt) or a configured client with [`Client::jwks`], sends
    /// `client_assertion_type` [`ASSERTION_TYPE`] and a `client_assertion` in each request, which its keys check
    /// ([`Error::Assertion`]) before any other check of the request. The commit inserts the record of the assertion
    /// too, so an assertion serves one token request. Another client sends no assertion.
    #[expect(
        clippy::too_many_arguments,
        reason = "the store, the body, the DPoP proof, the document, the issuer key, the policy, the time, the generator, and the driver are each one input of one token request"
    )]
    pub async fn exchange<S: Store>(
        &self,
        store: &mut S,
        body: &[u8],
        proof: Option<&dpop::Proof>,
        document: Option<&Document>,
        issuer: &Handle,
        policy: &(impl Policy + ?Sized),
        now: Reading,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<Exchange, Failure<S::Error>> {
        let latest = now.latest().map_err(Error::Time)?;
        // A refresh token is a secret, so the work needs the kernels of data-independent timing.
        rscodec::with_dit(|_| ()).map_err(|_| Error::Dit)?;
        let names = [
            "grant_type",
            "code",
            "redirect_uri",
            "client_id",
            "code_verifier",
            "resource",
            "refresh_token",
            "client_assertion_type",
            "client_assertion",
        ];
        let [
            grant_type,
            code,
            redirect_uri,
            client,
            verifier,
            resource,
            refresh,
            assertion_type,
            assertion,
        ] = form::parameters(body, names, REQUEST_BYTES_MAX).ok_or(Error::Malformed)?;
        let grant_type = form::text(&grant_type);
        matches!(grant_type, Some("authorization_code" | "refresh_token")).ok_or(Error::GrantType)?;
        let (client, document) = form::text(&client)
            .and_then(|id| self.resolve(id, document))
            .ok_or(Error::Client)?;
        let asserted = match self.assertion_keys(&client.id, document) {
            Some(keys) => {
                let malformed = Error::Assertion(jose::Error::Malformed);
                (form::text(&assertion_type) == Some(ASSERTION_TYPE)).ok_or(malformed)?;
                let assertion = form::text(&assertion).ok_or(malformed)?;
                Some(keys.asserted(assertion, &self.issuer, now)?)
            }
            None => {
                (assertion_type.is_none() && assertion.is_none()).ok_or(Error::Client)?;
                None
            }
        };
        let resource = form::text(&resource);
        if grant_type == Some("refresh_token") {
            let refresh = refresh.as_ref().ok_or(Error::Refresh)?;
            return self
                .refresh(
                    store,
                    client,
                    refresh,
                    proof,
                    asserted.as_ref(),
                    resource,
                    issuer,
                    policy,
                    now,
                    random,
                    driver,
                )
                .await;
        }
        let value = form::text(&code).and_then(digest).ok_or(Error::Code)?;
        let authority = &self.grants.authority;
        let key = code_key(authority, &value);
        let record = store.read(&key).await.map_err(Failure::Store)?.ok_or(Error::Code)?;
        let end = record.end.ok_or(Error::Record)?;
        (latest < end).ok_or(Error::Code)?;
        let mut code = Code::parse(&record.data, self.grants.limits).ok_or(Error::Record)?;
        let holder = Party {
            client: &code.client,
            agent: &code.agent,
            owner: &code.owner,
        };
        if code.used {
            let read = Dependency::Version(key.clone(), record.version.clone());
            let operation = operation(REUSE_FORM, authority, &value);
            return self
                .reused(store, operation, &key, Some(read), end, holder, Error::Code, now)
                .await;
        }
        (*code.client == *client.id).ok_or(Error::Code)?;
        (form::text(&redirect_uri) == Some(&*code.redirect)).ok_or(Error::Redirect)?;
        let verifier = verifier.ok_or(Error::Verifier)?;
        let form_valid = (43..=128).contains(&verifier.len())
            && verifier
                .as_bytes()
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(byte));
        let challenged = cleared(|| crypto::sha256(verifier.as_bytes()));
        (form_valid && challenged == code.challenge).ok_or(Error::Verifier)?;
        let (grant, reads) = self.granted(store, &client.id, holder, policy, latest).await?;
        let resource = self.target(resource, &grant).ok_or(Error::Target)?;
        let operation = operation(TOKEN_FORM, authority, &value);
        let request = Value::Array(vec![
            authority.to_cbor(),
            Value::Bytes(key.as_bytes()),
            Value::Text(&resource.uri),
        ]);
        let mut proposal = self.proposal(operation, TOKEN, &request, holder, now)?;
        let read = Dependency::Version(key.clone(), record.version.clone());
        [read]
            .into_iter()
            .chain(reads)
            .try_for_each(|read| proposal.read(read))
            .map_err(Error::Transition)?;
        code.used = true;
        let version = code.version(authority, 2);
        proposal
            .change(Change::Write {
                key,
                version,
                end: Some(end),
                data: code.form(),
            })
            .map_err(Error::Transition)?;
        proposal.until(end.min(grant.deadline));
        let mut family_id = [0; FAMILY_BYTES];
        random.fill_bytes(&mut family_id);
        let bound = proof.map(|proof| *proof.thumbprint());
        let family = Family {
            client: code.client.clone(),
            agent: code.agent.clone(),
            owner: code.owner.clone(),
            generation: 1,
            jkt: bound,
        };
        let refresh = self.refresh_token(&family_id, family.generation);
        let family_key = family_key(authority, &family_id);
        proposal
            .read(Dependency::Absent(family_key.clone()))
            .map_err(Error::Transition)?;
        proposal
            .change(Change::Write {
                key: family_key,
                version: family.version(authority),
                end: Some(grant.deadline),
                data: family.form(),
            })
            .map_err(Error::Transition)?;
        if let Some(proof) = proof {
            super::join(store, &mut proposal, &super::insert(proof, now)?, Error::ProofUsed).await?;
        }
        if let Some(insert) = &asserted {
            super::join(store, &mut proposal, insert, Error::AssertionUsed).await?;
        }
        let holder = Party {
            client: &code.client,
            agent: &code.agent,
            owner: &code.owner,
        };
        let bound = bound.as_ref();
        Ok(self.issue(
            proposal,
            Plan::default(),
            holder,
            &grant,
            resource,
            issuer,
            now,
            random,
            driver,
            bound,
            Some(refresh),
        )?)
    }

    /// Answers the token request `body` of the JWT bearer grant (RFC 7523) with the ID-JAG `id_jag` of a trusted issuer,
    /// which the caller checked ([`crate::oidc::Issuer::verify_id_jag`]), for `owner`, the account that the provider
    /// link of its issuer and subject names (draft-ietf-oauth-identity-assertion-authz-grant-06, section 4.4). `linked`
    /// are the reads of that link, so an unlink before the commit makes it conflict. The token is an access token that
    /// the issuer key `issuer` signs, with no refresh token (section 4.4.4).
    ///
    /// The client is the `client_id` of the ID-JAG, a client with keys: it sends `client_assertion_type`
    /// [`ASSERTION_TYPE`] and a `client_assertion`. A `client_id` in the request must name the same client. The resource
    /// of the ID-JAG is a resource of the bridge. A `cnf` of the ID-JAG needs the DPoP proof `proof` of that key, and
    /// the key of a proof binds the token. Each owner has one client agent for each client: when its live grant covers
    /// the resource, the token is within it. With no live
    /// grant, an issuer with a pre-approval ([`super::Enterprise::preapproval`]) lets the policy decide: it must
    /// permit [`PREAPPROVE`] for the owner on the client, and the grant takes the permissions of the pre-approval whose
    /// action a scope of the ID-JAG names, and that the owner holds now, until the end of the permit. That commit
    /// writes the client agent under `anchor`, the anchor of the agents of the owner, and its grant, with the token.
    ///
    /// Each commit inserts the replay records of the ID-JAG, of the client assertion, and of the proof, so each serves
    /// one token request. Its operation identity is a digest of the `jti`.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of the grant, and of a policy decision for each
    /// permission of a pre-approval.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] and [`Error::GrantType`] for the request. [`Error::Client`] for a client that is not a
    /// client with keys, and [`Error::Assertion`] for its assertion. [`Error::IdJag`] for an issuer that the bridge does
    /// not trust, a resource that it does not serve, or another `client_id`. [`Error::Binding`] for a `cnf` that the
    /// proof does not prove. [`Error::Denied`] with no live grant of the resource and no pre-approval that applies.
    /// [`Error::IdJagUsed`], [`Error::AssertionUsed`], and [`Error::ProofUsed`] for a spent value. The errors of the
    /// grant, the time, the driver, the proposal, and the store, as for [`Self::exchange`].
    #[expect(
        clippy::too_many_arguments,
        reason = "the store, the body, the ID-JAG, the owner, its link, its anchor, the proof, the document, the issuer key, the policy, the time, the generator, and the driver are each one input of one token request"
    )]
    pub async fn assert<S: Store>(
        &self,
        store: &mut S,
        body: &[u8],
        id_jag: &IdJag,
        owner: &Id<Human>,
        linked: &[Dependency; 2],
        anchor: &Anchor,
        proof: Option<&dpop::Proof>,
        document: Option<&Document>,
        issuer: &Handle,
        policy: &(impl Policy + ?Sized),
        now: Reading,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<Exchange, Failure<S::Error>> {
        let latest = now.latest().map_err(Error::Time)?;
        let names = ["grant_type", "client_id", "client_assertion_type", "client_assertion"];
        let [grant_type, named, assertion_type, assertion] =
            form::parameters(body, names, REQUEST_BYTES_MAX).ok_or(Error::Malformed)?;
        (form::text(&grant_type) == Some(JWT_BEARER)).ok_or(Error::GrantType)?;
        let enterprise = self
            .enterprise(&id_jag.issuer)
            .ok_or(Error::IdJag(jose::Error::Issuer))?;
        let client_id = &*id_jag.client;
        let named_valid = named.is_none() || form::text(&named) == Some(client_id);
        named_valid.ok_or(Error::IdJag(jose::Error::Claims))?;
        // The client authenticates (section 4.4): the bridge takes no ID-JAG from a public client.
        let (client, document) = self.resolve(client_id, document).ok_or(Error::Client)?;
        let keys = self.assertion_keys(client_id, document).ok_or(Error::Client)?;
        let malformed = Error::Assertion(jose::Error::Malformed);
        (form::text(&assertion_type) == Some(ASSERTION_TYPE)).ok_or(malformed)?;
        let asserted = keys.asserted(form::text(&assertion).ok_or(malformed)?, &self.issuer, now)?;
        let resource = self
            .resource(&id_jag.resource)
            .ok_or(Error::IdJag(jose::Error::Audience))?;
        let bound = proof.map(|proof| *proof.thumbprint());
        if let Some(jkt) = &id_jag.jkt {
            (bound.as_ref() == Some(jkt)).ok_or(Error::Binding)?;
        }
        let authority = &self.grants.authority;
        let agent = self.grants.agents.client_agent(owner, client_id);
        let holder = Party {
            client: client_id,
            agent: &agent,
            owner,
        };
        let operation = operation(ID_JAG_FORM, authority, &id_jag.jti);
        let request = Value::Array(vec![
            authority.to_cbor(),
            Value::Bytes(&id_jag.jti),
            Value::Text(&resource.uri),
        ]);
        let (grant, plan, mut proposal) = match self.granted(store, client_id, holder, policy, latest).await {
            Ok((grant, reads)) => {
                // Only the owner widens a live grant to another resource.
                self.target(Some(&resource.uri), &grant).ok_or(Error::Denied)?;
                let mut proposal = self.proposal(operation, TOKEN, &request, holder, now)?;
                reads
                    .into_iter()
                    .try_for_each(|read| proposal.read(read))
                    .map_err(Error::Transition)?;
                (grant, Plan::default(), proposal)
            }
            Err(Failure::Refused(Error::Grant(
                grant::Error::NotEnrolled | grant::Error::NoGrant | grant::Error::Expired | grant::Error::Policy,
            ))) => {
                let ceiling = enterprise.preapproval.as_deref().ok_or(Error::Denied)?;
                let preapproval = Preapproval {
                    client,
                    owner,
                    id_jag,
                    ceiling,
                    resource,
                    anchor,
                };
                self.preapproved(store, &preapproval, policy, operation, &request, now, driver)
                    .await?
            }
            Err(failure) => return Err(failure),
        };
        linked
            .iter()
            .try_for_each(|read| proposal.read(read.clone()))
            .map_err(Error::Transition)?;
        proposal.until(id_jag.end.min(grant.deadline));
        let bound_time = now.bound().ok_or(Error::Time(TimeError::UnknownBound))?;
        let share = crypto::sha256(&[ID_JAG_FORM.as_bytes(), id_jag.issuer.as_bytes()].concat());
        let spent = Insert::new(
            &share,
            &id_jag.jti,
            id_jag.end.saturating_add(bound_time.saturating_mul(2)),
            id_jag.end,
            id_jag.issued.saturating_sub(CLOCK_SKEW_MAX),
        );
        super::join(store, &mut proposal, &spent, Error::IdJagUsed).await?;
        super::join(store, &mut proposal, &asserted, Error::AssertionUsed).await?;
        if let Some(proof) = proof {
            super::join(store, &mut proposal, &super::insert(proof, now)?, Error::ProofUsed).await?;
        }
        let holder = Party {
            client: client_id,
            agent: &grant.agent,
            owner,
        };
        Ok(self.issue(
            proposal,
            plan,
            holder,
            &grant,
            resource,
            issuer,
            now,
            random,
            driver,
            bound.as_ref(),
            None,
        )?)
    }

    /// The pre-approval of `preapproval` ([`Self::assert`]): the policy decision of [`PREAPPROVE`], the grant of the
    /// permissions of the ceiling whose action a scope of the ID-JAG names and that the owner holds now, and the proposal
    /// that writes the client agent and that grant. Its audit names the owner as the actor and the action
    /// `rsauthnz:bridge.preapprove`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the store, the pre-approval, the policy, the operation, the request, the time, and the driver are each one input of one pre-approval"
    )]
    async fn preapproved<S: Store>(
        &self,
        store: &mut S,
        preapproval: &Preapproval<'_>,
        policy: &(impl Policy + ?Sized),
        operation: OperationId,
        request: &Value<'_>,
        now: Reading,
        driver: &mut Driver,
    ) -> Result<(Grant, Plan, Proposal), Failure<S::Error>> {
        let Preapproval {
            client,
            owner,
            id_jag,
            ceiling,
            resource,
            anchor,
        } = *preapproval;
        let latest = now.latest().map_err(Error::Time)?;
        let principal = Principal::Human(owner.clone());
        let action = Id::<Action>::new("rsauthnz", PREAPPROVE).expect("the action is a valid identifier");
        let target = Id::<ResourceId>::new(CLIENT_NAMESPACE, &client.id).map_err(|_| Error::Denied)?;
        let decided = authz::Request {
            principal: &principal,
            action: &action,
            resource: &target,
        };
        let decision = authz::decide::<_, grant::Error, 0>(store, policy, &decided, []).await;
        let ([], decision) = decision.map_err(grant_failure)?;
        let deadline = decision.expires(&decided, latest).ok_or(Error::Denied)?;
        let actions: Vec<&Id<Action>> = id_jag
            .scope
            .iter()
            .flat_map(|scope| scope.split(' '))
            .filter_map(|name| self.scopes.iter().find(|scope| scope.name == name))
            .map(|scope| &scope.action)
            .collect();
        let permissions: Vec<Permission> = ceiling
            .iter()
            .filter(|permission| actions.contains(&&permission.action))
            .cloned()
            .collect();
        (!permissions.is_empty()).ok_or(Error::Denied)?;
        let audiences = [resource.audience.clone()];
        let draft = grant::Draft {
            audiences: &audiences,
            permissions: &permissions,
            deadline,
            allowance: None,
        };
        let deadline = self.grants.deadline(&draft, now).map_err(Error::Grant)?;
        let permitted = self.grants.permitted(store, owner, &draft, policy, now).await;
        let (permitted, reads) = permitted.map_err(grant_failure)?;
        let held = self.client_agent(store, owner, client, anchor, now, driver).await?;
        let agent = &held.identity().agent;
        let revising = self
            .grants
            .revising(store, owner, agent, permitted, deadline, now, driver);
        let revising = revising.await.map_err(grant_failure)?;
        let audit = Audit {
            actor: principal,
            action: action.clone(),
            time: now,
        };
        let mut proposal = Proposal::start(operation, audit, request, self.grants.limits).map_err(Error::Transition)?;
        authz::dependencies(&decision.reads)
            .chain(authz::dependencies(&reads))
            .try_for_each(|read| proposal.read(read))
            .map_err(Error::Transition)?;
        held.bind(&self.grants.agents, &mut proposal, anchor)
            .map_err(Error::Transition)?;
        let revised = self.grants.revise(
            store,
            &mut proposal,
            revising,
            &draft,
            deadline,
            policy.version(),
            now,
            driver,
        );
        let (grant, plan) = revised.await.map_err(grant_failure)?;
        Ok((grant, plan, proposal))
    }

    /// The refresh with the refresh token `presented` of `client`, the DPoP proof `proof`, and the replay insert
    /// `asserted` of the client assertion, as [`Self::exchange`] describes it.
    #[expect(
        clippy::too_many_arguments,
        reason = "the store, the client, the token, the proof, the assertion, the resource, the issuer key, the policy, the time, the generator, and the driver are each one input of one refresh"
    )]
    async fn refresh<S: Store>(
        &self,
        store: &mut S,
        client: &Client,
        presented: &SecretString,
        proof: Option<&dpop::Proof>,
        asserted: Option<&Insert>,
        resource: Option<&str>,
        issuer: &Handle,
        policy: &(impl Policy + ?Sized),
        now: Reading,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<Exchange, Failure<S::Error>> {
        let latest = now.latest().map_err(Error::Time)?;
        let head = self.presented(presented)?;
        let (family_id, generation) = head.split_first_chunk::<FAMILY_BYTES>().ok_or(Error::Refresh)?;
        let generation = u64::from_be_bytes(generation.try_into().map_err(|_| Error::Refresh)?);
        let authority = &self.grants.authority;
        let key = family_key(authority, family_id);
        let record = store.read(&key).await.map_err(Failure::Store)?.ok_or(Error::Refresh)?;
        let end = record.end.ok_or(Error::Record)?;
        (latest < end).ok_or(Error::Refresh)?;
        let family = Family::parse(&record.data, self.grants.limits).ok_or(Error::Record)?;
        (*family.client == *client.id).ok_or(Error::Refresh)?;
        if generation < family.generation {
            // No read of the family: a refresh at the same time, also by a thief, does not make the revocation conflict.
            let operation = operation(REUSE_FORM, authority, &head);
            return self
                .reused(store, operation, &key, None, end, family.holder(), Error::Refresh, now)
                .await;
        }
        (generation == family.generation).ok_or(Error::Refresh)?;
        // A family that a DPoP key binds refreshes only with a proof of that key (RFC 9449, section 5).
        let bound = match (family.jkt, proof) {
            (Some(jkt), Some(proof)) => {
                (jkt == *proof.thumbprint()).ok_or(Error::Binding)?;
                Some(jkt)
            }
            (Some(_), None) => return Err(Error::Binding.into()),
            (None, proof) => proof.map(|proof| *proof.thumbprint()),
        };
        let (grant, reads) = self.granted(store, &client.id, family.holder(), policy, latest).await?;
        let resource = self.target(resource, &grant).ok_or(Error::Target)?;
        let request = Value::Array(vec![
            authority.to_cbor(),
            Value::Bytes(key.as_bytes()),
            Value::Unsigned(family.generation),
            Value::Text(&resource.uri),
        ]);
        let operation = OperationId::random(random);
        let mut proposal = self.proposal(operation, REFRESH, &request, family.holder(), now)?;
        let read = Dependency::Version(key.clone(), record.version.clone());
        [read]
            .into_iter()
            .chain(reads)
            .try_for_each(|read| proposal.read(read))
            .map_err(Error::Transition)?;
        let next = Family {
            generation: family.generation.checked_add(1).ok_or(Error::Record)?,
            client: family.client.clone(),
            agent: family.agent.clone(),
            owner: family.owner.clone(),
            jkt: family.jkt,
        };
        let refresh = self.refresh_token(family_id, next.generation);
        // The family follows the current grant: a change of the deadline moves its end at the next refresh.
        proposal
            .change(Change::Write {
                key,
                version: next.version(authority),
                end: Some(grant.deadline),
                data: next.form(),
            })
            .map_err(Error::Transition)?;
        proposal.until(end.min(grant.deadline));
        if let Some(proof) = proof {
            super::join(store, &mut proposal, &super::insert(proof, now)?, Error::ProofUsed).await?;
        }
        if let Some(insert) = asserted {
            super::join(store, &mut proposal, insert, Error::AssertionUsed).await?;
        }
        let bound = bound.as_ref();
        Ok(self.issue(
            proposal,
            Plan::default(),
            next.holder(),
            &grant,
            resource,
            issuer,
            now,
            random,
            driver,
            bound,
            Some(refresh),
        )?)
    }

    /// The current grant of the client agent of `holder`, which must be a client agent of the client `client`, at
    /// `latest`, and the reads of its identity, the anchor of the agents of its owner, its grant, and the policy version.
    async fn granted<S: Store>(
        &self,
        store: &mut S,
        client: &str,
        holder: Party<'_>,
        policy: &(impl Policy + ?Sized),
        latest: Duration,
    ) -> Result<(Grant, [Dependency; 4]), Failure<S::Error>> {
        let (identity_key, grant_key) = self.keys(holder);
        let anchor_key = self.grants.agents.anchor_key(holder.owner);
        let [identity, record_of_grant, anchor] = store
            .read_keys([&identity_key, &grant_key, &anchor_key])
            .await
            .map_err(Failure::Store)?;
        let identity = identity.ok_or(Error::Grant(grant::Error::NotEnrolled))?;
        let current = Identity::parse(holder.agent, &identity, self.grants.limits).ok_or(Error::Record)?;
        let client_holder = agent::Holder::Client(client.into());
        (current.holder == client_holder && current.owner == *holder.owner).ok_or(Error::Record)?;
        // The one stop of the owner ended the anchor record that the identity binds.
        current
            .anchored(anchor.as_ref())
            .ok_or(Error::Grant(grant::Error::NotEnrolled))?;
        let anchor = anchor.ok_or(Error::Grant(grant::Error::NotEnrolled))?;
        let record_of_grant = record_of_grant.ok_or(Error::Grant(grant::Error::NoGrant))?;
        let grant = Grant::parse(&record_of_grant, self.grants.limits)
            .filter(|grant| grant.agent == *holder.agent && grant.owner == *holder.owner)
            .ok_or(Error::Record)?;
        (latest < grant.deadline).ok_or(Error::Grant(grant::Error::Expired))?;
        (*policy.version() == grant.policy).ok_or(Error::Grant(grant::Error::Policy))?;
        let reads = [
            Dependency::Version(identity_key, identity.version),
            Dependency::Version(anchor_key, anchor.version),
            Dependency::Version(grant_key, record_of_grant.version),
            Dependency::Policy(grant.policy.clone()),
        ];
        Ok((grant, reads))
    }

    /// The access token of `proposal` for the client agent of `holder` under `grant` at `resource`, which the issuer
    /// key `issuer` signs and the DPoP key with the thumbprint `bound` binds, with the new refresh token `refresh` if the
    /// grant gives one. The commit of `proposal` takes `plan`. A reference token takes its handle from `random`, and
    /// custody signs nothing.
    #[expect(
        clippy::too_many_arguments,
        reason = "the proposal, the plan, the client agent, the grant, the resource, the issuer key, the time, the generator, the driver, the DPoP key, and the refresh token are each one input of one token"
    )]
    fn issue(
        &self,
        mut proposal: Proposal,
        plan: Plan,
        holder: Party<'_>,
        grant: &Grant,
        resource: &Resource,
        issuer: &Handle,
        now: Reading,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
        bound: Option<&[u8; 32]>,
        refresh: Option<RefreshToken>,
    ) -> Result<Exchange, Error> {
        let issued = Duration::from_secs(now.estimate().as_secs());
        let expires = issued.saturating_add(grant::LIFETIME_DEFAULT).min(grant.deadline);
        let serial = Serial(driver.allocate().map_err(Error::Driver)?);
        let claims = Claims::new(
            self.grants.authority.clone(),
            resource.audience.clone(),
            Subject::Agent {
                agent: holder.agent.clone(),
                owner: holder.owner.clone(),
                revision: grant.revision,
            },
            purpose(),
            serial,
            expires,
        );
        let key = issuer.trusted().ok_or(Error::Credential(credential::Error::Profile))?;
        let named = named(&grant.permissions, resource.format);
        let (details, scope) = (details(&named), self.scope_of(&named));
        let unsigned = match resource.format {
            Format::Native => {
                let draft = match bound {
                    Some(jkt) => credential::Draft::bound(&key, &claims, jkt, now),
                    None => credential::Draft::credential(&key, &claims, None, now),
                };
                let draft = draft.map_err(Error::Credential)?;
                draft.record(&mut proposal).map_err(Error::Transition)?;
                Unsigned::Native(draft)
            }
            Format::Jwt => {
                let issuance = Issuance::new(&claims, expires.as_secs());
                issuance.record(&mut proposal).map_err(Error::Transition)?;
                let payload = self.payload(&claims, holder, resource, &scope, &details, issued, bound);
                let input = jose::signing_input(key.algorithm(), None, Some("at+jwt"), &payload).map_err(Error::Jwt)?;
                Unsigned::Jwt { input, key, issuance }
            }
            Format::Reference { .. } => {
                let issuance = Issuance::new(&claims, expires.as_secs());
                issuance.record(&mut proposal).map_err(Error::Transition)?;
                let Ok(handle) = SecretBytes::<HANDLE_BYTES>::try_fill_with(|bytes| {
                    random.fill_bytes(bytes);
                    Ok::<_, !>(())
                });
                let record = Reference {
                    client: holder.client.into(),
                    agent: holder.agent.clone(),
                    owner: holder.owner.clone(),
                    revision: grant.revision,
                    audience: resource.audience.clone(),
                    serial,
                    issued,
                    expires,
                    jkt: bound.copied(),
                };
                let key = reference_key(&self.grants.authority, handle.as_bytes());
                proposal
                    .read(Dependency::Absent(key.clone()))
                    .map_err(Error::Transition)?;
                let write = Change::Write {
                    key,
                    version: record.version(&self.grants.authority),
                    end: Some(expires),
                    data: record.form(),
                };
                proposal.change(write).map_err(Error::Transition)?;
                let mut text = vec![0; HANDLE_CHARS];
                rscodec::with_dit(|dit| Url.encode_secret(dit, handle.as_bytes(), &mut text).map(drop))
                    .map_err(|_| Error::Dit)?
                    .expect("43 characters hold 32 bytes");
                let prepared = issuance.prepared(text);
                let awaiting = credential::Awaiting::new(&proposal, &prepared, serial, issued, expires);
                proposal.prepare(prepared).map_err(Error::Transition)?;
                let awaiting = Awaiting {
                    awaiting,
                    format: resource.format,
                    issued,
                    scope,
                    details,
                    refresh,
                    bound: bound.is_some(),
                };
                return Ok(Exchange::Reference(Box::new(proposal), plan, Box::new(awaiting)));
            }
        };
        Ok(Exchange::Issue(Box::new(Pending {
            unsigned,
            proposal,
            serial,
            issued,
            expires,
            format: resource.format,
            scope,
            details,
            refresh,
            bound: bound.is_some(),
            plan,
        })))
    }

    /// The second use of a code or of a refresh token of an earlier generation, whose record at `key` ends at `end` and
    /// names the client agent of `holder`: the proposal that ends the client agent, its entry, and its grant, and
    /// `error`, the answer to the client. `read` is the read of the record of a code, so that revocation commits only
    /// while the code is open. The operation identity `operation` is a digest of the code or of the head of the token,
    /// so two second uses of one commit at most once.
    #[expect(
        clippy::too_many_arguments,
        reason = "the store, the operation, the key, the read, the end, the client agent, the answer, and the time are each one input of one revocation"
    )]
    async fn reused<S: Store>(
        &self,
        store: &mut S,
        operation: OperationId,
        key: &Key,
        read: Option<Dependency>,
        end: Duration,
        holder: Party<'_>,
        error: Error,
        now: Reading,
    ) -> Result<Exchange, Failure<S::Error>> {
        let (identity_key, grant_key) = self.keys(holder);
        let [identity, record_of_grant] = store
            .read_keys([&identity_key, &grant_key])
            .await
            .map_err(Failure::Store)?;
        (identity.is_some() || record_of_grant.is_some()).ok_or(error)?;
        let authority = &self.grants.authority;
        let entry_key = grant::entry_key(authority, holder.owner, holder.agent);
        let entry = store.read(&entry_key).await.map_err(Failure::Store)?;
        let request = Value::Array(vec![authority.to_cbor(), Value::Bytes(key.as_bytes())]);
        let mut proposal = self.proposal(operation, REUSE, &request, holder, now)?;
        if let Some(read) = read {
            proposal.read(read).map_err(Error::Transition)?;
        }
        let records = [
            (identity_key, identity),
            (grant_key, record_of_grant),
            (entry_key, entry),
        ];
        for (key, record) in records {
            if let Some(record) = record {
                proposal
                    .read(Dependency::Version(key.clone(), record.version))
                    .map_err(Error::Transition)?;
                proposal.change(Change::End(key)).map_err(Error::Transition)?;
            }
        }
        proposal.until(end);
        Ok(Exchange::Reused(Box::new(proposal), Plan::default(), error))
    }

    /// The keys of the identity record and of the grant record of the client agent of `holder`.
    fn keys(&self, holder: Party<'_>) -> (Key, Key) {
        (
            self.grants.agents.identity_key(holder.agent),
            grant::key(&self.grants.authority, holder.owner, holder.agent),
        )
    }

    /// The proposal of the client agent of `holder` for `action` with `request`, which names its owner.
    fn proposal(
        &self,
        operation: OperationId,
        action: &str,
        request: &Value<'_>,
        holder: Party<'_>,
        now: Reading,
    ) -> Result<Proposal, Error> {
        let audit = Audit {
            actor: Principal::Agent(holder.agent.clone()),
            action: Id::new("rsauthnz", action).expect("each action of this module is a valid identifier"),
            time: now,
        };
        let mut proposal = Proposal::start(operation, audit, request, self.grants.limits).map_err(Error::Transition)?;
        proposal.attribute(holder.owner.clone());
        Ok(proposal)
    }

    /// The resource of a token request: the configured resource of `uri`, or with no `uri` the resource of the only
    /// audience of `grant`. `None` for a resource that is not an audience of `grant`.
    fn target(&self, uri: Option<&str>, grant: &Grant) -> Option<&Resource> {
        let resource = match (uri, grant.audiences.as_slice()) {
            (Some(uri), _) => self.resource(uri),
            (None, [audience]) => self.resources.iter().find(|resource| resource.audience == *audience),
            (None, _) => None,
        }?;
        grant.audiences.contains(&resource.audience).then_some(resource)
    }

    /// The claims of a JWT access token of RFC 9068 for the claims `claims` of `resource` and the client agent of
    /// `holder`, issued at `issued` ([`Self::write_claims`]).
    #[expect(
        clippy::too_many_arguments,
        reason = "the claims, the client agent, the resource, the scope, the details, the time, and the DPoP key are each one part of the claims"
    )]
    fn payload(
        &self,
        claims: &Claims,
        holder: Party<'_>,
        resource: &Resource,
        scope: &str,
        details: &[(String, Vec<String>)],
        issued: Duration,
        bound: Option<&[u8; 32]>,
    ) -> Vec<u8> {
        let mut out = vec![0; self.claims_bytes(holder, resource, scope, details)];
        let len = json::write(&mut out, |place| {
            place.object(|body| self.write_claims(body, claims, holder, resource, scope, details, issued, bound))
        })
        .expect("the claims fit their buffer");
        out.truncate(len);
        out
    }

    /// The bytes that the claims of [`Self::write_claims`] take at most.
    fn claims_bytes(
        &self,
        holder: Party<'_>,
        resource: &Resource,
        scope: &str,
        details: &[(String, Vec<String>)],
    ) -> usize {
        let names = holder.agent.to_string().len() + holder.owner.to_string().len();
        let texts = self.issuer.len() + resource.uri.len() + holder.client.len() + scope.len() + names;
        256 + 6 * texts + details_bytes(details)
    }

    /// Writes into `body` the claims `claims` of `resource` for the client agent of `holder`, issued at `issued`:
    /// `iss`, `sub` (the owner), `aud` (the resource URI), `exp`, `iat`, `jti` (the serial), `client_id`, `act` (the
    /// agent, RFC 8693), `scope`, `authorization_details`, and for a token that a DPoP key binds, `cnf` with the
    /// thumbprint `bound` in `jkt` (RFC 9449). RFC 9068 and RFC 7662 name these members alike.
    #[expect(
        clippy::too_many_arguments,
        reason = "the object, the claims, the client agent, the resource, the scope, the details, the time, and the DPoP key are each one part of the claims"
    )]
    fn write_claims(
        &self,
        body: &mut json::Object<'_>,
        claims: &Claims,
        holder: Party<'_>,
        resource: &Resource,
        scope: &str,
        details: &[(String, Vec<String>)],
        issued: Duration,
        bound: Option<&[u8; 32]>,
    ) -> Result<(), json::Error> {
        let (agent, owner) = (holder.agent.to_string(), holder.owner.to_string());
        body.member("iss").str(&self.issuer)?;
        body.member("sub").str(&owner)?;
        body.member("aud").str(&resource.uri)?;
        body.member("exp").u64(claims.expires.as_secs())?;
        body.member("iat").u64(issued.as_secs())?;
        body.member("jti").str(&claims.serial.0.to_string())?;
        body.member("client_id").str(holder.client)?;
        body.member("act").object(|act| act.member("sub").str(&agent))?;
        if !scope.is_empty() {
            body.member("scope").str(scope)?;
        }
        if let Some(jkt) = bound {
            body.member("cnf").object(|cnf| cnf.member("jkt").base64url(jkt))?;
        }
        write_details(body.member("authorization_details"), details)
    }

    /// The introspection answer of RFC 7662 to the form body `body` of a `POST` to the introspection endpoint, at
    /// `now`. `authorization` is the value of the `Authorization` field: HTTP Basic credentials (RFC 6749, section
    /// 2.3.1) with the URI of a resource of [`Format::Reference`] as the identifier and its secret
    /// ([`introspection_secret`]). The body is form encoding within [`REQUEST_BYTES_MAX`] with the parameter `token`.
    ///
    /// The answer is `{"active":true,...}` only for a reference token of the audience of that resource, before its end,
    /// whose client agent and grant are current: the grant has the revision of the token, names the audience, and
    /// binds the version of `policy`. Its members are `token_type` (`Bearer`, or `DPoP` for a token that a DPoP key
    /// binds) and the claims of a JWT access token of RFC 9068: `iss`, `sub` (the owner), `aud` (the resource URI),
    /// `exp`, `iat`, `jti` (the serial), `client_id`, `act` (the agent), `cnf` with the DPoP key, `scope`, and
    /// `authorization_details`, with the scope and the details of the current grant. Each other
    /// token, also a revoked one or one of another resource, gives `{"active":false}`. Send it with
    /// `Cache-Control: no-store`.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One SHA-256 digest of the secret, one keyed read of the
    /// token, and one read of two keys.
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] for credentials that are missing, not of their form, of no resource of reference tokens,
    /// or with another secret. [`Error::Malformed`] for the body, [`Error::Dit`] if this CPU cannot handle a secret with
    /// data-independent timing, [`Error::Record`] for a record with no valid form, [`Error::Time`] for a reading with no
    /// bound, and [`Failure::Store`] if a read fails.
    pub async fn introspect<S: Store>(
        &self,
        store: &mut S,
        authorization: Option<&str>,
        body: &[u8],
        policy: &(impl Policy + ?Sized),
        now: Reading,
    ) -> Result<Vec<u8>, Failure<S::Error>> {
        let latest = now.latest().map_err(Error::Time)?;
        let resource = self.introspector(authorization)?;
        let [token] = form::parameters(body, ["token"], REQUEST_BYTES_MAX).ok_or(Error::Malformed)?;
        let token = form::text(&token).ok_or(Error::Malformed)?;
        let Some(handle) = handle(token)? else {
            return Ok(INACTIVE.to_vec());
        };
        let key = reference_key(&self.grants.authority, handle.as_bytes());
        let Some(record) = store.read(&key).await.map_err(Failure::Store)? else {
            return Ok(INACTIVE.to_vec());
        };
        let reference = Reference::parse(&record.data, self.grants.limits).ok_or(Error::Record)?;
        let active = reference.audience == resource.audience && latest < reference.expires;
        if !active || !self.known(&reference.client) {
            return Ok(INACTIVE.to_vec());
        }
        let grant = match self
            .granted(store, &reference.client, reference.holder(), policy, latest)
            .await
        {
            Ok((grant, _)) => grant,
            Err(Failure::Refused(Error::Grant(_))) => return Ok(INACTIVE.to_vec()),
            Err(failure) => return Err(failure),
        };
        if grant.revision != reference.revision || !grant.audiences.contains(&resource.audience) {
            return Ok(INACTIVE.to_vec());
        }
        let claims = Claims::new(
            self.grants.authority.clone(),
            reference.audience.clone(),
            Subject::Agent {
                agent: reference.agent.clone(),
                owner: reference.owner.clone(),
                revision: reference.revision,
            },
            purpose(),
            reference.serial,
            reference.expires,
        );
        let named = named(&grant.permissions, resource.format);
        let (holder, scope, details) = (reference.holder(), self.scope_of(&named), details(&named));
        let mut out = vec![0; 64 + self.claims_bytes(holder, resource, &scope, &details)];
        let bound = reference.jkt.as_ref();
        let len = json::write(&mut out, |place| {
            place.object(|body| {
                body.member("active").bool(true)?;
                body.member("token_type")
                    .str(if bound.is_some() { "DPoP" } else { "Bearer" })?;
                self.write_claims(
                    body,
                    &claims,
                    holder,
                    resource,
                    &scope,
                    &details,
                    reference.issued,
                    bound,
                )
            })
        })
        .expect("the answer fits its buffer");
        out.truncate(len);
        Ok(out)
    }

    /// The resource of reference tokens that the HTTP Basic credentials `authorization` name, when the credentials hold
    /// its secret. The base64 text holds the secret, so its decoding has data-independent timing. The compared value is
    /// the digest of the secret, in constant time.
    fn introspector(&self, authorization: Option<&str>) -> Result<&Resource, Error> {
        let text = authorization
            .and_then(|value| value.split_at_checked(6))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Basic "))
            .map(|(_, text)| text.as_bytes())
            .ok_or(Error::Unauthorized)?;
        (text.len() <= BASIC_CHARS_MAX).ok_or(Error::Unauthorized)?;
        let len = Standard.decoded_len(text).map_err(|_| Error::Unauthorized)?;
        let pair = SecretVec::try_fill_with(len, |out| {
            rscodec::with_dit(|dit| Standard.decode_secret(dit, text, out).map(drop))
                .map_err(|_| Error::Dit)?
                .map_err(|_| Error::Unauthorized)
        })
        .map_err(|error| match error {
            rscrypto::SecretVecConstructionError::Fill(error) => error,
            rscrypto::SecretVecConstructionError::Allocation(_) => Error::Unauthorized,
        })?;
        // The identifier is not secret, and a form-encoded URI holds no colon.
        let (id, secret) = pair
            .as_bytes()
            .split_once(|&byte| byte == b':')
            .ok_or(Error::Unauthorized)?;
        let uri = form::decode(id).ok_or(Error::Unauthorized)?;
        let resource = self.resource(uri.as_str()).ok_or(Error::Unauthorized)?;
        let Format::Reference { introspection } = &resource.format else {
            return Err(Error::Unauthorized);
        };
        (secret.len() == INTROSPECTION_CHARS).ok_or(Error::Unauthorized)?;
        let digest = cleared(|| crypto::sha256(secret));
        crypto::digest_eq(&digest, introspection).ok_or(Error::Unauthorized)?;
        Ok(resource)
    }
}

/// The answer of introspection for each token that is not active (RFC 7662, section 2.2).
const INACTIVE: &[u8] = br#"{"active":false}"#;

/// A new introspection secret of a resource of [`Format::Reference`] from `random`: the base64url text of 32 random
/// bytes, [`INTROSPECTION_CHARS`] characters, and its SHA-256 digest. Give the text to the resource server, and the
/// digest to its [`Format::Reference`].
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
///
/// # Errors
///
/// [`Error::Dit`] if this CPU cannot write the secret with data-independent timing.
pub fn introspection_secret(random: &mut ChaCha20Rng) -> Result<(SecretString, [u8; 32]), Error> {
    let Ok(bytes) = SecretBytes::<32>::try_fill_with(|bytes| {
        random.fill_bytes(bytes);
        Ok::<_, !>(())
    });
    let mut text = vec![0; INTROSPECTION_CHARS];
    rscodec::with_dit(|dit| Url.encode_secret(dit, bytes.as_bytes(), &mut text).map(drop))
        .map_err(|_| Error::Dit)?
        .expect("43 characters hold 32 bytes");
    let digest = cleared(|| crypto::sha256(&text));
    let text = String::from_utf8(text).expect("base64url is ASCII");
    Ok((SecretString::from_string(text), digest))
}

/// The handle of the reference token text `token`, read with the secret kernels of rscodec, or `None` for a text that
/// is not the base64url text of a handle.
fn handle(token: &str) -> Result<Option<SecretBytes<HANDLE_BYTES>>, Error> {
    if token.len() != HANDLE_CHARS {
        return Ok(None);
    }
    let decoded = SecretBytes::<HANDLE_BYTES>::try_fill_with(|bytes| {
        rscodec::with_dit(|dit| Url.decode_secret(dit, token.as_bytes(), bytes).map(drop))
            .map_err(|_| Error::Dit)?
            .map_err(|_| Error::Token)
    });
    match decoded {
        Ok(handle) => Ok(Some(handle)),
        Err(Error::Token) => Ok(None),
        Err(error) => Err(error),
    }
}

/// A reference token record: `["rsauthnz.bridge.reference.1", client, agent, owner, revision, audience, serial,
/// issued, expires, jkt]`, with each time in whole seconds, and the JWK SHA-256 thumbprint of the DPoP key that binds
/// the token, or empty bytes.
struct Reference {
    client: Box<str>,
    agent: Id<Agent>,
    owner: Id<Human>,
    revision: Stamp,
    audience: Id<Audience>,
    serial: Serial,
    issued: Duration,
    expires: Duration,
    jkt: Option<[u8; 32]>,
}

impl Reference {
    /// The record form.
    fn form(&self) -> Box<[u8]> {
        encode(&[
            Value::Text(REFERENCE_FORM),
            Value::Text(&self.client),
            self.agent.to_cbor(),
            self.owner.to_cbor(),
            self.revision.to_cbor(),
            self.audience.to_cbor(),
            self.serial.0.to_cbor(),
            Value::Unsigned(self.issued.as_secs()),
            Value::Unsigned(self.expires.as_secs()),
            Value::Bytes(self.jkt.as_ref().map_or(&[][..], |jkt| &jkt[..])),
        ])
        .into_boxed_slice()
    }

    /// The reference of the record form `data` within `limits`, or `None` for another form.
    fn parse(data: &[u8], limits: crate::limits::Limits) -> Option<Self> {
        let value = crate::cbor::decode(data, limits).ok()?;
        let Value::Array(items) = &value else {
            return None;
        };
        let [
            Value::Text(REFERENCE_FORM),
            Value::Text(client),
            agent,
            owner,
            revision,
            audience,
            serial,
            Value::Unsigned(issued),
            Value::Unsigned(expires),
            Value::Bytes(jkt),
        ] = items.as_slice()
        else {
            return None;
        };
        let jkt = match jkt {
            [] => None,
            jkt => Some((*jkt).try_into().ok()?),
        };
        Some(Self {
            client: (*client).into(),
            agent: Id::from_cbor(agent).ok()?,
            owner: Id::from_cbor(owner).ok()?,
            revision: Stamp::from_cbor(revision)?,
            audience: Id::from_cbor(audience).ok()?,
            serial: Serial(Stamp::from_cbor(serial)?),
            issued: Duration::from_secs(*issued),
            expires: Duration::from_secs(*expires),
            jkt,
        })
    }

    /// The client agent of the token.
    fn holder(&self) -> Party<'_> {
        Party {
            client: &self.client,
            agent: &self.agent,
            owner: &self.owner,
        }
    }

    /// The version of the record under `authority`: the serial, then the digest of the form. Thus each version is
    /// unique.
    fn version(&self, authority: &Id<Authority>) -> AuthorityVersion {
        let digest = crypto::sha256(&self.form());
        AuthorityVersion::new(
            authority.clone(),
            &[&*self.serial.0.to_bytes(), digest.as_slice()].concat(),
        )
        .expect("a coordinate of at most 48 bytes is valid")
    }
}

/// The key of the reference token with the handle `handle` of `authority`: [`Kind::BridgeToken`] with the SHA-256
/// digest of `["rsauthnz.bridge.reference.1", authority, handle]`. The store holds no handle at this key.
fn reference_key(authority: &Id<Authority>, handle: &[u8; HANDLE_BYTES]) -> Key {
    let digest = crypto::sha256(&encode(&[
        Value::Text(REFERENCE_FORM),
        authority.to_cbor(),
        Value::Bytes(handle),
    ]));
    Kind::BridgeToken.key(&digest).expect("a key of 33 bytes is valid")
}

/// The key of the refresh family `family` of `authority`: [`Kind::BridgeRefresh`] with the SHA-256 digest of
/// `["rsauthnz.bridge.refresh.1", authority, family]`.
fn family_key(authority: &Id<Authority>, family: &[u8; FAMILY_BYTES]) -> Key {
    let digest = crypto::sha256(&encode(&[
        Value::Text(FAMILY_FORM),
        authority.to_cbor(),
        Value::Bytes(family),
    ]));
    Kind::BridgeRefresh.key(&digest).expect("a key of 33 bytes is valid")
}

impl Bridge {
    /// The refresh token of the generation `generation` of the family `family`: the head, which is the family and the
    /// generation, and the HMAC-SHA256 tag of the refresh key over it ([`Self::tagged`]).
    fn refresh_token(&self, family: &[u8; FAMILY_BYTES], generation: u64) -> RefreshToken {
        cleared(|| {
            let Ok(token) = SecretBytes::<REFRESH_BYTES>::try_fill_with(|token| {
                let (head, tag) = token.split_at_mut(HEAD_BYTES);
                let (id, count) = head.split_at_mut(FAMILY_BYTES);
                id.copy_from_slice(family);
                count.copy_from_slice(&generation.to_be_bytes());
                tag.copy_from_slice(&crypto::hmac_sha256(self.refresh.as_bytes(), &self.tagged(head)));
                Ok::<_, !>(())
            });
            Box::new(token)
        })
    }

    /// The head of the refresh token text `presented`, read with the secret kernels of rscodec, after the check of its
    /// tag with the refresh key, which takes the same time for each tag.
    fn presented(&self, presented: &SecretString) -> Result<[u8; HEAD_BYTES], Error> {
        let text = presented.as_str().as_bytes();
        (text.len() == REFRESH_CHARS).ok_or(Error::Refresh)?;
        cleared(|| {
            let token = SecretBytes::<REFRESH_BYTES>::try_fill_with(|token| {
                rscodec::with_dit(|dit| Url.decode_secret(dit, text, token).map(drop))
                    .map_err(|_| Error::Dit)?
                    .map_err(|_| Error::Refresh)
            })?;
            let (head, tag) = token
                .as_bytes()
                .split_first_chunk::<HEAD_BYTES>()
                .ok_or(Error::Refresh)?;
            let tag = tag.try_into().map_err(|_| Error::Refresh)?;
            crypto::hmac_sha256_verify(self.refresh.as_bytes(), &self.tagged(head), tag).ok_or(Error::Refresh)?;
            Ok(*head)
        })
    }

    /// The bytes that the tag of a refresh token with the head `head` covers:
    /// `["rsauthnz.bridge.refresh-token.1", authority, head]`.
    fn tagged(&self, head: &[u8]) -> Vec<u8> {
        encode(&[
            Value::Text(TAG_FORM),
            self.grants.authority.to_cbor(),
            Value::Bytes(head),
        ])
    }
}

/// The operation identity of the domain `form` for the code or the token head `value` of `authority`: the SHA-256
/// digest of `[form, authority, value]`.
fn operation(form: &str, authority: &Id<crate::id::Authority>, value: &[u8]) -> OperationId {
    let digest = crypto::sha256(&encode(&[Value::Text(form), authority.to_cbor(), Value::Bytes(value)]));
    OperationId::new(&digest).expect("a digest of 32 bytes is a valid operation identity")
}
