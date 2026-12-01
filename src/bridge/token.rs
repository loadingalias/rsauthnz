//! The token endpoint: the exchange of an authorization code for an access token, and the release of the token after
//! its commit.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use rscodec::base64::Profile::Url;
use rscodec::json;

use super::authorize::{Code, code_key, digest};
use super::{
    Bridge, Error, Failure, Format, REQUEST_BYTES_MAX, Resource, details, details_bytes, encode, purpose, write_details,
};
use crate::agent::{Holder, Identity};
use crate::authz::Policy;
use crate::cbor::Value;
use crate::clear::cleared;
use crate::cose::TrustedKey;
use crate::credential::{self, Claims, Issuance, Release, Serial, Subject};
use crate::custody::Handle;
use crate::form;
use crate::grant::{self, Grant};
use crate::id::{Id, Principal};
use crate::limits::SignatureBudget;
use crate::store::driver::{Driver, Plan};
use crate::store::{Record, Store};
use crate::time::Reading;
use crate::transition::{Audit, Change, Dependency, Key, OperationId, Outcome, Proposal};
use crate::{crypto, jose};

/// The actions of the audit records of an exchange and of a second use of a code.
const TOKEN: &str = "bridge.token";
const REUSE: &str = "bridge.reuse";

/// The domains of the operation identities of an exchange and of a second use of a code.
const TOKEN_FORM: &str = "rsauthnz.bridge.token.1";
const REUSE_FORM: &str = "rsauthnz.bridge.reuse.1";

/// What a token request gives ([`Bridge::exchange`]).
#[derive(Debug)]
pub enum Exchange {
    /// The code is valid. Custody signs the token ([`Pending::to_be_signed`]), and the commit of its proposal releases
    /// it.
    Issue(Box<Pending>),
    /// The code was used before. The proposal revokes the client agent and the grant of the code: commit it, then
    /// answer the client with [`Error::Code`].
    Reused(Box<Proposal>, Plan),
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
        };
        Ok((proposal, Plan::default(), awaiting))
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

/// An access token whose exchange waits for its commit. It holds no token, only the digest of its token.
#[derive(Debug)]
pub struct Awaiting {
    awaiting: credential::Awaiting,
    format: Format,
    issued: Duration,
    scope: String,
    details: Vec<(String, Vec<String>)>,
}

impl Awaiting {
    /// The token that the accepted commit of the exchange releases. Each other outcome gives no token.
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
            // The receipt released the bytes of this exchange, which hold a compact JWT.
            Format::Jwt => String::from_utf8(released.as_bytes().to_vec()).map_err(|_| Release::Operation)?,
        };
        Ok(Token {
            access,
            issued: self.issued,
            expires: released.expires(),
            scope: self.scope,
            details: self.details,
        })
    }
}

/// An access token that a commit released: the text of the token, its validity, and what its grant holds. `Debug`
/// never shows the token.
#[derive(Clone, PartialEq, Eq)]
pub struct Token {
    access: String,
    issued: Duration,
    expires: Duration,
    scope: String,
    details: Vec<(String, Vec<String>)>,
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

    /// The JSON body of the token response (RFC 6749, section 5.1): `access_token`, `token_type` `Bearer`,
    /// `expires_in` in whole seconds from the issue, `scope` when a scope value names a granted action, and the
    /// granted `authorization_details` (RFC 9396). Send it with `Cache-Control: no-store`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn json(&self) -> Vec<u8> {
        let bytes = 256 + self.access.len() + 6 * self.scope.len() + details_bytes(&self.details);
        let mut out = vec![0; bytes];
        let len = json::write(&mut out, |place| {
            place.object(|body| {
                body.member("access_token").str(&self.access)?;
                body.member("token_type").str("Bearer")?;
                body.member("expires_in")
                    .u64(self.expires.saturating_sub(self.issued).as_secs())?;
                if !self.scope.is_empty() {
                    body.member("scope").str(&self.scope)?;
                }
                write_details(body.member("authorization_details"), &self.details)
            })
        })
        .expect("the body fits its buffer");
        out.truncate(len);
        out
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

impl Bridge {
    /// Exchanges the authorization code of the token request `body`, the form body of a `POST` to the token endpoint,
    /// for an access token that the issuer key `issuer` signs in custody. In order: the body is form encoding within
    /// [`REQUEST_BYTES_MAX`], the grant type is `authorization_code`, the client is a configured client, and the code
    /// is open. A code that was used gives [`Exchange::Reused`]. Then the code is of the client, `redirect_uri` is the
    /// redirect URI of the code, and the digest of the code verifier is the code challenge (RFC 7636). The client agent
    /// and its grant are current, the grant deadline did not pass, and the grant binds the version of `policy`. The
    /// resource is `resource`, which must be an audience of the grant, or the only audience of the grant.
    ///
    /// The token names the authority, the audience of the resource, the client agent, its owner, and the revision of
    /// its grant, with the purpose [`purpose`] and no `cnf` key. It ends at the earlier of [`grant::LIFETIME_DEFAULT`]
    /// after its issue and the grant deadline. `driver` gives its serial. The proposal reads the code, the identity, the
    /// grant, and the policy version, and writes the code again as used and the issuance record of the token. Its
    /// operation identity is a digest of the code, so two exchanges of one code commit at most once. Its audit names the
    /// agent and its owner.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed lookup, one read of two keys, and the commit.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`], [`Error::GrantType`], [`Error::Client`], [`Error::Code`], [`Error::Redirect`],
    /// [`Error::Verifier`], and [`Error::Target`] for the request. [`Error::Grant`] with [`grant::Error::NotEnrolled`]
    /// or [`grant::Error::NoGrant`] if a revocation ended the client agent or its grant, [`grant::Error::Expired`]
    /// after the grant deadline, and [`grant::Error::Policy`] for another policy version. [`Error::Credential`] if
    /// `issuer` signs no credential, [`Error::Jwt`] if its algorithm has no JOSE name, [`Error::Record`] for a record
    /// with no valid form, [`Error::Time`] for a reading with no bound, [`Error::Driver`] if the driver gives no
    /// serial, [`Error::Transition`] for the proposal, and [`Failure::Store`] if a read fails.
    pub async fn exchange<S: Store>(
        &self,
        store: &mut S,
        body: &[u8],
        issuer: &Handle,
        policy: &(impl Policy + ?Sized),
        now: Reading,
        driver: &mut Driver,
    ) -> Result<Exchange, Failure<S::Error>> {
        let latest = now.latest().map_err(Error::Time)?;
        let names = [
            "grant_type",
            "code",
            "redirect_uri",
            "client_id",
            "code_verifier",
            "resource",
        ];
        let [grant_type, code, redirect_uri, client, verifier, resource] =
            form::parameters(body, names, REQUEST_BYTES_MAX).ok_or(Error::Malformed)?;
        (form::text(&grant_type) == Some("authorization_code")).ok_or(Error::GrantType)?;
        let client = form::text(&client)
            .and_then(|id| self.client(id))
            .ok_or(Error::Client)?;
        let value = form::text(&code).and_then(digest).ok_or(Error::Code)?;
        let authority = &self.grants.authority;
        let key = code_key(authority, &value);
        let record = store.read(&key).await.map_err(Failure::Store)?.ok_or(Error::Code)?;
        let end = record.end.ok_or(Error::Record)?;
        (latest < end).ok_or(Error::Code)?;
        let mut code = Code::parse(&record.data, self.grants.limits).ok_or(Error::Record)?;
        if code.used {
            return self.reused(store, &value, key, &record, &code, now).await;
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
        let (identity_key, grant_key) = self.keys(&code);
        let [identity, record_of_grant] = store
            .read_keys([&identity_key, &grant_key])
            .await
            .map_err(Failure::Store)?;
        let identity = identity.ok_or(Error::Grant(grant::Error::NotEnrolled))?;
        let current = Identity::parse(&code.agent, &identity, self.grants.limits).ok_or(Error::Record)?;
        let holder = Holder::Client(client.id.as_str().into());
        (current.holder == holder && current.owner == code.owner).ok_or(Error::Record)?;
        let record_of_grant = record_of_grant.ok_or(Error::Grant(grant::Error::NoGrant))?;
        let grant = Grant::parse(&record_of_grant, self.grants.limits)
            .filter(|grant| grant.agent == code.agent && grant.owner == code.owner)
            .ok_or(Error::Record)?;
        (latest < grant.deadline).ok_or(Error::Grant(grant::Error::Expired))?;
        (*policy.version() == grant.policy).ok_or(Error::Grant(grant::Error::Policy))?;
        let resource = self.target(form::text(&resource), &grant).ok_or(Error::Target)?;
        let issued = Duration::from_secs(now.estimate().as_secs());
        let expires = issued.saturating_add(grant::LIFETIME_DEFAULT).min(grant.deadline);
        let serial = Serial(driver.allocate().map_err(Error::Driver)?);
        let claims = Claims::new(
            authority.clone(),
            resource.audience.clone(),
            Subject::Agent {
                agent: code.agent.clone(),
                owner: code.owner.clone(),
                revision: grant.revision,
            },
            purpose(),
            serial,
            expires,
        );
        let operation = operation(TOKEN_FORM, authority, &value);
        let request = Value::Array(vec![
            authority.to_cbor(),
            Value::Bytes(key.as_bytes()),
            Value::Text(&resource.uri),
        ]);
        let mut proposal = self.proposal(operation, TOKEN, &request, &code, now)?;
        let reads = [
            Dependency::Version(key.clone(), record.version.clone()),
            Dependency::Version(identity_key, identity.version),
            Dependency::Version(grant_key, record_of_grant.version),
            Dependency::Policy(grant.policy.clone()),
        ];
        reads
            .into_iter()
            .try_for_each(|read| proposal.read(read))
            .map_err(Error::Transition)?;
        code.used = true;
        proposal
            .change(Change::Write {
                key,
                version: code.version(authority, 2),
                end: Some(end),
                data: code.form(),
            })
            .map_err(Error::Transition)?;
        proposal.until(end.min(grant.deadline));
        let key = issuer.trusted().ok_or(Error::Credential(credential::Error::Profile))?;
        let details = details(&grant.permissions);
        let scope = self.scope_of(&grant.permissions);
        let unsigned = match resource.format {
            Format::Native => {
                let draft = credential::Draft::credential(&key, &claims, None, now).map_err(Error::Credential)?;
                draft.record(&mut proposal).map_err(Error::Transition)?;
                Unsigned::Native(draft)
            }
            Format::Jwt => {
                let issuance = Issuance::new(&claims, expires.as_secs());
                issuance.record(&mut proposal).map_err(Error::Transition)?;
                let payload = self.payload(&claims, &code, resource, client.id.as_str(), &scope, &details, issued);
                let input = jose::signing_input(key.algorithm(), None, Some("at+jwt"), &payload).map_err(Error::Jwt)?;
                Unsigned::Jwt { input, key, issuance }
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
        })))
    }

    /// The exchange of the code `value` at `key`, of the record `record`, that its first exchange used: a proposal that
    /// ends the client agent, its entry, and the grant of the code. It reads the code at its version, so it commits only while the
    /// code is open.
    async fn reused<S: Store>(
        &self,
        store: &mut S,
        value: &[u8; 32],
        key: Key,
        record: &Record,
        code: &Code,
        now: Reading,
    ) -> Result<Exchange, Failure<S::Error>> {
        let (identity_key, grant_key) = self.keys(code);
        let [identity, record_of_grant] = store
            .read_keys([&identity_key, &grant_key])
            .await
            .map_err(Failure::Store)?;
        (identity.is_some() || record_of_grant.is_some()).ok_or(Error::Code)?;
        let authority = &self.grants.authority;
        let entry_key = grant::entry_key(authority, &code.owner, &code.agent);
        let entry = store.read(&entry_key).await.map_err(Failure::Store)?;
        let request = Value::Array(vec![authority.to_cbor(), Value::Bytes(key.as_bytes())]);
        let operation = operation(REUSE_FORM, authority, value);
        let mut proposal = self.proposal(operation, REUSE, &request, code, now)?;
        proposal
            .read(Dependency::Version(key, record.version.clone()))
            .map_err(Error::Transition)?;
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
        proposal.until(record.end.ok_or(Error::Record)?);
        Ok(Exchange::Reused(Box::new(proposal), Plan::default()))
    }

    /// The keys of the identity record and of the grant record of the client agent of `code`.
    fn keys(&self, code: &Code) -> (Key, Key) {
        (
            self.grants.agents.identity_key(&code.agent),
            grant::key(&self.grants.authority, &code.owner, &code.agent),
        )
    }

    /// The proposal of the client agent of `code` for `action` with `request`, which names its owner.
    fn proposal(
        &self,
        operation: OperationId,
        action: &str,
        request: &Value<'_>,
        code: &Code,
        now: Reading,
    ) -> Result<Proposal, Error> {
        let audit = Audit {
            actor: Principal::Agent(code.agent.clone()),
            action: Id::new("rsauthnz", action).expect("each action of this module is a valid identifier"),
            time: now,
        };
        let mut proposal = Proposal::start(operation, audit, request, self.grants.limits).map_err(Error::Transition)?;
        proposal.attribute(code.owner.clone());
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
    /// `code`, issued at `issued` to the client `client`: `iss`, `sub` (the owner), `aud` (the resource URI), `exp`, `iat`, `jti` (the serial),
    /// `client_id`, `act` (the agent, RFC 8693), `scope`, and `authorization_details`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the claims, the code, the resource, the client, the scope, the details, and the issue time are each one input of the claims"
    )]
    fn payload(
        &self,
        claims: &Claims,
        code: &Code,
        resource: &Resource,
        client: &str,
        scope: &str,
        details: &[(String, Vec<String>)],
        issued: Duration,
    ) -> Vec<u8> {
        let (agent, owner) = (code.agent.to_string(), code.owner.to_string());
        let texts = self.issuer.len() + resource.uri.len() + client.len() + scope.len() + agent.len() + owner.len();
        let mut out = vec![0; 256 + 6 * texts + details_bytes(details)];
        let len = json::write(&mut out, |place| {
            place.object(|body| {
                body.member("iss").str(&self.issuer)?;
                body.member("sub").str(&owner)?;
                body.member("aud").str(&resource.uri)?;
                body.member("exp").u64(claims.expires.as_secs())?;
                body.member("iat").u64(issued.as_secs())?;
                body.member("jti").str(&claims.serial.0.to_string())?;
                body.member("client_id").str(client)?;
                body.member("act").object(|act| act.member("sub").str(&agent))?;
                if !scope.is_empty() {
                    body.member("scope").str(scope)?;
                }
                write_details(body.member("authorization_details"), details)
            })
        })
        .expect("the claims fit their buffer");
        out.truncate(len);
        out
    }
}

/// The operation identity of the domain `form` for the code `value` of `authority`: the SHA-256 digest of
/// `[form, authority, value]`.
fn operation(form: &str, authority: &Id<crate::id::Authority>, value: &[u8; 32]) -> OperationId {
    let digest = crypto::sha256(&encode(&[Value::Text(form), authority.to_cbor(), Value::Bytes(value)]));
    OperationId::new(&digest).expect("a digest of 32 bytes is a valid operation identity")
}
