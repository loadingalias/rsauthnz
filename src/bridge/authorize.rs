//! The authorization endpoint: the check of a request, the approval of the human, and the redirect to the client.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use rscodec::base64::Profile::Url;
use rscodec::json::{self, Profile::Rfc8259, Slot};
use rscrypto::ChaCha20Rng;

use super::{
    Bridge, Client, DETAILS_TYPE, Document, Error, Failure, REQUEST_BYTES_MAX, Resource, STATE_BYTES_MAX, encode, id,
    redirect_of, release,
};
use crate::account::Fresh;
use crate::agent::{Agents, Anchor, Holder, Identity, Route};
use crate::authz::{self, Policy};
use crate::cbor::{self, Value};
use crate::clear::cleared;
use crate::credential::Release;
use crate::crypto;
use crate::form::{self, Form};
use crate::grant::{self, Permission};
use crate::id::{Action, Agent, Authority, AuthorityVersion, Human, Id, Principal, Resource as ResourceId};
use crate::limits::Limits;
use crate::store::driver::{Driver, Plan};
use crate::store::{self, Kind, Store};
use crate::time::{Reading, TimeError};
use crate::transition::{self, Audit, Change, Dependency, Key, OperationId, Outcome, Prepared, Proposal};

/// The first item of the record form of an authorization code, and the domain of its key.
pub(super) const CODE_FORM: &str = "rsauthnz.bridge.code.1";

/// The action of the audit record of an approval.
const APPROVE: &str = "bridge.approve";

/// The limits of the authorization details of a request: an array of objects, each with an array of actions.
const DETAILS: json::Limits = json::Limits {
    input_bytes_max: 4096,
    depth_max: 3,
    string_bytes_max: 256,
    members_max: 8,
    elements_max: 64,
    number_digits_max: 0,
};

/// The slots of the reader of the authorization details: each open container, and each key of the open object.
const SLOTS: usize = 3 + 8;

/// An action that a client asks for: from a scope value, with no resource, or from authorization details, with the
/// resource that they name. The consent page shows it, and the human chooses the permissions of the grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Requested {
    /// The resource that the authorization details name, or `None` for a scope value.
    pub resource: Option<Id<ResourceId>>,
    /// The action.
    pub action: Id<Action>,
}

/// A checked authorization request, which the consent page shows to the signed-in human ([`Bridge::authorization`]).
#[derive(Clone)]
pub struct Authorization {
    client: Client,
    described: Option<Box<str>>,
    redirect: Box<str>,
    state: Option<Box<str>>,
    challenge: [u8; 32],
    resource: Resource,
    requested: Vec<Requested>,
    issuer: Box<str>,
}

impl Authorization {
    /// The client of the request.
    #[must_use]
    pub const fn client(&self) -> &Client {
        &self.client
    }

    /// The host of the URL of the metadata document of a client that describes itself ([`Document::host`]), or `None`
    /// for a configured client. The name of such a client is its own claim, so the consent page shows this host beside
    /// it.
    #[must_use]
    pub fn described(&self) -> Option<&str> {
        self.described.as_deref()
    }

    /// The resource of the request: the only audience of its grant.
    #[must_use]
    pub const fn resource(&self) -> &Resource {
        &self.resource
    }

    /// The actions that the client asks for, in the order of the request.
    #[must_use]
    pub fn requested(&self) -> &[Requested] {
        &self.requested
    }

    /// The redirect to the client when the human declines: the error `access_denied`, with the state and the issuer.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn deny(&self) -> String {
        redirect(
            &self.redirect,
            &[("error", "access_denied")],
            self.state.as_deref(),
            &self.issuer,
        )
    }
}

// The state belongs to the client, so the output shows only whether the request has one.
impl fmt::Debug for Authorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authorization")
            .field("client", &self.client.id)
            .field("described", &self.described)
            .field("redirect", &self.redirect)
            .field("state", &self.state.is_some())
            .field("resource", &self.resource.uri)
            .field("requested", &self.requested)
            .finish_non_exhaustive()
    }
}

/// Why an authorization request refused, and where its answer goes (RFC 6749, section 4.1.2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Show the error to the human, and redirect nowhere: the request has no form, or its client or redirect URI is
    /// not known, so no redirect is safe.
    Show(Error),
    /// Redirect the browser to `location`: the redirect URI of the client, with the code of the error, the state, and
    /// the issuer.
    Redirect {
        /// The cause.
        error: Error,
        /// The redirect.
        location: String,
    },
}

/// The approval of an authorization request that waits for its commit ([`Bridge::approve`]). It holds no code, only
/// the digest of its code, so it releases only that code ([`Self::release`]).
#[derive(Debug)]
pub struct Approved {
    operation: OperationId,
    digest: [u8; 32],
    agent: Id<Agent>,
    redirect: Box<str>,
    state: Option<Box<str>>,
    issuer: Box<str>,
}

impl Approved {
    /// The client agent that the commit writes.
    #[must_use]
    pub const fn agent(&self) -> &Id<Agent> {
        &self.agent
    }

    /// The redirect to the client that the accepted commit of the approval releases: the redirect URI with the code,
    /// the state, and the issuer (RFC 9207). Each other outcome gives no code.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// The errors of [`credential::Awaiting::release`](crate::credential::Awaiting::release). After
    /// [`Release::Unknown`], show the current state of the access of the human, and never approve again by itself.
    pub fn release(self, outcome: Outcome) -> Result<String, Release> {
        let code = release(outcome, &self.operation, &self.digest)?;
        let code = core::str::from_utf8(&code).map_err(|_| Release::Operation)?;
        Ok(redirect(
            &self.redirect,
            &[("code", code)],
            self.state.as_deref(),
            &self.issuer,
        ))
    }
}

impl Bridge {
    /// Checks the authorization request of the query `query` of the authorization endpoint, with no `?`. In order: the
    /// query is form encoding within [`REQUEST_BYTES_MAX`], the client is a configured client or the client of
    /// `document`, its metadata document ([`Self::document_url`]), and `redirect_uri` is one of its redirect URIs. A
    /// loopback IP literal matches with any port (RFC 8252, section 7.3). Each later refusal redirects to the client: `response_type` is `code`, the code
    /// challenge has the method `S256` (RFC 7636), `resource` names one configured resource (RFC 8707), each value of
    /// `scope` is a configured scope, and `authorization_details` holds objects of [`DETAILS_TYPE`] (RFC 9396). The
    /// actions that the client asks for are at most [`Limits::permissions`]. Show the [`Authorization`] on the consent
    /// page to a signed-in human.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Refusal::Show`] with [`Error::Malformed`], [`Error::Client`], or [`Error::Redirect`]. [`Refusal::Redirect`]
    /// with [`Error::Malformed`] for a `state` longer than [`STATE_BYTES_MAX`], [`Error::ResponseType`],
    /// [`Error::Challenge`], [`Error::Target`], [`Error::Scope`], or [`Error::Details`].
    pub fn authorization(&self, query: &str, document: Option<&Document>) -> Result<Authorization, Refusal> {
        let names = [
            "response_type",
            "client_id",
            "redirect_uri",
            "state",
            "code_challenge",
            "code_challenge_method",
            "resource",
            "scope",
            "authorization_details",
        ];
        let [
            response_type,
            client,
            redirect_uri,
            state,
            challenge,
            method,
            resource,
            scope,
            details,
        ] = form::parameters(query.as_bytes(), names, REQUEST_BYTES_MAX).ok_or(Refusal::Show(Error::Malformed))?;
        let (client, document) = form::text(&client)
            .and_then(|client| self.resolve(client, document))
            .ok_or(Refusal::Show(Error::Client))?;
        let target = form::text(&redirect_uri)
            .filter(|uri| redirect_of(&client.redirects, uri))
            .ok_or(Refusal::Show(Error::Redirect))?;
        let state_valid = state.as_ref().is_none_or(|state| state.len() <= STATE_BYTES_MAX);
        let state = state.filter(|_| state_valid);
        let refuse = |error: Error| Refusal::Redirect {
            error,
            location: redirect(target, &[("error", error.code())], form::text(&state), &self.issuer),
        };
        if !state_valid {
            return Err(refuse(Error::Malformed));
        }
        if form::text(&response_type) != Some("code") {
            return Err(refuse(Error::ResponseType));
        }
        let challenge = challenge
            .filter(|_| form::text(&method) == Some("S256"))
            .and_then(|challenge| digest(challenge.as_str()))
            .ok_or_else(|| refuse(Error::Challenge))?;
        let resource = form::text(&resource)
            .and_then(|uri| self.resource(uri))
            .ok_or_else(|| refuse(Error::Target))?;
        let mut requested = Vec::new();
        for name in form::text(&scope)
            .unwrap_or_default()
            .split(' ')
            .filter(|name| !name.is_empty())
        {
            let scope = self
                .scopes
                .iter()
                .find(|scope| scope.name == name)
                .ok_or_else(|| refuse(Error::Scope))?;
            requested.push(Requested {
                resource: None,
                action: scope.action.clone(),
            });
        }
        if let Some(details) = details {
            read_details(details.as_str(), &mut requested).ok_or_else(|| refuse(Error::Details))?;
        }
        if requested.len() > self.grants.limits.permissions {
            return Err(refuse(Error::Details));
        }
        Ok(Authorization {
            client: client.clone(),
            described: document.map(|document| document.host().into()),
            redirect: target.into(),
            state: state.map(|state| state.as_str().into()),
            challenge,
            resource: resource.clone(),
            requested,
            issuer: self.issuer.clone(),
        })
    }

    /// Proposes the approval of `authorization` by the human of `fresh`: the grant of `permissions` at the resource of
    /// the request until `deadline`. The grant keeps only the permissions that `policy` permits the human now, and
    /// binds the policy version. One commit writes a new client agent of the client, owned by the human
    /// ([`crate::agent::Holder::Client`]) that binds `anchor`, the anchor of the agents of the human
    /// ([`Agents::anchor`](crate::agent::Agents::anchor)), its grant at a revision from `driver`, and an authorization
    /// code that ends
    /// after [`CODE_LIFETIME`](super::CODE_LIFETIME). The code binds the client, the redirect URI, and the code
    /// challenge. Give the outcome of the commit to [`Approved::release`] for the redirect to the client. When the
    /// human declines, redirect to [`Authorization::deny`] and commit nothing.
    ///
    /// The code pays for no anchor: its exchange writes no journal entry, and a restore ends each code.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One policy decision for each permission, with one read for
    /// each step of a decision that reads records, and the commit.
    ///
    /// # Errors
    ///
    /// [`Error::Grant`] with the errors of [`grant::Grants::issue`] for the draft and the policy. [`Error::Time`] if a
    /// time overflows, [`Error::Driver`] if the driver gives no revision, and [`Error::Transition`] for the proposal.
    /// [`Failure::Store`] if a read fails.
    #[expect(clippy::too_many_arguments, reason = "each argument is one input of one approval")]
    pub async fn approve<S: Store>(
        &self,
        store: &mut S,
        fresh: &Fresh,
        authorization: &Authorization,
        permissions: &[Permission],
        deadline: Duration,
        policy: &(impl Policy + ?Sized),
        anchor: &Anchor,
        now: Reading,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan, Approved), Failure<S::Error>> {
        let owner = fresh.account();
        let audiences = [authorization.resource.audience.clone()];
        let draft = grant::Draft {
            audiences: &audiences,
            permissions,
            deadline,
            allowance: None,
        };
        let deadline = self.grants.deadline(&draft, now).map_err(Error::Grant)?;
        let permitted = self.grants.permitted(store, owner, &draft, policy, now).await;
        let (permitted, reads) = permitted.map_err(grant_failure)?;
        let client = &authorization.client;
        let held = self.client_agent(store, owner, client, anchor, now, driver).await?;
        let identity = held.identity();
        let revising = self
            .grants
            .revising(store, owner, &identity.agent, permitted, deadline, now, driver)
            .await
            .map_err(grant_failure)?;
        let audit = Audit {
            actor: Principal::Human(owner.clone()),
            action: Id::new("rsauthnz", APPROVE).expect("the action is a valid identifier"),
            time: now,
        };
        let request = Value::Array(vec![
            self.grants.authority.to_cbor(),
            identity.agent.to_cbor(),
            Value::Text(&client.id),
            Value::Text(&authorization.resource.uri),
        ]);
        let operation = OperationId::random(random);
        let mut proposal =
            Proposal::new(operation.clone(), audit, &request, self.grants.limits).map_err(Error::Transition)?;
        fresh.gate(&mut proposal).map_err(Error::Transition)?;
        authz::dependencies(&reads)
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
        let (_, plan) = revised.await.map_err(grant_failure)?;
        // The code: 32 random bytes, its text in an allocation of its exact length that the artifact keeps and clears,
        // the key of its record, and the digest that releases it.
        let (key, text, digest) = cleared(|| {
            let mut value = [0; 32];
            random.fill_bytes(&mut value);
            let mut text = vec![0; 43];
            Url.encode(&value, &mut text)
                .expect("32 bytes have 43 base64url characters");
            let digest = crypto::sha256(&text);
            (code_key(&self.grants.authority, &value), text, digest)
        });
        let code = Code {
            client: client.id.as_str().into(),
            redirect: authorization.redirect.clone(),
            challenge: authorization.challenge,
            agent: identity.agent.clone(),
            owner: owner.clone(),
            used: false,
        };
        let end = now
            .estimate()
            .checked_add(super::CODE_LIFETIME)
            .ok_or(Error::Time(TimeError::Overflow))?;
        let version = code.version(&self.grants.authority, 1);
        proposal
            .read(Dependency::Absent(key.clone()))
            .map_err(Error::Transition)?;
        proposal
            .change(Change::Write {
                key: key.clone(),
                version: version.clone(),
                end: Some(end),
                data: code.form(),
            })
            .map_err(Error::Transition)?;
        proposal
            .prepare(Prepared::new(text, key, version))
            .map_err(Error::Transition)?;
        let approved = Approved {
            operation,
            digest,
            agent: identity.agent.clone(),
            redirect: authorization.redirect.clone(),
            state: authorization.state.clone(),
            issuer: self.issuer.clone(),
        };
        Ok((proposal, plan, approved))
    }

    /// The client agent of `client` for `owner` before an approval under `anchor` ([`Agents::client_agent`]): its live
    /// identity, or a new identity whose stamp from `driver` is above each version of its identity and its entry. A
    /// revocation ends both records, and a stop of the owner leaves them under the ended anchor.
    ///
    /// # Errors
    ///
    /// [`Error::Record`] for a record with no valid form, or an identity without its entry. [`Error::Driver`] if the
    /// driver gives no stamp, and [`Failure::Store`] if the read fails.
    pub(super) async fn client_agent<S: Store>(
        &self,
        store: &mut S,
        owner: &Id<Human>,
        client: &Client,
        anchor: &Anchor,
        now: Reading,
        driver: &mut Driver,
    ) -> Result<ClientAgent, Failure<S::Error>> {
        let agents = &self.grants.agents;
        let agent = agents.client_agent(owner, &client.id);
        let identity_key = agents.identity_key(&agent);
        let entry_key = grant::entry_key(&self.grants.authority, owner, &agent);
        let keys = [
            &identity_key,
            &store::ended_key(&identity_key),
            &entry_key,
            &store::ended_key(&entry_key),
        ];
        let [identity, identity_dead, entry, entry_dead] = store.read_keys(keys).await.map_err(Failure::Store)?;
        if let Some(record) = &identity {
            let current = Identity::parse(&agent, record, self.grants.limits).ok_or(Error::Record)?;
            let holder = Holder::Client(client.id.as_str().into());
            let live = matches!(anchor, Anchor::Current(version) if current.anchor == *version);
            if live && current.holder == holder && current.owner == *owner {
                return Ok(ClientAgent::Live(current, record.version.clone()));
            }
        }
        for record in [&identity, &identity_dead, &entry, &entry_dead].into_iter().flatten() {
            driver.observe(&record.version);
        }
        let stamp = driver.allocate().map_err(Error::Driver)?;
        let created = agents.client(owner, &client.id, &client.name, anchor, now, stamp);
        let previous = match (identity, entry) {
            (Some(identity), Some(entry)) => Some([identity.version, entry.version]),
            (None, None) => None,
            _ => return Err(Error::Record.into()),
        };
        Ok(ClientAgent::New(created, previous))
    }
}

/// The client agent of an owner and a client before an approval ([`Bridge::client_agent`]).
pub(super) enum ClientAgent {
    /// The identity is live under the current anchor, at the version of its record.
    Live(Identity, AuthorityVersion),
    /// A new identity, over the versions of the identity record and the entry record that a stop left, or over none.
    New(Identity, Option<[AuthorityVersion; 2]>),
}

impl ClientAgent {
    /// The identity of the client agent.
    pub(super) const fn identity(&self) -> &Identity {
        match self {
            Self::Live(identity, _) | Self::New(identity, _) => identity,
        }
    }

    /// Adds to `proposal` the identity under `anchor`: the read of a live identity and of its anchor at their versions,
    /// or the bind of a new one ([`Agents::bind_over`]).
    pub(super) fn bind(
        &self,
        agents: &Agents,
        proposal: &mut Proposal,
        anchor: &Anchor,
    ) -> Result<(), transition::Error> {
        match self {
            Self::Live(identity, version) => {
                proposal.read(Dependency::Version(
                    agents.identity_key(&identity.agent),
                    version.clone(),
                ))?;
                let anchor_key = agents.anchor_key(&identity.owner);
                proposal.read(Dependency::Version(anchor_key, anchor.version().clone()))
            }
            Self::New(identity, previous) => {
                let previous = previous.as_ref().map(|[identity, entry]| [identity, entry]);
                agents.bind_over(proposal, identity, Route::Client, anchor, previous)
            }
        }
    }
}

/// The failure of a grant step as a failure of the bridge.
pub(super) fn grant_failure<E>(failure: crate::store::Failure<grant::Error, E>) -> Failure<E> {
    match failure {
        crate::store::Failure::Refused(error) => Failure::Refused(Error::Grant(error)),
        crate::store::Failure::Store(error) => Failure::Store(error),
    }
}

/// An authorization code record: `["rsauthnz.bridge.code.1", client, redirect, challenge, agent, owner, used]`. Its
/// exchange writes it again as used, so a second use finds the grant to revoke until the code ends.
pub(super) struct Code {
    pub(super) client: Box<str>,
    pub(super) redirect: Box<str>,
    pub(super) challenge: [u8; 32],
    pub(super) agent: Id<Agent>,
    pub(super) owner: Id<Human>,
    pub(super) used: bool,
}

impl Code {
    /// The record form.
    pub(super) fn form(&self) -> Box<[u8]> {
        encode(&[
            Value::Text(CODE_FORM),
            Value::Text(&self.client),
            Value::Text(&self.redirect),
            Value::Bytes(&self.challenge),
            self.agent.to_cbor(),
            self.owner.to_cbor(),
            Value::Bool(self.used),
        ])
        .into_boxed_slice()
    }

    /// The code of the record form `data` within `limits`, or `None` for another form.
    pub(super) fn parse(data: &[u8], limits: Limits) -> Option<Self> {
        let value = cbor::decode(data, limits).ok()?;
        let Value::Array(items) = &value else {
            return None;
        };
        let [
            Value::Text(CODE_FORM),
            Value::Text(client),
            Value::Text(redirect),
            Value::Bytes(challenge),
            agent,
            owner,
            Value::Bool(used),
        ] = items.as_slice()
        else {
            return None;
        };
        Some(Self {
            client: (*client).into(),
            redirect: (*redirect).into(),
            challenge: (*challenge).try_into().ok()?,
            agent: Id::from_cbor(agent).ok()?,
            owner: Id::from_cbor(owner).ok()?,
            used: *used,
        })
    }

    /// The version `count` of the record under `authority`: the count, then the digest of the form. Thus each version
    /// is unique.
    pub(super) fn version(&self, authority: &Id<Authority>, count: u64) -> AuthorityVersion {
        let digest = crypto::sha256(&self.form());
        AuthorityVersion::new(authority.clone(), &[count.to_be_bytes().as_slice(), &digest].concat())
            .expect("a coordinate of 40 bytes is valid")
    }
}

/// The key of the record of the code `value` under `authority`: [`Kind::BridgeCode`] with the SHA-256 digest of
/// `["rsauthnz.bridge.code.1", authority, value]`.
pub(super) fn code_key(authority: &Id<Authority>, value: &[u8; 32]) -> Key {
    let digest = crypto::sha256(&encode(&[
        Value::Text(CODE_FORM),
        authority.to_cbor(),
        Value::Bytes(value),
    ]));
    Kind::BridgeCode.key(&digest).expect("a key of 33 bytes is valid")
}

/// The 32 bytes of the base64url text `text` of 43 characters, or `None`.
pub(super) fn digest(text: &str) -> Option<[u8; 32]> {
    (text.len() == 43).then_some(())?;
    let mut out = [0; 32];
    Url.decode(text.as_bytes(), &mut out).ok()?;
    Some(out)
}

/// The address `base` with the parameters `pairs`, `state`, and `iss` in its query.
fn redirect(base: &str, pairs: &[(&str, &str)], state: Option<&str>, issuer: &str) -> String {
    let mut start = String::from(base);
    if !base.ends_with(['?', '&']) {
        start.push(if base.contains('?') { '&' } else { '?' });
    }
    let mut form = Form::new(start);
    for (name, value) in pairs {
        form.pair(name, value);
    }
    if let Some(state) = state {
        form.pair("state", state);
    }
    form.pair("iss", issuer);
    form.into_string()
}

/// Adds to `requested` the actions of the authorization details `text`: an array of objects of [`DETAILS_TYPE`], each
/// with an optional `identifier` of a resource and an array of `actions`. `None` if `text` is not of this form.
fn read_details(text: &str, requested: &mut Vec<Requested>) -> Option<()> {
    let mut scratch = [Slot::EMPTY; SLOTS];
    let read = json::read(text.as_bytes(), &DETAILS, Rfc8259, &mut scratch, |reader| {
        let mut found = Vec::new();
        let mut items = reader.value().elements()?;
        while let Some(item) = items.next()? {
            let (mut typed, mut resource, mut actions) = (false, None, Vec::new());
            let mut members = item.members()?;
            while let Some((name, value)) = members.next()? {
                if name == "type" {
                    typed = value.str()? == DETAILS_TYPE;
                } else if name == "identifier" {
                    resource = Some(crate::agent::text(value.str()?)?);
                } else if name == "actions" {
                    let mut elements = value.elements()?;
                    while let Some(action) = elements.next()? {
                        actions.push(crate::agent::text(action.str()?)?);
                    }
                }
            }
            found.push((typed, resource, actions));
        }
        Ok(found)
    })
    .ok()?;
    for (typed, resource, actions) in read {
        typed.then_some(())?;
        let resource = resource.map(|text| id(&text)).map_or(Some(None), |id| id.map(Some))?;
        (!actions.is_empty()).then_some(())?;
        for action in actions {
            requested.push(Requested {
                resource: resource.clone(),
                action: id(&action)?,
            });
        }
    }
    Some(())
}
