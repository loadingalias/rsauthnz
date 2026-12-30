//! Provider sign-in. Only the host performs I/O. No fetch holds a driver or an issuer lock.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::pin::Pin;
use core::time::Duration;
use std::sync::{Mutex, PoisonError};

use rscrypto::SecretVec;

use super::{Auth, Builder, Error, SignUp, authority, manage, site_id};
use crate::account::{Account, FRESH_MAX, Fresh, Link, Name};
use crate::approval::{self, Field, FieldKind, FieldValue, Operation, Type};
use crate::authz::Granted;
use crate::cbor::Value;
use crate::client::Client;
use crate::custody::Custody;
use crate::grant::Permission;
use crate::id::{AuthorityVersion, Human, Id, Principal};
use crate::oidc::{self, Authorization, Binding, Callback, FetchError, Fetched, Intent, Issuer, Purpose, Refresh};
use crate::passkey::{self, User};
use crate::session::{Access, Identifier, Opened, Revoker};
use crate::store::driver::Plan;
use crate::store::{self, Journal, Kind, Store};
use crate::time::Reading;
use crate::transition::{Audit, Dependency, OperationId, Outcome, Proposal, Recovery};

/// The namespace of the provider calls of agents ([`Auth::provider_call`]). A permission has the HTTP method as its
/// action, such as `rsauthnz.provider:GET`, and the issuer as its resource, such as
/// `rsauthnz.provider:https://accounts.google.com`. The unit of its budget is `rsauthnz.provider:call`.
pub const PROVIDER: &str = "rsauthnz.provider";

/// The fields of an agent that a provider API receives. No other field can change the method or the authorization.
const REQUEST_FIELDS: [&str; 7] = [
    "accept",
    "content-type",
    "idempotency-key",
    "if-match",
    "if-none-match",
    "prefer",
    "range",
];

/// The fields of a provider API that an agent receives, with each name that contains `ratelimit`.
const REPLY_FIELDS: [&str; 8] = [
    "content-range",
    "content-type",
    "etag",
    "last-modified",
    "link",
    "location",
    "preference-applied",
    "retry-after",
];

/// One HTTPS request to an identity provider. Use no cookies, redirects or automatic retries.
#[derive(Debug)]
pub enum ProviderRequest<'a> {
    /// Get the discovery document, federation statement or key set at this address.
    Get(&'a str),
    /// Post each field of [`oidc::Request`]. Send `Accept: application/json` for a token response.
    Post(&'a oidc::Request),
    /// Send one HTTPS GET to `url()` with `authorization()`. Ask for JSON. Never forward the header.
    UserInfo(&'a oidc::UserInfo<'a>),
    /// Send the call with the headers of the request, and give the fields of the reply with
    /// [`ProviderReply::with_fields`]. Stop at [`API_BYTES_MAX`](oidc::API_BYTES_MAX) bytes of the reply. Add a field
    /// that the API needs, such as its version.
    Api(&'a oidc::ApiCall<'a>, &'a oidc::ApiRequest),
}

/// The complete response of a provider. A token response can contain secrets.
pub struct ProviderReply {
    status: u16,
    fields: Vec<(String, String)>,
    body: SecretVec,
    nonce: Option<String>,
    presented: Option<oidc::Presented>,
}

impl ProviderReply {
    /// Give the status, the complete decoded body and the single `DPoP-Nonce` field, if present.
    /// A truncated or oversized body is a [`FetchError`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn new(status: u16, body: Vec<u8>, nonce: Option<String>) -> Self {
        Self {
            status,
            fields: Vec::new(),
            body: SecretVec::from_vec(body),
            nonce,
            presented: None,
        }
    }

    /// Give the fields of the reply to a [`ProviderRequest::Api`], each name in lowercase. The reply keeps only the
    /// fields that an agent receives: the type, the range, the version, the links, the location and the rate limit.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn with_fields<'a>(mut self, fields: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let kept = fields
            .into_iter()
            .filter(|(name, _)| REPLY_FIELDS.contains(name) || name.contains("ratelimit"));
        self.fields = kept.map(|(name, value)| (name.into(), value.into())).collect();
        self
    }

    /// The HTTP status.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// The fields that [`Self::with_fields`] kept.
    #[must_use]
    pub fn fields(&self) -> &[(String, String)] {
        &self.fields
    }

    /// The complete body.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn into_body(self) -> Vec<u8> {
        self.body.into_unprotected_vec()
    }

    /// Report the actual client certificate on the TLS connection that gave this reply.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn with_certificate(mut self, presented: oidc::Presented) -> Self {
        self.presented = Some(presented);
        self
    }

    fn fetched(&self) -> Fetched<'_> {
        Fetched {
            status: self.status,
            body: self.body.as_bytes(),
            presented: self.presented,
        }
    }
}

impl fmt::Debug for ProviderReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderReply")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// One bounded request of the host. Its deadline includes the body.
pub type ProviderFetch<'a> = Pin<Box<dyn Future<Output = Result<ProviderReply, FetchError>> + Send + 'a>>;

/// The time that a request has to sign the next Entity Configuration, while the last one still serves.
const ENTITY_SIGNING: Duration = Duration::from_secs(10);

/// The signed Entity Configuration that serves, the time from which a request signs the next one, and its end.
#[derive(Default)]
struct Signed {
    statement: Arc<str>,
    due: Duration,
    end: Duration,
}

pub(super) struct Providers {
    pub(super) rp: oidc::RelyingParty,
    entity: Option<(oidc::Entity, Mutex<Signed>)>,
    keys: Box<dyn Custody>,
    send: Box<dyn Fn(ProviderRequest<'_>) -> ProviderFetch<'_> + Send + Sync>,
}

impl fmt::Debug for Providers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.rp.fmt(f)
    }
}

impl Builder {
    /// Configure the identity providers of the site, the custody of their client keys and the HTTPS operation.
    /// Set the limits first. Give each issuer its own redirect URI. `send` enforces the egress policy, the byte
    /// limits and a deadline. It sends no cookies and follows no redirects. Only a complete answer gives a reply.
    /// Present the identity of [`oidc::Request::tls_identity`] and call [`ProviderReply::with_certificate`] when required.
    /// If the handshake cannot confirm that identity, stop before sending the request. Return [`FetchError::TlsIdentity`].
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). Checks the static keys or configured anchor keys of each issuer.
    ///
    /// # Errors
    ///
    /// The errors of [`oidc::Issuer::new`] and [`oidc::RelyingParty::new`].
    pub fn identity_providers(
        mut self,
        configs: &[oidc::Config<'_>],
        keys: impl Custody + 'static,
        send: impl Fn(ProviderRequest<'_>) -> ProviderFetch<'_> + Send + Sync + 'static,
    ) -> Result<Self, oidc::Error> {
        (1..=oidc::ISSUERS_MAX)
            .contains(&configs.len())
            .ok_or(oidc::Error::Config)?;
        let issuers = configs
            .iter()
            .map(|config| Issuer::new(config, self.limits))
            .collect::<Result<_, _>>()?;
        self.identity = Some(Box::new(Providers {
            rp: oidc::RelyingParty::new(authority(), issuers, self.limits)?,
            entity: None,
            keys: Box::new(keys),
            send: Box::new(send),
        }));
        Ok(self)
    }

    /// Require the UserInfo subject to match the verified ID token before a web sign-in, sign-up or link.
    /// Register the trusted HTTPS endpoint and up to 32 distinct scopes. The client adds `openid`.
    /// The host sends one [`ProviderRequest::UserInfo`] with a bearer token. The site saves no API grant.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`oidc::Error::Issuer`] for an unknown issuer. [`oidc::Error::Config`] for invalid or repeated settings,
    /// OAuth, a public client, DPoP, mutual TLS, FedCM or a provider API registration for the same issuer.
    pub fn provider_user_info(mut self, issuer: &str, endpoint: &str, scopes: &[&str]) -> Result<Self, oidc::Error> {
        self.identity
            .as_mut()
            .ok_or(oidc::Error::Issuer)?
            .rp
            .require_user_info(issuer, endpoint, scopes)?;
        Ok(self)
    }

    /// Allow scoped provider API sign-in for this issuer. Register one HTTPS origin without a path.
    /// Each of up to 32 distinct scopes has 1 to 64 OAuth scope characters. The engine adds `openid`, but not at GitHub.
    /// For a refresh token, register `offline_access` at a GitHub OAuth app, Microsoft Entra, Okta or Auth0. Google and a
    /// GitHub App need no scope for it.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`oidc::Error::Issuer`] for an unknown issuer. [`oidc::Error::Config`] for an invalid or repeated registration.
    pub fn provider_api(mut self, issuer: &str, origin: &str, scopes: &[&str]) -> Result<Self, oidc::Error> {
        self.identity
            .as_mut()
            .ok_or(oidc::Error::Issuer)?
            .rp
            .enable_api(issuer, origin, scopes)?;
        Ok(self)
    }

    /// Register the site at each provider with [`Metadata::Federation`](oidc::Metadata::Federation) by its signed Entity
    /// Configuration ([`Auth::entity_configuration`]), in place of a registration by hand. Call after
    /// [`Self::identity_providers`]. The client ID of these providers is the origin of the site, and one statement serves
    /// each of them, so their lists of ID token algorithms start with one algorithm. The build signs the first statement.
    /// It refuses other values with [`oidc::Error::Config`], also a client key in [`Entity::keys`](oidc::Entity::keys).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`oidc::Error::Issuer`] with no identity provider.
    pub fn federation_entity(mut self, entity: oidc::Entity) -> Result<Self, oidc::Error> {
        self.identity.as_mut().ok_or(oidc::Error::Issuer)?.entity = Some((entity, Mutex::default()));
        Ok(self)
    }

    /// Enable FedCM for sign-in to a linked account. Call after [`Self::identity_providers`].
    /// Use the HTTPS configuration URL of the provider. Sign-up and linking keep their redirect flow.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// The errors of [`oidc::RelyingParty::enable_fedcm`]. An issuer that requires a client key cannot opt in.
    pub fn fedcm(mut self, issuer: &str, config_url: &str) -> Result<Self, oidc::Error> {
        self.identity
            .as_mut()
            .ok_or(oidc::Error::Issuer)?
            .rp
            .enable_fedcm(issuer, config_url)?;
        Ok(self)
    }
}

/// The action that the login transaction binds to the browser.
#[derive(Debug)]
pub enum ProviderAction<'a> {
    /// Sign in with a linked identity.
    SignIn,
    /// Ask for consent to these configured scopes during code sign-in with a linked identity.
    Api(&'a [&'a str]),
    /// Claim this name for a new account, or sign in if the identity already has a link.
    SignUp(&'a Name),
    /// Link to the account of the current session.
    Link(&'a Access),
}

/// A committed login start. Keep the binding in an HTTP-only cookie or in native process memory.
/// Send the system browser to the address once.
pub struct ProviderStart {
    /// The secret of this browser.
    pub binding: Binding,
    /// The authorization address. It can hold the state of the request.
    pub address: String,
}

impl fmt::Debug for ProviderStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProviderStart(..)")
    }
}

impl Providers {
    /// Send a request that can have an effect. A lost reply gives `lost`: the provider can have received the request.
    async fn once(&self, request: ProviderRequest<'_>, lost: oidc::Error) -> Result<ProviderReply, oidc::Error> {
        (self.send)(request).await.map_err(|error| match error {
            FetchError::TlsIdentity => oidc::Error::Fetch(error),
            _ => lost,
        })
    }

    async fn install(
        &self,
        fetch: oidc::Fetch,
        clock: &(dyn Fn() -> Reading + Send + Sync),
    ) -> Result<(), oidc::Error> {
        let reply = (self.send)(ProviderRequest::Get(fetch.url())).await;
        self.rp.install(
            fetch,
            reply.as_ref().map(ProviderReply::fetched).map_err(|e| *e),
            clock(),
        )
    }

    /// Fetch each document that is due. A failed fetch refuses only when the installed documents do not serve.
    async fn refresh(&self, issuer: &str, clock: &(dyn Fn() -> Reading + Send + Sync)) -> Result<(), oidc::Error> {
        // One metadata resolution and one key set. Each step consumes one host fetch.
        let mut previous = None;
        for _ in 0..=oidc::FEDERATION_FETCHES_MAX {
            let Refresh::Fetch(fetch) = self.rp.refresh_after(issuer, clock(), previous)? else {
                break;
            };
            previous = Some(fetch.document);
            if let Err(error) = self.install(fetch, clock).await {
                return self.rp.serves(issuer, clock()).ok_or(error);
            }
        }
        Ok(())
    }
}

impl<S: Store + Journal + Clone> Auth<S> {
    /// The checked ID-JAG of the token request `body` of the JWT bearer grant ([`bridge::JWT_BEARER`]). Its `iss`
    /// before the check selects an issuer of [`Builder::enterprise`], and [`Issuer::verify_id_jag`] checks it for
    /// `bridge`. A key that the key set of the issuer lacks takes one key refresh and one more check.
    pub(super) async fn id_jag(
        &self,
        bridge: &crate::bridge::Bridge,
        body: &[u8],
    ) -> Result<oidc::IdJag, Error<<S as Store>::Error>> {
        let refused = |cause| Error::Bridge(crate::bridge::Error::IdJag(cause));
        let assertion = crate::bridge::Bridge::assertion(body).ok_or(Error::Bridge(crate::bridge::Error::Malformed))?;
        let providers = self.identity().map_err(|_| refused(crate::jose::Error::Issuer))?;
        let named = oidc::named_issuer(&assertion).ok_or_else(|| refused(crate::jose::Error::Claims))?;
        bridge
            .enterprise(&named)
            .ok_or_else(|| refused(crate::jose::Error::Issuer))?;
        let issuer = providers.rp.issuers().iter().find(|issuer| issuer.id() == &*named);
        let issuer = issuer.ok_or_else(|| refused(crate::jose::Error::Issuer))?;
        providers.refresh(issuer.id(), &*self.inner.clock).await?;
        let mut checked = issuer.verify_id_jag(&assertion, bridge.issuer(), self.now());
        if let Err(oidc::Error::UnknownKey) = checked
            && self.refresh_key(providers, issuer.id()).await?
        {
            checked = issuer.verify_id_jag(&assertion, bridge.issuer(), self.now());
        }
        checked.map_err(|error| match error {
            oidc::Error::IdJag(cause) => refused(cause),
            oidc::Error::UnknownKey => refused(crate::jose::Error::Key),
            other => Error::from(other),
        })
    }

    fn identity(&self) -> Result<&Providers, oidc::Error> {
        self.inner.identity.as_deref().ok_or(oidc::Error::Issuer)
    }

    /// The configured issuers for the callback routes. An unconfigured site has none.
    #[must_use]
    pub fn identity_providers(&self) -> &[Issuer] {
        self.inner
            .identity
            .as_ref()
            .map_or(&[], |identity| identity.rp.issuers())
    }

    /// The signed Entity Configuration of the site, or `None` without [`Builder::federation_entity`]. Serve it at
    /// `/.well-known/openid-federation` as `application/entity-statement+jwt`. The first call in the second half of
    /// [`ENTITY_LIFETIME`](oidc::ENTITY_LIFETIME) signs the next statement. The other calls give the last one, also
    /// while the custody fails.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). At most one signature of custody.
    ///
    /// # Errors
    ///
    /// [`Error::Provider`] if the custody refuses the signature and no earlier statement serves.
    pub async fn entity_configuration(&self) -> Result<Option<Arc<str>>, Error<<S as Store>::Error>> {
        let Some(providers) = &self.inner.identity else {
            return Ok(None);
        };
        let Some((entity, signed)) = &providers.entity else {
            return Ok(None);
        };
        let signed = || signed.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.now();
        let latest = now.latest().map_err(oidc::Error::Time)?;
        {
            let mut signed = signed();
            if latest < signed.due {
                return Ok(Some(Arc::clone(&signed.statement)));
            }
            if latest < signed.end {
                signed.due = latest.saturating_add(ENTITY_SIGNING);
            }
        }
        // A provider whose clock is within the bound of the reading accepts the earliest time.
        let iat = now.earliest().map_err(oidc::Error::Time)?;
        let (origin, name) = (self.inner.rp.origin(), &self.inner.rp.name);
        let mut random = self.random()?;
        let next = providers
            .rp
            .entity_configuration(entity, origin, name, iat, &*providers.keys, &mut random)
            .await;
        let mut signed = signed();
        match next {
            Ok(statement) => {
                *signed = Signed {
                    statement: statement.into(),
                    due: iat.saturating_add(oidc::ENTITY_LIFETIME / 2),
                    end: iat.saturating_add(oidc::ENTITY_LIFETIME),
                };
            }
            Err(error) if latest >= signed.end => return Err(error.into()),
            Err(_) => {}
        }
        Ok(Some(Arc::clone(&signed.statement)))
    }

    /// Start a FedCM sign-in. Set the binding in the HTTP-only login cookie. Give only the request to the browser.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). At most two document fetches and one commit.
    ///
    /// # Errors
    ///
    /// [`oidc::Error::FedCmUnavailable`] permits a redirect before a start. A failed commit releases nothing.
    pub async fn fedcm_start(&self, issuer: &str) -> Result<(Binding, oidc::FedCm), Error<<S as Store>::Error>> {
        let providers = self.identity()?;
        providers.rp.fedcm_issuer(issuer)?;
        providers.refresh(issuer, &*self.inner.clock).await?;
        let now = self.now();
        let (proposal, plan, login) = providers.rp.start_fedcm(
            issuer,
            Principal::Workload(site_id()),
            Some(FRESH_MAX),
            now,
            &mut self.random()?,
        )?;
        let receipt = self.slot().await?.commit(proposal, plan, now).await?;
        login
            .release(&Outcome::Accepted(receipt))
            .ok_or(Error::Outcome(Recovery::Lookup))
    }

    /// Finish a FedCM sign-in. Only the account with the verified provider link can open a session.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). One ID token, one possible key refresh and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Provider`] for a refused transaction or ID token. Commit errors as for [`Self::provider_finish`].
    pub async fn fedcm_finish(
        &self,
        token: &str,
        binding: &Binding,
        current: Option<&Identifier>,
        client: Client,
    ) -> Result<Opened, Error<<S as Store>::Error>> {
        let providers = self.identity()?;
        let login = providers.rp.fedcm(&mut self.store(), binding, self.now()).await?;
        let mut result = login.finish(token, self.now());
        if let Err(oidc::Error::UnknownKey) = result
            && self.refresh_key(providers, login.issuer()).await?
        {
            result = login.finish(token, self.now());
        }
        self.commit_provider(result?.with_client(client), current)
            .await?
            .ok_or(Error::Provider(oidc::Error::Record))
    }

    async fn refresh_key(&self, providers: &Providers, issuer: &str) -> Result<bool, oidc::Error> {
        let Refresh::Fetch(fetch) = providers.rp.unknown_key(issuer, self.now())? else {
            return Ok(false);
        };
        providers.install(fetch, &*self.inner.clock).await?;
        Ok(true)
    }

    async fn provider_intent<'a>(
        &self,
        action: ProviderAction<'a>,
        account: &'a mut Option<Id<Human>>,
        random: &mut rscrypto::ChaCha20Rng,
    ) -> Result<Intent<'a>, Error<<S as Store>::Error>> {
        let site = Principal::Workload(site_id());
        Ok(match action {
            ProviderAction::SignIn => Intent::SignIn(site),
            ProviderAction::Api(scopes) => Intent::Api(site, scopes),
            ProviderAction::SignUp(name) => {
                (self.inner.sign_up == SignUp::Open).ok_or(Error::Closed)?;
                self.inner
                    .rp
                    .find(&mut self.store(), name)
                    .await?
                    .is_none()
                    .ok_or(passkey::Error::Taken)?;
                let (id, handle) = manage::draft(random);
                Intent::SignUp(
                    site,
                    User {
                        account: account.insert(id),
                        handle,
                        name,
                        display_name: name.as_str(),
                    },
                )
            }
            ProviderAction::Link(access) => {
                Fresh::check(access, FRESH_MAX, self.now())?;
                Intent::Link(access)
            }
        })
    }

    /// Start a public device sign-in or sign-up. Display the verification address and user code separately.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). One metadata refresh, one commit and one device request.
    ///
    /// # Errors
    ///
    /// [`Error::Provider`] for an unsupported device grant or invalid response. Sign-up errors as for [`Self::provider_start`].
    pub async fn device_start(
        &self,
        issuer: &str,
        action: ProviderAction<'_>,
    ) -> Result<oidc::Device, Error<<S as Store>::Error>> {
        let providers = self.identity()?;
        let mut random = self.random()?;
        let mut account = None;
        let intent = self.provider_intent(action, &mut account, &mut random).await?;
        providers.refresh(issuer, &*self.inner.clock).await?;
        let now = self.now();
        let (proposal, plan, login) = providers.rp.start_device(issuer, intent, now, &mut random)?;
        let receipt = self.slot().await?.commit(proposal, plan, now).await?;
        let (binding, start) = login
            .release(&Outcome::Accepted(receipt))
            .ok_or(Error::Outcome(Recovery::Lookup))?;
        let reply = (providers.send)(ProviderRequest::Post(start.request())).await;
        Ok(start.finish(
            binding,
            reply.as_ref().map(ProviderReply::fetched).map_err(|e| *e),
            self.now(),
        )?)
    }

    /// Poll once when due. On `None`, wait until [`oidc::Device::next_poll`]. Stop after any error or cancellation.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). At most one poll, one key refresh and one account commit.
    ///
    /// # Errors
    ///
    /// [`Error::Provider`] for expiry, refusal, an unknown outcome or an invalid token.
    /// Account errors as for [`Self::provider_finish`].
    pub async fn device_poll(
        &self,
        device: &mut oidc::Device,
        client: Client,
    ) -> Result<Option<Opened>, Error<<S as Store>::Error>> {
        let providers = self.identity()?;
        if !device.due(self.now())? {
            return Ok(None);
        }
        providers.refresh(device.issuer(), &*self.inner.clock).await?;
        let Some(mut poll) = device.poll(&providers.rp, &mut self.store(), self.now()).await? else {
            return Ok(None);
        };
        let reply = (providers.send)(ProviderRequest::Post(poll.request()))
            .await
            .map_err(oidc::Error::Fetch)?;
        let mut result = poll.finish(Ok(reply.fetched()), self.now());
        if let Err(oidc::Error::UnknownKey) = result
            && self.refresh_key(providers, poll.issuer()).await?
        {
            result = poll.finish(Ok(reply.fetched()), self.now());
        }
        let Some(sign_in) = result? else { return Ok(None) };
        self.commit_provider(sign_in.with_client(client), None).await
    }

    /// Start a login with the configured [verification](oidc::Verification). Only a commit releases the binding.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). One [metadata refresh](oidc::RelyingParty::refresh) and at most one pushed request.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] for a closed sign-up, [`Error::Passkey`] for a claimed name, [`Error::Account`] for stale
    /// verification and [`Error::Provider`] for a provider refusal. A failed commit releases nothing.
    pub async fn provider_start(
        &self,
        issuer: &str,
        action: ProviderAction<'_>,
    ) -> Result<ProviderStart, Error<<S as Store>::Error>> {
        let providers = self.identity()?;
        let mut random = self.random()?;
        let mut account = None;
        let intent = self.provider_intent(action, &mut account, &mut random).await?;
        providers.refresh(issuer, &*self.inner.clock).await?;
        let now = self.now();
        let max_age = providers
            .rp
            .issuer(issuer)
            .ok_or(oidc::Error::Issuer)?
            .verification
            .max_age();
        let (proposal, plan, login) = providers
            .rp
            .start(issuer, intent, max_age, &*providers.keys, now, &mut random)
            .await?;
        let receipt = self.slot().await?.commit(proposal, plan, now).await?;
        let (binding, authorization) = login
            .release(&Outcome::Accepted(receipt))
            .ok_or(Error::Outcome(Recovery::Lookup))?;
        let address = match authorization {
            Authorization::Redirect(url) => url,
            Authorization::Push(push) => {
                let reply = (providers.send)(ProviderRequest::Post(push.request()))
                    .await
                    .map_err(oidc::Error::Fetch)?;
                push.finish(Ok(reply.fetched()))?
            }
        };
        Ok(ProviderStart { binding, address })
    }

    /// Finish the transaction of this browser at the exact redirect URI. A link returns `None` and keeps the
    /// current session. A sign-in replaces it. Never submit the same code again after a lost reply.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). One token request, one more only for a DPoP
    /// nonce challenge, at most one key refresh and at most one authenticated user GET.
    ///
    /// # Errors
    ///
    /// [`Error::Provider`] for a refused callback or token, [`Error::Account`] for stale verification,
    /// [`Error::Passkey`] for a refused link and [`Error::Outcome`] if the commit has no receipt.
    pub async fn provider_finish(
        &self,
        redirect: &str,
        callback: Callback<'_>,
        binding: &Binding,
        current: Option<&Identifier>,
        client: Client,
    ) -> Result<Option<Opened>, Error<<S as Store>::Error>> {
        let providers = self.identity()?;
        let rp = &providers.rp;
        let mut exchange = rp
            .callback(&mut self.store(), redirect, callback, binding, self.now())
            .await?;
        let mut random = self.random()?;
        let mut send = async |exchange: &mut oidc::Exchange, nonce: Option<&str>| {
            let request = exchange
                .request(rp, nonce, &*providers.keys, self.now(), &mut random)
                .await?;
            (providers.send)(ProviderRequest::Post(&request))
                .await
                .map_err(oidc::Error::Fetch)
        };
        let mut reply = send(&mut exchange, None).await?;
        let (request, login) = if rp.issuer(exchange.issuer()).is_some_and(Issuer::uses_user_info) {
            (exchange.user_info(rp, Ok(reply.fetched()), self.now())?, None)
        } else {
            let mut result = exchange.finish_open_id(rp, Ok(reply.fetched()), self.now());
            if let Err(oidc::Error::DpopNonce) = result {
                let nonce = reply.nonce.as_deref().ok_or(oidc::Error::DpopNonce)?;
                reply = send(&mut exchange, Some(nonce)).await?;
                result = exchange.finish_open_id(rp, Ok(reply.fetched()), self.now());
            }
            if let Err(oidc::Error::UnknownKey) = result
                && self.refresh_key(providers, exchange.issuer()).await?
            {
                result = exchange.finish_open_id(rp, Ok(reply.fetched()), self.now());
            }
            let (login, header) = result?;
            let Some(header) = header else {
                return self.commit_provider(login.with_client(client), current).await;
            };
            (exchange.subject_request(rp, header)?, Some(login))
        };
        drop(reply);
        let response = (providers.send)(ProviderRequest::UserInfo(&request))
            .await
            .map_err(oidc::Error::Fetch)?;
        let login = match login {
            Some(login) => request.confirm(login, response.fetched(), self.now())?,
            None => request.finish(Ok(response.fetched()), self.now())?,
        };
        self.commit_provider(login.with_client(client), current).await
    }

    async fn commit_provider(
        &self,
        sign_in: oidc::SignIn,
        current: Option<&Identifier>,
    ) -> Result<Option<Opened>, Error<<S as Store>::Error>> {
        // Session reuse can end a session family. Check it only after the provider and browser checks.
        let access = match current {
            Some(id) => match self.session(id).await {
                Ok((access, _)) => Some(access),
                Err(Error::SignedOut) => None,
                Err(error) => return Err(error),
            },
            None => None,
        };
        let current = access.as_ref();
        let mut slot = self.slot().await?;
        let now = self.now();
        let (store, driver, random) = slot.parts();
        if matches!(sign_in.purpose(), Purpose::Link(_)) {
            let fresh = Fresh::check(current.ok_or(Error::SignedOut)?, FRESH_MAX, now)?;
            let (proposal, plan) = self.inner.rp.link(store, &fresh, &sign_in, random, driver).await?;
            slot.commit(proposal, plan, now).await?;
            return Ok(None);
        }
        if matches!(sign_in.purpose(), Purpose::SignUp { .. }) && self.inner.sign_up != SignUp::Open {
            return Err(Error::Closed);
        }
        let (proposal, plan, opening) = self
            .inner
            .rp
            .provider_sign_in(store, &sign_in, &self.inner.sessions, current, random, driver)
            .await?;
        let receipt = slot.commit(proposal, plan, now).await?;
        opening
            .release(&Outcome::Accepted(receipt))
            .map(Some)
            .ok_or(Error::Outcome(Recovery::Lookup))
    }

    /// End this session and release the form for a browser POST to its provider.
    /// Register the return address `/provider/logged-out` at the site origin.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). One [metadata refresh](oidc::RelyingParty::refresh), one read and one commit.
    ///
    /// # Errors
    ///
    /// [`oidc::Error::LogoutUnavailable`] without a provider hint or endpoint. A failed commit releases no hint.
    pub async fn provider_sign_out(&self, access: &Access) -> Result<oidc::LogoutRequest, Error<<S as Store>::Error>> {
        let session = access.session();
        let registration = session.registration().ok_or(oidc::Error::LogoutUnavailable)?;
        let providers = self.identity()?;
        let issuer = providers
            .rp
            .issuers()
            .iter()
            .find(|issuer| issuer.registration() == *registration)
            .ok_or(oidc::Error::LogoutUnavailable)?;
        providers.refresh(issuer.id(), &*self.inner.clock).await?;
        let sessions = &self.inner.sessions;
        let hint = sessions
            .hint(&mut self.store(), session)
            .await?
            .ok_or(oidc::Error::LogoutUnavailable)?;
        let mut slot = self.slot().await?;
        let now = self.now();
        let (_, _, random) = slot.parts();
        let request = issuer.logout_request(hint, self.inner.rp.origin(), now, random)?;
        let (mut proposal, plan) = sessions.revoke(session, Revoker::Own(access), &[], now, random)?;
        access.gate(&mut proposal)?;
        slot.commit(proposal, plan, now).await?;
        Ok(request)
    }

    /// Verify the form POST of a provider to `/provider/backchannel-logout` with the keys of the issuer that it names.
    /// Revoke matching sessions in bounded commits. The final commit consumes the token even when no sessions remain.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). One [metadata refresh](oidc::RelyingParty::refresh), one possible key refresh and
    /// 16 pages. Each page reads at most 16 index entries and ends at most 15 families.
    ///
    /// # Errors
    ///
    /// [`oidc::Error::Logout`] on invalid evidence or replay. [`oidc::Error::LogoutPending`] at the page limit.
    /// After an interruption the same signed token can resume until expiry. Never retry an unknown commit.
    pub async fn backchannel_logout(&self, body: &[u8]) -> Result<(), Error<<S as Store>::Error>> {
        const PAGES_MAX: usize = 16;
        let providers = self.identity()?;
        let issuer = providers.rp.logout_issuer(body).ok_or(oidc::Error::Logout)?;
        providers.refresh(issuer.id(), &*self.inner.clock).await?;
        let mut checked = issuer.verify_logout(body, self.now());
        if let Err(oidc::Error::UnknownKey) = checked
            && self.refresh_key(providers, issuer.id()).await?
        {
            checked = issuer.verify_logout(body, self.now());
        }
        let logout = checked?;
        for _ in 0..PAGES_MAX {
            if !self.logout_page(&logout).await? {
                return Ok(());
            }
        }
        Err(oidc::Error::LogoutPending.into())
    }

    async fn logout_page(&self, logout: &oidc::Logout) -> Result<bool, Error<<S as Store>::Error>> {
        let mut slot = self.slot().await?;
        let now = self.now();
        (now.latest().map_err(oidc::Error::Time)? < logout.end).ok_or(oidc::Error::Logout)?;
        let (store, driver, random) = slot.parts();
        let replay = Kind::Replay.key(&logout.replay)?;
        // The progress key has no family suffix. A restore ends the progress with the sessions, and its replay floor then
        // refuses the token.
        let pending = Kind::ProviderSession.key(&logout.replay)?;
        let floor = store::floor_key();
        let [used, progress, current] = store
            .read_keys([&replay, &pending, &floor])
            .await
            .map_err(Error::Store)?;
        used.is_none().ok_or(oidc::Error::Logout)?;
        let current = current.ok_or(oidc::Error::Record)?;
        let audit = Audit::of(Principal::Workload(site_id()), "oidc.logout", now);
        let mut proposal = Proposal::new(
            OperationId::random(random),
            audit,
            &Value::Bytes(&logout.digest),
            self.limits(),
        )?;
        proposal.until(logout.end);
        proposal.read(Dependency::Absent(replay.clone()))?;
        proposal.read(Dependency::Version(floor, current.version))?;
        if let Some(record) = &progress {
            (record.data.as_ref() == logout.digest && record.end == Some(logout.end)).ok_or(oidc::Error::Logout)?;
            proposal.read(Dependency::Version(pending.clone(), record.version.clone()))?;
        } else {
            let floor = store::driver::record::floor_end(&current.data).ok_or(oidc::Error::Record)?;
            (logout.issued.saturating_sub(oidc::CLOCK_SKEW_MAX) > floor).ok_or(oidc::Error::Logout)?;
            proposal.read(Dependency::Absent(pending.clone()))?;
        }
        let more = self
            .inner
            .sessions
            .logout_page(store, &logout.target, &mut proposal)
            .await?;
        let written = match (more, progress) {
            (true, Some(_)) => None,
            (true, None) => Some((pending, logout.digest.into())),
            (false, None) => Some((replay, Box::default())),
            (false, Some(record)) => {
                proposal.end(pending, record.version)?;
                Some((replay, Box::default()))
            }
        };
        if let Some((key, data)) = written {
            let version = driver.allocate()?.version(authority());
            proposal.write(key, None, version, Some(logout.end), data)?;
        }
        slot.commit(proposal, Plan::default(), now).await?;
        Ok(more)
    }

    /// The version of the grant of `link`, and its tokens.
    async fn provider_tokens(
        &self,
        link: &Link,
    ) -> Result<(AuthorityVersion, oidc::Tokens), Error<<S as Store>::Error>> {
        let key = link.token_key();
        let record = Store::read(&mut self.store(), &key)
            .await
            .map_err(Error::Store)?
            .ok_or(oidc::Error::Consent)?;
        let plain = self
            .inner
            .rp
            .seal
            .as_ref()
            .and_then(|seal| seal.open(&key, &record))
            .ok_or(oidc::Error::Consent)?;
        Ok((record.version, oidc::Tokens(plain)))
    }

    /// The headers of one request to `target`: the method, the URL and a nonce. An expired access token takes one
    /// refresh, which replaces `grant`.
    async fn api_request(
        &self,
        link: &Link,
        grant: &mut (AuthorityVersion, oidc::Tokens),
        target: (&str, &str, Option<&str>),
    ) -> Result<oidc::ApiRequest, Error<<S as Store>::Error>> {
        let providers = self.identity()?;
        let issuer = providers.rp.issuer(link.issuer()).ok_or(oidc::Error::Issuer)?;
        providers.refresh(issuer.id(), &*self.inner.clock).await?;
        let (keys, mut random) = (&*providers.keys, self.random()?);
        let request = issuer
            .api_request(&grant.1, target, keys, self.now(), &mut random)
            .await;
        if !matches!(request, Err(oidc::Error::AccessExpired)) {
            return Ok(request?);
        }
        *grant = self.refresh_tokens(providers, issuer, link, grant).await?;
        let request = issuer.api_request(&grant.1, target, keys, self.now(), &mut random);
        Ok(request.await?)
    }

    /// Reserve the grant before the request, so one refresh runs at a time. Only the provider ends a refresh token: with
    /// no usable reply, a call after the reservation starts another refresh. No network request holds a commit driver.
    async fn refresh_tokens(
        &self,
        providers: &Providers,
        issuer: &Issuer,
        link: &Link,
        (version, tokens): &(AuthorityVersion, oidc::Tokens),
    ) -> Result<(AuthorityVersion, oidc::Tokens), Error<<S as Store>::Error>> {
        let (keys, mut random) = (&*providers.keys, self.random()?);
        let request = issuer.refresh_request(tokens, None, keys, self.now(), &mut random);
        let mut request = request.await?;
        let now = self.now();
        let reserved = tokens.reserved(issuer, now)?;
        let reserved = self.replace_tokens(link, version, Some(&reserved), "oidc.api.reserve");
        let reserved = reserved.await?;
        let sent = now.earliest().map_err(oidc::Error::Time)?;
        let lost = oidc::Error::Refreshing;
        let mut reply = providers.once(ProviderRequest::Post(&request), lost).await?;
        if request.dpop().is_some() && reply.fetched().needs_nonce() {
            let nonce = reply.nonce.as_deref().ok_or(oidc::Error::DpopNonce)?;
            let again = issuer.refresh_request(tokens, Some(nonce), keys, self.now(), &mut random);
            request = again.await?;
            reply = providers.once(ProviderRequest::Post(&request), lost).await?;
        }
        request.check(reply.presented)?;
        let next = issuer.refreshed(tokens, reply.fetched(), sent);
        let action = match next {
            Ok(_) => "oidc.api.refresh",
            Err(oidc::Error::Consent) => "oidc.api.refuse",
            Err(_) => return Err(lost.into()),
        };
        let replaced = self.replace_tokens(link, &reserved, next.as_ref().ok(), action).await?;
        Ok((replaced, next?))
    }

    /// Replace the grant of `link` at the version `previous`, or end it with no `tokens`. The site keeps the grant, so
    /// it is the actor. An unlink or a full recovery ends the version, and then the commit conflicts.
    async fn replace_tokens(
        &self,
        link: &Link,
        previous: &AuthorityVersion,
        tokens: Option<&oidc::Tokens>,
        action: &str,
    ) -> Result<AuthorityVersion, Error<<S as Store>::Error>> {
        let (mut slot, now) = (self.slot().await?, self.now());
        let (_, driver, random) = slot.parts();
        let (rp, key) = (&self.inner.rp, link.token_key());
        let (site, request) = (Principal::Workload(site_id()), Value::Bytes(key.as_bytes()));
        let mut proposal = rp.proposal_by(OperationId::random(random), site, action, &request, now)?;
        let (version, plan) = match tokens {
            Some(tokens) => rp.token_write(key, Some(previous), tokens, driver, random, &mut proposal)?,
            None => {
                proposal.end(key, previous.clone())?;
                (previous.clone(), Plan::default())
            }
        };
        slot.commit(proposal, plan, now).await?;
        Ok(version)
    }

    /// Authorize one request to the configured provider API. Supply the exact HTTP method in uppercase and the
    /// absolute HTTPS URL. Send the returned headers together and immediately. Never follow a redirect.
    /// Supply a provider nonce only for a DPoP challenge. The application owns permission for this operation.
    /// An expired access token takes one refresh.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). One keyed read, one optional signature and one
    /// commit that checks the session, account revision, link and grant. One [metadata refresh](oidc::RelyingParty::refresh).
    /// A refresh adds two commits, one token request and one more only for a DPoP nonce challenge.
    ///
    /// # Errors
    ///
    /// [`oidc::Error::Api`] for a different origin or profile, [`oidc::Error::Consent`] for an absent grant,
    /// [`oidc::Error::Refreshing`] with no access token before the reply of a refresh, or a custody, storage or commit
    /// failure.
    pub async fn provider_request(
        &self,
        access: &Access,
        link: &Link,
        method: &str,
        url: &str,
        nonce: Option<&str>,
    ) -> Result<oidc::ApiRequest, Error<<S as Store>::Error>> {
        let key = link.token_key();
        let mut proposal = self.inner.rp.proposal(
            OperationId::random(&mut self.random()?),
            access.session().account(),
            "oidc.api.use",
            &Value::Bytes(key.as_bytes()),
            self.now(),
        )?;
        link.gate(access, &mut proposal)?;
        let mut grant = self.provider_tokens(link).await?;
        let request = self.api_request(link, &mut grant, (method, url, nonce)).await?;
        proposal.read(Dependency::Version(key, grant.0))?;
        proposal.until(request.end);
        self.slot().await?.commit(proposal, Plan::default(), self.now()).await?;
        Ok(request)
    }

    /// Call a provider API for the agent of `scope`, with the connection of its owner. The agent never receives the
    /// provider token. The scope is the check of the request of the agent for one permission of [`PROVIDER`]: its action
    /// names the method of `call`, and its resource names the issuer. The issuer has a [`Builder::provider_api`]
    /// registration, and its origin starts the URL of `call`. The owner has one link with a grant at the issuer.
    ///
    /// The call charges one `rsauthnz.provider:call`. When the permission needs an approval, the owner sees the
    /// method, the address, the field `prefer` and the body, which is then a text of at most 512 bytes. A call with no
    /// approval asks the owner and refuses with [`Error::Waiting`]: after the approval, send the same call again. One
    /// commit takes the charge and the approval, with the agent and the method in its audit, and then the host sends the
    /// request. The provider receives only the fields `accept`, `content-type`, `idempotency-key`, `if-match`,
    /// `if-none-match`, `prefer` and `range` of `call`. A reply that repeats the provider token is an error.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). The reads of the budget, the approval, the account and
    /// at most [`LINKS_MAX`](crate::account::LINKS_MAX) links, one commit and one request, and one more only for a DPoP
    /// nonce challenge. A refresh costs the same as in [`Self::provider_request`].
    ///
    /// # Errors
    ///
    /// Before the request: [`oidc::Error::Api`] for another method, issuer or origin, more than one permission, or a body
    /// over [`API_BYTES_MAX`](oidc::API_BYTES_MAX), [`Error::Grant`] for a spent budget, [`Error::Waiting`] for a call with
    /// no approval, [`Error::Approval`] for each other refusal of an approval, such as a denial,
    /// [`oidc::Error::Consent`] for no grant or two of them, [`oidc::Error::Refreshing`] with no
    /// access token before the reply of a refresh, and the errors of the commit. After it:
    /// [`oidc::Error::AnswerUnknown`]. The charge stays, and a repeat can run the call twice.
    pub async fn provider_call(
        &self,
        mut scope: Granted,
        call: &oidc::ApiCall<'_>,
    ) -> Result<ProviderReply, Error<<S as Store>::Error>> {
        let [Permission { action, resource, .. }] = scope.permissions() else {
            return Err(oidc::Error::Api.into());
        };
        let (named, resource) = ([action.namespace(), resource.namespace()], resource.clone());
        let named = named == [PROVIDER; 2] && action.value() == call.method;
        (named && call.body.len() <= oidc::API_BYTES_MAX).ok_or(oidc::Error::Api)?;
        let fields = call.fields.iter().copied();
        let fields: Vec<_> = fields.filter(|(name, _)| REQUEST_FIELDS.contains(name)).collect();
        let call = oidc::ApiCall {
            fields: &fields,
            ..*call
        };
        let owner = self.inner.rp.account(&mut self.store(), scope.owner()).await?;
        let mut grants = Vec::new();
        for link in self.provider_links(&owner.ok_or(oidc::Error::Consent)?).await? {
            if link.issuer() == resource.value() {
                match self.provider_tokens(&link).await {
                    Err(Error::Provider(oidc::Error::Consent)) => {}
                    grant => grants.push((link, grant?)),
                }
            }
        }
        // A call names only the issuer, so with two grants it cannot name the one that the owner means.
        let [(link, mut grant)] = <[_; 1]>::try_from(grants).map_err(|_| oidc::Error::Consent)?;
        // The checks of the call come first, so the owner approves no call that cannot run.
        let request = self.api_request(&link, &mut grant, (call.method, call.url, None));
        let mut request = request.await?;
        // The charge reads its window in its turn, so the parallel calls on this server do not conflict.
        let share = Some(scope.root().as_bytes());
        let mut slot = self.queue(share, scope.turn(), self.now()).await?;
        let unit = Id::new(PROVIDER, "call").expect("a valid identifier");
        let ((store, ..), now) = (slot.parts(), self.now());
        scope.charge(store, &unit, 1, now).await?;
        if scope.needs_approval() {
            let (approvals, operation) = (self.approvals(), operation(&call, unit)?);
            if let Err(refused) = approvals.consume(store, &mut scope, &operation, now).await {
                return Err(self.ask(&mut slot, &scope, &operation, refused.into()).await);
            }
        }
        let operation = OperationId::random(&mut self.random()?);
        let mut proposal = scope.propose(operation, Value::Text(call.url), self.now())?;
        proposal.read(Dependency::Version(link.token_key(), grant.0.clone()))?;
        proposal.until(request.end);
        slot.commit(proposal, Plan::default(), self.now()).await?;
        // A slow provider must not hold a driver.
        drop(slot);
        let (providers, lost) = (self.identity()?, oidc::Error::AnswerUnknown);
        let mut reply = providers.once(ProviderRequest::Api(&call, &request), lost).await?;
        // The API ran nothing: it asks for a nonce in the proof (RFC 9449, section 9).
        if reply.status == 401 && request.dpop().is_some() && reply.nonce.is_some() {
            let target = (call.method, call.url, reply.nonce.as_deref());
            request = self.api_request(&link, &mut grant, target).await?;
            reply = providers.once(ProviderRequest::Api(&call, &request), lost).await?;
        }
        let mut texts = reply.fields.iter().map(|(_, value)| value.as_bytes());
        let body = reply.body.as_bytes();
        let leaks = body.len() > oidc::API_BYTES_MAX || request.echoed(body) || texts.any(|text| request.echoed(text));
        (!leaks).ok_or(lost)?;
        Ok(reply)
    }

    /// The provider identities of the account of an authenticated session.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One bounded page.
    ///
    /// # Errors
    ///
    /// [`Error::Passkey`] for a malformed record or [`Error::Store`] for a failed read.
    pub async fn provider_links(&self, account: &Account) -> Result<Vec<Link>, Error<<S as Store>::Error>> {
        Ok(self.inner.rp.links(&mut self.store(), &account.handle()).await?)
    }

    /// Unlink the selected identity after fresh verification. Keep at least one sign-in method.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The checks of [`crate::passkey::RelyingParty::unlink`] and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Account`] for a stale session. [`Error::Passkey`] if the identity or another sign-in method is absent.
    pub async fn unlink_provider(&self, access: &Access, link: &Link) -> Result<(), Error<<S as Store>::Error>> {
        let mut slot = self.slot().await?;
        let now = self.now();
        let fresh = Fresh::check(access, FRESH_MAX, now)?;
        let (store, _, random) = slot.parts();
        let (proposal, plan) = self.inner.rp.unlink(store, &fresh, link, now, random).await?;
        slot.commit(proposal, plan, now).await?;
        Ok(())
    }
}

/// The operation that the owner of an agent approves: each part of `call` that decides its effect, and its cost.
fn operation(call: &oidc::ApiCall<'_>, unit: Id<crate::id::Unit>) -> Result<Operation, approval::Error> {
    let text = |name, label, value: &str| {
        let kind = FieldKind::Text { max: 512 };
        (Field::new(name, label, kind), FieldValue::Text(value.into()))
    };
    let address = Field::new("address", "Address", FieldKind::Https);
    let mut rows = vec![
        text("method", "Method", call.method),
        (address, FieldValue::Text(call.url.into())),
    ];
    let field = |named| {
        let fields = call.fields.iter().filter(|(name, _)| *name == named);
        fields.map(|(_, value)| *value).collect::<Vec<_>>().join(", ")
    };
    if !call.body.is_empty() {
        let body = core::str::from_utf8(call.body).map_err(|_| approval::Error::Value(3))?;
        rows.push(text("type", "Content type", &field("content-type")));
        rows.push(text("body", "Body", body));
    }
    // Such as `resolution=merge-duplicates`, which overwrites a row.
    let prefer = field("prefer");
    if !prefer.is_empty() {
        rows.push(text("prefer", "Prefer", &prefer));
    }
    let label = "call".into();
    let cost = Field::new("cost", "Cost", FieldKind::Count { unit, label });
    rows.push((cost, FieldValue::Number(1)));
    let (fields, values) = rows.into_iter().unzip();
    let id = Id::new(PROVIDER, "call").expect("a valid identifier");
    let kind = Type::new(id, 1, "Call a provider API", fields, Some("cost")).expect("a valid type");
    Operation::new(&kind, values)
}
