//! Provider sign-in. Only the host performs I/O. No fetch holds a driver or an issuer lock.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::pin::Pin;

use rscrypto::SecretVec;

use super::{Auth, Builder, Error, SignUp, authority, manage, site_id};
use crate::account::{Account, FRESH_MAX, Fresh, Link, Name};
use crate::cbor::Value;
use crate::client::Client;
use crate::custody::Custody;
use crate::id::{AuthorityVersion, Human, Id, Principal};
use crate::oidc::{self, Authorization, Binding, Callback, FetchError, Fetched, Intent, Issuer, Purpose, Refresh};
use crate::passkey::{self, User};
use crate::session::{Access, Identifier, Opened, Revoker};
use crate::store::driver::Plan;
use crate::store::{self, Journal, Kind, Store};
use crate::time::Reading;
use crate::transition::{Audit, Change, Dependency, OperationId, Outcome, Proposal, Recovery};

/// One HTTPS request to an identity provider. Use no cookies, redirects or automatic retries.
#[derive(Debug)]
pub enum ProviderRequest<'a> {
    /// Get the discovery document, federation statement or key set at this address.
    Get(&'a str),
    /// Post each field of [`oidc::Request`]. Send `Accept: application/json` for a token response.
    Post(&'a oidc::Request),
    /// Send one HTTPS GET to `url()` with `authorization()`. Ask for JSON. Never forward the header.
    UserInfo(&'a oidc::UserInfo<'a>),
}

/// The complete response of a provider. A token response can contain secrets.
pub struct ProviderReply {
    status: u16,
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
            body: SecretVec::from_vec(body),
            nonce,
            presented: None,
        }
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

pub(super) struct Providers {
    pub(super) rp: oidc::RelyingParty,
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
    /// Each of up to 32 distinct scopes has 1 to 64 OAuth scope characters. The engine adds `openid`.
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

    async fn refresh(&self, issuer: &str, clock: &(dyn Fn() -> Reading + Send + Sync)) -> Result<(), oidc::Error> {
        // One metadata resolution and one key set. Each step consumes one host fetch.
        let mut previous = None;
        for _ in 0..=oidc::FEDERATION_FETCHES_MAX {
            let Refresh::Fetch(fetch) = self.rp.refresh_after(issuer, clock(), previous)? else {
                break;
            };
            previous = Some(fetch.document);
            self.install(fetch, clock).await?;
        }
        Ok(())
    }
}

impl<S: Store + Journal + Clone> Auth<S> {
    /// The checked ID-JAG of the token request `body` of the JWT bearer grant ([`bridge::JWT_BEARER`]). Its `iss`
    /// before the check selects an issuer of [`Builder::enterprise`], and [`Issuer::verify_id_jag`] checks it for
    /// `bridge`. A key that the key set of the issuer lacks, or a stale key set, takes one refresh through the host
    /// and one more check.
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
        let checked = match issuer.verify_id_jag(&assertion, bridge.issuer(), self.now()) {
            Err(oidc::Error::UnknownKey | oidc::Error::Trust(_)) => {
                providers.refresh(issuer.id(), &*self.inner.clock).await?;
                issuer.verify_id_jag(&assertion, bridge.issuer(), self.now())
            }
            checked => checked,
        };
        checked.map_err(|error| match error {
            oidc::Error::IdJag(cause) => refused(cause),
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

    /// Verify the form POST on the registered route of `issuer`. Revoke matching sessions in bounded commits.
    /// The final commit consumes the token even when no sessions remain.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). One [metadata refresh](oidc::RelyingParty::refresh), one possible key refresh and
    /// 16 pages. Each page reads at most 21 index entries and ends at most 20 families.
    ///
    /// # Errors
    ///
    /// [`oidc::Error::Logout`] on invalid evidence or replay. [`oidc::Error::LogoutPending`] at the page limit.
    /// After an interruption the same signed token can resume until expiry. Never retry an unknown commit.
    pub async fn backchannel_logout(&self, issuer: &str, body: &[u8]) -> Result<(), Error<<S as Store>::Error>> {
        const PAGES_MAX: usize = 16;
        (1..=oidc::LOGOUT_BYTES_MAX)
            .contains(&body.len())
            .ok_or(oidc::Error::Logout)?;
        let providers = self.identity()?;
        let issuer = providers.rp.issuer(issuer).ok_or(oidc::Error::Issuer)?;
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
        // The progress key has no family suffix. A journaled end prevents restore from reopening completed work.
        let pending = Kind::ProviderSession.key(&logout.replay)?;
        let floor = store::floor_key();
        let [used, progress, current] = store
            .read_keys([&replay, &pending, &floor])
            .await
            .map_err(Error::Store)?;
        used.is_none().ok_or(oidc::Error::Logout)?;
        let current = current.ok_or(oidc::Error::Record)?;
        let audit = Audit {
            actor: Principal::Workload(site_id()),
            action: Id::new("rsauthnz", "oidc.logout").expect("a fixed action"),
            time: now,
        };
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
        if !more || progress.is_none() {
            if !more && progress.is_some() {
                proposal.change(Change::End(pending.clone()))?;
            }
            proposal.change(Change::Write {
                key: if more { pending } else { replay },
                version: AuthorityVersion::new(authority(), &driver.allocate().map_err(Error::Driver)?.to_bytes())
                    .expect("a driver stamp fits a version"),
                end: Some(logout.end),
                data: if more { logout.digest.into() } else { Box::default() },
            })?;
        }
        slot.commit(proposal, Plan::default(), now).await?;
        Ok(more)
    }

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

    fn api_proposal(&self, access: &Access, link: &Link, action: &str) -> Result<Proposal, Error<<S as Store>::Error>> {
        let key = link.token_key();
        let mut proposal = self.inner.rp.proposal(
            OperationId::random(&mut self.random()?),
            access.session().account(),
            action,
            &Value::Bytes(key.as_bytes()),
            self.now(),
        )?;
        link.gate(access, &mut proposal)?;
        Ok(proposal)
    }

    /// Authorize one request to the configured provider API. Supply the exact HTTP method in uppercase and the
    /// absolute HTTPS URL. Send the returned headers together and immediately. Never follow a redirect.
    /// Supply a provider nonce only for a DPoP challenge. The application owns permission for this operation.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). One keyed read, one optional signature and one
    /// commit that checks the session, account revision, link and grant. One [metadata refresh](oidc::RelyingParty::refresh).
    ///
    /// # Errors
    ///
    /// [`oidc::Error::Api`] for a different origin or profile, [`oidc::Error::Consent`] for an absent grant,
    /// [`oidc::Error::AccessExpired`] for an expired token, or a custody, storage or commit failure.
    pub async fn provider_request(
        &self,
        access: &Access,
        link: &Link,
        method: &str,
        url: &str,
        nonce: Option<&str>,
    ) -> Result<oidc::ApiRequest, Error<<S as Store>::Error>> {
        let mut proposal = self.api_proposal(access, link, "oidc.api.use")?;
        let providers = self.identity()?;
        let issuer = providers.rp.issuer(link.issuer()).ok_or(oidc::Error::Issuer)?;
        let (version, tokens) = self.provider_tokens(link).await?;
        providers.refresh(issuer.id(), &*self.inner.clock).await?;
        let request = issuer
            .api_request(
                &tokens,
                (method, url, nonce),
                &*providers.keys,
                self.now(),
                &mut self.random()?,
            )
            .await?;
        proposal.read(Dependency::Version(link.token_key(), version))?;
        proposal.until(request.end);
        self.slot().await?.commit(proposal, Plan::default(), self.now()).await?;
        Ok(request)
    }

    async fn replace_tokens(
        &self,
        link: &Link,
        previous: &AuthorityVersion,
        tokens: Option<&oidc::Tokens>,
        mut proposal: Proposal,
    ) -> Result<AuthorityVersion, Error<<S as Store>::Error>> {
        let mut slot = self.slot().await?;
        let (_, driver, random) = slot.parts();
        let (version, plan) =
            self.inner
                .rp
                .token_write(link.token_key(), Some(previous), tokens, driver, random, &mut proposal)?;
        slot.commit(proposal, plan, self.now()).await?;
        Ok(version)
    }

    /// Refresh one link. Reserve its refresh token before the request. Only the holder of the reservation can
    /// replace the grant. A lost response or an interrupted refresh requires new consent. Never retry automatically.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). One read, one [metadata refresh](oidc::RelyingParty::refresh), one
    /// token request and two commits. No network request holds a commit driver.
    ///
    /// # Errors
    ///
    /// [`oidc::Error::Consent`] without a refresh token. [`oidc::Error::RefreshUnknown`] for a lost reply.
    /// A provider refusal, a malformed reply or a changed link cannot restore the old grant.
    pub async fn refresh_provider(&self, access: &Access, link: &Link) -> Result<(), Error<<S as Store>::Error>> {
        let reserve = self.api_proposal(access, link, "oidc.api.reserve")?;
        let providers = self.identity()?;
        let issuer = providers.rp.issuer(link.issuer()).ok_or(oidc::Error::Issuer)?;
        let (version, tokens) = self.provider_tokens(link).await?;
        providers.refresh(issuer.id(), &*self.inner.clock).await?;
        let request = issuer
            .refresh_request(&tokens, &*providers.keys, self.now(), &mut self.random()?)
            .await?;
        let reserved = self.replace_tokens(link, &version, None, reserve).await?;
        let sent = self.now().earliest().map_err(oidc::Error::Time)?;
        let reply = (providers.send)(ProviderRequest::Post(&request))
            .await
            .map_err(|error| match error {
                FetchError::TlsIdentity => oidc::Error::Fetch(error),
                _ => oidc::Error::RefreshUnknown,
            })?;
        request.check(reply.presented)?;
        (reply.status == 200).ok_or(oidc::Error::Consent)?;
        let next = issuer.refreshed(&tokens, reply.body.as_bytes(), sent)?;
        let replace = self.api_proposal(access, link, "oidc.api.refresh")?;
        self.replace_tokens(link, &reserved, Some(&next), replace).await?;
        Ok(())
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
