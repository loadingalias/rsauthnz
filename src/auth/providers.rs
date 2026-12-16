//! Provider sign-in. Only the host performs I/O. No fetch holds a driver or an issuer lock.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::pin::Pin;

use rscrypto::SecretVec;

use super::{Auth, Builder, Error, SignUp, authority, manage, site_id};
use crate::account::{Account, FRESH_MAX, Fresh, Link, Name};
use crate::client::Client;
use crate::custody::Custody;
use crate::id::Principal;
use crate::oidc::{self, Authorization, Binding, Callback, FetchError, Fetched, Intent, Issuer, Purpose, Refresh};
use crate::passkey::{self, User};
use crate::session::{Access, Identifier, Opened};
use crate::store::{Journal, Store};
use crate::time::Reading;
use crate::transition::{Outcome, Recovery};

/// One HTTPS request to an identity provider. Use no cookies, redirects or automatic retries.
#[derive(Debug)]
pub enum ProviderRequest<'a> {
    /// Get the discovery document or the key set at this address.
    Get(&'a str),
    /// Send this pushed authorization or token request, with each field of [`oidc::Request`].
    Post(&'a oidc::Request),
}

/// The complete response of a provider. A token response can contain secrets.
pub struct ProviderReply {
    status: u16,
    body: SecretVec,
    nonce: Option<String>,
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
        }
    }

    fn fetched(&self) -> Fetched<'_> {
        Fetched {
            status: self.status,
            body: self.body.as_bytes(),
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
    rp: oidc::RelyingParty,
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
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). Checks each static key set once.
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
    /// Claim this name for a new account, or sign in if the identity already has a link.
    SignUp(&'a Name),
    /// Link to the account of the current session.
    Link(&'a Access),
}

/// A committed login start. Keep the binding in an HTTP-only cookie. Send the browser to the address once.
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
        // One discovery document and one key set. A pending fetch gives no right to use an expired value.
        const DOCUMENTS: usize = 2;
        for _ in 0..DOCUMENTS {
            let Refresh::Fetch(fetch) = self.rp.refresh(issuer, clock())? else {
                break;
            };
            self.install(fetch, clock).await?;
        }
        Ok(())
    }
}

impl<S: Store + Journal + Clone> Auth<S> {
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

    /// Start a provider login with a fresh verification. The browser gets the binding only after the commit.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). At most two document fetches and one pushed request.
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
        let site = Principal::Workload(site_id());
        let mut random = self.random()?;
        let account;
        let intent = match action {
            ProviderAction::SignIn => Intent::SignIn(site),
            ProviderAction::SignUp(name) => {
                (self.inner.sign_up == SignUp::Open).ok_or(Error::Closed)?;
                self.inner
                    .rp
                    .find(&mut self.store(), name)
                    .await?
                    .is_none()
                    .ok_or(passkey::Error::Taken)?;
                let (id, handle) = manage::draft(&mut random);
                account = id;
                Intent::SignUp(
                    site,
                    User {
                        account: &account,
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
        };
        providers.refresh(issuer, &*self.inner.clock).await?;
        let now = self.now();
        let (proposal, plan, login) = providers
            .rp
            .start(issuer, intent, Some(FRESH_MAX), &*providers.keys, now, &mut random)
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
    /// nonce challenge, and at most one key refresh for an unknown key.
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
        let mut result = exchange.finish(rp, Ok(reply.fetched()), self.now());
        if let Err(oidc::Error::DpopNonce) = result {
            let nonce = reply.nonce.as_deref().ok_or(oidc::Error::DpopNonce)?;
            reply = send(&mut exchange, Some(nonce)).await?;
            result = exchange.finish(rp, Ok(reply.fetched()), self.now());
        }
        if let Err(oidc::Error::UnknownKey) = result
            && self.refresh_key(providers, exchange.issuer()).await?
        {
            result = exchange.finish(rp, Ok(reply.fetched()), self.now());
        }
        self.commit_provider(result?.with_client(client), current).await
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
