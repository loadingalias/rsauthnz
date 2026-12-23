//! Device authorization for a public client (RFC 8628). The host owns the clock, display and HTTPS.

use alloc::boxed::Box;
use alloc::string::String;
use core::fmt;
use core::time::Duration;

use rscodec::json::{self, Profile::IJson, Slot, Str};
use rscrypto::{ChaCha20Rng, SecretVec};

use super::{
    Auth, Binding, Error, Failure, FetchError, Fetched, Intent, Issuer, Jarm, LOGIN_LIFETIME, Login, NONCE, Par, Part,
    RelyingParty, Request, SignIn, Transaction, VERIFIER, address, api, ascii, refusal, text,
};
use crate::clear::cleared;
use crate::form::Form;
use crate::store::Store;
use crate::store::driver::Plan;
use crate::time::{Reading, TimeError};
use crate::transition::Proposal;

pub(super) const GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const STATE: &[u8] = b"rsauthnz.oidc.device.state.1";
const STEP: Duration = Duration::from_secs(5);
const RESPONSE: json::Limits = json::Limits {
    input_bytes_max: 8192,
    depth_max: 2,
    string_bytes_max: 2048,
    members_max: 16,
    elements_max: 16,
    number_digits_max: 20,
};

/// The maximum size of a device authorization response after decoding.
pub const DEVICE_RESPONSE_BYTES_MAX: usize = RESPONSE.input_bytes_max as usize;

impl RelyingParty {
    /// Start a public device sign-up or sign-in. Release the request only after the commit.
    /// The provider must advertise the device grant and endpoint. This flow gives no fresh verification.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse), and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::DeviceUnavailable`] for an incompatible registration. Other errors as for [`Self::start`].
    pub fn start_device(
        &self,
        issuer: &str,
        intent: Intent<'_>,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<(Proposal, Plan, Login<DeviceRequest>), Error> {
        let issuer = self.issuer(issuer).ok_or(Error::Issuer)?;
        let endpoints = issuer.endpoints(now)?;
        let url = endpoints.device.clone().ok_or(Error::DeviceUnavailable)?;
        issuer.device_client()?;
        let (proposal, operation, binding, _) = self.begin(issuer, intent, None, STATE, now, random)?;
        let mut form = Form::new(String::new());
        form.pair("client_id", &issuer.client_id);
        form.pair("scope", "openid");
        form.pair("nonce", ascii(&binding.value(NONCE)));
        form.pair("code_challenge", ascii(&binding.challenge()));
        form.pair("code_challenge_method", "S256");
        let authorization = DeviceRequest {
            request: request(url, form),
            token: endpoints.token.clone(),
            issuer: issuer.id.clone(),
            client: issuer.client_id.clone(),
            start: now.earliest().map_err(Error::Time)?,
            state: binding.value(STATE),
        };
        Ok((
            proposal,
            Plan::default(),
            Login {
                operation,
                binding,
                authorization,
            },
        ))
    }
}

impl Issuer {
    fn device_client(&self) -> Result<(), Error> {
        let client = &self.client;
        (matches!(client.auth, Auth::Public)
            && client.tls().is_none()
            && client.dpop.is_none()
            && client.par == Par::Off
            && client.jarm == Jarm::Off)
            .ok_or(Error::DeviceUnavailable)
    }
}

fn request(url: Box<str>, form: Form) -> Request {
    Request {
        url,
        tls: None,
        authorization: None,
        dpop: None,
        body: SecretVec::from_vec(form.into_string().into_bytes()),
    }
}

/// The device authorization request that an accepted start releases.
pub struct DeviceRequest {
    request: Request,
    token: Box<str>,
    issuer: Box<str>,
    client: Box<str>,
    start: Duration,
    state: [u8; 43],
}

#[derive(Default)]
struct Reply<'a> {
    device: Option<Str<'a>>,
    user: Option<Str<'a>>,
    uri: Option<String>,
    expires: Option<u64>,
    interval: Option<u64>,
}

impl<'a> Reply<'a> {
    fn read(body: &'a [u8]) -> Result<Self, Error> {
        let mut scratch = [Slot::EMPTY; 34];
        rscodec::with_dit(|dit| {
            json::read_secret(dit, body, &RESPONSE, IJson, &mut scratch, |reader| {
                let mut reply = Self::default();
                let mut members = reader.value().members()?;
                while let Some((name, value)) = members.next()? {
                    if name == "device_code" {
                        reply.device = Some(value.str()?);
                    } else if name == "user_code" {
                        reply.user = Some(value.str()?);
                    } else if name == "verification_uri" {
                        reply.uri = Some(text(value.str()?)?);
                    } else if name == "expires_in" {
                        reply.expires = Some(value.number()?.to_u64()?);
                    } else if name == "interval" {
                        reply.interval = Some(value.number()?.to_u64()?);
                    }
                }
                Ok(reply)
            })
        })
        .map_err(|_| Error::Malformed)?
        .map_err(|_| Error::Malformed)
    }
}

impl fmt::Debug for DeviceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceRequest(..)")
    }
}

impl DeviceRequest {
    /// Send this request once. Never log the reply.
    #[must_use]
    pub const fn request(&self) -> &Request {
        &self.request
    }

    /// Check the response and schedule the first poll. Display only the separate address and user code.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::State`] for another binding, [`Error::Fetch`] for an incomplete reply, [`Error::DeviceUnavailable`]
    /// for a refused request, [`Error::Malformed`] for invalid fields or [`Error::Expired`] at the deadline.
    pub fn finish(
        self,
        binding: Binding,
        fetched: Result<Fetched<'_>, FetchError>,
        now: Reading,
    ) -> Result<Device, Error> {
        (binding.value(STATE) == self.state).ok_or(Error::State)?;
        let fetched = fetched.map_err(Error::Fetch)?;
        self.request.check(fetched.presented)?;
        (fetched.status == 200).ok_or(Error::DeviceUnavailable)?;
        let reply = Reply::read(fetched.body)?;
        let uri = reply.uri.ok_or(Error::Malformed)?;
        (!uri.contains(['?', '\\'])).ok_or(Error::Malformed)?;
        let uri = address(&uri, Part::Endpoint).map_err(|_| Error::Malformed)?;
        let expires = Duration::from_secs(reply.expires.ok_or(Error::Malformed)?).min(LOGIN_LIFETIME);
        let end = self
            .start
            .checked_add(expires)
            .ok_or(Error::Time(TimeError::Overflow))?;
        let interval = reply.interval.map_or(STEP, Duration::from_secs);
        (!interval.is_zero()).ok_or(Error::Malformed)?;
        let next = schedule(now, interval, end)?;
        let (user, grant) = cleared(|| {
            let user = api::secret(reply.user.ok_or(Error::Malformed)?).map_err(|_| Error::Malformed)?;
            let code = api::secret(reply.device.ok_or(Error::Malformed)?).map_err(|_| Error::Malformed)?;
            let bytes = user.as_bytes();
            // A display bound cannot establish the entropy or attempt limit of the issuing provider.
            ((8..=32).contains(&bytes.len())
                && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
                && bytes.iter().filter(|b| b.is_ascii_alphanumeric()).count() >= 8)
                .ok_or(Error::Malformed)?;
            // The fixed fields and verifier need at most 160 bytes. Do not reallocate a form with the code.
            let mut form = Form::new(String::with_capacity(
                160 + 3 * (self.client.len() + code.as_bytes().len()),
            ));
            form.pair("grant_type", GRANT);
            form.pair("device_code", ascii(code.as_bytes()));
            form.pair("client_id", &self.client);
            form.pair("code_verifier", ascii(&binding.value(VERIFIER)));
            Ok::<_, Error>((user, request(self.token, form)))
        })?;
        Ok(Device {
            issuer: self.issuer,
            client: self.client,
            binding,
            grant,
            uri,
            user,
            interval,
            next: Some(next),
            end,
        })
    }
}

fn schedule(now: Reading, interval: Duration, end: Duration) -> Result<Duration, Error> {
    now.latest()
        .map_err(Error::Time)?
        .checked_add(interval)
        .filter(|next| *next < end)
        .ok_or(Error::Expired)
}

/// A device login. Dropping it cancels polling and clears both codes. Keep it in the initiating process.
pub struct Device {
    issuer: Box<str>,
    client: Box<str>,
    binding: Binding,
    grant: Request,
    uri: Box<str>,
    user: SecretVec,
    interval: Duration,
    next: Option<Duration>,
    end: Duration,
}

impl fmt::Debug for Device {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Device")
            .field("next", &self.next)
            .field("end", &self.end)
            .finish_non_exhaustive()
    }
}

impl Device {
    /// The HTTPS page where the person enters the code.
    #[must_use]
    pub fn verification_uri(&self) -> &str {
        &self.uri
    }

    /// Show this code only to the person who initiated sign-in. Never put it in a URL or log.
    #[must_use]
    pub fn user_code(&self) -> &str {
        ascii(self.user.as_bytes())
    }

    /// The earliest time of the next poll since the Unix epoch. A pending request or a terminal result gives `None`.
    #[must_use]
    pub const fn next_poll(&self) -> Option<Duration> {
        self.next
    }

    /// The deadline since the Unix epoch.
    #[must_use]
    pub const fn deadline(&self) -> Duration {
        self.end
    }

    pub(crate) fn issuer(&self) -> &str {
        &self.issuer
    }

    pub(crate) fn due(&self, now: Reading) -> Result<bool, Error> {
        let next = self.next.ok_or(Error::Requested)?;
        (now.latest().map_err(Error::Time)? < self.end).ok_or(Error::Expired)?;
        Ok(now.earliest().map_err(Error::Time)? >= next)
    }

    /// Reserve one poll when due. An early call gives `None`. Dropping the poll stops the login.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One transaction read.
    ///
    /// # Errors
    ///
    /// [`Error::Requested`] after the last poll. [`Error::Expired`] after the deadline.
    /// The transaction, clock and storage errors of [`RelyingParty::callback`] also apply.
    pub async fn poll<'a, S: Store>(
        &'a mut self,
        rp: &'a RelyingParty,
        store: &mut S,
        now: Reading,
    ) -> Result<Option<DevicePoll<'a>>, Failure<S::Error>> {
        if !self.due(now)? {
            return Ok(None);
        }
        let (issuer, mut transaction) = rp
            .pending(store, &self.binding.value(STATE), &self.binding, now)
            .await?;
        (issuer.id == self.issuer && issuer.client_id == self.client).ok_or(Error::Transaction)?;
        // The store checks this deadline in the same atomic step that opens the session.
        transaction.end = transaction.end.min(self.end);
        issuer.device_client()?;
        let endpoints = issuer.endpoints(now)?;
        (endpoints.device.is_some() && endpoints.token == self.grant.url).ok_or(Error::DeviceUnavailable)?;
        self.next = None;
        Ok(Some(DevicePoll {
            device: self,
            issuer,
            transaction: Some(transaction),
        }))
    }
}

/// One token request. Only an explicit pending or slow response permits the next poll.
pub struct DevicePoll<'a> {
    device: &'a mut Device,
    issuer: &'a Issuer,
    transaction: Option<Transaction>,
}

impl fmt::Debug for DevicePoll<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DevicePoll(..)")
    }
}

impl DevicePoll<'_> {
    pub(crate) fn issuer(&self) -> &str {
        self.issuer.id()
    }

    /// Send this request once.
    #[must_use]
    pub const fn request(&self) -> &Request {
        &self.device.grant
    }

    /// Check one reply. A pending result gives `None`. After [`Error::UnknownKey`], refresh the keys once
    /// and check the same reply again without another token request.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). At most one ID token.
    ///
    /// # Errors
    ///
    /// [`Error::Provider`] for denial, [`Error::Expired`] at expiry, and the fetch and token errors of [`super::Exchange::finish`].
    pub fn finish(&mut self, fetched: Result<Fetched<'_>, FetchError>, now: Reading) -> Result<Option<SignIn>, Error> {
        let transaction = self.transaction.take().ok_or(Error::Requested)?;
        let fetched = fetched.map_err(Error::Fetch)?;
        let device = &mut self.device;
        device.grant.check(fetched.presented)?;
        (now.latest().map_err(Error::Time)? < device.end).ok_or(Error::Expired)?;
        if fetched.status == 400 {
            match refusal(fetched.body, "error").as_deref() {
                Some("authorization_pending") => {}
                Some("slow_down") => device.interval = device.interval.checked_add(STEP).ok_or(Error::Expired)?,
                Some("expired_token") => return Err(Error::Expired),
                _ => return Err(Error::Provider),
            }
            device.next = Some(schedule(now, device.interval, device.end)?);
            return Ok(None);
        }
        (fetched.status == 200).ok_or(Error::Token)?;
        let reply = api::Reply::read(fetched.body, api::Source::Exchange(&transaction))?;
        let token = cleared(|| api::secret(reply.id_token.ok_or(Error::Token)?))?;
        let result = transaction.verify(self.issuer, super::IdToken(token), now);
        if let Err(Error::UnknownKey) = result {
            self.transaction = Some(transaction);
        }
        result.map(Some)
    }
}
