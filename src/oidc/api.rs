//! Scoped code sign-in and requests to one trusted resource server.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use rscodec::json::{self, Profile::IJson, Slot, Str};
use rscrypto::{ChaCha20Rng, SecretVec};

use super::{
    CONFIG_BYTES_MAX, Endpoints, Error, Exchange, FetchError, Fetched, Issuer, NONCE_BYTES_MAX, Presented, Protection,
    Purpose, RelyingParty, Request, SLOTS, TOKEN_RESPONSE, TlsIdentity, ascii, base64url, required, text,
};
use crate::cbor::{self, Value};
use crate::clear::cleared;
use crate::crypto;
use crate::custody::Custody;
use crate::form::Form;
use crate::jose::{self, dpop};
use crate::passkey;
use crate::time::Reading;

/// The most bytes of the body of an [`ApiCall`], and of its answer.
pub const API_BYTES_MAX: usize = 1024 * 1024;

const SCOPES_MAX: usize = 32;
/// The lifetime of an access token whose response has no `expires_in`.
const ACCESS_LIFETIME_DEFAULT_SECS: u64 = 300;
/// The time that a refresh has for its reply. After it, another call can start a refresh.
const REFRESH_TIME: Duration = Duration::from_secs(60);
const METHOD_BYTES_MAX: usize = 32;
/// The scopes that give claims and tokens, but no API access. Microsoft Entra leaves `offline_access` out of its reply,
/// and adds `profile` and `email`.
const OPENID_SCOPES: [&str; 4] = ["openid", "profile", "email", "offline_access"];

pub(super) struct Profile {
    origin: Box<str>,
    scopes: Vec<Box<str>>,
    id: [u8; 32],
}

/// Up to 32 distinct scopes besides `openid`. A provider can grant API access by registration with none.
pub(super) fn valid(scopes: &[&str]) -> bool {
    scopes.len() <= SCOPES_MAX
        && scopes
            .iter()
            .enumerate()
            .all(|(i, scope)| crate::bridge::scope_token(scope) && *scope != "openid" && !scopes[..i].contains(scope))
}

impl RelyingParty {
    pub(crate) fn keeps_provider_tokens(&self) -> bool {
        self.issuers.iter().any(|issuer| issuer.api.is_some())
    }

    pub(crate) fn enable_api(&mut self, issuer: &str, origin: &str, scopes: &[&str]) -> Result<(), Error> {
        let (index, _) = self.indexed(issuer)?;
        let issuer = &mut self.issuers[index];
        (issuer.api.is_none()
            && issuer.subject_check.is_none()
            && valid(scopes)
            && origin.len() <= CONFIG_BYTES_MAX
            && passkey::origin_host(origin, false).is_some())
        .ok_or(Error::Config)?;
        let thumbprint = issuer.client.dpop.as_ref().map(|key| jose::thumbprint(&required(key)));
        let certificate = issuer.client.certificate.as_ref().map(TlsIdentity::hash);
        // Preserve the stored profile of an unbound or DPoP token. A certificate digest uses a byte string.
        let binding = match &certificate {
            Some(hash) => Value::Bytes(hash.bytes()),
            None => thumbprint.as_deref().map_or(Value::Null, Value::Text),
        };
        let form = cbor::form([
            Value::Text(&issuer.id),
            Value::Text(&issuer.client_id),
            Value::Text(origin),
            binding,
        ]);
        issuer.api = Some(Profile {
            origin: origin.into(),
            scopes: scopes.iter().map(|scope| Box::from(*scope)).collect(),
            id: crypto::sha256(&form),
        });
        Ok(())
    }
}

impl Profile {
    /// A request names some registered scopes, or none when the registration names none.
    fn allow(&self, scopes: &[&str]) -> Result<(), Error> {
        (valid(scopes)
            && scopes.is_empty() == self.scopes.is_empty()
            && scopes
                .iter()
                .all(|scope| self.scopes.iter().any(|allowed| &**allowed == *scope)))
        .ok_or(Error::Api)
    }

    pub(super) fn check(&self, scope: &str, profile: &[u8; 32]) -> Result<(), Error> {
        (self.id == *profile).ok_or(Error::Api)?;
        let scopes = scope.split_ascii_whitespace().filter(|scope| *scope != "openid");
        self.allow(&scopes.take(SCOPES_MAX + 1).collect::<Vec<_>>())
    }
}

#[derive(Default)]
pub(super) struct Reply<'a> {
    pub(super) id_token: Option<Str<'a>>,
    pub(super) access: Option<Str<'a>>,
    refresh: Option<Str<'a>>,
    pub(super) expires: Option<u64>,
    scope: Option<String>,
}

pub(super) enum Source<'a> {
    Exchange(&'a super::Transaction),
    UserInfo,
    Refresh(&'a Issuer),
}

impl<'a> Reply<'a> {
    pub(super) fn read(body: &'a [u8], source: Source<'_>) -> Result<Self, Error> {
        let (bound, retain, ended) = match source {
            Source::Exchange(tx) => (
                tx.ran & Protection::Dpop.bit() != 0,
                matches!(tx.purpose, Purpose::Api { .. }),
                Error::Token,
            ),
            Source::Refresh(issuer) => (issuer.client.dpop.is_some(), true, Error::Consent),
            Source::UserInfo => (false, true, Error::Token),
        };
        let mut scratch = [Slot::EMPTY; SLOTS];
        let (reply, kind) = rscodec::with_dit(|dit| {
            json::read_secret(dit, body, &TOKEN_RESPONSE, IJson, &mut scratch, |reader| {
                let mut reply = Reply::default();
                let mut kind = Err(Error::Token);
                let mut members = reader.value().members()?;
                while let Some((name, value)) = members.next()? {
                    if name == "error" {
                        // The refusal of a grant in RFC 6749, section 5.2, and at GitHub.
                        let error = value.str()?;
                        let ends = error == "invalid_grant" || error == "bad_refresh_token";
                        return Ok((reply, Err(if ends { ended } else { Error::Token })));
                    } else if name == "id_token" {
                        reply.id_token = Some(value.str()?);
                    } else if name == "token_type" {
                        kind = Ok(text(value.str()?)?);
                    } else if retain {
                        if name == "access_token" {
                            reply.access = Some(value.str()?);
                        } else if name == "refresh_token" {
                            reply.refresh = Some(value.str()?);
                        } else if name == "expires_in" {
                            reply.expires = Some(value.number()?.to_u64()?);
                        } else if name == "scope" {
                            reply.scope = Some(text(value.str()?)?);
                        }
                    }
                }
                Ok((reply, kind))
            })
        })
        .map_err(|_| Error::Token)?
        .map_err(|_| Error::Token)?;
        let kind = kind?;
        if bound {
            kind.eq_ignore_ascii_case("dpop")
                .ok_or(Error::Protection(Protection::Dpop))?;
        } else {
            kind.eq_ignore_ascii_case("bearer").ok_or(Error::Token)?;
        }
        Ok(reply)
    }

    pub(super) fn tokens(
        &self,
        profile: &[u8; 32],
        scope: &str,
        sent: Duration,
        old: Option<&[u8]>,
    ) -> Result<Tokens, Error> {
        if let Some(granted) = &self.scope {
            // Refuse a changed set of API scopes, including a different set after a refresh. Their order has no meaning.
            // RFC 6749 puts a space between two scopes, and GitHub puts a comma.
            let [wanted, granted] = [scope, granted.as_str()].map(|scopes| {
                let scopes = scopes.split([' ', ',']).filter(|scope| !scope.is_empty());
                let mut api: Vec<_> = scopes.filter(|scope| !OPENID_SCOPES.contains(scope)).collect();
                api.sort_unstable();
                api
            });
            (wanted == granted).ok_or(Error::Api)?;
        }
        // RFC 6749 section 5.1 makes `expires_in` optional. Assume a short life, so a refresh or consent follows soon.
        let age = self.expires.unwrap_or(ACCESS_LIFETIME_DEFAULT_SECS);
        (age > 0).ok_or(Error::Token)?;
        let end = sent.as_secs().checked_add(age).ok_or(Error::Token)?;
        cleared(|| {
            let access = secret(self.access.ok_or(Error::Token)?)?;
            let refresh = self.refresh.map(vschar).transpose()?;
            let refresh = refresh.as_ref().map(SecretVec::as_bytes).or(old).unwrap_or_default();
            Ok(Tokens::new(profile, end, scope, access.as_bytes(), refresh))
        })
    }
}

impl Exchange {
    /// The tokens of `reply` that an API sign-in keeps. Another sign-in keeps none.
    pub(super) fn kept(&self, issuer: &Issuer, reply: &Reply<'_>) -> Result<Option<Tokens>, Error> {
        let Purpose::Api { scope, profile } = &self.transaction.purpose else {
            return Ok(None);
        };
        issuer.api()?.check(scope, profile)?;
        reply.tokens(profile, scope, self.requested, None).map(Some)
    }
}

/// A token for an HTTP field or a JWT, so with no space.
pub(super) fn secret(value: Str<'_>) -> Result<SecretVec, Error> {
    let secret = vschar(value)?;
    secret.as_bytes().iter().all(u8::is_ascii_graphic).ok_or(Error::Token)?;
    Ok(secret)
}

/// A refresh token: 1*VSCHAR, which includes the space (RFC 6749 appendix A.17). Only a form carries it.
fn vschar(value: Str<'_>) -> Result<SecretVec, Error> {
    let mut bytes = vec![0; value.len()];
    if let Some(text) = value.borrowed() {
        bytes.copy_from_slice(text.as_bytes());
    } else {
        value.decode(&mut bytes).map_err(|_| Error::Token)?;
    }
    let secret = SecretVec::from_vec(bytes);
    (!secret.is_empty() && secret.as_bytes().iter().all(|byte| (b' '..=b'~').contains(byte))).ok_or(Error::Token)?;
    Ok(secret)
}

/// A single zeroizing allocation. The profile and deadline have fixed widths. No field can contain a zero byte.
/// During a refresh, it has no access token until the deadline of the refresh.
#[derive(Debug)]
pub(crate) struct Tokens(pub(crate) SecretVec);

struct Grant<'a> {
    scope: &'a str,
    end: Duration,
    access: &'a [u8],
    refresh: &'a [u8],
}

impl Tokens {
    fn new(profile: &[u8; 32], end: u64, scope: &str, access: &[u8], refresh: &[u8]) -> Self {
        let end = end.to_be_bytes();
        let parts = [&profile[..], &end, scope.as_bytes(), &[0], access, &[0], refresh];
        Self(SecretVec::from_vec(parts.concat()))
    }

    /// The grant during a refresh that starts at `now`. It keeps the refresh token, so a lost reply does not end it.
    pub(crate) fn reserved(&self, issuer: &Issuer, now: Reading) -> Result<Self, Error> {
        let grant = self.grant(issuer)?;
        let end = now.latest()?.saturating_add(REFRESH_TIME).as_secs();
        Ok(Self::new(&issuer.api()?.id, end, grant.scope, &[], grant.refresh))
    }

    fn grant(&self, issuer: &Issuer) -> Result<Grant<'_>, Error> {
        let (id, rest) = self.0.as_bytes().split_first_chunk::<32>().ok_or(Error::Record)?;
        let (end, rest) = rest.split_first_chunk::<8>().ok_or(Error::Record)?;
        let (scope, rest) = rest.split_once(|b| *b == 0).ok_or(Error::Record)?;
        let (access, refresh) = rest.split_once(|b| *b == 0).ok_or(Error::Record)?;
        let scope = core::str::from_utf8(scope).map_err(|_| Error::Record)?;
        issuer.api()?.check(scope, id)?;
        Ok(Grant {
            scope,
            end: Duration::from_secs(u64::from_be_bytes(*end)),
            access,
            refresh,
        })
    }
}

impl Issuer {
    pub(super) fn api(&self) -> Result<&Profile, Error> {
        self.api.as_ref().ok_or(Error::Api)
    }

    pub(super) fn purpose(&self, scopes: &[&str]) -> Result<Purpose, Error> {
        let api = self.api()?;
        api.allow(scopes)?;
        Ok(Purpose::Api {
            scope: self.request_scope(scopes),
            profile: api.id,
        })
    }

    /// The `scope` parameter for `scopes`. An OpenID provider also gets `openid`.
    pub(super) fn request_scope(&self, scopes: &[&str]) -> Box<str> {
        let open_id = self.user_endpoint.is_none().then_some("openid");
        [open_id.as_slice(), scopes].concat().join(" ").into()
    }

    /// The registered origin of the provider API, or `None` with no registration.
    #[must_use]
    pub fn api_origin(&self) -> Option<&str> {
        self.api.as_ref().map(|api| &*api.origin)
    }

    /// The registered scopes of the provider API.
    pub fn api_scopes(&self) -> impl Iterator<Item = &str> {
        self.api.iter().flat_map(|api| &api.scopes).map(|scope| &**scope)
    }

    pub(super) async fn proof(
        &self,
        endpoints: &Endpoints,
        target: dpop::Target<'_>,
        nonce: Option<&str>,
        custody: &dyn Custody,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<Option<String>, Error> {
        let Some(key) = &self.client.dpop else { return Ok(None) };
        // RFC 9449 section 8 requires one or more NQCHAR bytes.
        let valid = |byte: u8| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\');
        nonce
            .is_none_or(|nonce| (1..=NONCE_BYTES_MAX).contains(&nonce.len()) && nonce.bytes().all(valid))
            .ok_or(Error::Token)?;
        let name = endpoints.dpop.ok_or(Error::Config)?;
        let proof = dpop::sign(custody, key, name, target, nonce, now, random).await;
        proof.map(Some).map_err(|error| match error {
            dpop::Error::Custody(error) => Error::Custody(error),
            _ => Error::Config,
        })
    }

    pub(crate) async fn refresh_request(
        &self,
        tokens: &Tokens,
        nonce: Option<&str>,
        custody: &dyn Custody,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<Request, Error> {
        let endpoints = self.endpoints(now)?;
        let refresh = tokens.grant(self)?.refresh;
        let form = cleared(|| {
            let mut form = Form::new(String::with_capacity(64 + 3 * refresh.len()));
            form.pair("grant_type", "refresh_token");
            form.pair("refresh_token", ascii(refresh));
            SecretVec::from_vec(form.into_string().into_bytes())
        });
        self.token_request(&endpoints, &form, nonce, custody, now, random).await
    }

    /// The grant after the complete reply `fetched` to a refresh. [`Error::Consent`] if the provider ended the refresh
    /// token, or the person changed the scopes.
    pub(crate) fn refreshed(&self, tokens: &Tokens, fetched: Fetched<'_>, sent: Duration) -> Result<Tokens, Error> {
        let previous = tokens.grant(self)?;
        let reply = Reply::read(fetched.body, Source::Refresh(self))?;
        (fetched.status == 200).ok_or(Error::Token)?;
        let next = reply.tokens(&self.api()?.id, previous.scope, sent, Some(previous.refresh));
        next.map_err(|error| if error == Error::Api { Error::Consent } else { error })
    }

    pub(crate) async fn api_request(
        &self,
        tokens: &Tokens,
        target: (&str, &str, Option<&str>),
        custody: &dyn Custody,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<ApiRequest, Error> {
        let (method, url, nonce) = target;
        let path = url.strip_prefix(&*self.api()?.origin).ok_or(Error::Api)?;
        let path = path.split('?').next().unwrap_or_default();
        // TRACE returns the request with its token. A client can resolve a dot segment after a person approved the URL.
        let dots = |part: &str| matches!(&*part.to_ascii_lowercase().replace("%2e", "."), "." | "..");
        ((1..=METHOD_BYTES_MAX).contains(&method.len())
            && method.bytes().all(|b| b.is_ascii_uppercase())
            && !matches!(method, "TRACE" | "CONNECT")
            && url.len() <= CONFIG_BYTES_MAX
            && path.starts_with('/')
            && !path.split('/').any(dots)
            && url.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'#')))
        .ok_or(Error::Api)?;
        let grant = tokens.grant(self)?;
        if now.latest()? >= grant.end {
            return Err(if grant.refresh.is_empty() {
                Error::Consent
            } else {
                Error::AccessExpired
            });
        }
        (!grant.access.is_empty()).ok_or(Error::Refreshing)?;
        let endpoints = self.endpoints(now)?;
        let digest = cleared(|| base64url(&crypto::sha256(grant.access)));
        let target = dpop::Target {
            method,
            uri: url,
            ath: Some(ascii(&digest)),
        };
        let dpop = self.proof(&endpoints, target, nonce, custody, now, random).await?;
        let prefix: &[u8] = if dpop.is_some() { b"DPoP " } else { b"Bearer " };
        let authorization = cleared(|| SecretVec::from_vec([prefix, grant.access].concat()));
        Ok(ApiRequest {
            authorization,
            tls: self.client.certificate.clone(),
            dpop,
            end: grant.end,
        })
    }
}

/// One call of a provider API for an agent ([`Auth::provider_call`](crate::auth::Auth::provider_call)).
#[derive(Clone, Copy)]
pub struct ApiCall<'a> {
    /// The HTTP method in uppercase.
    pub method: &'a str,
    /// The complete address at the registered origin.
    pub url: &'a str,
    /// The name of each field in lowercase, and its value. The host adds the `Authorization` and `DPoP` fields of the
    /// [`ApiRequest`].
    pub fields: &'a [(&'a str, &'a str)],
    /// The body, of at most [`API_BYTES_MAX`] bytes.
    pub body: &'a [u8],
}

impl fmt::Debug for ApiCall<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiCall(..)")
    }
}

/// Headers for one request to the exact method and URL passed to [`Auth::provider_request`](crate::auth::Auth::provider_request).
/// Send both fields together over HTTPS. Never forward them on a redirect or log their values.
pub struct ApiRequest {
    authorization: SecretVec,
    tls: Option<TlsIdentity>,
    dpop: Option<String>,
    pub(crate) end: Duration,
}

impl ApiRequest {
    /// The client certificate required for this API request.
    #[must_use]
    pub const fn tls_identity(&self) -> Option<&TlsIdentity> {
        self.tls.as_ref()
    }

    /// Release the complete `Authorization` value for the connection that will send it.
    /// Pass `None` when the handshake used no client certificate.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`FetchError::TlsIdentity`] if the handshake differs from [`Self::tls_identity`].
    pub fn authorization(&self, presented: Option<Presented>) -> Result<&[u8], FetchError> {
        Presented::check(self.tls_identity().map(TlsIdentity::hash), presented)?;
        Ok(self.authorization.as_bytes())
    }

    /// The `DPoP` header for a bound token.
    #[must_use]
    pub fn dpop(&self) -> Option<&str> {
        self.dpop.as_deref()
    }

    /// Whether the text `bytes` repeats the access token as a value, such as an echo of the request. It finds no
    /// encoded token. An agent can choose the text, so the time of a comparison tells nothing about the token.
    pub(crate) fn echoed(&self, bytes: &[u8]) -> bool {
        let token = self
            .authorization
            .as_bytes()
            .split(|b| *b == b' ')
            .next_back()
            .unwrap_or_default();
        let digest = crypto::sha256(token);
        // The characters of a bearer token (RFC 6750, section 2.1), and each other one of this token.
        let within = |b: &u8| b.is_ascii_alphanumeric() || b"-._~+/=".contains(b) || token.contains(b);
        bytes
            .split(|b| !within(b))
            .flat_map(|run| [run.get(..token.len()), run.get(run.len().wrapping_sub(token.len())..)])
            .flatten()
            .any(|part| crypto::digest_eq(&crypto::sha256(part), &digest))
    }
}

impl fmt::Debug for ApiRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiRequest(..)")
    }
}
