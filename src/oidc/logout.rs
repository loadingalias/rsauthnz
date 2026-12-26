//! Sign-out at a provider, and its signed back-channel logout.

use alloc::boxed::Box;
use alloc::string::String;
use core::fmt;
use core::time::Duration;
use rscrypto::{ChaCha20Rng, SecretVec};

use super::{
    CLOCK_SKEW_MAX, CONFIG_BYTES_MAX, Error, Extra, Issuer, RelyingParty, Token, check_sid, check_subject, verify,
};
use crate::crypto;
use crate::form;
use crate::jose;
use crate::time::Reading;

/// The path of the site to which each provider returns the browser after a sign-out.
pub(super) const LOGGED_OUT: &str = "/provider/logged-out";
/// The path of the site that takes the logout token of each provider.
pub(super) const BACKCHANNEL_LOGOUT: &str = "/provider/backchannel-logout";
/// The most bytes of the form that carries a compact logout token.
pub const LOGOUT_BYTES_MAX: usize = jose::TOKEN_BYTES_MAX + b"logout_token=".len();
const LIFETIME: Duration = Duration::from_secs(300);

/// Verified evidence for a logout. The final revocation commit consumes the token.
pub struct Logout {
    pub(crate) target: Target,
    pub(crate) replay: [u8; 32],
    pub(crate) issued: Duration,
    pub(crate) end: Duration,
    pub(crate) digest: [u8; 32],
}

impl fmt::Debug for Logout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Logout(..)")
    }
}

pub(crate) enum Target {
    Session([u8; 32], Option<[u8; 32]>),
    Subject([u8; 32]),
}

/// The form for one browser POST. Only a committed local sign-out releases this request.
pub struct LogoutRequest {
    /// The current HTTPS end-session endpoint.
    pub endpoint: Box<str>,
    /// The client registration of this session.
    pub client_id: Box<str>,
    /// The registered return address of the site.
    pub post_logout_redirect_uri: String,
    /// A fresh value for the browser to compare on return.
    pub state: String,
    hint: SecretVec,
}

impl LogoutRequest {
    /// The ID token for the body of the POST. Never log it or add it to a URL.
    #[must_use]
    pub fn id_token_hint(&self) -> &str {
        super::ascii(self.hint.as_bytes())
    }
}

impl fmt::Debug for LogoutRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LogoutRequest(..)")
    }
}

impl RelyingParty {
    /// The issuer that the unverified logout token of the form `body` names. Only [`Issuer::verify_logout`] with its keys
    /// proves the token.
    pub(crate) fn logout_issuer(&self, body: &[u8]) -> Option<&Issuer> {
        let [token] = form::parameters(body, ["logout_token"], LOGOUT_BYTES_MAX)?;
        self.issuer(&jose::unverified(token?.as_str())?.iss?)
    }
}

impl Issuer {
    pub(crate) fn logout_request(
        &self,
        hint: SecretVec,
        origin: &str,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<LogoutRequest, Error> {
        let endpoint = self.endpoints(now)?.logout.clone().ok_or(Error::LogoutUnavailable)?;
        hint.as_bytes().is_ascii().ok_or(Error::Record)?;
        Ok(LogoutRequest {
            endpoint,
            client_id: self.client_id.clone(),
            post_logout_redirect_uri: format!("{origin}{LOGGED_OUT}"),
            state: jose::jti(random),
            hint,
        })
    }

    pub(crate) fn registration(&self) -> [u8; 32] {
        crypto::sha256_parts(&[
            b"rsauthnz.oidc.client.1\0",
            self.id.as_bytes(),
            &[0],
            self.client_id.as_bytes(),
        ])
    }

    /// Check the form body of a back-channel logout for this issuer and client. The result alone revokes nothing.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). At most [`LOGOUT_BYTES_MAX`] bytes and one JWT.
    ///
    /// # Errors
    ///
    /// [`Error::LogoutUnavailable`] without advertised support. [`Error::Logout`] for an invalid form, signature,
    /// audience, event, target or time. A stale key set or an unknown key requires a trusted refresh.
    pub fn verify_logout(&self, body: &[u8], now: Reading) -> Result<Logout, Error> {
        let [Some(token)] = form::parameters(body, ["logout_token"], LOGOUT_BYTES_MAX).ok_or(Error::Logout)? else {
            return Err(Error::Logout);
        };
        let token = token.as_str();
        let jwt = verify(self, token, Token::Logout, now).map_err(|error| match error {
            Error::IdToken(_) => Error::Logout,
            other => other,
        })?;
        if let Some(typ) = jwt.jws().typ() {
            let typ = typ.to_ascii_lowercase();
            matches!(typ.strip_prefix("application/").unwrap_or(&typ), "logout+jwt" | "jwt").ok_or(Error::Logout)?;
        }
        let claims = jwt.claims();
        let extra = Extra::parse(jwt.jws().payload()).map_err(|_| Error::Logout)?;
        (extra.logout && extra.nonce.is_none()).ok_or(Error::Logout)?;
        extra.check_party(self, claims).map_err(|_| Error::Logout)?;
        let issued = Duration::from_secs(claims.iat.ok_or(Error::Logout)?);
        let end = Duration::from_secs(claims.exp.ok_or(Error::Logout)?);
        (issued <= now.earliest()?.saturating_add(CLOCK_SKEW_MAX)
            && issued < end
            && end.saturating_sub(issued) <= LIFETIME)
            .ok_or(Error::Logout)?;
        let jti = claims.jti.as_deref().ok_or(Error::Logout)?;
        (1..=CONFIG_BYTES_MAX).contains(&jti.len()).ok_or(Error::Logout)?;
        check_sid(extra.sid.as_deref()).map_err(|_| Error::Logout)?;
        let client = self.registration();
        let subject = claims
            .sub
            .as_deref()
            .map(|sub| {
                check_subject(sub).map_err(|_| Error::Logout)?;
                Ok::<_, Error>(subject_digest(&client, sub))
            })
            .transpose()?;
        let target = match extra.sid.as_deref() {
            Some(sid) => Target::Session(session_digest(&client, sid), subject),
            None => Target::Subject(subject.ok_or(Error::Logout)?),
        };
        Ok(Logout {
            target,
            replay: crypto::sha256_parts(&[b"rsauthnz.oidc.logout.1\0", &client, jti.as_bytes()]),
            issued,
            end,
            digest: crypto::sha256(token.as_bytes()),
        })
    }
}

pub(crate) fn subject_digest(client: &[u8; 32], subject: &str) -> [u8; 32] {
    crypto::sha256_parts(&[b"sub", client, subject.as_bytes()])
}

pub(crate) fn session_digest(client: &[u8; 32], sid: &str) -> [u8; 32] {
    crypto::sha256_parts(&[b"sid", client, sid.as_bytes()])
}
