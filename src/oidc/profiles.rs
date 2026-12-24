//! Registration data for web sign-in. Only the configured issuer selects a profile.

use alloc::boxed::Box;
use core::time::Duration;

use super::{
    Algorithm, ClientAuth, Config, Error, Freshness, Handle, Jar, Jarm, Metadata, Par, ResponseMode, Security,
    TokenBinding,
};
use crate::account::FRESH_MAX;

pub(super) const GOOGLE: &str = "https://accounts.google.com";

/// The verification that `Auth` asks for at the start of a redirect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verification {
    /// Require a signed `auth_time` within the fresh verification window.
    Recent,
    /// Request no maximum age. The resulting session gives no fresh verification.
    SignIn,
}

impl Verification {
    pub(crate) const fn max_age(self) -> Option<Duration> {
        match self {
            Self::Recent => Some(FRESH_MAX),
            Self::SignIn => None,
        }
    }
}

impl<'a> Config<'a> {
    /// Google OpenID Connect with a web client secret and RS256 ID tokens.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn google(client_id: &'a str, redirect_uri: &'a str, secret: &'a str, freshness: Freshness) -> Self {
        Self::web(
            GOOGLE,
            client_id,
            redirect_uri,
            ClientAuth::Post(secret),
            Metadata::Discovery(freshness),
        )
    }

    /// Microsoft Entra v2. Give one concrete issuer per allowed tenant, including its GUID and `/v2.0`.
    /// The common discovery document and signing keys must apply to that issuer.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn entra(
        issuer: &'a str,
        client_id: &'a str,
        redirect_uri: &'a str,
        secret: &'a str,
        freshness: Freshness,
    ) -> Self {
        Self::web(
            issuer,
            client_id,
            redirect_uri,
            ClientAuth::Post(secret),
            Metadata::Tenant {
                discovery_issuer: "https://login.microsoftonline.com/common/v2.0",
                template: "https://login.microsoftonline.com/{tenantid}/v2.0",
                freshness,
            },
        )
    }

    /// Sign in with Apple. Register the Services ID as `client_id`. Keep its ES256 key in custody.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn apple(
        client_id: &'a str,
        redirect_uri: &'a str,
        team_id: &'a str,
        key_id: &'a str,
        key: &'a Handle,
        freshness: Freshness,
    ) -> Self {
        let auth = ClientAuth::SignedPost {
            key,
            key_id,
            issuer: team_id,
        };
        Self {
            response_mode: ResponseMode::FormPost,
            ..Self::web(
                "https://appleid.apple.com",
                client_id,
                redirect_uri,
                auth,
                Metadata::Discovery(freshness),
            )
        }
    }

    /// GitHub OAuth with the numeric account ID from the authenticated user endpoint.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn github(client_id: &'a str, redirect_uri: &'a str, secret: &'a str) -> Self {
        Self::web(
            "https://github.com",
            client_id,
            redirect_uri,
            ClientAuth::Post(secret),
            Metadata::UserInfo {
                authorization_endpoint: "https://github.com/login/oauth/authorize",
                token_endpoint: "https://github.com/login/oauth/access_token",
                user_endpoint: "https://api.github.com/user",
            },
        )
    }

    const fn web(
        issuer: &'a str,
        client_id: &'a str,
        redirect_uri: &'a str,
        client_auth: ClientAuth<'a>,
        metadata: Metadata<'a>,
    ) -> Self {
        Self {
            issuer,
            client_id,
            redirect_uri,
            metadata,
            security: Security {
                client_auth,
                token_binding: TokenBinding::Off,
                par: Par::Off,
                jar: Jar::Off,
                jarm: Jarm::Off,
            },
            verification: Verification::SignIn,
            response_mode: ResponseMode::Query,
            algorithms: if matches!(metadata, Metadata::UserInfo { .. }) {
                &[]
            } else {
                &[Algorithm::Rs256]
            },
        }
    }
}

/// The concrete issuer must fill exactly one tenant path segment. Never expand a token claim into an address.
pub(super) fn tenant(issuer: &str, template: &str) -> Result<Box<str>, Error> {
    let (prefix, suffix) = template.split_once("{tenantid}").ok_or(Error::Config)?;
    let id = issuer
        .strip_prefix(prefix)
        .and_then(|tail| tail.strip_suffix(suffix))
        .ok_or(Error::Config)?;
    (prefix.ends_with('/')
        && (suffix.is_empty() || suffix.starts_with('/'))
        && id.len() == 36
        && id.bytes().enumerate().all(|(at, byte)| match at {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        }))
    .ok_or(Error::Config)?;
    Ok(id.into())
}
