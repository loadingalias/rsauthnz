//! Client metadata documents ([draft-ietf-oauth-client-id-metadata-document-03]): a client that the application does
//! not configure names itself by the `https://` URL of a JSON document that describes it. The host fetches the document
//! under its own egress policy, and gives the bridge only a complete body. The bridge checks the body and its own
//! rules ([`Document::parse`]). A client of the document authenticates with `none` and PKCE, or with
//! `private_key_jwt` (RFC 7523) and a key of its inline `jwks`.
//!
//! [draft-ietf-oauth-client-id-metadata-document-03]: https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use rscodec::json::{self, Profile::IJson, Slot, Str};

use super::{CONFIGURED_MAX, Client, Error, printable, redirect_uri};
use crate::crypto::{self, Algorithm};
use crate::jose::{self, Jwk, Kind};
use crate::limits::Limits;
use crate::store::Insert;
use crate::time::{Reading, TimeError};

/// The most bytes of a client metadata document (section 10.11 of the draft).
pub const DOCUMENT_BYTES_MAX: usize = 5 * 1024;

/// The value of `client_assertion_type` for a client assertion of `private_key_jwt` (RFC 7523, section 2.2).
pub const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// The longest time from the `iat` of a client assertion to its `exp`. The replay record of an assertion covers that
/// time, so this bound also bounds the life of that record.
pub const ASSERTION_LIFETIME_MAX: Duration = Duration::from_secs(300);

/// The most bytes of the `jti` of a client assertion.
const JTI_BYTES_MAX: usize = 256;

/// The algorithms of a client assertion: the fixed list of the DPoP proofs of the bridge.
pub const ASSERTION_ALGORITHMS: [Algorithm; 3] = [Algorithm::Es256, Algorithm::Ed25519, Algorithm::MlDsa65];

/// The domain of the share of the replay record of a client assertion.
const ASSERTION_FORM: &str = "rsauthnz.bridge.assertion.1";

/// The client authentication methods that share a secret: a document that names one refuses (section 4.1).
const SHARED: [&str; 3] = ["client_secret_basic", "client_secret_post", "client_secret_jwt"];

/// The limits of a document. A composite JWK has 2,690 characters, so a string can be long. Each member that the
/// reader does not use is skipped.
const DOCUMENT: json::Limits = json::Limits {
    // `DOCUMENT_BYTES_MAX`.
    input_bytes_max: 5 * 1024,
    depth_max: 5,
    string_bytes_max: 4096,
    members_max: 64,
    // `CONFIGURED_MAX` redirect URIs.
    elements_max: 32,
    number_digits_max: 20,
};

/// The slots of the reader: each open container, and each key of each open object.
const SLOTS: usize = 5 * (64 + 1);

/// How a client of a document authenticates at the token endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Authentication {
    /// No client authentication: the client is public, and PKCE binds its code.
    None,
    /// A client assertion of RFC 7523 that a key of the inline `jwks` of the document signs, in each token request.
    PrivateKeyJwt,
}

/// The keys of the client assertions of one client (`private_key_jwt`, RFC 7523): one profile for each algorithm of
/// [`ASSERTION_ALGORITHMS`] with a key. A configured client takes them from its JWK set, and a document from its inline
/// `jwks`.
#[derive(Clone, Debug)]
pub(super) struct Keys {
    client: Box<str>,
    profiles: Box<[jose::Profile]>,
}

impl Keys {
    /// The keys of the client `client` that `add` gives to the profile of each algorithm, or `None` if no key fits an
    /// algorithm of [`ASSERTION_ALGORITHMS`].
    pub(super) fn new(
        client: &str,
        add: impl Fn(jose::Profile) -> Result<jose::Profile, jose::Error>,
        limits: Limits,
    ) -> Result<Option<Self>, jose::Error> {
        let mut profiles = Vec::new();
        for algorithm in ASSERTION_ALGORITHMS {
            let profile = add(jose::Profile::new(algorithm, Kind::Jwt, client, client, limits)?)?;
            if profile.has_keys() {
                profiles.push(profile);
            }
        }
        Ok((!profiles.is_empty()).then(|| Self {
            client: client.into(),
            profiles: profiles.into_boxed_slice(),
        }))
    }

    /// The replay insert of the client assertion `assertion` of a token request to the bridge of `issuer`, at `now`.
    /// The assertion is a JWT that a key of the client signs with an algorithm of [`ASSERTION_ALGORITHMS`]. Its `iss`
    /// and `sub` are the client, its `aud` is `issuer` alone (RFC 7523bis), its `typ`, if present, is `JWT` or
    /// `client-authentication+jwt`, its `iat` is at most [`SKEW`](jose::dpop::SKEW) after the latest time of `now`, and
    /// its `exp` is later than `now` and at most [`ASSERTION_LIFETIME_MAX`] after its `iat`. It has a `jti`. The commit
    /// of the request inserts the record, so an assertion serves one request. The record covers each time from the
    /// `iat`, less the skew, to the `exp`.
    pub(super) fn asserted(&self, assertion: &str, issuer: &str, now: Reading) -> Result<Insert, Error> {
        let mut refusal = jose::Error::Algorithm;
        let jwt = self.profiles.iter().find_map(|profile| {
            profile
                .verify_jwt_to(assertion, issuer, now)
                .inspect_err(|error| {
                    if *error != jose::Error::Algorithm {
                        refusal = *error;
                    }
                })
                .ok()
        });
        let jwt = jwt.ok_or(Error::Assertion(refusal))?;
        let claims = jwt.claims();
        (claims.sub.as_deref() == Some(&*self.client)).ok_or(Error::Assertion(jose::Error::Issuer))?;
        (claims.aud.len() == 1).ok_or(Error::Assertion(jose::Error::Audience))?;
        let typ = jwt.jws().typ().map(str::to_ascii_lowercase);
        let typ_valid = typ
            .as_deref()
            .is_none_or(|typ| typ == "jwt" || typ == "client-authentication+jwt");
        typ_valid.ok_or(Error::Assertion(jose::Error::Type))?;
        let jti = claims
            .jti
            .as_deref()
            .filter(|jti| (1..=JTI_BYTES_MAX).contains(&jti.len()));
        let jti = jti.ok_or(Error::Assertion(jose::Error::Claims))?;
        let seconds = |claim: Option<u64>| {
            claim
                .map(Duration::from_secs)
                .ok_or(Error::Assertion(jose::Error::Claims))
        };
        let (iat, exp) = (seconds(claims.iat)?, seconds(claims.exp)?);
        let latest = now.latest().map_err(Error::Time)?;
        let life_valid =
            iat <= latest.saturating_add(jose::dpop::SKEW) && exp <= iat.saturating_add(ASSERTION_LIFETIME_MAX);
        life_valid.ok_or(Error::Assertion(jose::Error::Claims))?;
        let bound = now.bound().ok_or(Error::Time(TimeError::UnknownBound))?;
        let share = crypto::sha256(&[ASSERTION_FORM.as_bytes(), self.client.as_bytes()].concat());
        let origin = iat.saturating_sub(jose::dpop::SKEW);
        let end = exp.saturating_add(bound.saturating_mul(2));
        Ok(Insert::new(&share, &crypto::sha256(jti.as_bytes()), end, exp, origin))
    }
}

/// A checked client metadata document: the client that it describes, the host of its URL, and the keys of its client
/// assertions.
#[derive(Clone)]
pub struct Document {
    client: Client,
    host: Box<str>,
    /// The keys of [`Authentication::PrivateKeyJwt`].
    keys: Option<Keys>,
}

impl fmt::Debug for Document {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Document")
            .field("client", &self.client.id)
            .field("host", &self.host)
            .field("authentication", &self.authentication())
            .finish_non_exhaustive()
    }
}

/// Why a client metadata document refused. The client fixes its document, and the next request fetches it again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DocumentError {
    /// The URL is not a client identifier of section 3: `https://` with a host and a path other than `/`, and no
    /// userinfo, query, fragment, or dot segment, in at most [`URI_BYTES_MAX`](super::URI_BYTES_MAX) printable characters.
    Url,
    /// The host reported no complete body: a failure, a status other than 200, a redirect, or a body that did not end
    /// with its framing and integrity checks.
    Fetch,
    /// The body has more than [`DOCUMENT_BYTES_MAX`] bytes.
    Size,
    /// The body is not a JSON object within the limits, or a member has the wrong type.
    Form,
    /// `client_id` is not the URL of the document.
    ClientId,
    /// `redirect_uris` is missing or empty, or names a URI that is not a redirect URI.
    Redirect,
    /// `client_name` fails the [text check](crate::text::check), or is longer than
    /// [`crate::agent::NAME_BYTES_MAX`] bytes.
    Name,
    /// The document holds `client_secret`, `client_secret_expires_at`, or a private key.
    Secret,
    /// The authentication methods name a shared secret, or none that the bridge supports. Or `private_key_jwt` has no
    /// inline `jwks` with a key of [`ASSERTION_ALGORITHMS`]. Or the document names `jwks_uri`.
    Method,
    /// `grant_types` lacks `authorization_code`, or `response_types` lacks `code`.
    Grant,
}

impl fmt::Display for DocumentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Url => "the client identifier is not the URL of a client metadata document",
            Self::Fetch => "the host gave no complete client metadata document",
            Self::Size => "the client metadata document is too long",
            Self::Form => "the client metadata document is not of its form",
            Self::ClientId => "the client_id of the document is not its URL",
            Self::Redirect => "the redirect URIs of the document are not valid",
            Self::Name => "the client_name of the document is not valid text",
            Self::Secret => "the document holds a secret",
            Self::Method => "the document names no client authentication that the bridge supports",
            Self::Grant => "the document does not permit the authorization code flow",
        })
    }
}

impl core::error::Error for DocumentError {}

/// The client of a checked document, and its keys for [`Authentication::PrivateKeyJwt`].
type Checked = (Client, Option<Keys>);

/// The members of a document that the bridge reads.
#[derive(Default)]
struct Members<'a> {
    client_id: Option<String>,
    name: Option<String>,
    redirects: Vec<String>,
    methods: Vec<String>,
    method: Option<String>,
    jwks: Vec<Jwk<'a>>,
    jwks_uri: bool,
    secret: bool,
    grant: bool,
}

impl Document {
    /// The document of the client with the identifier `url`, from `body`, the complete body that the host fetched from
    /// `url`. In order: `url` is a client identifier, `body` has at most [`DOCUMENT_BYTES_MAX`] bytes and is a JSON
    /// object, `client_id` is `url`, no member holds a secret, `redirect_uris` names 1 to [`CONFIGURED_MAX`] redirect
    /// URIs, and `client_name`, if present, passes the [text check](crate::text::check). The authentication is
    /// `private_key_jwt` when the methods of the document name it, else `none`. With no method, it is `none`.
    /// `limits` bound the signature checks of each client assertion.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One bounded JSON read, the text check of the name, and the
    /// point check of each P-256 key.
    ///
    /// # Errors
    ///
    /// The [`DocumentError`] of the first check that fails.
    pub fn parse(url: &str, body: &[u8], limits: Limits) -> Result<Self, DocumentError> {
        let host = self::url(url).ok_or(DocumentError::Url)?;
        (body.len() <= DOCUMENT_BYTES_MAX).ok_or(DocumentError::Size)?;
        let mut scratch = [Slot::EMPTY; SLOTS];
        let keys = json::read(body, &DOCUMENT, IJson, &mut scratch, |reader| {
            let mut members = Members::default();
            let mut items = reader.value().members()?;
            while let Some((name, value)) = items.next()? {
                if name == "client_id" {
                    members.client_id = Some(text(value.str()?)?);
                } else if name == "client_name" {
                    members.name = Some(text(value.str()?)?);
                } else if name == "redirect_uris" {
                    members.redirects = strings(value)?;
                } else if name == "token_endpoint_auth_methods_supported" {
                    members.methods = strings(value)?;
                } else if name == "token_endpoint_auth_method" {
                    members.method = Some(text(value.str()?)?);
                } else if name == "grant_types" {
                    members.grant |= !strings(value)?.iter().any(|grant| grant == "authorization_code");
                } else if name == "response_types" {
                    members.grant |= !strings(value)?.iter().any(|response| response == "code");
                } else if name == "jwks" {
                    let mut set = value.members()?;
                    while let Some((name, value)) = set.next()? {
                        if name == "keys" {
                            let mut keys = value.elements()?;
                            while let Some(key) = keys.next()? {
                                members.jwks.push(Jwk::read(key)?);
                            }
                        }
                    }
                } else if name == "jwks_uri" {
                    value.skip()?;
                    members.jwks_uri = true;
                } else if name == "client_secret" || name == "client_secret_expires_at" {
                    value.skip()?;
                    members.secret = true;
                }
            }
            Ok(Self::checked(url, members, limits))
        })
        .map_err(|_| DocumentError::Form)??;
        Ok(Self {
            client: keys.0,
            host: host.into(),
            keys: keys.1,
        })
    }

    /// The client and the keys of the members `members` of the document of `url`, after the checks of [`Self::parse`].
    fn checked(url: &str, members: Members<'_>, limits: Limits) -> Result<Checked, DocumentError> {
        (members.client_id.as_deref() == Some(url)).ok_or(DocumentError::ClientId)?;
        (!members.secret).ok_or(DocumentError::Secret)?;
        let redirects_valid = (1..=CONFIGURED_MAX).contains(&members.redirects.len())
            && members.redirects.iter().all(|redirect| redirect_uri(redirect));
        redirects_valid.ok_or(DocumentError::Redirect)?;
        let name = match members.name {
            Some(name) => {
                crate::text::check(&name).map_err(|_| DocumentError::Name)?;
                (1..=crate::agent::NAME_BYTES_MAX)
                    .contains(&name.len())
                    .ok_or(DocumentError::Name)?;
                name
            }
            None => self::url(url).unwrap_or_default().into(),
        };
        (!members.grant).ok_or(DocumentError::Grant)?;
        (!members.jwks_uri).ok_or(DocumentError::Method)?;
        // The list of section 4.1 comes first, then the single method, then `none` (section 4.1).
        let methods = match (members.methods.is_empty(), members.method) {
            (false, _) => members.methods,
            (true, Some(method)) => alloc::vec![method],
            (true, None) => alloc::vec!["none".into()],
        };
        let named = |wanted: &str| methods.iter().any(|method| method == wanted);
        SHARED
            .iter()
            .all(|shared| !named(shared))
            .ok_or(DocumentError::Method)?;
        let keys = if named("private_key_jwt") {
            let keys = Keys::new(url, |profile| profile.with_jwks(&members.jwks), limits);
            let keys = keys.map_err(|error| match error {
                jose::Error::Key => DocumentError::Secret,
                _ => DocumentError::Method,
            })?;
            Some(keys.ok_or(DocumentError::Method)?)
        } else {
            named("none").ok_or(DocumentError::Method)?;
            None
        };
        let client = Client {
            id: url.into(),
            name,
            redirects: members.redirects,
            jwks: None,
        };
        Ok((client, keys))
    }

    /// The client that the document describes. Its name is the claim of the client: show [`Self::host`] beside it.
    #[must_use]
    pub const fn client(&self) -> &Client {
        &self.client
    }

    /// The host of the URL of the document, with its port if the URL names one. The consent page shows it, because a
    /// client can claim any name (section 10.6).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// How the client authenticates at the token endpoint.
    #[must_use]
    pub const fn authentication(&self) -> Authentication {
        match self.keys {
            Some(_) => Authentication::PrivateKeyJwt,
            None => Authentication::None,
        }
    }

    /// The keys of the client assertions of the client, for [`Authentication::PrivateKeyJwt`].
    pub(super) const fn keys(&self) -> Option<&Keys> {
        self.keys.as_ref()
    }
}

/// The host of the client identifier `text`, with its port, or `None` if `text` is not a client identifier of section
/// 3: `https://`, a host with no userinfo, a path other than `/` with no dot segment, and no query or fragment, in at
/// most [`URI_BYTES_MAX`](super::URI_BYTES_MAX) printable characters. A segment `%2e` is a dot segment too.
pub(super) fn url(text: &str) -> Option<&str> {
    printable(text).then_some(())?;
    let rest = text.strip_prefix("https://")?;
    let (host, path) = rest.split_at(rest.find('/')?);
    let dot = |segment: &str| {
        let segment = segment.to_ascii_lowercase().replace("%2e", ".");
        segment == "." || segment == ".."
    };
    let valid = !host.is_empty()
        && !host.contains('@')
        && path != "/"
        && !text.contains(['?', '#'])
        && !path.split('/').any(dot);
    valid.then_some(host)
}

/// The strings of the JSON array `value`.
fn strings(value: json::Value<'_, '_, '_>) -> Result<Vec<String>, json::Error> {
    let mut out = Vec::new();
    let mut items = value.elements()?;
    while let Some(item) = items.next()? {
        out.push(text(item.str()?)?);
    }
    Ok(out)
}

/// The text of a JSON string, with its escapes read.
fn text(value: Str<'_>) -> Result<String, json::Error> {
    let mut out = alloc::vec![0; value.len()];
    Ok(value.decode(&mut out)?.into())
}
