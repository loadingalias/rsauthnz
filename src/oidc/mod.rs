//! OpenID Connect sign-in: one sans-I/O relying-party engine for the authorization code flow
//! ([OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)), with PKCE S256, `state`,
//! `nonce`, and the mix-up defense of [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207) and
//! [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700). A provider is configuration ([`Config`]), not code.
//!
//! The engine does no I/O. The host makes each fetch, with its own deadline, and gives back a complete payload or a
//! typed failure:
//!
//! 1. For an issuer of [`Metadata::Discovery`], [`RelyingParty::refresh`] gives the fetch of its discovery document,
//!    then of its key set, and [`RelyingParty::install`] installs each one. The discovery document must name the
//!    configured issuer. [`Metadata::Federation`] resolves signed statements under configured trust anchors.
//!    Both sources use the `jwks_uri` of the trusted metadata for the provider key set.
//! 2. [`RelyingParty::start`] proposes a one-use login transaction for its [`Intent`]: a sign-in, a sign-up, or a link.
//!    Its commit writes the transaction record, and [`Login::release`] then gives the [`Binding`] for a cookie of the
//!    browser and the [`Authorization`] request. Send the browser to its address. With [`Par::Pushed`], send its
//!    pushed request first: [`Pushed::finish`] gives the address from the answer, and a refusal sends the browser
//!    nowhere.
//! 3. The provider sends the browser to the redirect URI of the issuer. [`RelyingParty::callback`] checks the response
//!    against the transaction of the cookie: the `state`, the redirect URI, the response mode, and the `iss` response
//!    parameter, or the signature of a JARM response. It gives the [`Exchange`] of the code. [`Exchange::request`]
//!    gives the token [`Request`]. The host sends it with the specified client authentication and token binding.
//! 4. For [`Metadata::UserInfo`], call [`Exchange::user_info`], send its authenticated GET and call [`UserInfo::finish`].
//!    For OpenID Connect, [`Exchange::finish`] verifies the ID token with the current keys and the
//!    algorithm list of the issuer, and gives the [`SignIn`]: the [`Federated`] evidence, which names each protection
//!    that ran, and the transaction. A `use_dpop_nonce` refusal gives [`Error::DpopNonce`]: one more
//!    [`Exchange::request`] takes the nonce. An ID token whose key the fetched set lacks gives [`Error::UnknownKey`]:
//!    [`RelyingParty::unknown_key`] gives one fetch of the key set, and the finish runs again.
//! 5. The site commits the transition of the intent, which consumes the transaction: a sign-in or a sign-up
//!    ([`passkey::RelyingParty::provider_sign_in`]), or a link ([`passkey::RelyingParty::link`]). A provider identity
//!    is the pair of the issuer and the subject. An email address never links an account ([`crate::account::Link`]).
//!
//! The issuer of a callback comes only from its transaction, never from the response or the ID token. Each issuer has
//! its own redirect URI. Implicit and hybrid flows have no API. The transaction record holds no secret: `state`,
//! `nonce`, and the PKCE verifier each come from the 32 secret bytes of the binding, which only the browser holds, so a
//! callback in another browser refuses.
//!
//! The client protections of an issuer are its [`Security`]: by default the ones of the FAPI 2.0 Security Profile,
//! PAR, `private_key_jwt`, and DPoP, with keys in custody ([`Security::fapi2`]). Mutual TLS, JAR and JARM are options. Each
//! downgrade is a field of the configuration, and metadata that lacks a protection that is on refuses the issuer
//! ([`Error::Unsupported`]). [`jose::key_set`] gives the JWK set of the client key for its registration.
//!
//! ```
//! use core::time::Duration;
//!
//! use rsauthnz::crypto::Algorithm;
//! use rsauthnz::custody::{Custody, FileCustody, Isolation, KeyId};
//! use rsauthnz::id::Id;
//! use rsauthnz::jose;
//! use rsauthnz::limits::Limits;
//! use rsauthnz::oidc::{Config, Issuer, Metadata, Refresh, RelyingParty, ResponseMode, Security};
//! use rsauthnz::time::{Reading, ReadingSource};
//! use rsauthnz::trust::Freshness;
//!
//! # fn ready<T>(future: impl Future<Output = T>) -> T {
//! #     let core::task::Poll::Ready(output) = core::pin::pin!(future).poll(&mut core::task::Context::from_waker(core::task::Waker::noop())) else { unreachable!() };
//! #     output
//! # }
//! # ready(async {
//! # let dir = std::env::temp_dir().join(format!("rsauthnz-oidc-example-{}", std::process::id()));
//! # std::fs::create_dir(&dir)?;
//! // The client key and the DPoP key of the issuer. The custody opens each one, or makes it at the first run. This
//! // provider takes ML-DSA-65. For a provider that takes only classical keys, name `Algorithm::Es256` here.
//! let custody = FileCustody::open(&dir, Isolation::User)?;
//! let mut random = rsauthnz::random::system();
//! let client_key = custody.key(KeyId::from_bytes(*b"oidc-client-key1"), Algorithm::MlDsa65, &mut random).await?;
//! let dpop_key = custody.key(KeyId::from_bytes(*b"oidc-dpop-key-01"), Algorithm::MlDsa65, &mut random).await?;
//! // Register this JWK set of the client key at the provider, or serve it at the `jwks_uri` of the client.
//! let registration = jose::key_set(&[&client_key])?;
//! assert!(registration.contains(r#""kty":"AKP""#));
//!
//! // Discovery and the key set end after one hour, and a failed fetch waits 60 seconds.
//! let freshness = Freshness::within(Duration::from_secs(3605), Duration::from_secs(5));
//! let config = Config {
//!     issuer: "https://accounts.example",
//!     client_id: "app-client",
//!     security: Security::fapi2(&client_key, &dpop_key),
//!     redirect_uri: "https://app.example/oidc/accounts",
//!     verification: rsauthnz::oidc::Verification::Recent,
//!     response_mode: ResponseMode::Query,
//!     algorithms: &[Algorithm::MlDsa65, Algorithm::Es256],
//!     metadata: Metadata::Discovery(freshness),
//! };
//! let issuer = Issuer::new(&config, Limits::default())?;
//! let rp = RelyingParty::new(Id::new("acme", "oidc")?, vec![issuer], Limits::default())?;
//!
//! // The first fetch is the discovery document of the configured issuer.
//! let now = Reading::new(Duration::from_secs(1_800_000_000), Some(Duration::from_secs(1)), ReadingSource::Caller);
//! let Refresh::Fetch(fetch) = rp.refresh("https://accounts.example", now)? else {
//!     panic!("a fetch is due");
//! };
//! assert_eq!(fetch.url(), "https://accounts.example/.well-known/openid-configuration");
//!
//! // For automatic registration, obtain the anchor's public JWK set through a trusted channel.
//! # let anchor_jwks = br#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"}]}"#;
//! # let anchor_jwks: &[u8] = anchor_jwks;
//! use rsauthnz::oidc::{Federation, TrustAnchor};
//!
//! let anchors = [TrustAnchor { id: "https://root.example", key_set: anchor_jwks }];
//! let config = Config {
//!     client_id: "https://app.example",
//!     metadata: Metadata::Federation(Federation {
//!         freshness,
//!         anchors: &anchors,
//!         intermediates: &["https://middle.example"],
//!         algorithms: &[Algorithm::Ed25519],
//!     }),
//!     ..config
//! };
//! let issuer = Issuer::new(&config, Limits::default())?;
//! let rp = RelyingParty::new(Id::new("acme", "oidc")?, vec![issuer], Limits::default())?;
//! let Refresh::Fetch(fetch) = rp.refresh("https://accounts.example", now)? else {
//!     panic!("a fetch is due");
//! };
//! assert_eq!(fetch.url(), "https://accounts.example/.well-known/openid-federation");
//! # std::fs::remove_dir_all(&dir)?;
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! # })?;
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

mod api;
mod device;
mod federation;
mod id_jag;
mod logout;
mod profiles;
mod user_info;
pub use profiles::Verification;
pub use user_info::{USER_INFO_BYTES_MAX, UserInfo};
mod tls;
pub(crate) use api::Tokens;
pub use api::{API_BYTES_MAX, ApiCall, ApiRequest};
pub use device::{DEVICE_RESPONSE_BYTES_MAX, Device, DevicePoll, DeviceRequest};
pub use federation::{ENTITY_LIFETIME, Entity, FEDERATION_FETCHES_MAX, Federation, TrustAnchor};
pub(crate) use id_jag::named_issuer;
pub use id_jag::{ID_JAG_LIFETIME_MAX, IdJag};
pub use logout::{LOGOUT_BYTES_MAX, Logout, LogoutRequest};
pub(crate) use logout::{Target, session_digest, subject_digest};
pub use tls::{Presented, TlsIdentity, TlsMethod};

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;
use std::sync::{PoisonError, RwLock};

use rscodec::base64::Profile::{Standard, Url};
use rscodec::json::{self, Profile::IJson, Slot, Str};
use rscrypto::{ChaCha20Rng, SecretBytes, SecretString, SecretVec};

use crate::account::{FRESH_MAX, Name};
use crate::cbor::{self, Value};
use crate::clear::cleared;
use crate::client;
use crate::crypto::{self, Algorithm};
use crate::custody::{self, Custody, Handle};
use crate::evidence::{Evidence, Method};
use crate::form::{self, Form};
use crate::id::{Authority, AuthorityVersion, Human, Id, Principal};
pub use crate::jose::CLOCK_SKEW_MAX;
use crate::jose::{self, dpop};
use crate::limits::Limits;
use crate::passkey::{self, User, UserHandle};
use crate::session::Access;
use crate::store::driver::Plan;
use crate::store::{Kind, Record, Store};
use crate::time::{Reading, TimeError};
use crate::transition::{self, Audit, Cause, Key, OperationId, Proposal, Recover, Recovery};
use crate::trust::{self, Freshness, KeySet, Refreshed, Ticket};

/// The lifetime of a login transaction: 10 minutes from its start.
pub const LOGIN_LIFETIME: Duration = Duration::from_secs(10 * 60);

/// The most issuers of a relying party.
pub const ISSUERS_MAX: usize = 32;

/// The most algorithms in the list of an issuer.
pub const ALGORITHMS_MAX: usize = 4;

/// The most bytes of each address and each client value of the configuration.
pub const CONFIG_BYTES_MAX: usize = 2048;

/// The most bytes of the parameters of a callback: a signed response (JARM) of [`jose::TOKEN_BYTES_MAX`] bytes, such
/// as one with an ML-DSA-65 signature, and 1 KiB more.
pub const CALLBACK_BYTES_MAX: usize = jose::TOKEN_BYTES_MAX + 1024;

/// The most bytes of a token response. An ID token has at most [`jose::TOKEN_BYTES_MAX`] bytes.
pub const TOKEN_RESPONSE_BYTES_MAX: usize = TOKEN_RESPONSE.input_bytes_max as usize;

/// The most values of `amr`.
pub const AMR_MAX: usize = 8;

/// The most bytes of `sub` (OpenID Connect Core 1.0, section 2).
pub const SUBJECT_BYTES_MAX: usize = 255;

/// The lifetime of a client assertion or signed client secret.
pub const ASSERTION_LIFETIME: Duration = Duration::from_secs(60);

/// The most bytes of a DPoP nonce of a provider.
pub const NONCE_BYTES_MAX: usize = 512;

/// The first item of the CBOR form of a login transaction. The number changes with the form.
const LOGIN_FORM: &str = "rsauthnz.oidc.login.3";

/// The labels of the values that the secret of a binding gives.
const STATE: &[u8] = b"rsauthnz.oidc.state.1";
// A browser cannot finish a code transaction through FedCM, or a FedCM transaction through a redirect.
const FEDCM_STATE: &[u8] = b"rsauthnz.oidc.fedcm.state.1";
const NONCE: &[u8] = b"rsauthnz.oidc.nonce.1";
const VERIFIER: &[u8] = b"rsauthnz.oidc.pkce.1";

/// The action of the audit of a start.
const START: &str = "oidc.start";

/// The most bytes of the claims of a request object or a client assertion: each value of the configuration, with an
/// escape for each byte, and the parameters of the engine.
const CLIENT_CLAIMS_BYTES_MAX: usize = 32 * 1024;

/// The limits of a response to a pushed authorization request.
const PUSHED: json::Limits = json::Limits {
    input_bytes_max: 8 * 1024,
    depth_max: 2,
    string_bytes_max: 4096,
    members_max: 16,
    elements_max: 16,
    number_digits_max: 20,
};

/// The limits of a token response.
const TOKEN_RESPONSE: json::Limits = json::Limits {
    input_bytes_max: 32 * 1024,
    depth_max: 3,
    string_bytes_max: 16 * 1024,
    members_max: 32,
    elements_max: 16,
    number_digits_max: 20,
};

/// The most bytes of a discovery document.
pub const DISCOVERY_BYTES_MAX: usize = DISCOVERY.input_bytes_max as usize;

/// The limits of a discovery document. Each member that the engine does not read is skipped.
const DISCOVERY: json::Limits = json::Limits {
    input_bytes_max: 64 * 1024,
    depth_max: 4,
    string_bytes_max: 4096,
    members_max: 128,
    elements_max: 64,
    number_digits_max: 20,
};

/// The limits of the claims of an ID token, as [`jose`] reads them.
const CLAIMS: json::Limits = json::Limits {
    input_bytes_max: 12 * 1024,
    depth_max: 8,
    string_bytes_max: 4096,
    members_max: 64,
    elements_max: 64,
    number_digits_max: 32,
};

/// The slots of the reader: each open container, and each key of each open object.
const SLOTS: usize = 8 * (64 + 1);

/// The response mode of an issuer: how the provider gives the authorization response to the redirect URI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResponseMode {
    /// The query of a `GET` of the redirect URI.
    Query,
    /// The `application/x-www-form-urlencoded` body of a `POST` of the redirect URI
    /// ([OAuth 2.0 Form Post Response Mode](https://openid.net/specs/oauth-v2-form-post-response-mode-1_0.html)).
    FormPost,
}

/// Whether the metadata of an issuer advertises the `iss` response parameter
/// (`authorization_response_iss_parameter_supported`, RFC 9207).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IssParameter {
    /// The issuer advertises it: a response with no `iss` refuses.
    Required,
    /// The issuer does not advertise it. A response that has one still compares it.
    Optional,
}

/// The client authentication at the token endpoint and at the pushed authorization request endpoint.
#[derive(Clone, Copy)]
pub enum ClientAuth<'a> {
    /// A public native application. It uses a client ID without a shared secret.
    Public,
    /// `private_key_jwt` ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523)): for each request, a JWT that the client
    /// key in custody signs, with the issuer identifier as its audience, as FAPI 2.0 requires. The key is of
    /// ML-DSA-65, ES256, or Ed25519. The default ([`Security::fapi2`]).
    PrivateKeyJwt(&'a Handle),
    /// Authenticate each direct request with this certificate and its custody key (RFC 8705, section 2).
    TlsClient(TlsMethod, &'a TlsIdentity),
    /// `client_secret_basic`: the HTTP Basic authentication of the client ID and the secret (RFC 6749, section
    /// 2.3.1). A downgrade.
    Basic(&'a str),
    /// `client_secret_post`: the client ID and the secret in the body of the request. A downgrade.
    Post(&'a str),
    /// A short-lived ES256 JWT in `client_secret`. The client ID is its subject.
    SignedPost {
        /// The custody key registered with the provider.
        key: &'a Handle,
        /// The identifier the provider assigned to this key.
        key_id: &'a str,
        /// The issuer of the secret, such as an Apple Team ID.
        issuer: &'a str,
    },
}

// The secret never enters `Debug`.
impl fmt::Debug for ClientAuth<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Public => f.write_str("Public"),
            Self::PrivateKeyJwt(key) => f.debug_tuple("PrivateKeyJwt").field(key).finish(),
            Self::TlsClient(method, identity) => f.debug_tuple("TlsClient").field(method).field(identity).finish(),
            Self::Basic(_) => f.write_str("Basic(..)"),
            Self::Post(_) => f.write_str("Post(..)"),
            Self::SignedPost { .. } => f.write_str("SignedPost(..)"),
        }
    }
}

/// Whether the authorization request goes to the provider in a pushed authorization request
/// ([RFC 9126](https://www.rfc-editor.org/rfc/rfc9126)).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Par {
    /// The request goes in a `POST` with the client authentication, and the browser takes only the `request_uri` of
    /// the answer. The default.
    Pushed,
    /// The browser takes the request in the address. A downgrade.
    Off,
}

/// The proof of possession for provider tokens. Select it independently of client authentication.
#[derive(Clone, Copy, Debug)]
pub enum TokenBinding<'a> {
    /// Each token request has a proof of this key in custody, and the authorization request binds the code to it
    /// (`dpop_jkt`). The key is of ML-DSA-65, ES256, or Ed25519. The default.
    Dpop(&'a Handle),
    /// Bind the token to the exact leaf certificate (RFC 8705, section 3).
    /// Use the same identity for [`ClientAuth::TlsClient`] when both protections run.
    Certificate(&'a TlsIdentity),
    /// No proof. A downgrade.
    Off,
}

/// Whether the authorization request is a request object that the client key signs
/// ([RFC 9101](https://www.rfc-editor.org/rfc/rfc9101)).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Jar {
    /// The request is a JWT of the client key: it needs [`ClientAuth::PrivateKeyJwt`].
    Signed,
    /// The request is its parameters. The default.
    Off,
}

/// Whether the authorization response is a JWT that the provider signs
/// ([JARM](https://openid.net/specs/oauth-v2-jarm-final.html)).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Jarm {
    /// The response is a JWT of the keys of the issuer, in the response mode `jwt` (a query) or `form_post.jwt`.
    Signed,
    /// The response is its parameters. The default.
    Off,
}

/// The client protections of an issuer: [`Security::fapi2`], or that profile with explicit downgrades. An issuer whose
/// metadata lacks a protection that is on refuses with [`Error::Unsupported`], and a protection that is off never
/// runs.
#[derive(Clone, Copy, Debug)]
pub struct Security<'a> {
    /// The client authentication.
    pub client_auth: ClientAuth<'a>,
    /// The proof for provider tokens.
    pub token_binding: TokenBinding<'a>,
    /// Whether the authorization request is pushed.
    pub par: Par,
    /// Whether the authorization request is signed.
    pub jar: Jar,
    /// Whether the authorization response is signed.
    pub jarm: Jarm,
}

impl<'a> Security<'a> {
    /// The default: the client protections of the
    /// [FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html). PAR,
    /// `private_key_jwt` with `client_key`, and DPoP with `dpop_key`. JAR and JARM are off. Turn one protection off for
    /// a provider that lacks it, such as `Security { par: Par::Off, ..Security::fapi2(&client, &dpop) }`.
    ///
    /// FAPI 2.0 lets a JWT use only PS256, ES256, or EdDSA. Keys of ML-DSA-65 keep each protection of the profile, but
    /// leave its algorithm list.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn fapi2(client_key: &'a Handle, dpop_key: &'a Handle) -> Self {
        Self {
            client_auth: ClientAuth::PrivateKeyJwt(client_key),
            token_binding: TokenBinding::Dpop(dpop_key),
            par: Par::Pushed,
            jar: Jar::Off,
            jarm: Jarm::Off,
        }
    }
}

/// A client protection that an issuer can run. The evidence of a sign-in names each one that ran
/// ([`Federated::protections`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protection {
    /// A pushed authorization request.
    Par,
    /// `private_key_jwt` client authentication.
    PrivateKeyJwt,
    /// A token request with a DPoP proof, and a token that DPoP binds.
    Dpop,
    /// A signed request object.
    Jar,
    /// A signed authorization response.
    Jarm,
    /// The host confirmed the configured client certificate on the token connection.
    MutualTls,
}

impl Protection {
    /// Each protection, in the order of the evidence.
    const ALL: [Self; 6] = [
        Self::Par,
        Self::PrivateKeyJwt,
        Self::Dpop,
        Self::Jar,
        Self::Jarm,
        Self::MutualTls,
    ];

    /// The bit of the protection in a set of protections.
    const fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// The provider profile of an issuer. Each value comes from the configuration of the host, never from a request.
#[derive(Clone, Copy, Debug)]
pub struct Config<'a> {
    /// The issuer identifier: `https://`, a host, and an optional path, with no query and no fragment.
    pub issuer: &'a str,
    /// The registered client ID. For [`Metadata::Federation`], use the HTTPS entity ID of the site.
    pub client_id: &'a str,
    /// The client authentication and the other client protections.
    pub security: Security<'a>,
    /// The unique HTTPS redirect URI. Only a public native client can use a loopback HTTP address.
    pub redirect_uri: &'a str,
    /// The verification that `Auth` requests on a redirect.
    pub verification: Verification,
    /// The response mode.
    pub response_mode: ResponseMode,
    /// Use an empty list for [`Metadata::UserInfo`]. For ID tokens and signed responses, discovery can only narrow the
    /// list: a token of an algorithm that the list or the discovery document lacks refuses.
    pub algorithms: &'a [Algorithm],
    /// The source of the endpoints and the keys.
    pub metadata: Metadata<'a>,
}

impl<'a> Config<'a> {
    /// A public native client with discovery, query responses and S256 PKCE. Bind the loopback socket first,
    /// or give the exact HTTPS address that the operating system assigns to your application.
    /// The device flow uses the same public registration when the provider supports it.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn native(
        issuer: &'a str,
        client_id: &'a str,
        redirect_uri: &'a str,
        algorithms: &'a [Algorithm],
        freshness: Freshness,
    ) -> Self {
        let security = Security {
            client_auth: ClientAuth::Public,
            token_binding: TokenBinding::Off,
            par: Par::Off,
            jar: Jar::Off,
            jarm: Jarm::Off,
        };
        Self::discovery(issuer, client_id, redirect_uri, security, algorithms, freshness)
    }

    /// A provider with discovery and a query callback. Set [`Self::response_mode`] to
    /// [`ResponseMode::FormPost`] for a form callback. [`Issuer::new`] checks the configuration.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn discovery(
        issuer: &'a str,
        client_id: &'a str,
        redirect_uri: &'a str,
        security: Security<'a>,
        algorithms: &'a [Algorithm],
        freshness: Freshness,
    ) -> Self {
        Self {
            issuer,
            client_id,
            redirect_uri,
            security,
            algorithms,
            verification: Verification::Recent,
            response_mode: ResponseMode::Query,
            metadata: Metadata::Discovery(freshness),
        }
    }
}

/// The source of the metadata and the keys of an issuer.
#[derive(Clone, Copy, Debug)]
pub enum Metadata<'a> {
    /// The metadata of the configuration, with a key set that changes only with the configuration, such as for a
    /// provider whose keys the host pins.
    Static {
        /// The authorization endpoint: `https://`, with an optional query and no fragment.
        authorization_endpoint: &'a str,
        /// The token endpoint: `https://`, with an optional query and no fragment.
        token_endpoint: &'a str,
        /// The pushed authorization request endpoint, for [`Par::Pushed`]: `https://`, with an optional query and no
        /// fragment.
        pushed_authorization_request_endpoint: Option<&'a str>,
        /// The HTTPS endpoint for RP-initiated logout, if supported.
        end_session_endpoint: Option<&'a str>,
        /// Whether the issuer supports signed back-channel logout.
        backchannel_logout_supported: bool,
        /// Whether the issuer advertises the `iss` response parameter.
        iss_parameter: IssParameter,
        /// The JWK set of the issuer ([`jose::Profile::with_key_set`]).
        key_set: &'a [u8],
    },
    /// The discovery document of the issuer at `{issuer}/.well-known/openid-configuration`
    /// ([OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)), and the JWK set at
    /// its `jwks_uri`. The host fetches both ([`RelyingParty::refresh`]), and each one ends after the maximum age of
    /// these times.
    Discovery(Freshness),
    /// Shared discovery with one registered tenant per issuer. Require the signed `tid` and key issuer.
    Tenant {
        /// The trusted base address for the discovery document.
        discovery_issuer: &'a str,
        /// The exact issuer in shared metadata. One path segment is `{tenantid}`.
        template: &'a str,
        /// The age and refresh limits of discovery and its keys.
        freshness: Freshness,
    },
    /// OAuth code flow with a bearer GET for a positive numeric `id`. Requires a confidential client.
    UserInfo {
        /// The HTTPS authorization endpoint.
        authorization_endpoint: &'a str,
        /// The HTTPS token endpoint.
        token_endpoint: &'a str,
        /// The HTTPS endpoint for the account of the access token.
        user_endpoint: &'a str,
    },
    /// Resolve the configured provider through OpenID Federation and use automatic registration.
    Federation(Federation<'a>),
}

/// A checked issuer: its configuration, and the source of its metadata and its keys.
pub struct Issuer {
    id: Box<str>,
    client_id: Box<str>,
    client: Client,
    redirect: Box<str>,
    pub(crate) verification: Verification,
    tenant: Option<Box<str>>,
    user_endpoint: Option<Box<str>>,
    subject_check: Option<user_info::SubjectCheck>,
    fedcm: Option<Box<str>>,
    api: Option<api::Profile>,
    source: Source,
}

/// The client of an issuer: its authentication and its other protections.
struct Client {
    auth: Auth,
    dpop: Option<Handle>,
    certificate: Option<TlsIdentity>,
    par: Par,
    jar: Jar,
    jarm: Jarm,
    mode: ResponseMode,
}

impl Client {
    /// The client key of `private_key_jwt`.
    const fn key(&self) -> Option<&Handle> {
        match &self.auth {
            Auth::Key(key) => Some(key),
            _ => None,
        }
    }

    /// The certificate of certificate authentication. Only it needs mutual TLS on a pushed request (RFC 8705 section 2).
    const fn auth_tls(&self) -> Option<&TlsIdentity> {
        match &self.auth {
            Auth::Tls(_, identity) => Some(identity),
            _ => None,
        }
    }

    fn tls(&self) -> Option<&TlsIdentity> {
        self.auth_tls().or(self.certificate.as_ref())
    }

    /// The value of the `response_mode` parameter, or `None` for the default of the code flow: `query`.
    const fn response_mode(&self) -> Option<&'static str> {
        match (self.mode, self.jarm) {
            (ResponseMode::Query, Jarm::Off) => None,
            (ResponseMode::FormPost, Jarm::Off) => Some("form_post"),
            // JARM section 2.3.4: `jwt` is the query for a code response. FAPI clients request it.
            (ResponseMode::Query, Jarm::Signed) => Some("jwt"),
            (ResponseMode::FormPost, Jarm::Signed) => Some("form_post.jwt"),
        }
    }
}

/// The client authentication of an issuer, with its secret or its key.
enum Auth {
    Public,
    Key(Handle),
    Tls(TlsMethod, TlsIdentity),
    Basic(SecretVec),
    Post(SecretVec),
    SignedPost {
        key: Handle,
        key_id: Box<str>,
        issuer: Box<str>,
    },
}

/// The endpoints of an issuer, the algorithms of its tokens, and the JOSE names of the client keys that it takes.
#[derive(Debug)]
struct Endpoints {
    authorization: Box<str>,
    token: Box<str>,
    device: Option<Box<str>>,
    native: bool,
    /// The pushed authorization request endpoint, for [`Par::Pushed`].
    par: Option<Box<str>>,
    logout: Option<Box<str>>,
    backchannel: bool,
    iss: IssParameter,
    /// The configured algorithms of the ID tokens, narrowed by discovery.
    algorithms: Vec<Algorithm>,
    /// The configured algorithms of the signed responses, narrowed by discovery, for [`Jarm::Signed`].
    jarm: Vec<Algorithm>,
    /// The JOSE name of the client key, for [`ClientAuth::PrivateKeyJwt`].
    client: Option<&'static str>,
    /// The algorithm name for signed request objects can differ from the client assertion name.
    request_object: Option<&'static str>,
    /// The JOSE name of the DPoP key.
    dpop: Option<&'static str>,
}

/// Notes in `found` the name `name` of a list of JOSE names of a provider if it names the key `algorithm`. For Ed25519,
/// `EdDSA`, the name of FAPI 2.0, wins over `Ed25519` (RFC 9864).
fn note(found: &mut Option<&'static str>, algorithm: Option<Algorithm>, name: Str<'_>) {
    if let Some(algorithm) = algorithm
        && jose::names(algorithm, name)
        && *found != Some("EdDSA")
    {
        *found = if name == "EdDSA" {
            Some("EdDSA")
        } else {
            jose::alg(algorithm)
        };
    }
}

/// The JOSE name of the key `algorithm` at a provider with static metadata: `EdDSA` for Ed25519.
fn named_static(algorithm: Algorithm) -> &'static str {
    if algorithm == Algorithm::Ed25519 {
        "EdDSA"
    } else {
        jose::alg(algorithm).expect("a client key has a JOSE name")
    }
}

/// The source of the metadata and the keys of an issuer.
#[derive(Debug)]
enum Source {
    /// The metadata of the configuration, and one JOSE profile with its keys for each configured algorithm.
    Static {
        endpoints: Arc<Endpoints>,
        profiles: Vec<jose::Profile>,
    },
    /// The fetched discovery document and key set.
    Discovery(Box<RwLock<Discovery>>),
}

impl Source {
    fn fetched(origin: Origin, profiles: Vec<jose::Profile>, freshness: Freshness) -> Result<Self, Error> {
        Ok(Self::Discovery(Box::new(RwLock::new(Discovery {
            configured: profiles.iter().map(jose::Profile::algorithm).collect(),
            origin,
            metadata: Refreshed::new(freshness)?,
            keys: KeySet::of(profiles, freshness)?,
        }))))
    }
}

#[derive(Debug)]
enum Origin {
    Discovery { url: Box<str>, expected: Box<str> },
    Federation(Box<federation::Resolver>),
}

/// The fetched metadata and the key set of one issuer.
#[derive(Debug)]
struct Discovery {
    /// The configured algorithms.
    configured: Vec<Algorithm>,
    origin: Origin,
    /// The endpoints of the discovery document, and its `jwks_uri`.
    metadata: Refreshed<(Arc<Endpoints>, Box<str>)>,
    keys: KeySet,
}

impl Issuer {
    /// Checks `config`. Static metadata reads the keys of its key set for each algorithm of the list. `limits` bound the
    /// signature checks of each ID token.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). A P-256 key checks its point, and an RSA key its modulus.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] if an address is not of its form, a client value is empty, longer than
    /// [`CONFIG_BYTES_MAX`], or has a byte that is not visible ASCII or a space, the ID token algorithm list is empty, longer than
    /// [`ALGORITHMS_MAX`], or names an algorithm twice, a client key or a DPoP key is not of ML-DSA-65, ES256, or
    /// Ed25519, or [`Jar::Signed`] has no client key. A mismatched TLS identity or invalid self-signature also refuses.
    /// [`Metadata::UserInfo`] requires an empty algorithm list, a client secret, [`Verification::SignIn`] and no token protection.
    /// [`Error::Unsupported`] for [`Par::Pushed`] with static metadata
    /// that has no pushed authorization request endpoint. [`Error::Keys`] if a static key set refuses, or gives no key
    /// for an algorithm of the list. [`Error::Trust`] with [`trust::Error::Freshness`] for times of discovery that
    /// cannot keep their promises.
    pub fn new(config: &Config<'_>, limits: Limits) -> Result<Self, Error> {
        let id = address(config.issuer, Part::Issuer)?;
        visible(config.client_id).ok_or(Error::Config)?;
        // A client key signs JOSE for a provider, which verifies no composite.
        let signs = |key: &Handle| {
            let signs = matches!(
                key.algorithm(),
                Algorithm::MlDsa65 | Algorithm::Es256 | Algorithm::Ed25519
            );
            signs.then(|| key.clone()).ok_or(Error::Config)
        };
        let security = config.security;
        let secret = |secret: &str| {
            visible(secret)
                .then(|| SecretVec::from_vec(secret.as_bytes().to_vec()))
                .ok_or(Error::Config)
        };
        let auth = match security.client_auth {
            ClientAuth::Public => {
                (config.response_mode == ResponseMode::Query).ok_or(Error::Config)?;
                Auth::Public
            }
            ClientAuth::PrivateKeyJwt(key) => Auth::Key(signs(key)?),
            ClientAuth::TlsClient(method, identity) => {
                if method == TlsMethod::SelfSigned {
                    identity.self_signed(limits)?;
                }
                Auth::Tls(method, identity.clone())
            }
            ClientAuth::Basic(text) => Auth::Basic(secret(text)?),
            ClientAuth::Post(text) => Auth::Post(secret(text)?),
            ClientAuth::SignedPost { key, key_id, issuer } => {
                (key.algorithm() == Algorithm::Es256 && visible(key_id) && visible(issuer)).ok_or(Error::Config)?;
                Auth::SignedPost {
                    key: key.clone(),
                    key_id: key_id.into(),
                    issuer: issuer.into(),
                }
            }
        };
        let (dpop, certificate) = match security.token_binding {
            TokenBinding::Dpop(key) => (Some(signs(key)?), None),
            TokenBinding::Certificate(identity) => {
                if let Auth::Tls(_, client) = &auth {
                    (client.hash() == identity.hash() && client.key() == identity.key()).ok_or(Error::Config)?;
                }
                (None, Some(identity.clone()))
            }
            TokenBinding::Off => (None, None),
        };
        let client = Client {
            dpop,
            certificate,
            auth,
            par: security.par,
            jar: security.jar,
            jarm: security.jarm,
            mode: config.response_mode,
        };
        (client.jar == Jar::Off || client.key().is_some()).ok_or(Error::Config)?;
        let algorithms = config.algorithms;
        let mut tenant = None;
        let mut user_endpoint = None;
        if let Metadata::Tenant { template, .. } = config.metadata {
            address(template, Part::Issuer)?;
            tenant = Some(profiles::tenant(&id, template)?);
        }
        if matches!(config.metadata, Metadata::UserInfo { .. }) {
            (algorithms.is_empty()
                && client.par == Par::Off
                && client.jar == Jar::Off
                && client.jarm == Jarm::Off
                && matches!(client.auth, Auth::Post(_) | Auth::Basic(_))
                && client.dpop.is_none()
                && client.tls().is_none()
                && config.verification == Verification::SignIn)
                .ok_or(Error::Config)?;
        } else {
            (1..=ALGORITHMS_MAX).contains(&algorithms.len()).ok_or(Error::Config)?;
        }
        let distinct = algorithms
            .iter()
            .enumerate()
            .all(|(at, algorithm)| !algorithms[..at].contains(algorithm));
        distinct.ok_or(Error::Config)?;
        let mut profiles = Vec::with_capacity(algorithms.len());
        for &algorithm in algorithms {
            let mut profile = jose::Profile::new(algorithm, jose::Kind::Jwt, &id, config.client_id, limits)
                .map_err(|_| Error::Config)?;
            if let Metadata::Tenant { template, .. } = config.metadata {
                profile.restrict_key_issuer(template);
            }
            profiles.push(profile);
        }
        let discovery = |base: &str, expected: &str, profiles, freshness| {
            let url = format!("{}/.well-known/openid-configuration", base.trim_end_matches('/'));
            Source::fetched(
                Origin::Discovery {
                    url: url.into(),
                    expected: expected.into(),
                },
                profiles,
                freshness,
            )
        };
        let source = match config.metadata {
            Metadata::Static {
                authorization_endpoint,
                token_endpoint,
                pushed_authorization_request_endpoint,
                end_session_endpoint,
                backchannel_logout_supported,
                iss_parameter,
                key_set,
            } => {
                let mut keyed = Vec::with_capacity(profiles.len());
                for profile in profiles {
                    let profile = profile.with_key_set(key_set).map_err(Error::Keys)?;
                    profile.has_keys().ok_or(Error::Keys(jose::Error::Key))?;
                    keyed.push(profile);
                }
                let par = match (client.par, pushed_authorization_request_endpoint) {
                    (Par::Pushed, Some(endpoint)) => Some(address(endpoint, Part::Endpoint)?),
                    (Par::Pushed, None) => return Err(Error::Unsupported(Protection::Par)),
                    (Par::Off, _) => None,
                };
                let endpoints = Endpoints {
                    authorization: address(authorization_endpoint, Part::Endpoint)?,
                    token: address(token_endpoint, Part::Endpoint)?,
                    device: None,
                    native: true,
                    par,
                    logout: end_session_endpoint.map(logout_endpoint).transpose()?,
                    backchannel: backchannel_logout_supported,
                    iss: iss_parameter,
                    algorithms: algorithms.to_vec(),
                    jarm: match client.jarm {
                        Jarm::Signed => algorithms.to_vec(),
                        Jarm::Off => Vec::new(),
                    },
                    client: client.key().map(|key| named_static(key.algorithm())),
                    request_object: client.key().map(|key| named_static(key.algorithm())),
                    dpop: client.dpop.as_ref().map(|key| named_static(key.algorithm())),
                };
                Source::Static {
                    endpoints: Arc::new(endpoints),
                    profiles: keyed,
                }
            }
            Metadata::Discovery(freshness) => discovery(&id, &id, profiles, freshness)?,
            Metadata::Tenant {
                discovery_issuer,
                template,
                freshness,
            } => {
                address(discovery_issuer, Part::Issuer)?;
                discovery(discovery_issuer, template, profiles, freshness)?
            }
            Metadata::UserInfo {
                authorization_endpoint,
                token_endpoint,
                user_endpoint: url,
            } => {
                user_endpoint = Some(address(url, Part::Endpoint)?);
                Source::Static {
                    endpoints: Arc::new(Endpoints {
                        authorization: address(authorization_endpoint, Part::Endpoint)?,
                        token: address(token_endpoint, Part::Endpoint)?,
                        device: None,
                        native: true,
                        par: None,
                        logout: None,
                        backchannel: false,
                        iss: IssParameter::Optional,
                        algorithms: Vec::new(),
                        jarm: Vec::new(),
                        client: None,
                        request_object: None,
                        dpop: None,
                    }),
                    profiles,
                }
            }
            Metadata::Federation(federation) => {
                (client.key().is_some() && (client.par == Par::Pushed || client.jar == Jar::Signed))
                    .ok_or(Error::Config)?;
                let resolver = federation::Resolver::new(federation, &id, config.client_id, limits)?;
                Source::fetched(Origin::Federation(Box::new(resolver)), profiles, federation.freshness)?
            }
        };
        let redirect = config.redirect_uri;
        let redirect = if matches!(client.auth, Auth::Public) && redirect.starts_with("http://") {
            crate::agent::Loopback::parse(redirect)
                .map_err(|_| Error::Config)?
                .as_str()
                .into()
        } else {
            if matches!(client.auth, Auth::Public) {
                (!redirect.contains(['?', '\\'])).ok_or(Error::Config)?;
            }
            address(redirect, Part::Redirect)?
        };
        Ok(Self {
            id,
            client_id: config.client_id.into(),
            client,
            redirect,
            verification: config.verification,
            tenant,
            user_endpoint,
            subject_check: None,
            fedcm: None,
            api: None,
            source,
        })
    }

    /// Whether the code exchange requires [`Exchange::user_info`] in place of [`Exchange::finish`].
    #[must_use]
    pub const fn uses_user_info(&self) -> bool {
        self.user_endpoint.is_some()
    }

    /// The issuer identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The redirect URI of the issuer.
    #[must_use]
    pub fn redirect_uri(&self) -> &str {
        &self.redirect
    }

    /// The response mode that this issuer must use at its redirect URI.
    #[must_use]
    pub const fn response_mode(&self) -> ResponseMode {
        self.client.mode
    }

    /// Whether the authorization endpoint has this HTTPS origin at `now`. A stale document gives no origin.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn authorization_origin(&self, origin: &str, now: Reading) -> bool {
        self.endpoints(now).is_ok_and(|endpoints| {
            let url = &endpoints.authorization;
            origin
                .strip_prefix("https://")
                .is_some_and(|host| !host.is_empty() && !host.contains(['/', '?', '#']))
                && url
                    .strip_prefix(origin)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?']))
        })
    }

    /// Keep the addresses across custody operations without holding a lock across an await.
    fn endpoints(&self, now: Reading) -> Result<Arc<Endpoints>, Error> {
        match &self.source {
            Source::Static { endpoints, .. } => Ok(Arc::clone(endpoints)),
            Source::Discovery(found) => {
                let view = found.read().unwrap_or_else(PoisonError::into_inner);
                Ok(Arc::clone(&view.metadata.view(now)?.0))
            }
        }
    }
}

// The client secret never enters `Debug`.
impl fmt::Debug for Issuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Issuer")
            .field("id", &self.id)
            .field("client_id", &self.client_id)
            .field("redirect", &self.redirect)
            .field("mode", &self.client.mode)
            .finish_non_exhaustive()
    }
}

/// The lists of the discovery document that [`Discovered::read`] reads.
const LISTS: [&str; 7] = [
    "id_token_signing_alg_values_supported",
    "authorization_signing_alg_values_supported",
    "token_endpoint_auth_methods_supported",
    "token_endpoint_auth_signing_alg_values_supported",
    "dpop_signing_alg_values_supported",
    "request_object_signing_alg_values_supported",
    "response_modes_supported",
];

/// The discovery document of an issuer, as [`RelyingParty::install`] reads it.
#[derive(Default)]
struct Discovered {
    issuer: Option<String>,
    authorization: Option<String>,
    token: Option<String>,
    device: Option<String>,
    device_grant: bool,
    native_unavailable: bool,
    par: Option<String>,
    aliases: tls::Aliases,
    tls_client: bool,
    certificate_bound: bool,
    jwks: Option<String>,
    logout: Option<String>,
    backchannel: bool,
    iss: bool,
    /// The configured algorithms that `id_token_signing_alg_values_supported` names.
    algorithms: Vec<Algorithm>,
    /// The configured algorithms that `authorization_signing_alg_values_supported` names.
    jarm: Vec<Algorithm>,
    /// Whether `token_endpoint_auth_methods_supported` names `private_key_jwt`.
    private_key_jwt: bool,
    /// The name of the client key in `token_endpoint_auth_signing_alg_values_supported`, or its usual name when the
    /// document leaves this optional list out.
    client: Option<&'static str>,
    /// The name of the DPoP key in `dpop_signing_alg_values_supported`.
    dpop: Option<&'static str>,
    /// The name of the client key in `request_object_signing_alg_values_supported`.
    request_object: Option<&'static str>,
    /// Whether `request_parameter_supported` is `true`.
    request_parameter: bool,
    /// Whether `response_modes_supported` names the response mode of the client.
    mode: bool,
}

impl Discovered {
    /// The endpoints and the `jwks_uri` of the discovery document `body` of the issuer `id`, with the algorithms of
    /// `configured` that it names, for `client`. Each protection that `client` turns on needs its metadata.
    fn read(
        id: &str,
        configured: &[Algorithm],
        client: &Client,
        body: &[u8],
    ) -> Result<(Arc<Endpoints>, Box<str>), Error> {
        let key = client.key().map(Handle::algorithm);
        let mode = client.response_mode().unwrap_or("query");
        let mut scratch = [Slot::EMPTY; SLOTS];
        let document = json::read(body, &DISCOVERY, IJson, &mut scratch, |reader| {
            let mut document = Self {
                client: key.map(named_static),
                ..Self::default()
            };
            let mut members = reader.value().members()?;
            while let Some((name, value)) = members.next()? {
                if name == "authorization_response_iss_parameter_supported" {
                    document.iss = value.bool()?;
                } else if name == "backchannel_logout_supported" {
                    document.backchannel = value.bool()?;
                } else if name == "request_parameter_supported" {
                    document.request_parameter = value.bool()?;
                } else if name == "mtls_endpoint_aliases" && client.tls().is_some() {
                    document.aliases = tls::Aliases::read(value)?;
                } else if name == "tls_client_certificate_bound_access_tokens" && client.certificate.is_some() {
                    document.certificate_bound = value.bool()?;
                } else if matches!(client.auth, Auth::Public)
                    && (name == "grant_types_supported"
                        || name == "response_types_supported"
                        || name == "code_challenge_methods_supported")
                {
                    let grants = name == "grant_types_supported";
                    let required = if grants {
                        "authorization_code"
                    } else if name == "response_types_supported" {
                        "code"
                    } else {
                        "S256"
                    };
                    let mut items = value.elements()?;
                    let mut supported = false;
                    while let Some(item) = items.next()? {
                        let item = item.str()?;
                        supported |= item == required;
                        document.device_grant |= grants && item == device::GRANT;
                    }
                    document.native_unavailable |= !supported;
                } else if let Some(&list) = LISTS.iter().find(|list| name == **list) {
                    if list == "token_endpoint_auth_signing_alg_values_supported" {
                        document.client = None;
                    }
                    let mut items = value.elements()?;
                    while let Some(item) = items.next()? {
                        let item = item.str()?;
                        let algorithms = match list {
                            "id_token_signing_alg_values_supported" => &mut document.algorithms,
                            "authorization_signing_alg_values_supported" => &mut document.jarm,
                            "token_endpoint_auth_methods_supported" => {
                                document.private_key_jwt |= item == "private_key_jwt";
                                if let Auth::Tls(method, _) = &client.auth {
                                    document.tls_client |= item == method.name();
                                }
                                continue;
                            }
                            "token_endpoint_auth_signing_alg_values_supported" => {
                                note(&mut document.client, key, item);
                                continue;
                            }
                            "dpop_signing_alg_values_supported" => {
                                note(&mut document.dpop, client.dpop.as_ref().map(Handle::algorithm), item);
                                continue;
                            }
                            "request_object_signing_alg_values_supported" => {
                                note(&mut document.request_object, key, item);
                                continue;
                            }
                            _ => {
                                document.mode |= item == mode || (mode == "jwt" && item == "query.jwt");
                                continue;
                            }
                        };
                        let algorithm = configured.iter().find(|algorithm| jose::names(**algorithm, item));
                        if let Some(&algorithm) = algorithm
                            && !algorithms.contains(&algorithm)
                        {
                            algorithms.push(algorithm);
                        }
                    }
                } else {
                    let slot = if name == "issuer" {
                        &mut document.issuer
                    } else if name == "authorization_endpoint" {
                        &mut document.authorization
                    } else if name == "token_endpoint" {
                        &mut document.token
                    } else if matches!(client.auth, Auth::Public) && name == "device_authorization_endpoint" {
                        &mut document.device
                    } else if name == "pushed_authorization_request_endpoint" {
                        &mut document.par
                    } else if name == "end_session_endpoint" {
                        &mut document.logout
                    } else if name == "jwks_uri" {
                        &mut document.jwks
                    } else {
                        continue;
                    };
                    *slot = Some(text(value.str()?)?);
                }
            }
            Ok(document)
        })
        .map_err(|_| Error::Document)?;
        (document.issuer.as_deref() == Some(id)).ok_or(Error::Discovered)?;
        let endpoint =
            |text: Option<String>| address(&text.ok_or(Error::Document)?, Part::Endpoint).map_err(|_| Error::Document);
        let direct = |primary, alias: Option<String>| {
            let standard = endpoint(primary)?;
            alias.map_or(Ok(standard), |url| endpoint(Some(url)))
        };
        // The order of the configuration, so the configuration decides the order of the checks.
        let narrowed = |named: &[Algorithm]| -> Vec<Algorithm> {
            configured
                .iter()
                .copied()
                .filter(|algorithm| named.contains(algorithm))
                .collect()
        };
        let needs = |on: bool, supported: bool, protection| (!on || supported).ok_or(Error::Unsupported(protection));
        needs(
            matches!(client.auth, Auth::Tls(..)),
            document.tls_client,
            Protection::MutualTls,
        )?;
        needs(
            client.certificate.is_some(),
            document.certificate_bound,
            Protection::MutualTls,
        )?;
        let par = match client.par {
            Par::Pushed => {
                document.par.is_some().ok_or(Error::Unsupported(Protection::Par))?;
                Some(direct(
                    document.par,
                    document.aliases.par.filter(|_| client.auth_tls().is_some()),
                )?)
            }
            Par::Off => None,
        };
        let jarm = narrowed(&document.jarm);
        needs(
            key.is_some(),
            document.private_key_jwt && document.client.is_some(),
            Protection::PrivateKeyJwt,
        )?;
        needs(client.dpop.is_some(), document.dpop.is_some(), Protection::Dpop)?;
        // A request object goes in the pushed request, or in the address when the provider takes the `request`
        // parameter.
        let request_object = document.request_object.is_some() && (par.is_some() || document.request_parameter);
        needs(client.jar == Jar::Signed, request_object, Protection::Jar)?;
        needs(
            client.jarm == Jarm::Signed,
            document.mode && !jarm.is_empty(),
            Protection::Jarm,
        )?;
        let endpoints = Endpoints {
            authorization: endpoint(document.authorization)?,
            token: direct(document.token, document.aliases.token)?,
            native: !document.native_unavailable,
            device: match document.device {
                Some(url) if document.device_grant => Some(endpoint(Some(url))?),
                _ => None,
            },
            logout: document
                .logout
                .as_deref()
                .map(logout_endpoint)
                .transpose()
                .map_err(|_| Error::Document)?,
            backchannel: document.backchannel,
            par,
            iss: if document.iss {
                IssParameter::Required
            } else {
                IssParameter::Optional
            },
            algorithms: narrowed(&document.algorithms),
            jarm,
            client: document.client,
            request_object: document.request_object,
            dpop: document.dpop,
        };
        (!endpoints.algorithms.is_empty()).ok_or(Error::Document)?;
        Ok((Arc::new(endpoints), endpoint(document.jwks)?))
    }
}

// The browser parses a form action as a URL. Reject ambiguous authorities and reserved logout fields.
fn logout_endpoint(url: &str) -> Result<Box<str>, Error> {
    let endpoint = address(url, Part::Endpoint)?;
    let rest = url.strip_prefix("https://").ok_or(Error::Config)?;
    let origin = rest
        .find(['/', '?'])
        .and_then(|at| url.get(.."https://".len() + at))
        .unwrap_or(url);
    (passkey::origin_host(origin, false).is_some() && !url.contains('\\')).ok_or(Error::Config)?;
    if let Some((_, query)) = url.split_once('?') {
        let fields = ["id_token_hint", "client_id", "post_logout_redirect_uri", "state"];
        form::parameters(query.as_bytes(), fields, CONFIG_BYTES_MAX)
            .is_some_and(|values| values.iter().all(Option::is_none))
            .ok_or(Error::Config)?;
    }
    Ok(endpoint)
}

/// The part of the configuration that an address is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Issuer,
    Endpoint,
    Redirect,
}

/// The address `text` of `part`: `https://`, a host with no user information, and an optional path, with at most
/// [`CONFIG_BYTES_MAX`] visible ASCII bytes and no fragment. An endpoint and a redirect URI can have a query.
fn address(text: &str, part: Part) -> Result<Box<str>, Error> {
    let rest = text.strip_prefix("https://").ok_or(Error::Config)?;
    let host = rest.split(['/', '?']).next().unwrap_or_default();
    let valid = text.len() <= CONFIG_BYTES_MAX
        && text.bytes().all(|byte| byte.is_ascii_graphic())
        && !host.is_empty()
        && !host.contains('@')
        && !text.contains('#')
        && (part != Part::Issuer || !text.contains('?'));
    valid.ok_or(Error::Config)?;
    Ok(text.into())
}

/// The relying party: its issuers, under one authority, which separates the transactions of two sites in one store.
#[derive(Debug)]
pub struct RelyingParty {
    authority: Id<Authority>,
    issuers: Vec<Issuer>,
    limits: Limits,
}

impl RelyingParty {
    /// The relying party of `issuers` under `authority`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Config`] if there are no issuers or more than [`ISSUERS_MAX`], or two issuers have one issuer
    /// identifier or one redirect URI: a response at a redirect URI then names one issuer.
    pub fn new(authority: Id<Authority>, issuers: Vec<Issuer>, limits: Limits) -> Result<Self, Error> {
        (1..=ISSUERS_MAX).contains(&issuers.len()).ok_or(Error::Config)?;
        let distinct = issuers.iter().enumerate().all(|(at, issuer)| {
            issuers[..at]
                .iter()
                .all(|other| other.id != issuer.id && other.redirect != issuer.redirect)
        });
        distinct.ok_or(Error::Config)?;
        Ok(Self {
            authority,
            issuers,
            limits,
        })
    }

    /// Enable FedCM sign-in for an issuer with an explicit HTTPS configuration URL.
    /// The redirect client must use a client secret and have PAR, DPoP, JAR and JARM off.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Issuer`] for an unknown issuer. [`Error::Config`] for a repeated or invalid URL or an incompatible profile.
    pub fn enable_fedcm(&mut self, issuer: &str, config_url: &str) -> Result<(), Error> {
        let (at, _) = self.indexed(issuer)?;
        let issuer = &mut self.issuers[at];
        let client = &issuer.client;
        (issuer.fedcm.is_none()
            && issuer.subject_check.is_none()
            && issuer.user_endpoint.is_none()
            && matches!(client.auth, Auth::Basic(_) | Auth::Post(_))
            && client.tls().is_none()
            && client.par == Par::Off
            && client.dpop.is_none()
            && client.jar == Jar::Off
            && client.jarm == Jarm::Off
            && !config_url.contains('\\'))
        .ok_or(Error::Config)?;
        issuer.fedcm = Some(address(config_url, Part::Issuer)?);
        Ok(())
    }

    /// The issuers of the relying party, in the order of [`Self::new`].
    #[must_use]
    pub fn issuers(&self) -> &[Issuer] {
        &self.issuers
    }

    /// The issuer with the identifier `id`.
    pub(crate) fn fedcm_issuer(&self, id: &str) -> Result<(&Issuer, &str), Error> {
        let issuer = self.issuer(id).ok_or(Error::Issuer)?;
        let url = issuer.fedcm.as_deref().ok_or(Error::FedCmUnavailable)?;
        Ok((issuer, url))
    }

    pub(crate) fn issuer(&self, id: &str) -> Option<&Issuer> {
        self.indexed(id).ok().map(|(_, issuer)| issuer)
    }

    /// Whether the host fetches a document of the issuer `issuer` at `now`. An issuer of [`Metadata::Discovery`]
    /// fetches its discovery document first, then its key set from the `jwks_uri` of the document. Each one is due
    /// with no installed value and after half of its maximum age, and one fetch of each is in flight at a time, as for a
    /// [trust snapshot](crate::trust). An issuer of [`Metadata::Static`] fetches nothing.
    /// [`Metadata::Federation`] takes at most [`FEDERATION_FETCHES_MAX`] GETs to resolve the metadata, then one for the keys.
    /// Call again after each successful install. Stop at the fetch bound, on a refusal or when no fetch is due.
    ///
    /// Fetch the address of [`Fetch::url`] with a `GET`, under the egress policy of the host, and give the result to
    /// [`Self::install`]. Only configured IDs and verified metadata can supply a destination.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Issuer`] if the relying party has no issuer `issuer`, and [`Error::Trust`] for a reading with no bound
    /// or with a larger bound than the declared uncertainty.
    pub fn refresh(&self, issuer: &str, now: Reading) -> Result<Refresh, Error> {
        self.refresh_after(issuer, now, None)
    }

    /// One host call can resolve metadata once and fetch its key set once.
    pub(crate) fn refresh_after(
        &self,
        issuer: &str,
        now: Reading,
        previous: Option<Document>,
    ) -> Result<Refresh, Error> {
        if previous == Some(Document::Keys) {
            return Ok(Refresh::Fresh);
        }
        let (at, issuer) = self.indexed(issuer)?;
        let Source::Discovery(found) = &issuer.source else {
            return Ok(Refresh::Fresh);
        };
        let Discovery {
            origin, metadata, keys, ..
        } = &mut *found.write().unwrap_or_else(PoisonError::into_inner);
        let fetch = |ticket, url| {
            Refresh::Fetch(Fetch {
                issuer: at,
                document: Document::Metadata,
                ticket,
                url,
            })
        };
        if let Origin::Federation(resolver) = origin
            && let Some((ticket, end, url)) = resolver.next.take()
        {
            let valid = metadata
                .pending(ticket, now)
                .and_then(|latest| (latest < end).ok_or(trust::Error::Stale));
            if let Err(error) = valid {
                metadata.fail(ticket);
                return Err(error.into());
            }
            return Ok(fetch(ticket, url));
        }
        let discovery = if previous.is_none() {
            metadata.refresh(now)?
        } else {
            trust::Refresh::Fresh
        };
        if let trust::Refresh::Fetch(ticket) = discovery {
            let url = match origin {
                Origin::Discovery { url, .. } => url.clone(),
                Origin::Federation(resolver) => resolver.start(),
            };
            return Ok(fetch(ticket, url));
        }
        let Ok((_, jwks)) = metadata.view(now) else {
            return Ok(Refresh::Pending);
        };
        Ok(match (keys.refresh(now)?, discovery) {
            (trust::Refresh::Fetch(ticket), _) => Refresh::Fetch(Fetch {
                issuer: at,
                document: Document::Keys,
                ticket,
                url: jwks.clone(),
            }),
            (trust::Refresh::Pending, _) | (_, trust::Refresh::Pending) => Refresh::Pending,
            (trust::Refresh::Fresh, _) => Refresh::Fresh,
        })
    }

    /// Whether the host fetches the key set of the issuer `issuer` at `now` because an ID token named a key that the set
    /// lacks ([`Error::UnknownKey`]). It gives a fetch unless one started less than the retry time of the issuer ago, so
    /// a flood of tokens with unknown keys makes at most one fetch in each retry time. An issuer of [`Metadata::Static`]
    /// fetches nothing.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// The errors of [`Self::refresh`].
    pub fn unknown_key(&self, issuer: &str, now: Reading) -> Result<Refresh, Error> {
        let (at, issuer) = self.indexed(issuer)?;
        let Source::Discovery(found) = &issuer.source else {
            return Ok(Refresh::Fresh);
        };
        let Discovery { metadata, keys, .. } = &mut *found.write().unwrap_or_else(PoisonError::into_inner);
        let Ok((_, jwks)) = metadata.view(now) else {
            return Ok(Refresh::Pending);
        };
        Ok(match keys.unknown_key(now)? {
            trust::Refresh::Fetch(ticket) => Refresh::Fetch(Fetch {
                issuer: at,
                document: Document::Keys,
                ticket,
                url: jwks.clone(),
            }),
            trust::Refresh::Pending | trust::Refresh::Fresh => Refresh::Pending,
        })
    }

    /// Whether the installed metadata and key set of the issuer `issuer` serve at `now`.
    pub(crate) fn serves(&self, issuer: &str, now: Reading) -> bool {
        self.issuer(issuer).is_some_and(|issuer| {
            let Source::Discovery(found) = &issuer.source else {
                return true;
            };
            let found = found.read().unwrap_or_else(PoisonError::into_inner);
            found.metadata.view(now).is_ok() && found.keys.views(now).is_ok()
        })
    }

    /// Installs the result `fetched` of `fetch` at `now`. Only a complete `200` body installs, and a refusal keeps the
    /// installed document and counts as a failed fetch, as a failure does. A discovery document installs when its
    /// `issuer` is the issuer of the configuration, its `authorization_endpoint`, `token_endpoint`, and `jwks_uri` are
    /// `https://` addresses, and its `id_token_signing_alg_values_supported` names an algorithm of the configuration.
    /// Its `authorization_response_iss_parameter_supported` gives the [`IssParameter`]. A key set installs as
    /// [`KeySet::install`] gives it.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One JSON read of at most [`DISCOVERY_BYTES_MAX`] bytes, or
    /// one trusted key for each key of the set and algorithm.
    ///
    /// # Errors
    ///
    /// - [`Error::Fetch`] if the fetch failed: no part of its body is read.
    /// - [`Error::Document`] if the status is not `200`, or the discovery document is not a JSON object within
    ///   [`DISCOVERY_BYTES_MAX`], lacks an endpoint, has an address that is not of its form, or names no algorithm of
    ///   the configuration.
    /// - [`Error::Discovered`] if the metadata names another issuer.
    /// - [`Error::Federation`] if no path supplies trusted provider metadata. [`Error::FederationLimit`] if a
    ///   statement exceeds [`jose::TOKEN_BYTES_MAX`] or the search reaches a bound. A successful intermediate step
    ///   queues the next GET. Only a complete path installs. The earliest statement expiry or age limit ends reuse.
    /// - [`Error::Trust`] if the key set refuses ([`trust::Error::KeySet`]), the fetch started the maximum age or more
    ///   ago ([`trust::Error::Stale`]), `fetch` is not the fetch in flight ([`trust::Error::Ticket`]), or the reading
    ///   refuses.
    pub fn install(&self, fetch: Fetch, fetched: Result<Fetched<'_>, FetchError>, now: Reading) -> Result<(), Error> {
        let issuer = self.issuers.get(fetch.issuer).ok_or(Error::Issuer)?;
        let Source::Discovery(found) = &issuer.source else {
            return Err(Error::Issuer);
        };
        let Discovery {
            configured,
            origin,
            metadata,
            keys,
        } = &mut *found.write().unwrap_or_else(PoisonError::into_inner);
        let body = match fetched {
            Ok(Fetched { presented: Some(_), .. }) => Err(Error::Fetch(FetchError::TlsIdentity)),
            Ok(Fetched { status: 200, body, .. }) => Ok(body),
            Ok(_) => Err(Error::Document),
            Err(error) => Err(Error::Fetch(error)),
        };
        let ticket = fetch.ticket;
        if fetch.document == Document::Keys {
            return match body {
                Ok(body) => Ok(keys.install(ticket, body, now)?),
                Err(error) => {
                    keys.fail(ticket);
                    Err(error)
                }
            };
        }
        let result = (|| {
            let latest = metadata.pending(ticket, now)?;
            let (value, end) = match origin {
                Origin::Discovery { expected, .. } => (
                    Discovered::read(expected, configured, &issuer.client, body?)?,
                    Duration::MAX,
                ),
                Origin::Federation(resolver) => {
                    let Some(resolved) = resolver.accept(ticket, body, now, latest, configured, &issuer.client)? else {
                        return Ok(());
                    };
                    resolved
                }
            };
            let changed = metadata.previous().is_some_and(|(_, url)| *url != value.1);
            metadata.install_until(ticket, now, end, || Ok::<_, Error>(value))?;
            if changed {
                keys.invalidate();
            }
            Ok(())
        })();
        if result.is_err() {
            metadata.fail(ticket);
        }
        result
    }

    /// The index and the issuer with the identifier `id`.
    fn indexed(&self, id: &str) -> Result<(usize, &Issuer), Error> {
        self.issuers
            .iter()
            .enumerate()
            .find(|(_, issuer)| *issuer.id == *id)
            .ok_or(Error::Issuer)
    }

    /// Proposes a login transaction for `intent` with the issuer `issuer`, which asks for an authentication no older than
    /// `max_age` when it is set. The commit writes the transaction record, which holds the intent and ends after
    /// [`LOGIN_LIFETIME`]. Its audit names the workload of the site for a sign-in and a sign-up, and the signed-in
    /// account for a link. Only after the commit is accepted does [`Login::release`] give the binding and the
    /// authorization request. With [`Jar::Signed`] or [`Par::Pushed`], `custody` signs the request object or the client
    /// assertion of the pushed request.
    ///
    /// A `max_age` of at most [`FRESH_MAX`] makes the sign-in a fresh user verification of its account
    /// ([`crate::account::Fresh`]): the provider authenticated the person within `max_age`, plus [`CLOCK_SKEW_MAX`],
    /// before the callback. Ask for it before a sensitive change, such as a link.
    ///
    /// A sign-up commits the name of its user at the callback. A name that another account takes first refuses there, so
    /// check the name with [`passkey::RelyingParty::find`] before the start.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse), and its commit. Limit the rate of starts of one client.
    ///
    /// # Errors
    ///
    /// [`Error::AuthTime`] if an OAuth user profile receives a maximum age.
    /// [`Error::Issuer`] if the relying party has no issuer `issuer`. [`Error::Trust`] if the discovery document of the
    /// issuer is missing or stale: refresh it ([`Self::refresh`]). [`Error::Name`] if the display name of a sign-up is
    /// empty, longer than [`NAME_BYTES_MAX`](crate::passkey::NAME_BYTES_MAX), or fails the
    /// [text check](crate::text::check). [`Error::Custody`] if the custody refuses a signature. [`Error::Time`] if `now`
    /// has no bound or a time overflows, and [`Error::Transition`] for the proposal.
    pub async fn start(
        &self,
        issuer: &str,
        intent: Intent<'_>,
        max_age: Option<Duration>,
        custody: &dyn Custody,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<(Proposal, Plan, Login), Error> {
        let issuer = self.issuer(issuer).ok_or(Error::Issuer)?;
        let endpoints = issuer.endpoints(now)?;
        endpoints.native.ok_or(Error::NativeUnavailable)?;
        (issuer.user_endpoint.is_none() || max_age.is_none()).ok_or(Error::AuthTime)?;
        let (proposal, operation, binding, purpose) =
            self.begin(issuer, intent, max_age, issuer.state_label(), now, random)?;
        let parameters = issuer.parameters(&binding, max_age, &purpose);
        let authorization = issuer
            .authorization(&endpoints, parameters, custody, now, random)
            .await?;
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

    /// Start a FedCM sign-in for a linked identity. Release the browser request only after the commit.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse), and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::FedCmUnavailable`] if the issuer has no FedCM configuration. Other errors as for [`Self::start`].
    pub fn start_fedcm(
        &self,
        issuer: &str,
        site: Principal,
        max_age: Option<Duration>,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<(Proposal, Plan, Login<FedCm>), Error> {
        let (issuer, config_url) = self.fedcm_issuer(issuer)?;
        issuer.endpoints(now)?;
        let (proposal, operation, binding, _) =
            self.begin(issuer, Intent::SignIn(site), max_age, FEDCM_STATE, now, random)?;
        let authorization = FedCm {
            config_url: config_url.into(),
            client_id: issuer.client_id.clone(),
            nonce: ascii(&binding.value(NONCE)).into(),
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

    fn begin(
        &self,
        issuer: &Issuer,
        intent: Intent<'_>,
        max_age: Option<Duration>,
        state_label: &[u8],
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<(Proposal, OperationId, Binding, Purpose), Error> {
        now.latest()?;
        if matches!(issuer.client.auth, Auth::Public) {
            matches!(intent, Intent::SignIn(_) | Intent::SignUp(..)).ok_or(Error::Config)?;
        }
        let (actor, purpose) = match intent {
            Intent::SignIn(site) => (site, Purpose::SignIn),
            Intent::Api(site, scopes) => (site, issuer.purpose(scopes)?),
            Intent::SignUp(site, user) => {
                passkey::name_valid(user.display_name).map_err(|_| Error::Name)?;
                let purpose = Purpose::SignUp {
                    account: user.account.clone(),
                    handle: user.handle,
                    name: user.name.clone(),
                    display_name: user.display_name.into(),
                };
                (site, purpose)
            }
            Intent::Link(access) => {
                let account = access.session().account().clone();
                (Principal::Human(account.clone()), Purpose::Link(account))
            }
        };
        let end = now.estimate().checked_add(LOGIN_LIFETIME).ok_or(TimeError::Overflow)?;
        let binding = cleared(|| {
            let mut secret = [0; 32];
            random.fill_bytes(&mut secret);
            Binding::from_bytes(secret)
        });
        let key = self.login_key(&binding.value(state_label));
        let audit = Audit::of(actor, START, now);
        let request = Value::Array(vec![self.authority.to_cbor(), Value::Bytes(key.as_bytes())]);
        let operation = OperationId::random(random);
        let mut proposal = Proposal::new(operation.clone(), audit, &request, self.limits)?;
        // The protections of the start, so the evidence names them also if the configuration changes before the callback.
        let mut ran = 0;
        if issuer.client.par == Par::Pushed {
            ran |= Protection::Par.bit();
        }
        if issuer.client.jar == Jar::Signed {
            ran |= Protection::Jar.bit();
        }
        let data = cbor::encode(
            &Value::Array(vec![
                Value::Text(LOGIN_FORM),
                Value::Text(&issuer.id),
                max_age.map_or(Value::Null, |max_age| Value::Unsigned(max_age.as_secs())),
                Value::Unsigned(now.earliest()?.as_secs()),
                purpose.form(),
                Value::Unsigned(ran.into()),
            ]),
            Limits::FORM,
        )
        .expect("the form has no map and no simple value");
        let version = AuthorityVersion::new(self.authority.clone(), &crypto::sha256(key.as_bytes()))
            .expect("a coordinate of 32 bytes is valid");
        proposal.write(key, None, version, Some(end), data.into_boxed_slice())?;
        Ok((proposal, operation, binding, purpose))
    }

    /// Checks the authorization response `callback`, which the browser of `binding` brought to the redirect URI
    /// `redirect_uri` of the route, and gives the exchange of its code. In order: the `state` of the response is the
    /// state of `binding`, the transaction of the state is open, `redirect_uri` and the response mode are the ones of the
    /// issuer of the transaction, the `iss` parameter names that issuer, and the response holds no `error` and one
    /// `code`. With [`Jarm::Signed`], the response is one `response` JWT that the keys of the issuer sign, with the
    /// algorithms of the issuer, for the client: its claims give the `state`, the `code`, and the `error`, and its `iss`
    /// names the issuer.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One HMAC-SHA256 tag and one keyed lookup, and with JARM one
    /// signature check.
    ///
    /// # Errors
    ///
    /// - [`Error::Malformed`] if the parameters are not form encoding within [`CALLBACK_BYTES_MAX`], repeat a
    ///   parameter, or have no `code`, or a signed response has other parameters.
    /// - [`Error::State`] if the `state` is missing or is not the state of `binding`: the response is not for this
    ///   browser.
    /// - [`Error::Transaction`] if no transaction has the state: it is unknown, or a sign-in consumed it.
    ///   [`Error::Expired`] after its end.
    /// - [`Error::RedirectUri`], [`Error::ResponseMode`], and [`Error::Mixup`] if the response came to the redirect URI
    ///   of another issuer, in another response mode, or with no `iss` or the `iss` of another issuer.
    /// - [`Error::Provider`] if the response is an error of the provider, such as `access_denied`.
    /// - [`Error::Protection`] with [`Protection::Jarm`] for a response with no `response` JWT while JARM is on, and
    ///   [`Error::Response`] if the JWT refuses. [`Error::UnknownKey`] as for [`Exchange::finish`].
    /// - [`Error::Record`] if the record has no valid form or names an issuer that the relying party has no longer,
    ///   [`Error::Time`] if `now` has no bound, and [`Failure::Store`] if the read fails.
    pub async fn callback<S: Store>(
        &self,
        store: &mut S,
        redirect_uri: &str,
        callback: Callback<'_>,
        binding: &Binding,
        now: Reading,
    ) -> Result<Exchange, Failure<S::Error>> {
        let (params, mode) = match callback {
            Callback::Query(query) => (query.as_bytes(), ResponseMode::Query),
            Callback::Form(body) => (body, ResponseMode::FormPost),
        };
        let [code, state, iss, error, response] = form::parameters(
            params,
            ["code", "state", "iss", "error", "response"],
            CALLBACK_BYTES_MAX,
        )
        .ok_or(Error::Malformed)?;
        let route = self
            .issuers
            .iter()
            .find(|issuer| *issuer.redirect == *redirect_uri)
            .ok_or(Error::RedirectUri)?;
        let expected = binding.value(route.state_label());
        // The state of a plain response is the state of this browser before any read. A signed response gives its state
        // after its signature check.
        if response.is_none() {
            let state = state.as_ref().ok_or(Error::State)?;
            (state.as_bytes() == expected.as_slice()).ok_or(Error::State)?;
        }
        let (issuer, mut transaction) = self.pending(store, &expected, binding, now).await?;
        (issuer.id == route.id).ok_or(Error::RedirectUri)?;
        if let Purpose::Api { scope, profile } = &transaction.purpose {
            issuer.api()?.check(scope, profile)?;
        }
        (issuer.client.mode == mode).ok_or(Error::ResponseMode)?;
        let code = match issuer.client.jarm {
            Jarm::Off => {
                let endpoints = issuer.endpoints(now)?;
                response.is_none().ok_or(Error::Malformed)?;
                match iss {
                    Some(iss) => (iss.as_str() == &*issuer.id).ok_or(Error::Mixup)?,
                    None => (endpoints.iss == IssParameter::Optional).ok_or(Error::Mixup)?,
                }
                error.is_none().ok_or(Error::Provider)?;
                code.ok_or(Error::Malformed)?
            }
            Jarm::Signed => {
                // JARM: a plain response refuses, and never passes as a plain one.
                let response = response.ok_or(Error::Protection(Protection::Jarm))?;
                (code.is_none() && state.is_none() && iss.is_none() && error.is_none()).ok_or(Error::Malformed)?;
                let jwt = verify(issuer, response.as_str(), Token::Response, now).map_err(|error| match error {
                    Error::IdToken(error) => Error::Response(error),
                    error => error,
                })?;
                let signed = Signed::parse(jwt.jws().payload())?;
                (signed.state.as_deref().map(str::as_bytes) == Some(expected.as_slice())).ok_or(Error::State)?;
                signed.error.is_none().ok_or(Error::Provider)?;
                transaction.ran |= Protection::Jarm.bit();
                signed.code.ok_or(Error::Malformed)?
            }
        };
        let grant = cleared(|| {
            let mut form = Form::new(String::new());
            form.pair("grant_type", "authorization_code");
            form.pair("code", code.as_str());
            form.pair("redirect_uri", &issuer.redirect);
            form.pair("code_verifier", ascii(&binding.value(VERIFIER)));
            SecretVec::from_vec(form.into_string().into_bytes())
        });
        Ok(Exchange {
            issuer: issuer.id.clone(),
            grant,
            transaction,
            sent: Sent::No,
            expected: None,
            requested: Duration::ZERO,
        })
    }

    /// Read the FedCM sign-in of this browser. Only the transaction can select the issuer.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed read.
    ///
    /// # Errors
    ///
    /// [`Error::Transaction`] for an unknown or consumed transaction, [`Error::Expired`] after its end,
    /// [`Error::FedCmUnavailable`] after the site disables FedCM and [`Failure::Store`] on a failed read.
    pub async fn fedcm<S: Store>(
        &self,
        store: &mut S,
        binding: &Binding,
        now: Reading,
    ) -> Result<FedCmLogin<'_>, Failure<S::Error>> {
        let state = binding.value(FEDCM_STATE);
        let (issuer, transaction) = self.pending(store, &state, binding, now).await?;
        issuer.fedcm.as_ref().ok_or(Error::FedCmUnavailable)?;
        (transaction.purpose == Purpose::SignIn && transaction.ran == 0).ok_or(Error::Record)?;
        Ok(FedCmLogin { issuer, transaction })
    }

    async fn pending<S: Store>(
        &self,
        store: &mut S,
        state: &[u8; 43],
        binding: &Binding,
        now: Reading,
    ) -> Result<(&Issuer, Transaction), Failure<S::Error>> {
        let latest = now.latest()?;
        let key = self.login_key(state);
        let record = store
            .read(&key)
            .await
            .map_err(Failure::Store)?
            .ok_or(Error::Transaction)?;
        let end = record.end.ok_or(Error::Record)?;
        (latest < end).ok_or(Error::Expired)?;
        let (issuer, max_age, created, purpose, ran) = self.parse(&record).ok_or(Error::Record)?;
        Ok((
            issuer,
            Transaction {
                nonce: binding.value(NONCE),
                max_age,
                created,
                purpose,
                key,
                version: record.version,
                end,
                ran,
            },
        ))
    }

    /// The issuer, the maximum age, the start in whole seconds, the purpose, and the protections of the start of the
    /// transaction record `record`.
    fn parse(&self, record: &Record) -> Option<(&Issuer, Option<Duration>, u64, Purpose, u8)> {
        let value = cbor::decode(&record.data, self.limits).ok()?;
        let Value::Array(items) = &value else {
            return None;
        };
        let [
            Value::Text(LOGIN_FORM),
            Value::Text(issuer),
            max_age,
            Value::Unsigned(created),
            purpose,
            Value::Unsigned(ran),
        ] = items.as_slice()
        else {
            return None;
        };
        let ran = u8::try_from(*ran)
            .ok()
            .filter(|ran| ran & !(Protection::Par.bit() | Protection::Jar.bit()) == 0)?;
        let max_age = match max_age {
            Value::Null => None,
            Value::Unsigned(seconds) => Some(Duration::from_secs(*seconds)),
            _ => return None,
        };
        let issuer = self.issuers.iter().find(|known| *known.id == **issuer)?;
        Some((issuer, max_age, *created, Purpose::parse(purpose)?, ran))
    }

    /// The key of the transaction of `state`: [`Kind::Login`] with the SHA-256 digest of the canonical CBOR form
    /// `["rsauthnz.oidc.login.3", authority, state]`.
    fn login_key(&self, state: &[u8; 43]) -> Key {
        Kind::Login.form_key([Value::Text(LOGIN_FORM), self.authority.to_cbor(), Value::Bytes(state)])
    }
}

/// A value of an authorization request: a text, or a number of seconds, which a request object writes as a JSON number.
enum Param {
    Text(String),
    Seconds(u64),
}

impl Issuer {
    // Bind even a reconfigured native client to the exact listening port. The URL scheme separates this
    // label from the fixed labels of the web, FedCM and device flows.
    fn state_label(&self) -> &[u8] {
        match self.client.auth {
            Auth::Public => self.redirect.as_bytes(),
            _ if self.user_endpoint.is_some() => b"rsauthnz.oauth.user.state.1",
            _ => STATE,
        }
    }

    /// The parameters of the authorization request of `binding`, in the order of the request.
    fn parameters(
        &self,
        binding: &Binding,
        max_age: Option<Duration>,
        purpose: &Purpose,
    ) -> Vec<(&'static str, Param)> {
        let text = |value: &str| Param::Text(value.into());
        let challenge = binding.challenge();
        let open_id = self.user_endpoint.is_none();
        let scope = match purpose {
            Purpose::Api { scope, .. } => &**scope,
            _ if !open_id => "",
            _ => self.subject_check.as_ref().map_or("openid", |check| &check.scope),
        };
        let mut parameters = vec![
            ("response_type", text("code")),
            ("client_id", text(&self.client_id)),
            ("redirect_uri", text(&self.redirect)),
            ("state", text(ascii(&binding.value(self.state_label())))),
            ("code_challenge", text(ascii(&challenge))),
            ("code_challenge_method", text("S256")),
        ];
        if !scope.is_empty() {
            parameters.push(("scope", text(scope)));
        }
        if open_id {
            parameters.push(("nonce", text(ascii(&binding.value(NONCE)))));
            if matches!(purpose, Purpose::Api { .. }) {
                parameters.push(("prompt", text("consent")));
            }
            // Google gives a refresh token only for this parameter, not for the scope `offline_access`.
            if matches!(purpose, Purpose::Api { .. }) && *self.id == *profiles::GOOGLE {
                parameters.push(("access_type", text("offline")));
            }
        }
        if let Some(mode) = self.client.response_mode() {
            parameters.push(("response_mode", text(mode)));
        }
        if let Some(max_age) = max_age {
            parameters.push(("max_age", Param::Seconds(max_age.as_secs())));
        }
        // RFC 9449, section 10: the code binds to the DPoP key, so only a proof of that key redeems it.
        if let Some(key) = &self.client.dpop {
            parameters.push(("dpop_jkt", Param::Text(jose::thumbprint(&required(key)))));
        }
        parameters
    }

    /// The authorization request of the parameters `parameters` ([`Self::parameters`]) at the endpoints `endpoints`: its
    /// address, or with [`Par::Pushed`] its pushed request. With [`Jar::Signed`], the request is the client ID and a
    /// request object of the parameters, and an address also repeats the ones that OpenID Connect needs outside the
    /// object. It takes no binding: a secret must not wait with a signature of custody.
    async fn authorization(
        &self,
        endpoints: &Endpoints,
        parameters: Vec<(&'static str, Param)>,
        custody: &dyn Custody,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<Authorization, Error> {
        let request = match self.client.jar {
            Jar::Off => parameters,
            Jar::Signed => {
                let object = self
                    .request_object(endpoints, &parameters, custody, now, random)
                    .await?;
                let mut request = parameters;
                request.retain(|(name, _)| match *name {
                    "client_id" => true,
                    // OpenID Connect Core 1.0, section 6.1. A pushed request needs only the object (RFC 9126, section 3).
                    "response_type" | "scope" => endpoints.par.is_none(),
                    _ => false,
                });
                request.push(("request", Param::Text(object)));
                request
            }
        };
        let start = |url: &str| {
            let mut url = String::from(url);
            url.push(if url.contains('?') { '&' } else { '?' });
            Form::new(url)
        };
        let mut form = match &endpoints.par {
            Some(_) => Form::new(String::new()),
            None => start(&endpoints.authorization),
        };
        for (name, value) in &request {
            match value {
                Param::Text(text) => form.pair(name, text),
                Param::Seconds(seconds) => form.pair(name, &seconds.to_string()),
            }
        }
        let Some(par) = &endpoints.par else {
            return Ok(Authorization::Redirect(form.into_string()));
        };
        let assertion = self.assertion(endpoints, custody, now, random).await?;
        let authorization = cleared(|| self.authenticate(&mut form, assertion.as_ref()))?;
        // FAPI 2.0: the browser takes only the client ID and the `request_uri`.
        let mut url = start(&endpoints.authorization);
        url.pair("client_id", &self.client_id);
        Ok(Authorization::Push(Pushed {
            request: Request {
                url: par.clone(),
                tls: self.client.auth_tls().cloned(),
                authorization,
                dpop: None,
                body: SecretVec::from_vec(form.into_string().into_bytes()),
            },
            url: url.into_string(),
        }))
    }

    /// The request object of `parameters` (RFC 9101): a JWT of the client key, for the issuer, that ends with the
    /// login transaction.
    async fn request_object(
        &self,
        endpoints: &Endpoints,
        parameters: &[(&str, Param)],
        custody: &dyn Custody,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<String, Error> {
        let (key, name) = self.client.key().zip(endpoints.request_object).ok_or(Error::Config)?;
        let iat = now.estimate().as_secs();
        // The earliest time of the reading, so a provider whose clock is within the bound of the reading takes it.
        let nbf = now.earliest()?.as_secs();
        let exp = iat.checked_add(LOGIN_LIFETIME.as_secs()).ok_or(TimeError::Overflow)?;
        let claims = jose::object(CLIENT_CLAIMS_BYTES_MAX, |claims| {
            claims.member("iss").str(&self.client_id)?;
            claims.member("aud").str(&self.id)?;
            claims.member("jti").str(&jose::jti(random))?;
            claims.member("iat").u64(iat)?;
            claims.member("nbf").u64(nbf)?;
            claims.member("exp").u64(exp)?;
            for (name, value) in parameters {
                match value {
                    Param::Text(text) => claims.member(name).str(text)?,
                    Param::Seconds(seconds) => claims.member(name).u64(*seconds)?,
                }
            }
            Ok(())
        })
        .expect("the claims of the bounded configuration fit");
        let kid = jose::thumbprint(&required(key));
        let header = format!(r#"{{"alg":"{name}","kid":"{kid}","typ":"oauth-authz-req+jwt"}}"#);
        jose::sign_with(custody, key, &header, claims.as_bytes(), random)
            .await
            .map_err(Error::Custody)
    }

    /// Sign the client assertion or posted secret before the request body holds any secret.
    async fn assertion(
        &self,
        endpoints: &Endpoints,
        custody: &dyn Custody,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<Option<SecretString>, Error> {
        let (key, algorithm, kid, issuer) = match &self.client.auth {
            Auth::Key(key) => (
                key,
                endpoints.client.ok_or(Error::Config)?,
                jose::thumbprint(&required(key)),
                &self.client_id,
            ),
            Auth::SignedPost { key, key_id, issuer } => (key, "ES256", key_id.to_string(), issuer),
            _ => return Ok(None),
        };
        let header = jose::object(CLIENT_CLAIMS_BYTES_MAX, |header| {
            header.member("alg").str(algorithm)?;
            header.member("kid").str(&kid)
        })
        .map_err(|_| Error::Config)?;
        let iat = now.estimate().as_secs();
        let exp = iat
            .checked_add(ASSERTION_LIFETIME.as_secs())
            .ok_or(TimeError::Overflow)?;
        let claims = jose::object(CLIENT_CLAIMS_BYTES_MAX, |claims| {
            claims.member("iss").str(issuer)?;
            claims.member("sub").str(&self.client_id)?;
            claims.member("aud").str(&self.id)?;
            if matches!(self.client.auth, Auth::Key(_)) {
                claims.member("jti").str(&jose::jti(random))?;
            }
            claims.member("iat").u64(iat)?;
            claims.member("exp").u64(exp)
        })
        .map_err(|_| Error::Config)?;
        let jwt = jose::sign_with(custody, key, &header, claims.as_bytes(), random).await?;
        Ok(Some(SecretString::from_string(jwt)))
    }

    /// Adds the client authentication of the issuer to `form`, and gives the `Authorization` field of
    /// `client_secret_basic`. With `private_key_jwt`, it adds the client assertion `assertion` ([`Self::assertion`]).
    /// Run it in [`cleared`]: `form` holds the secret.
    fn authenticate(&self, form: &mut Form, assertion: Option<&SecretString>) -> Result<Option<SecretVec>, Error> {
        match &self.client.auth {
            Auth::Public | Auth::Tls(..) => Ok(None),
            Auth::Key(_) => {
                form.pair(
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                );
                form.raw("&client_assertion=");
                form.raw(assertion.ok_or(Error::Config)?.as_str());
                Ok(None)
            }
            Auth::SignedPost { .. } => {
                form.raw("&client_secret=");
                form.raw(assertion.ok_or(Error::Config)?.as_str());
                Ok(None)
            }
            Auth::Post(text) => {
                form.reserve("&client_secret=".len() + 3 * text.len());
                form.pair("client_secret", ascii(text.as_bytes()));
                Ok(None)
            }
            Auth::Basic(text) => {
                // RFC 6749, section 2.3.1: the form encoding of each value, then base64 of `id:secret`.
                let capacity = 3 * (self.client_id.len() + text.len()) + 1;
                let mut pair = Form::new(String::with_capacity(capacity));
                pair.value(&self.client_id);
                pair.raw(":");
                pair.value(ascii(text.as_bytes()));
                let credentials = SecretVec::from_vec(pair.into_string().into_bytes());
                let prefix = b"Basic ";
                let len = Standard
                    .encoded_len(credentials.len())
                    .expect("a bounded length encodes");
                let header = SecretVec::try_fill_with(prefix.len() + len, |out| {
                    let (scheme, encoded) = out.split_at_mut(prefix.len());
                    scheme.copy_from_slice(prefix);
                    rscodec::with_dit(|dit| {
                        Standard
                            .encode_secret(dit, credentials.as_bytes(), encoded)
                            .expect("the buffer has the encoded length");
                    })
                })
                .map_err(|_| Error::Config)?;
                Ok(Some(header))
            }
        }
    }

    /// The token request of the grant `grant` at the endpoints `endpoints`, with the client authentication, and with a
    /// DPoP proof that holds `nonce` when the provider gave one. Custody signs first. Then the body, which holds the
    /// code, the PKCE verifier, and the client secret, is made in a [`cleared`] frame with no wait.
    async fn token_request(
        &self,
        endpoints: &Endpoints,
        grant: &SecretVec,
        nonce: Option<&str>,
        custody: &dyn Custody,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<Request, Error> {
        let assertion = self.assertion(endpoints, custody, now, random).await?;
        let target = dpop::Target {
            method: "POST",
            uri: &endpoints.token,
            ath: None,
        };
        let dpop = self.proof(endpoints, target, nonce, custody, now, random).await?;
        cleared(|| {
            // Reserve before copying a refresh token. Growth would free a block with its bytes.
            // A form byte needs at most three bytes. A compact client assertion needs no escaping.
            let extra = match &self.client.auth {
                Auth::Basic(_) => 0,
                Auth::Public | Auth::Tls(..) => 16 + 3 * self.client_id.len(),
                Auth::Post(secret) => 32 + 3 * (self.client_id.len() + secret.len()),
                Auth::Key(_) | Auth::SignedPost { .. } => {
                    128 + 3 * self.client_id.len() + assertion.as_ref().map_or(0, SecretString::len)
                }
            };
            let mut form = Form::new(String::with_capacity(grant.len() + extra));
            form.raw(core::str::from_utf8(grant.as_bytes()).expect("the grant is a form"));
            if !matches!(self.client.auth, Auth::Basic(_)) {
                form.pair("client_id", &self.client_id);
            }
            let authorization = self.authenticate(&mut form, assertion.as_ref());
            let body = SecretVec::from_vec(form.into_string().into_bytes());
            Ok(Request {
                url: endpoints.token.clone(),
                tls: self.client.tls().cloned(),
                authorization: authorization?,
                dpop,
                body,
            })
        })
    }
}

/// The JWK of the required members of the client key `key`, which [`Issuer::new`] checked.
fn required(key: &Handle) -> String {
    jose::required(key.algorithm(), &key.public_key()).expect("a client key has a JWK")
}

/// What the host does for an issuer after [`RelyingParty::refresh`] or [`RelyingParty::unknown_key`].
#[derive(Debug)]
pub enum Refresh {
    /// Fetch the document at [`Fetch::url`], and give the result to [`RelyingParty::install`].
    Fetch(Fetch),
    /// A fetch is in flight, the last one failed or started less than the retry time ago, or the discovery document
    /// that names the key set is missing. Fetch nothing.
    Pending,
    /// Each document of the issuer is fresh, or the issuer has static metadata. Fetch nothing.
    Fresh,
}

/// One fetch of a discovery document, federation statement or provider key set.
#[derive(Debug)]
pub struct Fetch {
    issuer: usize,
    pub(crate) document: Document,
    ticket: Ticket,
    url: Box<str>,
}

impl Fetch {
    /// The address for the host GET. Check each destination against the host egress policy.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }
}

/// The document of a fetch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Document {
    Metadata,
    Keys,
}

/// The secret of a login transaction: 32 random bytes in a cookie of the browser. `state`, `nonce`, and the PKCE
/// verifier each are an HMAC-SHA256 tag of it, so the store keeps no secret, and only the browser that started the
/// transaction can finish it. `Debug` does not show it, and its memory is cleared when it drops.
pub struct Binding(Box<SecretBytes<32>>);

impl Binding {
    /// The binding of `bytes`, such as the value of the cookie.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        let Ok(secret) = SecretBytes::try_fill_with(|secret| {
            secret.copy_from_slice(&bytes);
            Ok::<_, !>(())
        });
        // In a box, so a move of the binding copies no secret: the start waits for custody with the binding.
        Self(Box::new(secret))
    }

    /// The bytes of the binding, for the cookie.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Encode the binding for an HTTP-only cookie. Refuse a host without data-independent timing.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn encode(&self) -> Option<SecretBytes<43>> {
        cleared(|| {
            SecretBytes::try_fill_with(|text| {
                rscodec::with_dit(|dit| Url.encode_secret(dit, self.as_bytes(), text).map(drop))
                    .ok()
                    .and_then(Result::ok)
                    .ok_or(())
            })
            .ok()
        })
    }

    /// Decode one binding cookie with data-independent timing. A malformed cookie gives no binding.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn parse(text: &[u8]) -> Option<Self> {
        (text.len() == 43).then_some(())?;
        cleared(|| {
            let bytes = SecretBytes::try_fill_with(|bytes| {
                rscodec::with_dit(|dit| Url.decode_secret(dit, text, bytes).map(drop))
                    .ok()
                    .and_then(Result::ok)
                    .ok_or(())
            })
            .ok()?;
            Some(Self(Box::new(bytes)))
        })
    }

    fn challenge(&self) -> [u8; 43] {
        cleared(|| base64url(&crypto::sha256(&self.value(VERIFIER))))
    }

    /// The base64url of the HMAC-SHA256 tag of `label` under the secret.
    fn value(&self, label: &[u8]) -> [u8; 43] {
        cleared(|| {
            let tag = crypto::hmac_sha256(self.0.as_bytes(), label);
            let mut out = [0; 43];
            Url.encode(&tag, &mut out)
                .expect("32 bytes have 43 base64url characters");
            out
        })
    }
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding(..)")
    }
}

/// A started login transaction: its binding and its authorization request. The request holds the `state`, so `Debug`
/// shows neither.
pub struct Login<T = Authorization> {
    operation: OperationId,
    binding: Binding,
    authorization: T,
}

/// The trusted provider registration and the one-use nonce for a FedCM request.
pub struct FedCm {
    /// The HTTPS address of the provider configuration.
    pub config_url: Box<str>,
    /// The registered client identifier.
    pub client_id: Box<str>,
    /// The nonce for `params.nonce`.
    pub nonce: Box<str>,
}

impl fmt::Debug for FedCm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FedCm(..)")
    }
}

impl<T> Login<T> {
    /// The binding and request after an accepted start. Set the binding in a browser cookie before giving the request
    /// to the browser. A conflict, a refusal, and an
    /// unknown outcome release nothing: start again.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn release(self, outcome: &transition::Outcome) -> Option<(Binding, T)> {
        match outcome {
            transition::Outcome::Accepted(receipt) if *receipt.operation() == self.operation => {
                Some((self.binding, self.authorization))
            }
            _ => None,
        }
    }
}

/// The authorization request of a login transaction. The address holds the `state`, so `Debug` shows no address.
pub enum Authorization {
    /// Send the browser to this address.
    Redirect(String),
    /// Send the pushed authorization request first ([`Par::Pushed`]). Its answer gives the address of the browser.
    Push(Pushed),
}

impl fmt::Debug for Authorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Redirect(_) => "Redirect(..)",
            Self::Push(_) => "Push(..)",
        })
    }
}

/// A pushed authorization request (RFC 9126), and the address of the browser that its answer completes.
pub struct Pushed {
    request: Request,
    url: String,
}

impl Pushed {
    /// The pushed request. The host sends it, and gives the result to [`Self::finish`].
    #[must_use]
    pub const fn request(&self) -> &Request {
        &self.request
    }

    /// The address of the browser: the authorization endpoint, with the client ID and the `request_uri` of the answer
    /// `fetched`. The answer is `201` with a JSON object that has a `request_uri` (RFC 9126, section 2.2). Each other
    /// answer refuses the sign-in: no request in the address replaces it.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Fetch`] if the fetch failed. [`Error::Protection`] with [`Protection::Par`] if the provider refused the
    /// request, or its answer is not `201` with a `request_uri` of at most [`CONFIG_BYTES_MAX`] visible ASCII bytes.
    pub fn finish(self, fetched: Result<Fetched<'_>, FetchError>) -> Result<String, Error> {
        let fetched = fetched?;
        self.request.check(fetched.presented)?;
        let refused = Error::Protection(Protection::Par);
        (fetched.status == 201).ok_or(refused)?;
        let mut scratch = [Slot::EMPTY; SLOTS];
        let uri = json::read(fetched.body, &PUSHED, IJson, &mut scratch, |reader| {
            let mut uri = None;
            let mut members = reader.value().members()?;
            while let Some((name, value)) = members.next()? {
                if name == "request_uri" {
                    uri = Some(text(value.str()?)?);
                }
            }
            Ok(uri)
        })
        .ok()
        .flatten()
        .filter(|uri| (1..=CONFIG_BYTES_MAX).contains(&uri.len()) && uri.bytes().all(|byte| byte.is_ascii_graphic()))
        .ok_or(refused)?;
        let mut url = Form::new(self.url);
        url.pair("request_uri", &uri);
        Ok(url.into_string())
    }
}

impl fmt::Debug for Pushed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pushed")
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

impl<T> fmt::Debug for Login<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Login(..)")
    }
}

/// The authorization response at the redirect URI, in the response mode that it came in.
#[derive(Clone, Copy, Debug)]
pub enum Callback<'a> {
    /// The query of a `GET`, with no `?`.
    Query(&'a str),
    /// The `application/x-www-form-urlencoded` body of a `POST`.
    Form(&'a [u8]),
}

/// A form `POST` to the provider: a token request
/// ([RFC 6749, section 4.1.3](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.3)) or a pushed authorization request.
/// Send it to its address, with `Content-Type: application/x-www-form-urlencoded`, `Accept: application/json`, its
/// `Authorization` field when it has one, and its `DPoP` field when it has one. Its body and its fields hold secrets: the
/// code, the PKCE verifier, the client secret, and one-use proofs. So `Debug` shows only the address. Never log them.
pub struct Request {
    url: Box<str>,
    tls: Option<TlsIdentity>,
    authorization: Option<SecretVec>,
    dpop: Option<String>,
    body: SecretVec,
}

impl Request {
    /// The identity the host must present before it sends this request. Keep connections separate by identity.
    #[must_use]
    pub const fn tls_identity(&self) -> Option<&TlsIdentity> {
        self.tls.as_ref()
    }

    pub(crate) fn check(&self, presented: Option<Presented>) -> Result<(), Error> {
        Presented::check(self.tls_identity().map(TlsIdentity::hash), presented).map_err(Error::Fetch)
    }

    /// The endpoint of the issuer.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The value of the `Authorization` field, for `client_secret_basic`.
    #[must_use]
    pub fn authorization(&self) -> Option<&[u8]> {
        self.authorization.as_ref().map(SecretVec::as_bytes)
    }

    /// The value of the `DPoP` field: the proof of the DPoP key.
    #[must_use]
    pub fn dpop(&self) -> Option<&str> {
        self.dpop.as_deref()
    }

    /// The form body.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        self.body.as_bytes()
    }
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

/// A completed fetch: the status and the complete body. The host gives it only after the end of the body and each
/// framing and checksum check, within the deadline of the fetch, and after it decoded each content coding within its
/// bounds.
#[derive(Clone, Copy)]
pub struct Fetched<'a> {
    /// The HTTP status.
    pub status: u16,
    /// The complete body, with its content coding removed.
    pub body: &'a [u8],
    /// The client certificate from this handshake. Use `None` when the host presented no certificate.
    pub presented: Option<Presented>,
}

impl Fetched<'_> {
    /// Whether the token endpoint asks for a DPoP nonce (RFC 9449, section 8). It did not run the grant.
    pub(crate) fn needs_nonce(&self) -> bool {
        self.status == 400 && refusal(self.body, "error").as_deref() == Some("use_dpop_nonce")
    }
}

impl fmt::Debug for Fetched<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fetched")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// The typed failure of a fetch of the host. A fetch that failed gives no payload, also when a part of the body
/// arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FetchError {
    /// The deadline of the fetch passed, also during the body or its decoding.
    Deadline,
    /// The body ended before its end, or a framing or checksum check failed.
    Truncated,
    /// The body, or its decoded form, is longer than the bound of the host.
    TooLarge,
    /// The connection or the TLS session failed.
    Transport,
    /// The host could not present or confirm the requested client certificate. Never send the request without it.
    TlsIdentity,
}

/// A callback that passed its checks: the grant of its code, and the transaction that the ID token must fit.
pub struct Exchange {
    /// The identifier of the issuer of the transaction.
    issuer: Box<str>,
    /// The form of the grant: `grant_type`, the code, `redirect_uri`, and the PKCE verifier.
    grant: SecretVec,
    transaction: Transaction,
    sent: Sent,
    expected: Option<Presented>,
    requested: Duration,
}

/// A FedCM sign-in bound to the browser and its configured issuer.
pub struct FedCmLogin<'a> {
    issuer: &'a Issuer,
    transaction: Transaction,
}

impl FedCmLogin<'_> {
    /// The issuer of the transaction, for a key refresh.
    #[must_use]
    pub fn issuer(&self) -> &str {
        self.issuer.id()
    }

    /// Verify the provider's ID token with the checks of [`Exchange::finish`]. Only the site commit consumes the login.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One ID token.
    ///
    /// # Errors
    ///
    /// The token and time errors of [`Exchange::finish`], including [`Error::Nonce`] for another login.
    pub fn finish(&self, token: &str, now: Reading) -> Result<SignIn, Error> {
        (token.len() <= jose::TOKEN_BYTES_MAX).ok_or(Error::IdToken(jose::Error::Limit))?;
        self.transaction.verify(
            self.issuer,
            IdToken(SecretVec::from_vec(token.as_bytes().to_vec())),
            now,
        )
    }
}

impl fmt::Debug for FedCmLogin<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FedCmLogin")
            .field("issuer", &self.issuer.id())
            .finish_non_exhaustive()
    }
}

struct Transaction {
    nonce: [u8; 43],
    max_age: Option<Duration>,
    /// The start of the transaction, in whole seconds.
    created: u64,
    purpose: Purpose,
    key: Key,
    version: AuthorityVersion,
    end: Duration,
    /// The protections that ran, as bits of [`Protection`].
    ran: u8,
}

/// The token requests of an exchange: one, and one more after a `use_dpop_nonce` refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    No,
    Once,
    /// The provider refused the first request with `use_dpop_nonce`.
    Nonce,
    Twice,
}

impl Exchange {
    /// The provider from the stored transaction. Only this issuer may refresh its keys.
    pub(crate) fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The token request of the code, which `custody` authenticates and binds to the DPoP key of the issuer in `rp` at
    /// `now`. The host sends it, and gives the result to [`Self::finish`]. Give `nonce` only after
    /// [`Error::DpopNonce`]: the value of the `DPoP-Nonce` field of that answer. The exchange gives one request, and one
    /// more with a nonce: a second request with no `use_dpop_nonce` refusal could spend the code twice. A lost answer
    /// is an unknown outcome: start again.
    ///
    /// Cost class: [`External`](crate::limits::Class::External): one custody signature for each key of the client.
    ///
    /// # Errors
    ///
    /// [`Error::Requested`] for a request out of that order. [`Error::Token`] for a nonce that is empty, longer than
    /// [`NONCE_BYTES_MAX`], or not of the characters of RFC 9449. [`Error::Custody`] if the custody refuses a signature.
    /// [`Error::Trust`] if the discovery document of the issuer is missing or stale, [`Error::Record`] if `rp` no
    /// longer has the issuer, and [`Error::Time`] if a time overflows.
    pub async fn request(
        &mut self,
        rp: &RelyingParty,
        nonce: Option<&str>,
        custody: &dyn Custody,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<Request, Error> {
        let next = match (self.sent, nonce) {
            (Sent::No, None) => Sent::Once,
            (Sent::Nonce, Some(_)) => Sent::Twice,
            _ => return Err(Error::Requested),
        };
        let issuer = rp.issuer(&self.issuer).ok_or(Error::Record)?;
        let expected = issuer.client.tls().map(TlsIdentity::hash);
        if self.sent == Sent::Nonce {
            Presented::check(self.expected, expected)?;
        }
        let endpoints = issuer.endpoints(now)?;
        let request = issuer.token_request(&endpoints, &self.grant, nonce, custody, now, random);
        let request = request.await?;
        self.expected = expected;
        self.requested = now.earliest()?;
        self.sent = next;
        if issuer.client.key().is_some() {
            self.transaction.ran |= Protection::PrivateKeyJwt.bit();
        }
        if request.dpop.is_some() {
            self.transaction.ran |= Protection::Dpop.bit();
        }
        Ok(request)
    }

    /// Verifies the token response `fetched` with the current keys of the issuer in `rp` at `now`, and gives the
    /// sign-in. The response is `200` with a JSON object that has an `id_token` and a `token_type` of `DPoP` for a
    /// request with a DPoP proof, or `Bearer`. The ID token is verified with the keys of the issuer, under its algorithm
    /// list, before any claim is used: `iss`, `aud` and `azp` (only the client ID), `exp`, `nbf`, `iat` within
    /// [`CLOCK_SKEW_MAX`] of the transaction and of `now`, the `nonce` of the transaction, `sub`, and `auth_time`
    /// against the maximum age of the start. The site seals the ID token for logout.
    /// Only an explicit API sign-in retains access and refresh tokens for its commit.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One signature check, after the checks of the header.
    ///
    /// # Errors
    ///
    /// - [`Error::Requested`] if the exchange gave no token request.
    /// - [`Error::Fetch`] if the fetch failed: no part of its body is read.
    /// - [`Error::DpopNonce`] if the provider refused the request with a DPoP proof with `use_dpop_nonce`: give the
    ///   nonce to [`Self::request`] once.
    /// - [`Error::Token`] if the status is not `200`, or the body is not a token response within
    ///   [`TOKEN_RESPONSE_BYTES_MAX`]. [`Error::Protection`] with [`Protection::Dpop`] if the request had a DPoP proof
    ///   and the token is not of the type `DPoP`: the provider did not bind it.
    /// - [`Error::IdToken`] if the ID token refuses: another algorithm than the list of the issuer, another key, a
    ///   signature that does not verify, another issuer or audience, or a token that expired.
    /// - [`Error::UnknownKey`] if no key of the fetched key set of the issuer verifies the ID token, such as after a
    ///   rotation of the keys of the provider. Call [`RelyingParty::unknown_key`], install its fetch, and finish again
    ///   with the same response. A second refusal after a fresh key set refuses the sign-in.
    /// - [`Error::Trust`] if the discovery document or the key set of the issuer is missing or stale, and
    ///   [`Error::Record`] if `rp` no longer has the issuer.
    /// - [`Error::AuthorizedParty`], [`Error::Nonce`], [`Error::IssuedAt`], [`Error::AuthTime`], and [`Error::Claims`]
    ///   for the claims of the ID token. [`Error::Time`] if `now` has no bound.
    pub fn finish(
        &mut self,
        rp: &RelyingParty,
        fetched: Result<Fetched<'_>, FetchError>,
        now: Reading,
    ) -> Result<SignIn, Error> {
        let (login, check) = self.finish_open_id(rp, fetched, now)?;
        check.is_none().then_some(login).ok_or(Error::Config)
    }

    pub(crate) fn finish_open_id(
        &mut self,
        rp: &RelyingParty,
        fetched: Result<Fetched<'_>, FetchError>,
        now: Reading,
    ) -> Result<(SignIn, Option<SecretVec>), Error> {
        (self.sent != Sent::No).ok_or(Error::Requested)?;
        let fetched = fetched?;
        Presented::check(self.expected, fetched.presented)?;
        let issuer = rp.issuer(&self.issuer).ok_or(Error::Record)?;
        Presented::check(self.expected, issuer.client.tls().map(TlsIdentity::hash))?;
        issuer.user_endpoint.is_none().ok_or(Error::Token)?;
        let bound = self.transaction.ran & Protection::Dpop.bit() != 0;
        if bound && fetched.needs_nonce() {
            if self.sent == Sent::Once {
                self.sent = Sent::Nonce;
            }
            return Err(Error::DpopNonce);
        }
        (fetched.status == 200).ok_or(Error::Token)?;
        if self.expected.is_some() {
            self.transaction.ran |= Protection::MutualTls.bit();
        }
        let source = if issuer.subject_check.is_some() {
            api::Source::UserInfo
        } else {
            api::Source::Exchange(&self.transaction)
        };
        let reply = api::Reply::read(fetched.body, source)?;
        let token = cleared(|| api::secret(reply.id_token.ok_or(Error::Token)?))?;
        let mut sign_in = self.transaction.verify(issuer, IdToken(token), now)?;
        sign_in.tokens = self.kept(issuer, &reply)?;
        let header = issuer
            .subject_check
            .as_ref()
            .map(|_| user_info::bearer(reply))
            .transpose()?;
        Ok((sign_in, header))
    }
}

/// Only a verifier inside this module can supply an identity to a transaction. A new source binds its method to the
/// transaction at the start of the login, so no response selects a method. It consumes its response once, and it gives
/// an ID token only after the verification of that token. Each new parser gets a fuzz target.
trait IdentitySource {
    fn verify(self, issuer: &Issuer, login: &Transaction, now: Reading) -> Result<Identity, Error>;
}

struct Identity {
    subject: Box<str>,
    open_id: Option<(SecretVec, Extra)>,
}

struct IdToken(SecretVec);

impl IdentitySource for IdToken {
    fn verify(self, issuer: &Issuer, login: &Transaction, now: Reading) -> Result<Identity, Error> {
        let token = self.0;
        let latest = now.latest()?;
        let text = core::str::from_utf8(token.as_bytes()).map_err(|_| Error::Token)?;
        let jwt = verify(issuer, text, Token::Id, now)?;
        let claims = jwt.claims();
        let extra = Extra::parse(jwt.jws().payload())?;
        extra.check_party(issuer, claims)?;
        (extra.nonce.as_deref().map(str::as_bytes) == Some(login.nonce.as_slice())).ok_or(Error::Nonce)?;
        let iat = Duration::from_secs(claims.iat.ok_or(Error::Claims)?);
        let created = Duration::from_secs(login.created);
        let skewed = |time: Duration| time.checked_add(CLOCK_SKEW_MAX).ok_or(Error::Time(TimeError::Overflow));
        let latest_allowed = skewed(latest)?;
        (skewed(iat)? >= created && iat <= latest_allowed).ok_or(Error::IssuedAt)?;
        let subject = claims.sub.clone().ok_or(Error::Claims)?;
        check_subject(&subject)?;
        check_sid(extra.sid.as_deref())?;
        let auth_time = extra.auth_time.map(Duration::from_secs);
        auth_time
            .is_none_or(|time| time <= latest_allowed)
            .ok_or(Error::AuthTime)?;
        if let Some(max_age) = login.max_age {
            let auth_time = auth_time.ok_or(Error::AuthTime)?;
            let fresh = auth_time
                .checked_add(max_age)
                .and_then(|end| end.checked_add(CLOCK_SKEW_MAX))
                .is_some_and(|end| latest <= end);
            fresh.ok_or(Error::AuthTime)?;
        }
        Ok(Identity {
            subject,
            open_id: Some((token, extra)),
        })
    }
}

impl Transaction {
    fn verify(&self, issuer: &Issuer, source: impl IdentitySource, now: Reading) -> Result<SignIn, Error> {
        (now.latest()? < self.end).ok_or(Error::Expired)?;
        let Identity { subject, open_id } = source.verify(issuer, self, now)?;
        let (assertion, id_token, extra) = match open_id {
            Some((token, extra)) => (Assertion::IdToken, Some(token), extra),
            None => {
                self.max_age.is_none().ok_or(Error::AuthTime)?;
                (Assertion::UserInfo, None, Extra::default())
            }
        };
        Ok(SignIn {
            registration: issuer.registration(),
            id_token,
            tokens: None,
            evidence: Federated {
                assertion,
                issuer: issuer.id.clone(),
                subject,
                sid: extra.sid,
                auth_time: extra.auth_time.map(Duration::from_secs),
                acr: extra.acr,
                amr: extra.amr,
                protections: Protection::ALL
                    .into_iter()
                    .filter(|protection| self.ran & protection.bit() != 0)
                    .collect(),
                time: now,
            },
            purpose: self.purpose.clone(),
            max_age: self.max_age,
            key: self.key.clone(),
            version: self.version.clone(),
            end: self.end,
            client: client::Client::UNKNOWN,
        })
    }
}

enum Token<'a> {
    Id,
    Response,
    Logout,
    /// An ID-JAG to the bridge with this issuer URI.
    IdJag(&'a str),
}

/// The JWT `token` of `issuer` under the profile of its algorithm at
/// `now`, or the refusal of the first profile that took its algorithm. Each other profile refuses before signature
/// work. A token that no key of a fetched key set verifies refuses with [`Error::UnknownKey`].
fn verify(issuer: &Issuer, token: &str, kind: Token<'_>, now: Reading) -> Result<jose::Jwt, Error> {
    // Use one read of discovery for both the allowed algorithms and their current keys.
    let view;
    let (endpoints, profiles, fetched) = match &issuer.source {
        Source::Static { endpoints, profiles } => (endpoints, profiles.as_slice(), false),
        Source::Discovery(found) => {
            view = found.read().unwrap_or_else(PoisonError::into_inner);
            (&view.metadata.view(now)?.0, view.keys.views(now)?, true)
        }
    };
    let allowed = match kind {
        Token::Response => &endpoints.jarm,
        Token::Logout if !endpoints.backchannel => return Err(Error::LogoutUnavailable),
        Token::Id | Token::Logout | Token::IdJag(_) => &endpoints.algorithms,
    };
    let mut refusal = jose::Error::Algorithm;
    for profile in profiles.iter().filter(|p| allowed.contains(&p.algorithm())) {
        let checked = match kind {
            Token::IdJag(audience) => profile.verify_jwt_to(token, audience, now),
            Token::Id | Token::Response | Token::Logout => profile.verify_jwt(token, now),
        };
        match checked {
            Ok(jwt) => return Ok(jwt),
            Err(jose::Error::Algorithm) => {}
            Err(jose::Error::Key) if fetched => return Err(Error::UnknownKey),
            Err(error) => {
                refusal = error;
                break;
            }
        }
    }
    Err(Error::IdToken(refusal))
}

impl fmt::Debug for Exchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Exchange")
            .field("issuer", &self.issuer)
            .field("sent", &self.sent)
            .finish_non_exhaustive()
    }
}

/// The claims of a signed authorization response (JARM) that the callback reads.
#[derive(Default)]
struct Signed {
    state: Option<String>,
    code: Option<SecretString>,
    error: Option<String>,
}

impl Signed {
    /// Reads the claims of the verified payload `payload`.
    fn parse(payload: &[u8]) -> Result<Self, Error> {
        let mut scratch = [Slot::EMPTY; SLOTS];
        json::read(payload, &CLAIMS, IJson, &mut scratch, |reader| {
            let mut signed = Self::default();
            let mut members = reader.value().members()?;
            while let Some((name, value)) = members.next()? {
                if name == "state" {
                    signed.state = Some(text(value.str()?)?);
                } else if name == "code" {
                    signed.code = Some(SecretString::from_string(text(value.str()?)?));
                } else if name == "error" {
                    signed.error = Some(text(value.str()?)?);
                }
            }
            Ok(signed)
        })
        .map_err(|_| Error::Response(jose::Error::Claims))
    }
}

/// The error code of the refusal `body`, whose member `code` holds it: `error` for a token endpoint (RFC 6749, section
/// 5.2), and `err` for a receiver of events (RFC 8935, section 2.3). `None` if it is not a refusal.
pub(crate) fn refusal(body: &[u8], code: &str) -> Option<String> {
    let mut scratch = [Slot::EMPTY; SLOTS];
    json::read(body, &TOKEN_RESPONSE, IJson, &mut scratch, |reader| {
        let mut error = None;
        let mut members = reader.value().members()?;
        while let Some((name, value)) = members.next()? {
            if name == code {
                error = Some(text(value.str()?)?);
            }
        }
        Ok(error)
    })
    .ok()
    .flatten()
}

/// The provider claims that [`jose::Claims`] does not read.
#[derive(Default)]
struct Extra {
    nonce: Option<String>,
    tid: Option<Box<str>>,
    sid: Option<Box<str>>,
    logout: bool,
    azp: Option<String>,
    auth_time: Option<u64>,
    acr: Option<Box<str>>,
    amr: Vec<Box<str>>,
}

impl Extra {
    fn check_party(&self, issuer: &Issuer, claims: &jose::Claims) -> Result<(), Error> {
        if let Some(tenant) = &issuer.tenant {
            (self.tid.as_ref() == Some(tenant)).ok_or(Error::Claims)?;
        }
        // OpenID Connect Core 3.1.3.7: refuse each audience that the client does not trust. It trusts only itself.
        let client = &*issuer.client_id;
        (claims.aud.iter().all(|aud| **aud == *client) && self.azp.as_deref().is_none_or(|azp| azp == client))
            .ok_or(Error::AuthorizedParty)
    }

    /// Reads the claims of the verified payload `payload`.
    fn parse(payload: &[u8]) -> Result<Self, Error> {
        let mut scratch = [Slot::EMPTY; SLOTS];
        json::read(payload, &CLAIMS, IJson, &mut scratch, |reader| {
            let mut extra = Self::default();
            let mut members = reader.value().members()?;
            while let Some((name, mut value)) = members.next()? {
                if name == "nonce" {
                    extra.nonce = Some(text(value.str()?)?);
                } else if name == "tid" && value.kind()? == json::Kind::String {
                    extra.tid = Some(text(value.str()?)?.into());
                } else if name == "events" && value.kind()? == json::Kind::Object {
                    let mut events = value.members()?;
                    while let Some((event, mut detail)) = events.next()? {
                        if event == "http://schemas.openid.net/event/backchannel-logout" {
                            extra.logout = detail.kind()? == json::Kind::Object;
                        }
                    }
                } else if name == "sid" {
                    extra.sid = Some(text(value.str()?)?.into());
                } else if name == "azp" {
                    extra.azp = Some(text(value.str()?)?);
                } else if name == "acr" {
                    extra.acr = Some(text(value.str()?)?.into());
                } else if name == "auth_time" {
                    extra.auth_time = Some(value.number()?.to_u64()?);
                } else if name == "amr" && value.kind()? == json::Kind::Array {
                    let mut items = value.elements()?;
                    while let Some(item) = items.next()? {
                        extra.amr.push(text(item.str()?)?.into());
                    }
                }
            }
            Ok(extra)
        })
        .map_err(|_| Error::Claims)
        .and_then(|extra| (extra.amr.len() <= AMR_MAX).then_some(extra).ok_or(Error::Claims))
    }
}

fn check_subject(subject: &str) -> Result<(), Error> {
    (!subject.is_empty() && subject.len() <= SUBJECT_BYTES_MAX && subject.is_ascii()).ok_or(Error::Claims)
}

fn check_sid(sid: Option<&str>) -> Result<(), Error> {
    sid.is_none_or(visible).ok_or(Error::Claims)
}

// OAuth client identifiers and provider session IDs use VSCHAR (RFC 6749, appendix A).
fn visible(text: &str) -> bool {
    (1..=CONFIG_BYTES_MAX).contains(&text.len()) && text.bytes().all(|byte| matches!(byte, b' '..=b'~'))
}

/// The text of a JSON string, with its escapes read.
fn text(value: Str<'_>) -> Result<String, json::Error> {
    let mut out = vec![0; value.len()];
    Ok(value.decode(&mut out)?.into())
}

/// What a login transaction is for ([`RelyingParty::start`]). The transaction holds it, so its callback serves only the
/// transition of its purpose.
#[derive(Clone, Debug)]
pub enum Intent<'a> {
    /// A sign-in to the account that links the provider identity. The principal is the workload of the site, which the
    /// audit of the start names. An identity with no link refuses with
    /// [`Unlinked`](crate::passkey::Error::Unlinked): offer a sign-up or a link.
    SignIn(Principal),
    /// Request provider API access for a linked identity through [`ProviderAction::Api`](crate::auth::ProviderAction::Api).
    Api(Principal, &'a [&'a str]),
    /// A sign-in that makes the account of the user when the provider identity has no link. The commit claims the name
    /// of the user, makes the account, links the identity, and opens a session. An identity with a link signs in to its
    /// account. The principal is the workload of the site, which the audit of the start names.
    SignUp(Principal, User<'a>),
    /// A link of the provider identity to the signed-in account of the session, whose audit names the account. The link
    /// commit needs a fresh user verification of that account ([`crate::account::Fresh`]).
    Link(&'a Access),
}

/// The purpose of a login transaction, as its record holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Purpose {
    SignIn,
    Api {
        scope: Box<str>,
        profile: [u8; 32],
    },
    SignUp {
        account: Id<Human>,
        handle: UserHandle,
        name: Name,
        display_name: Box<str>,
    },
    Link(Id<Human>),
}

impl Purpose {
    /// The tag selects sign-in, sign-up, linking or a scoped provider API sign-in.
    fn form(&self) -> Value<'_> {
        match self {
            Self::SignIn => Value::Array(vec![Value::Unsigned(0)]),
            Self::Api { scope, profile } => {
                Value::Array(vec![Value::Unsigned(3), Value::Text(scope), Value::Bytes(profile)])
            }
            Self::SignUp {
                account,
                handle,
                name,
                display_name,
            } => Value::Array(vec![
                Value::Unsigned(1),
                account.to_cbor(),
                Value::Bytes(handle.as_bytes()),
                Value::Text(name.as_str()),
                Value::Text(display_name),
            ]),
            Self::Link(account) => Value::Array(vec![Value::Unsigned(2), account.to_cbor()]),
        }
    }

    fn parse(value: &Value<'_>) -> Option<Self> {
        let Value::Array(items) = value else {
            return None;
        };
        Some(match items.as_slice() {
            [Value::Unsigned(0)] => Self::SignIn,
            [Value::Unsigned(3), Value::Text(scope), Value::Bytes(profile)] => Self::Api {
                scope: (*scope).into(),
                profile: (*profile).try_into().ok()?,
            },
            [
                Value::Unsigned(1),
                account,
                Value::Bytes(handle),
                Value::Text(name),
                Value::Text(display_name),
            ] => Self::SignUp {
                account: Id::from_cbor(account).ok()?,
                handle: UserHandle::from_bytes((*handle).try_into().ok()?),
                name: Name::new(name).ok()?,
                display_name: (*display_name).into(),
            },
            [Value::Unsigned(2), account] => Self::Link(Id::from_cbor(account).ok()?),
            _ => return None,
        })
    }
}

/// A verified sign-in: the federated evidence, and the transaction that the commit of its purpose consumes
/// ([`passkey::RelyingParty::provider_sign_in`], [`passkey::RelyingParty::link`]).
#[derive(Debug)]
pub struct SignIn {
    evidence: Federated,
    pub(crate) registration: [u8; 32],
    pub(crate) id_token: Option<SecretVec>,
    pub(crate) tokens: Option<Tokens>,
    purpose: Purpose,
    max_age: Option<Duration>,
    key: Key,
    version: AuthorityVersion,
    end: Duration,
    client: client::Client,
}

impl SignIn {
    /// The sign-in with the client label `client` of its callback request, which the HTTP binding derives
    /// ([`client::Client::from_user_agent`]). The session that it opens keeps it.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn with_client(mut self, client: client::Client) -> Self {
        self.client = client;
        self
    }

    /// The client label of the callback request.
    pub(crate) const fn client(&self) -> client::Client {
        self.client
    }

    /// The federated evidence.
    #[must_use]
    pub const fn evidence(&self) -> &Federated {
        &self.evidence
    }

    /// The purpose of the transaction.
    pub(crate) const fn purpose(&self) -> &Purpose {
        &self.purpose
    }

    /// The evidence of the sign-in of `account`. It has user verification when the start asked for a `max_age` of at
    /// most [`FRESH_MAX`], so that it is a fresh user verification of the account. No other statement of the provider
    /// gives a strength or phishing resistance.
    pub(crate) fn evidence_of(&self, account: &Id<Human>) -> Evidence {
        let fresh = self.max_age.is_some_and(|max_age| max_age <= FRESH_MAX);
        Evidence::new(
            Principal::Human(account.clone()),
            Method::Provider,
            self.evidence.time,
            fresh,
            false,
            None,
            None,
        )
    }

    /// Adds the consumption of the transaction to `proposal`: the read of the transaction record at the version of the
    /// callback, its end, and the end of the transaction as a deadline. So a second commit with the same transaction
    /// conflicts, and a callback after the commit refuses with [`Error::Transaction`].
    pub(crate) fn consume(&self, proposal: &mut Proposal) -> Result<(), transition::Error> {
        proposal.end(self.key.clone(), self.version.clone())?;
        proposal.until(self.end);
        Ok(())
    }
}

/// The external assertion that established the subject.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Assertion {
    /// The configured issuer signed an ID token for this client and login.
    IdToken,
    /// The configured HTTPS endpoint identified the bearer. No ID token was verified.
    UserInfo,
}

/// The evidence of an external sign-in.
/// The `acr` and the `amr` are statements of the provider: no strength and no phishing resistance comes from them. A
/// provider identity is the pair of the issuer and the subject. An email address, a name, or a group never names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Federated {
    /// The kind of assertion that the source verified.
    pub assertion: Assertion,
    /// The issuer identifier, from the configuration of the transaction.
    pub issuer: Box<str>,
    /// The subject of the issuer. This is the signed `sub` or the decimal user ID.
    pub subject: Box<str>,
    /// The provider session ID, when the verified ID token contains `sid`.
    pub sid: Option<Box<str>>,
    /// The time of the authentication (`auth_time`), as the time since the Unix epoch.
    pub auth_time: Option<Duration>,
    /// The authentication context class (`acr`).
    pub acr: Option<Box<str>>,
    /// The authentication methods (`amr`).
    pub amr: Vec<Box<str>>,
    /// The client protections that ran for this sign-in, in the order of [`Protection`].
    pub protections: Vec<Protection>,
    /// The reading of the verification.
    pub time: Reading,
}

/// The base64url text of 32 bytes.
fn base64url(bytes: &[u8; 32]) -> [u8; 43] {
    let mut out = [0; 43];
    Url.encode(bytes, &mut out)
        .expect("32 bytes have 43 base64url characters");
    out
}

/// The text of ASCII bytes: base64url, or a client secret, which [`Issuer::new`] checked.
fn ascii(bytes: &[u8]) -> &str {
    core::str::from_utf8(bytes).expect("the bytes are ASCII")
}

/// The cause of a refused operation of the relying party. No error holds a secret, a code, or a byte of a token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A value of the configuration is not of its form. Correct the configuration.
    Config,
    /// The key set of an issuer refuses, or gives no key for an algorithm of its list. The error gives the cause.
    Keys(jose::Error),
    /// The relying party has no such issuer.
    Issuer,
    /// The issuer has no FedCM registration. The browser can start the redirect flow.
    FedCmUnavailable,
    /// Discovery excludes the authorization code grant or S256 PKCE for a native client.
    NativeUnavailable,
    /// This client or its issuer does not support device authorization.
    DeviceUnavailable,
    /// The issuer or session does not support this logout operation.
    LogoutUnavailable,
    /// The logout token failed verification or a previous logout spent it.
    Logout,
    /// The request reached its page limit. The provider can deliver the same valid token again.
    LogoutPending,
    /// The issuer has no matching API profile, scope, target or bound key.
    Api,
    /// No usable grant remains for this link. Ask the person for consent again.
    Consent,
    /// The access token expired. Refresh it before use.
    AccessExpired,
    /// A refresh of the access token runs, or got no usable reply in the last minute. The API received nothing. Call
    /// again later.
    Refreshing,
    /// The answer of the provider API is lost, longer than [`API_BYTES_MAX`], or repeats the access token. The provider
    /// can have run the call, so look up its state. Never repeat the call.
    AnswerUnknown,
    /// The display name of a sign-up is empty, longer than [`NAME_BYTES_MAX`](crate::passkey::NAME_BYTES_MAX), or fails
    /// the [text check](crate::text::check).
    Name,
    /// The metadata of the issuer lacks a protection that its configuration turns on ([`Security`]). Turn the
    /// protection off in the configuration of the issuer, or ask the provider for it.
    Unsupported(Protection),
    /// The provider failed a protection that it advertises: it refused the pushed authorization request, gave a token
    /// that DPoP does not bind, or a response that JARM does not sign. No other request replaces it. Start again.
    Protection(Protection),
    /// The provider asks for a DPoP nonce (`use_dpop_nonce`): give the value of the `DPoP-Nonce` field of its answer to
    /// [`Exchange::request`], once.
    DpopNonce,
    /// The exchange gave its token request already, and no `use_dpop_nonce` refusal asks for one more, or it gave no
    /// request yet. A second request could spend the code twice. Start again.
    Requested,
    /// The signed authorization response (JARM) refuses. The error gives the cause.
    Response(jose::Error),
    /// The custody refused a signature of the client key or of the DPoP key. The error gives the cause.
    Custody(custody::Error),
    /// The parameters of the callback are not form encoding within their bound, repeat a parameter, or have no code.
    Malformed,
    /// The `state` of the callback is missing, or is not the state of the binding of the browser.
    State,
    /// No open transaction has the state: it is unknown, or a sign-in consumed it. Start again.
    Transaction,
    /// The end of the transaction passed. Start again.
    Expired,
    /// The callback came to the redirect URI of another issuer.
    RedirectUri,
    /// The callback came in another response mode than the mode of its issuer.
    ResponseMode,
    /// The `iss` of the callback is missing while the issuer advertises it, or names another issuer: a mix-up.
    Mixup,
    /// The provider answered with an error, such as `access_denied`. Start again if the human asks.
    Provider,
    /// The fetch of the token response, a discovery document, or a key set failed. No part of its body counts.
    Fetch(FetchError),
    /// A fetched discovery document or key set has another status than `200`, or the discovery document is not valid:
    /// not a JSON object within [`DISCOVERY_BYTES_MAX`], an endpoint that is missing or not of its form, or no
    /// algorithm of the configuration. The installed document stays.
    Document,
    /// The discovery document names another issuer than the configured one. The installed document stays.
    Discovered,
    /// No valid federation path gives the required provider metadata. Check the configured authorities and policy.
    Federation,
    /// The federation search reached its fetch or path limit. Check the configured authorities.
    FederationLimit,
    /// The discovery document or the key set of the issuer is missing, stale, or refused. The error gives the cause.
    Trust(trust::Error),
    /// No key of the fetched key set of the issuer verifies the ID token. Refresh the key set
    /// ([`RelyingParty::unknown_key`]) and finish again.
    UnknownKey,
    /// The token response has a refused status, token type, lifetime or payload.
    Token,
    /// The ID token refuses. The error gives the cause.
    IdToken(jose::Error),
    /// The ID-JAG refuses: its type, signature, issuer, audience, client, resource, tenant, key binding, or lifetime.
    /// The error gives the cause. The client gets a new ID-JAG from its identity provider.
    IdJag(jose::Error),
    /// The ID token names an audience or an `azp` other than the client ID.
    AuthorizedParty,
    /// The `nonce` of the ID token is missing, or is not the nonce of the transaction.
    Nonce,
    /// The `iat` of the ID token is more than [`CLOCK_SKEW_MAX`] before the start of the transaction or after the
    /// reading.
    IssuedAt,
    /// The `auth_time` exceeds the clock skew into the future, or is missing or too old for the requested maximum age.
    AuthTime,
    /// A provider claim is missing, has another type, or passes its bound.
    Claims,
    /// A transaction record has no valid form, or names an issuer that the relying party no longer has.
    Record,
    /// The reading of the time has no bound, or a time overflows. Use a reading with a bound.
    Time(TimeError),
    /// The proposal refuses. The error gives the recovery.
    Transition(transition::Error),
}

crate::store::converts! {
    Error:
        Custody(custody::Error),
        Fetch(FetchError),
        Trust(trust::Error),
        Time(TimeError),
        Transition(transition::Error),
}

impl Recover for Error {
    fn recovery(&self) -> Recovery {
        match self {
            Self::Config
            | Self::Keys(_)
            | Self::Issuer
            | Self::Api
            | Self::Consent
            | Self::AccessExpired
            | Self::Logout
            | Self::LogoutUnavailable
            | Self::FedCmUnavailable
            | Self::NativeUnavailable
            | Self::DeviceUnavailable
            | Self::Name
            | Self::Record
            | Self::Time(_)
            | Self::Unsupported(_)
            | Self::Requested => Recovery::Refuse,
            Self::LogoutPending => Recovery::Restart,
            // The documents of the provider do not serve now.
            Self::Document
            | Self::Discovered
            | Self::Federation
            | Self::FederationLimit
            | Self::Trust(_)
            | Self::Refreshing => Recovery::Wait,
            Self::AnswerUnknown => Recovery::Lookup,
            Self::Custody(error) => error.recovery(),
            Self::Transition(error) => error.recovery(),
            Self::Malformed
            | Self::State
            | Self::Transaction
            | Self::Expired
            | Self::RedirectUri
            | Self::ResponseMode
            | Self::Mixup
            | Self::Provider
            | Self::Fetch(_)
            | Self::UnknownKey
            | Self::Token
            | Self::IdToken(_)
            | Self::IdJag(_)
            | Self::AuthorizedParty
            | Self::Nonce
            | Self::IssuedAt
            | Self::AuthTime
            | Self::Claims
            | Self::Protection(_)
            | Self::DpopNonce
            | Self::Response(_) => Recovery::Restart,
        }
    }

    fn cause(&self) -> Option<Cause> {
        matches!(self, Self::Consent).then_some(Cause::ProviderConsent)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config => f.write_str("a value of the configuration of the issuer is not valid"),
            Self::Keys(error) => write!(f, "the key set of the issuer refused: {error}"),
            Self::Issuer => f.write_str("the relying party has no such issuer"),
            Self::FedCmUnavailable => f.write_str("the issuer has no FedCM registration"),
            Self::NativeUnavailable => f.write_str("the issuer lacks the native code flow with S256 PKCE"),
            Self::DeviceUnavailable => f.write_str("device authorization is unavailable for this client"),
            Self::LogoutUnavailable => f.write_str("provider logout is unavailable for this session or issuer"),
            Self::Logout => f.write_str("the logout token is invalid or already spent"),
            Self::LogoutPending => f.write_str("more sessions remain for this provider logout"),
            Self::Api => f.write_str("the provider API profile does not permit this request"),
            Self::Consent => f.write_str("provider API access requires new consent"),
            Self::AccessExpired => f.write_str("the provider access token expired"),
            Self::Refreshing => f.write_str("the refresh of the provider access token has no reply yet"),
            Self::AnswerUnknown => f.write_str("the outcome of the provider API call is unknown"),
            Self::Name => f.write_str("the display name of the sign-up is not valid"),
            Self::Unsupported(protection) => {
                write!(f, "the metadata of the issuer lacks the protection {protection:?}")
            }
            Self::Protection(protection) => write!(f, "the provider failed the protection {protection:?}"),
            Self::DpopNonce => f.write_str("the provider asks for a DPoP nonce"),
            Self::Requested => f.write_str("the exchange gives no more token requests"),
            Self::Response(error) => write!(f, "the signed authorization response refused: {error}"),
            Self::Custody(error) => write!(f, "the custody refused a signature: {error}"),
            Self::Malformed => f.write_str("the parameters of the callback are not valid"),
            Self::State => f.write_str("the state of the callback is not the state of this browser"),
            Self::Transaction => f.write_str("no open login transaction has the state"),
            Self::Expired => f.write_str("the login transaction expired"),
            Self::RedirectUri => f.write_str("the callback came to the redirect URI of another issuer"),
            Self::ResponseMode => f.write_str("the callback came in another response mode"),
            Self::Mixup => f.write_str("the iss of the callback does not name the issuer of the transaction"),
            Self::Provider => f.write_str("the provider answered with an error"),
            Self::Fetch(error) => write!(f, "the fetch failed: {error:?}"),
            Self::Document => f.write_str("a fetched document of the issuer is not valid"),
            Self::Discovered => f.write_str("the discovery document names another issuer"),
            Self::Federation => f.write_str("no trusted federation path gives the required provider metadata"),
            Self::FederationLimit => f.write_str("the federation search reached its limit"),
            Self::Trust(error) => write!(f, "the metadata or the keys of the issuer refused: {error}"),
            Self::UnknownKey => f.write_str("no key of the key set of the issuer verifies the ID token"),
            Self::Token => f.write_str("the token response is not valid"),
            Self::IdToken(error) => write!(f, "the ID token refused: {error}"),
            Self::IdJag(error) => write!(f, "the ID-JAG refused: {error}"),
            Self::AuthorizedParty => f.write_str("the authorized party of the ID token is not the client"),
            Self::Nonce => f.write_str("the nonce of the ID token is not the nonce of the transaction"),
            Self::IssuedAt => f.write_str("the ID token was issued outside the transaction"),
            Self::AuthTime => f.write_str("the authentication time is missing or outside the allowed interval"),
            Self::Claims => f.write_str("a provider claim is missing or invalid"),
            Self::Record => f.write_str("a login transaction record is not valid"),
            Self::Time(error) => write!(f, "the time refused: {error}"),
            Self::Transition(error) => write!(f, "the proposal refused: {error}"),
        }
    }
}

impl core::error::Error for Error {}

/// The failure of an operation that reads the store: a refusal, or a failed read.
pub type Failure<E> = crate::store::Failure<Error, E>;
