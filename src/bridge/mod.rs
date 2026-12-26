//! The bearer bridge: a narrow OAuth 2.1 authorization server that issues short-lived access tokens from the grant of a
//! human to a client agent, for a resource server that accepts only bearer tokens, such as an MCP server.
//!
//! An OAuth client, such as an MCP client, has no enrolled key. Each approval of a human makes one client agent: an
//! agent identity with no key ([`Holder::Client`](crate::agent::Holder::Client)), owned by the human, with the grant of the approval. The steps:
//!
//! 1. The client sends the human to the authorization endpoint. [`Bridge::authorization`] checks the request: a
//!    configured client, or a client of a metadata document ([`Document`]), and one of its redirect URIs, the response type `code`, an S256 code challenge (RFC 7636), one configured
//!    resource (RFC 8707), and the actions that the client asks for in `scope` or in `authorization_details`
//!    (RFC 9396). The consent page of the application shows them to the signed-in human.
//! 2. The human chooses the resource actions and the deadline, and approves with a fresh user verification
//!    ([`Bridge::approve`]). One commit writes the client agent, its grant, and a one-use authorization code. The
//!    accepted commit gives the redirect to the client, with the code, the state, and the issuer (RFC 9207).
//! 3. The client exchanges the code with its code verifier at the token endpoint ([`Bridge::exchange`]). The commit
//!    marks the code as used and issues an access token for the resource, which ends at the earlier of
//!    [`grant::LIFETIME_DEFAULT`] after its issue and the grant deadline, and a refresh token. A second use of the
//!    code refuses, and its commit revokes the client agent and its grant (OAuth 2.1, RFC 9700). A refresh token
//!    rotates at each refresh, and a reuse of an earlier one revokes the grant too.
//! 4. The resource server reads the token ([`bearer`]) and checks each request with [`check_agent`](crate::authz::check_agent). The check
//!    reads the current grant, so the next request after a revocation refuses.
//!
//! A token for a verifier of this family has the native credential format. A token for a verifier outside the family
//! is a JWT access token of RFC 9068, which names the owner as `sub`, the agent as `act.sub` (RFC 8693), the client
//! as `client_id`, and the granted resource actions in `authorization_details`. That verifier has no store, so its
//! residual revocation window is the lifetime of the token. The bridge issues no ID token and runs no federation.
//!
//! A JWT or a reference token names no action with a budget ([`grant::Budget`]) or an approval mark
//! ([`grant::Approval`]): its resource server commits no charge and consumes no approval through the store of the
//! authority. Only a native token, which the application checks, names such an action.

use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use rscodec::base64::Profile::Url;
use rscodec::json;
use rscrypto::SecretBytes;

use crate::cose::TrustedKey;
use crate::credential::{self, Release};
use crate::crypto::Algorithm;
use crate::evidence::Evidence;
use crate::form;
use crate::grant::{self, Grants, Permission};
use crate::id::{Action, Audience, Id, Purpose};
use crate::jose::dpop;
use crate::limits::SignatureBudget;
use crate::store::{self, Insert, Inserted, Store, driver};
use crate::time::{Reading, TimeError};
use crate::transition::{self, Dependency, Proposal, Recover, Recovery};
use crate::{authz, crypto, jose};

mod authorize;
mod document;
mod token;

use self::document::Keys;

pub use authorize::{Approved, Authorization, Refusal, Requested};
pub use document::{
    ASSERTION_ALGORITHMS, ASSERTION_LIFETIME_MAX, ASSERTION_TYPE, Authentication, DOCUMENT_BYTES_MAX, Document,
    DocumentError,
};
pub use token::{Awaiting, Exchange, INTROSPECTION_CHARS, Pending, Token, introspection_secret};

/// The lifetime of an authorization code: 60 seconds.
pub const CODE_LIFETIME: Duration = Duration::from_secs(60);

/// The most bytes of the query of an authorization request, and of the form body of a token request.
pub const REQUEST_BYTES_MAX: usize = 8 * 1024;

/// The most bytes of the `state` of an authorization request.
pub const STATE_BYTES_MAX: usize = 512;

/// The most bytes of a URI of the bridge: the issuer, a redirect URI, a resource, or the identifier of a client.
pub const URI_BYTES_MAX: usize = 512;

/// The most clients, resources, and scopes of one bridge, and the most redirect URIs of one client.
pub const CONFIGURED_MAX: usize = 32;

/// The type of the authorization details of the bridge (RFC 9396): the resource actions of a grant. An object
/// `{"type":"resource_actions","identifier":"<resource>","actions":["<action>", ...]}` names one resource, with the
/// text form `namespace:value` of each identifier.
pub const DETAILS_TYPE: &str = "resource_actions";

/// The grant type of an ID-JAG: the JWT bearer grant of RFC 7523 ([`Bridge::assert`]).
pub const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// The grant profile of an ID-JAG in the server metadata (draft-ietf-oauth-identity-assertion-authz-grant-06, section
/// 7.2).
const ID_JAG_PROFILE: &str = "urn:ietf:params:oauth:grant-profile:id-jag";

/// The action, in the namespace `rsauthnz`, that the policy permits for an owner on a client ([`CLIENT_NAMESPACE`])
/// to pre-approve a grant from an ID-JAG ([`Enterprise::preapproval`]). The end of the permit is the grant deadline.
pub const PREAPPROVE: &str = "bridge.preapprove";

/// The namespace of the resource of a client in the policy request of [`PREAPPROVE`]: its value is the `client_id`.
pub const CLIENT_NAMESPACE: &str = "rsauthnz.client";

/// The most bytes of the base64url text of a native access token.
const TOKEN_TEXT_BYTES_MAX: usize = 4 * credential::MAX_BYTES.div_ceil(3);

/// The domain of the share of the replay record of a DPoP proof.
const DPOP_FORM: &str = "rsauthnz.bridge.dpop.1";

/// The purpose of each native access token of the bridge: `rsauthnz:bridge`. [`check_agent`](crate::authz::check_agent) accepts it only
/// for a client agent, with no proof of a key.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn purpose() -> Id<Purpose> {
    Id::new("rsauthnz", "bridge").expect("the purpose is a valid identifier")
}

/// An OAuth client of the bridge: one that the application configures, or one that a metadata document describes
/// ([`Document::client`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Client {
    /// The client identifier (`client_id`).
    pub id: String,
    /// The name that the consent page and the active-access page show, at most [`crate::agent::NAME_BYTES_MAX`] bytes.
    pub name: String,
    /// The redirect URIs of the client. A request names one of them exactly, except for the port of a loopback IP
    /// literal. Each is `https://`, or `http://` on a loopback address for a native application (RFC 8252, section
    /// 7.3). A client with keys can have none: it then uses no authorization code.
    pub redirects: Vec<String>,
    /// The JWK set (RFC 7517) of the keys of the client assertions of a configured client (`private_key_jwt`,
    /// RFC 7523), with a key of [`ASSERTION_ALGORITHMS`]. With it, the client sends an assertion in each token request.
    /// A client of a document gives its keys in its document, so its value is `None`.
    pub jwks: Option<String>,
}

/// Whether a bridge serves the clients of metadata documents ([`Document`]), beside its configured clients.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Documents {
    /// Only configured clients.
    Off,
    /// Configured clients, and each client whose identifier is the URL of a document that the host fetches.
    On,
}

/// A protected resource of the bridge, such as an MCP server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resource {
    /// The resource indicator (RFC 8707): an `https://` URI with no fragment. A request names it exactly.
    pub uri: String,
    /// The audience of the grants and of the tokens of the resource.
    pub audience: Id<Audience>,
    /// The format of its access tokens.
    pub format: Format,
}

/// The format of the access tokens of a resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Format {
    /// The native credential format of this family (COSE and CWT), for a resource server that verifies with this
    /// library ([`bearer`]).
    Native,
    /// A JWT access token of RFC 9068, for a resource server outside the family. Its verifier has no store, so its
    /// residual revocation window is the lifetime of the token. The algorithm signs it: the default composite, or
    /// [`Algorithm::MlDsa65`], [`Algorithm::Es256`], or [`Algorithm::Ed25519`] for a server that checks no composite.
    /// The key set of [`Auth::key_set`](crate::auth::Auth::key_set) holds its public key.
    Jwt(Algorithm),
    /// A reference token: a random handle that the bridge records with the claims of the token until its end. The
    /// resource server asks the introspection endpoint (RFC 7662) about each token ([`Bridge::introspect`]), which reads
    /// the current grant, so a revocation refuses the next request. A token has the size of its handle.
    Reference {
        /// The SHA-256 digest of the introspection secret of the resource ([`introspection_secret`]). The bridge keeps
        /// only this digest.
        introspection: [u8; 32],
    },
}

/// A scope value that a client can ask for, and the action that it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    /// The scope value, of 1 to 64 characters of RFC 6749, section 3.3.
    pub name: String,
    /// The action of the application.
    pub action: Id<Action>,
}

/// An identity provider whose ID-JAGs the bridge takes (the JWT bearer grant of RFC 7523, under
/// draft-ietf-oauth-identity-assertion-authz-grant-06), and what a pre-approval of an ID-JAG of it can grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enterprise {
    /// The identifier of the issuer, as the configuration of provider sign-in names it. The issuer and the subject of
    /// an ID-JAG find the account of the owner through its provider link.
    pub issuer: String,
    /// The permissions, each with its resource, that a pre-approval of an ID-JAG of the issuer can grant, or `None` for
    /// no pre-approval: a token then comes only from a live grant that the owner approved. The scopes of the ID-JAG
    /// select from them by action, and the grant keeps only what the owner holds. The policy must also permit
    /// [`PREAPPROVE`] for the owner on the client.
    pub preapproval: Option<Vec<Permission>>,
}

/// The bearer bridge of one authority: the grants of its agents, its issuer URI, the key of its refresh tokens, and
/// its clients, resources, and scopes.
#[derive(Clone, Debug)]
pub struct Bridge {
    grants: Grants,
    issuer: Box<str>,
    /// The HMAC-SHA256 key of the tags of the refresh tokens. Each clone shares it.
    refresh: Arc<SecretBytes<32>>,
    clients: Vec<Client>,
    /// The keys of the client assertions of each configured client, in the order of `clients`.
    keys: Box<[Option<Keys>]>,
    resources: Vec<Resource>,
    scopes: Vec<Scope>,
    documents: Documents,
    enterprise: Vec<Enterprise>,
}

impl Bridge {
    /// The bridge of the authority of `grants`, with the issuer URI `issuer` (RFC 8414): an `https://` URI with no query
    /// and no fragment. `refresh` is the secret key of the tags of the refresh tokens: 32 random bytes from custody,
    /// the same on each server of the authority. A new key ends each refresh token of the earlier key. With
    /// [`Documents::On`], the bridge also serves the clients of metadata documents, and needs no configured client.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Issuer`] for an issuer that is not of its form. [`Error::Config`] for no client with
    /// [`Documents::Off`], no resource, more than [`CONFIGURED_MAX`] of a kind, a client, a resource, or a scope that
    /// is not of its form, or a client identifier, a resource URI, or a scope value that is there twice. A client is
    /// not of its form with no redirect URI and no keys, or with a JWK set that is not one, that holds a private key,
    /// or that has no key of [`ASSERTION_ALGORITHMS`].
    pub fn new(
        grants: Grants,
        issuer: &str,
        refresh: [u8; 32],
        clients: Vec<Client>,
        resources: Vec<Resource>,
        scopes: Vec<Scope>,
        documents: Documents,
    ) -> Result<Self, Error> {
        (https(issuer) && !issuer.contains('?')).ok_or(Error::Issuer)?;
        let name = |name: &str| {
            (1..=crate::agent::NAME_BYTES_MAX).contains(&name.len()) && !name.chars().any(char::is_control)
        };
        let clients_valid = clients.iter().all(|client| {
            printable(&client.id)
                && name(&client.name)
                && client.redirects.len() <= CONFIGURED_MAX
                && (!client.redirects.is_empty() || client.jwks.is_some())
                && client.redirects.iter().all(|redirect| redirect_uri(redirect))
        });
        let resources_valid = resources.iter().all(|resource| {
            https(&resource.uri) && !matches!(resource.format, Format::Jwt(algorithm) if !jose::signs(algorithm))
        });
        let scopes_valid = scopes.iter().all(|scope| scope_token(&scope.name));
        let counts = [clients.len(), resources.len(), scopes.len()];
        let valid = clients_valid
            && resources_valid
            && scopes_valid
            && (!clients.is_empty() || documents == Documents::On)
            && !resources.is_empty()
            && counts.iter().all(|&count| count <= CONFIGURED_MAX)
            && distinct(&clients, |client| &client.id)
            && distinct(&resources, |resource| &resource.uri)
            && distinct(&scopes, |scope| &scope.name);
        valid.ok_or(Error::Config)?;
        let keys = clients
            .iter()
            .map(|client| match &client.jwks {
                Some(set) => Keys::new(
                    &client.id,
                    |profile| profile.with_key_set(set.as_bytes()),
                    grants.limits,
                )
                .ok()
                .flatten()
                .map(Some)
                .ok_or(Error::Config),
                None => Ok(None),
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            grants,
            issuer: issuer.into(),
            refresh: Arc::new(SecretBytes::new(refresh)),
            clients,
            keys,
            resources,
            scopes,
            documents,
            enterprise: Vec::new(),
        })
    }

    /// The bridge that also takes the ID-JAGs of each identity provider of `enterprise` ([`Self::assert`]). Its server
    /// metadata then names the JWT bearer grant and the ID-JAG profile.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Config`] for more than [`CONFIGURED_MAX`] providers, an issuer that is not printable or is there twice,
    /// or a pre-approval with no permission, with more than [`CONFIGURED_MAX`], or with one there twice.
    pub fn with_enterprise(mut self, enterprise: Vec<Enterprise>) -> Result<Self, Error> {
        let valid = enterprise.len() <= CONFIGURED_MAX
            && distinct(&enterprise, |provider| &provider.issuer)
            && enterprise.iter().all(|provider| {
                printable(&provider.issuer)
                    && provider.preapproval.as_ref().is_none_or(|permissions| {
                        let pair = |permission: &Permission| (permission.resource.clone(), permission.action.clone());
                        (1..=CONFIGURED_MAX).contains(&permissions.len())
                            && permissions
                                .iter()
                                .enumerate()
                                .all(|(at, item)| permissions[at + 1..].iter().all(|other| pair(other) != pair(item)))
                    })
            });
        valid.ok_or(Error::Config)?;
        self.enterprise = enterprise;
        Ok(self)
    }

    /// The identity provider of `issuer` whose ID-JAGs the bridge takes, or `None`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn enterprise(&self, issuer: &str) -> Option<&Enterprise> {
        self.enterprise.iter().find(|provider| provider.issuer == issuer)
    }

    /// The issuer URI of the bridge: the audience of each ID-JAG for it.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The configured resource with the URI `uri`, or `None`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn resource(&self, uri: &str) -> Option<&Resource> {
        self.resources.iter().find(|resource| resource.uri == uri)
    }

    /// The algorithm of each resource that takes a JWT.
    pub(crate) fn algorithms(&self) -> impl Iterator<Item = Algorithm> {
        self.resources.iter().filter_map(|resource| match resource.format {
            Format::Jwt(algorithm) => Some(algorithm),
            _ => None,
        })
    }

    /// The profile that verifies the native access tokens of `resource` with the issuer key `key`. Give it to
    /// [`bearer`]. During a rotation of the issuer key, add the previous key with
    /// [`credential::Profile::with_key`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// The errors of [`credential::Profile::new`].
    pub fn profile(&self, key: TrustedKey, resource: &Resource) -> Result<credential::Profile, credential::Error> {
        credential::Profile::new(
            key,
            self.grants.authority.clone(),
            resource.audience.clone(),
            purpose(),
            self.grants.limits,
        )
    }

    /// The authorization server metadata of RFC 8414, with the addresses of the authorization endpoint `authorize` and
    /// of the token endpoint `token`, and the DPoP algorithms ([`dpop::ALGORITHMS`], RFC 9449). With a resource of
    /// [`Format::Jwt`], it names `keys`, the address of the key set, as its `jwks_uri`. With
    /// [`Documents::On`], it names `client_id_metadata_document_supported`. With documents or a configured client with
    /// keys, it names `private_key_jwt` with the algorithms of [`ASSERTION_ALGORITHMS`], and with documents or a
    /// configured client with no keys, `none`. Serve it at `/.well-known/oauth-authorization-server` of the issuer.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn server_metadata(&self, authorize: &str, token: &str, keys: &str) -> Vec<u8> {
        let scopes: usize = self.scopes.iter().map(|scope| scope.name.len() + 3).sum();
        let addresses = self.issuer.len() + authorize.len() + token.len() + keys.len();
        let mut out = vec![0; 1024 + 6 * addresses + scopes];
        let len = json::write(&mut out, |place| {
            place.object(|body| {
                body.member("issuer").str(&self.issuer)?;
                body.member("authorization_endpoint").str(authorize)?;
                body.member("token_endpoint").str(token)?;
                if self.algorithms().next().is_some() {
                    body.member("jwks_uri").str(keys)?;
                }
                strings(body.member("response_types_supported"), &["code"])?;
                let types: &[&str] = if self.enterprise.is_empty() {
                    &["authorization_code", "refresh_token"]
                } else {
                    &["authorization_code", "refresh_token", JWT_BEARER]
                };
                strings(body.member("grant_types_supported"), types)?;
                if !self.enterprise.is_empty() {
                    strings(body.member("authorization_grant_profiles_supported"), &[ID_JAG_PROFILE])?;
                }
                strings(body.member("code_challenge_methods_supported"), &["S256"])?;
                let documents = self.documents == Documents::On;
                let public = documents || self.keys.iter().any(Option::is_none);
                let private = documents || self.keys.iter().any(Option::is_some);
                let methods = [(public, "none"), (private, "private_key_jwt")];
                let methods: Vec<&str> = methods.iter().filter(|(on, _)| *on).map(|(_, name)| *name).collect();
                strings(body.member("token_endpoint_auth_methods_supported"), &methods)?;
                if private {
                    strings(
                        body.member("token_endpoint_auth_signing_alg_values_supported"),
                        &dpop::ALGORITHMS,
                    )?;
                }
                if documents {
                    body.member("client_id_metadata_document_supported").bool(true)?;
                }
                body.member("scopes_supported")
                    .array(|items| self.scopes.iter().try_for_each(|scope| items.item().str(&scope.name)))?;
                strings(body.member("authorization_details_types_supported"), &[DETAILS_TYPE])?;
                strings(body.member("dpop_signing_alg_values_supported"), &dpop::ALGORITHMS)?;
                body.member("authorization_response_iss_parameter_supported").bool(true)
            })
        })
        .expect("the metadata fits its buffer");
        out.truncate(len);
        out
    }

    /// The protected resource metadata of RFC 9728 of `resource`, with the DPoP algorithms ([`dpop::ALGORITHMS`]).
    /// Serve it at the address that the challenge of the resource names ([`challenge`]), such as `/.well-known/oauth-protected-resource` with the path of the resource.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn resource_metadata(&self, resource: &Resource) -> Vec<u8> {
        let scopes: usize = self.scopes.iter().map(|scope| scope.name.len() + 3).sum();
        let mut out = vec![0; 384 + 6 * (resource.uri.len() + self.issuer.len()) + scopes];
        let len = json::write(&mut out, |place| {
            place.object(|body| {
                body.member("resource").str(&resource.uri)?;
                strings(body.member("authorization_servers"), &[&self.issuer])?;
                body.member("scopes_supported")
                    .array(|items| self.scopes.iter().try_for_each(|scope| items.item().str(&scope.name)))?;
                strings(body.member("bearer_methods_supported"), &["header"])?;
                strings(body.member("dpop_signing_alg_values_supported"), &dpop::ALGORITHMS)
            })
        })
        .expect("the metadata fits its buffer");
        out.truncate(len);
        out
    }

    /// The client with the identifier `id`, or `None`.
    fn client(&self, id: &str) -> Option<&Client> {
        self.clients.iter().find(|client| client.id == id)
    }

    /// The keys of the client assertions of the client `id`, which [`Self::resolve`] gives with `document`: the keys of
    /// the document, or of the configured client.
    fn assertion_keys<'a>(&'a self, id: &str, document: Option<&'a Document>) -> Option<&'a Keys> {
        match document {
            Some(document) => document.keys(),
            None => self
                .clients
                .iter()
                .position(|client| client.id == id)
                .and_then(|at| self.keys.get(at)?.as_ref()),
        }
    }

    /// The client with the identifier `id`: a configured client, or the client of `document` when the bridge serves
    /// documents and `document` is the document of `id`.
    fn resolve<'a>(&'a self, id: &str, document: Option<&'a Document>) -> Option<(&'a Client, Option<&'a Document>)> {
        match (self.client(id), document) {
            (Some(client), _) => Some((client, None)),
            (None, Some(document)) if self.documents == Documents::On && document.client().id == id => {
                Some((document.client(), Some(document)))
            }
            _ => None,
        }
    }

    /// Whether `id` is the identifier of a client of the bridge: a configured client, or the URL of a document when the
    /// bridge serves documents.
    fn known(&self, id: &str) -> bool {
        self.client(id).is_some() || (self.documents == Documents::On && document::url(id).is_some())
    }

    /// The `client_id` of the form encoding `form` of at most [`REQUEST_BYTES_MAX`] bytes, an authorization query or a
    /// token request, when it names a client metadata document: the bridge serves documents, no configured client has
    /// that identifier, and it is the URL of a document. The host gets the document of that URL, and gives it to
    /// [`Self::authorization`] or [`Self::exchange`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn document_url(&self, form: &[u8]) -> Option<String> {
        let [client] = form::parameters(form, ["client_id"], REQUEST_BYTES_MAX)?;
        self.document_url_of(form::text(&client)?)
    }

    /// The URL of the metadata document of the client `id`, as [`Self::document_url`] gives it, or `None` for a
    /// configured client. An ID-JAG names its client in its `client_id` claim ([`Self::assert`]).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn document_url_of(&self, id: &str) -> Option<String> {
        let named = self.documents == Documents::On && self.client(id).is_none() && document::url(id).is_some();
        named.then(|| id.into())
    }

    /// Whether the token request `body` names the JWT bearer grant ([`JWT_BEARER`]) of an ID-JAG ([`Self::assert`]).
    pub(crate) fn asserts(body: &[u8]) -> bool {
        let named = form::parameters(body, ["grant_type"], REQUEST_BYTES_MAX);
        named.is_some_and(|[grant_type]| form::text(&grant_type) == Some(JWT_BEARER))
    }

    /// The `assertion` of the token request `body` of the JWT bearer grant, or `None` with no single `assertion`.
    pub(crate) fn assertion(body: &[u8]) -> Option<String> {
        let [assertion] = form::parameters(body, ["assertion"], REQUEST_BYTES_MAX)?;
        form::text(&assertion).map(Into::into)
    }

    /// The scope values of the actions of `permissions`, separated by spaces, in the order of the configuration.
    fn scope_of(&self, permissions: &[Permission]) -> String {
        let names: Vec<&str> = self
            .scopes
            .iter()
            .filter(|scope| permissions.iter().any(|permission| permission.action == scope.action))
            .map(|scope| scope.name.as_str())
            .collect();
        names.join(" ")
    }
}

/// The value of the `WWW-Authenticate` field of a refusal of a resource server (RFC 9728, section 5.1): the `Bearer`
/// scheme with the address `metadata` of the protected resource metadata, if the site has one, and the error
/// `invalid_token` when the request had a token, then the `DPoP` scheme with its algorithms (RFC 9449, section 7.1).
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn challenge(metadata: Option<&str>, token: bool) -> String {
    let metadata = metadata.map(|address| format!(" resource_metadata=\"{address}\""));
    let error = token.then(|| " error=\"invalid_token\"".to_owned());
    let bearer: Vec<String> = metadata.into_iter().chain(error).collect();
    format!(
        "Bearer{}, DPoP algs=\"{}\"",
        bearer.join(","),
        dpop::ALGORITHMS.join(" ")
    )
}

/// The evidence of the native access token `token`, the text after `Bearer ` of the `Authorization` field of a request,
/// under the profile `profile` of its resource ([`Bridge::profile`]) at the physical time `now`. Give it to
/// [`check_agent`](crate::authz::check_agent), which checks the client agent and its current grant. The check charges `budget`.
///
/// Cost class: [`Verify`](crate::limits::Class::Verify).
///
/// # Errors
///
/// [`Error::Token`] if `token` is not the base64url text of at most [`credential::MAX_BYTES`] bytes, and
/// [`Error::Credential`] if the credential refuses: another issuer key, audience, or purpose, a time outside its
/// validity, or a credential with a `cnf` key or a DPoP key ([`credential::Error::Bearer`]).
pub fn bearer(
    token: &str,
    profile: &credential::Profile,
    now: Reading,
    budget: &mut SignatureBudget,
) -> Result<Evidence, Error> {
    let bytes = token_bytes(token)?;
    let verified = profile.verify(&bytes, now, budget)?;
    verified.bearer(now).map_err(Error::Credential)
}

/// The evidence of the native access token `token` with the DPoP proof `proof` of the request (RFC 9449), for a
/// resource of the bridge whose verifier is `profile`, at `now`. The caller checked the proof for the method and the
/// URI of the request and for `token` ([`dpop::Proof::check`]). The token must bind the key of the proof
/// (`cnf.jkt`). Then `store`, the replay store of the resource, inserts the record of the proof
/// ([`Store::insert_replay`]), so a proof serves once, and only then does the evidence come out. The evidence is the
/// evidence of [`bearer`].
///
/// Cost class: [`Verify`](crate::limits::Class::Verify). The checks of [`bearer`] and one replay insert.
///
/// # Errors
///
/// The errors of [`bearer`] for the token, except that the token must bind a DPoP key. [`Error::Binding`] if the token
/// binds another key or none. [`Error::ProofUsed`] for a proof that was used before, or that the store can no longer
/// record, and [`Error::ProofBusy`] if the store has no room now. [`Failure::Store`] if the insert fails: its outcome
/// is unknown, so refuse the request.
pub async fn dpop<S: Store>(
    store: &mut S,
    token: &str,
    proof: &dpop::Proof,
    profile: &credential::Profile,
    now: Reading,
    budget: &mut SignatureBudget,
) -> Result<Evidence, Failure<S::Error>> {
    let bytes = token_bytes(token)?;
    let verified = profile.verify(&bytes, now, budget)?;
    let evidence = verified.bound(proof.thumbprint(), now).map_err(|error| match error {
        credential::Error::NoConfirmation | credential::Error::Proof => Error::Binding,
        error => Error::Credential(error),
    })?;
    let refusal = match store
        .insert_replay(&insert(proof, now)?)
        .await
        .map_err(Failure::Store)?
    {
        Inserted::Accepted => return Ok(evidence),
        Inserted::Present | Inserted::Floor | Inserted::Expired => Error::ProofUsed,
        Inserted::Conflict | Inserted::Full => Error::ProofBusy,
    };
    Err(Failure::Refused(refusal))
}

/// The bytes of the base64url access token `token`, of at most [`credential::MAX_BYTES`] bytes.
fn token_bytes(token: &str) -> Result<Vec<u8>, Error> {
    (token.len() <= TOKEN_TEXT_BYTES_MAX).ok_or(Error::Token)?;
    let mut bytes = vec![0; Url.decoded_len(token.as_bytes()).map_err(|_| Error::Token)?];
    Url.decode(token.as_bytes(), &mut bytes).map_err(|_| Error::Token)?;
    Ok(bytes)
}

/// The replay insert of the DPoP proof `proof` at `now`. Its identity is the key of the proof and its `jti`, so a client
/// never uses up the identities of another. It inserts only before the `iat` of the proof plus [`dpop::AGE_MAX`] and
/// [`dpop::SKEW`], and its record stays twice the bound of `now` longer.
fn insert(proof: &dpop::Proof, now: Reading) -> Result<Insert, Error> {
    let share = crypto::sha256(&[DPOP_FORM.as_bytes(), proof.thumbprint()].concat());
    let deadline = proof
        .issued()
        .checked_add(dpop::AGE_MAX.saturating_add(dpop::SKEW))
        .ok_or(Error::Dpop(dpop::Error::Window))?;
    let bound = now.bound().ok_or(Error::Time(TimeError::UnknownBound))?;
    let end = deadline
        .checked_add(bound.saturating_mul(2))
        .ok_or(Error::Dpop(dpop::Error::Window))?;
    let origin = proof.issued().saturating_sub(dpop::SKEW);
    Ok(Insert::new(&share, proof.jti(), end, deadline, origin))
}

/// Adds the replay insert `insert` of a DPoP proof or of a client assertion to `proposal`, the commit of a token
/// request: the read of the replay floor of `store` at its version, the absence of the record, its write, and the end
/// of the commit before the deadline of the insert. So a proof or an assertion serves one token request, and a request
/// that does not commit leaves it unused. An insert from before the replay floor refuses with `used`.
async fn join<S: Store>(
    store: &mut S,
    proposal: &mut Proposal,
    insert: &Insert,
    used: Error,
) -> Result<(), Failure<S::Error>> {
    let [floor, spent] = store
        .read_keys([&store::floor_key(), insert.key()])
        .await
        .map_err(Failure::Store)?;
    // A spent value refuses here: the commit of a request with the operation identity of an earlier one gives its
    // earlier outcome, which releases nothing.
    spent.is_none().ok_or(used)?;
    let floor = floor.ok_or(used)?;
    let end = store::driver::record::floor_end(&floor.data).ok_or(used)?;
    (insert.origin() > end).ok_or(used)?;
    let record = insert.record();
    proposal.read(Dependency::Version(store::floor_key(), floor.version))?;
    proposal.write(insert.key().clone(), None, record.version, record.end, record.data)?;
    proposal.until(insert.deadline());
    Ok(())
}

/// Writes the array of `items` at `place`.
fn strings(place: json::Place<'_>, items: &[&str]) -> Result<(), json::Error> {
    place.array(|array| items.iter().try_for_each(|item| array.item().str(item)))
}

/// Whether each item of `items` has a distinct key.
fn distinct<T>(items: &[T], key: impl Fn(&T) -> &String) -> bool {
    items
        .iter()
        .enumerate()
        .all(|(at, item)| items[at + 1..].iter().all(|other| key(other) != key(item)))
}

/// Whether `text` is 1 to [`URI_BYTES_MAX`] printable ASCII characters with no space.
fn printable(text: &str) -> bool {
    (1..=URI_BYTES_MAX).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Whether `text` is a printable `https://` URI with a host and no fragment.
pub(crate) fn https(text: &str) -> bool {
    printable(text) && !text.contains('#') && text.strip_prefix("https://").is_some_and(|rest| !rest.is_empty())
}

/// Whether `text` is a redirect URI: a printable URI with no fragment, `https://`, or `http://` on a loopback address.
fn redirect_uri(text: &str) -> bool {
    let loopback = ["http://127.0.0.1", "http://[::1]", "http://localhost"]
        .iter()
        .any(|start| {
            text.strip_prefix(start)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([':', '/', '?']))
        });
    https(text) || (printable(text) && !text.contains('#') && loopback)
}

/// Whether the redirect URI `requested` is one of `registered`: the same text, or for a loopback IP literal,
/// `http://127.0.0.1` or `http://[::1]`, the same text with any port (RFC 8252, section 7.3). The name `localhost`
/// matches only as the same text.
fn redirect_of(registered: &[String], requested: &str) -> bool {
    let loopback = portless(requested);
    registered
        .iter()
        .any(|known| known == requested || (loopback.is_some() && portless(known) == loopback))
}

/// The loopback IP redirect URI `uri` with no port: its scheme and host, and the text after its port. `None` for a URI
/// of another host, or with a port that is not 1 to 5 digits.
fn portless(uri: &str) -> Option<(&str, &str)> {
    let (host, rest) = ["http://127.0.0.1", "http://[::1]"]
        .into_iter()
        .find_map(|host| Some((host, uri.strip_prefix(host)?)))?;
    let rest = match rest.strip_prefix(':') {
        Some(port) => {
            let rest = port.trim_start_matches(|c: char| c.is_ascii_digit());
            let digits = port.strip_suffix(rest).map_or(0, str::len);
            (1..=5).contains(&digits).then_some(rest)?
        }
        None => rest,
    };
    (rest.is_empty() || rest.starts_with(['/', '?'])).then_some((host, rest))
}

/// Whether `text` is a scope value of 1 to 64 characters of RFC 6749, section 3.3.
pub(crate) fn scope_token(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\')
}

/// The permissions of `permissions` that a token of `format` names. A native token names each one: the application
/// checks it, and commits each charge and each approval through the store of the authority. A JWT or a reference token
/// names only those with no budget and no approval mark: its resource server commits nothing there.
fn named(permissions: &[Permission], format: Format) -> Vec<Permission> {
    let named = |permission: &&Permission| format == Format::Native || !permission.limited();
    permissions.iter().filter(named).cloned().collect()
}

/// The authorization details of `permissions` ([`DETAILS_TYPE`]): each resource in the text form of its identifier,
/// with the text forms of its actions, in the order of `permissions`.
fn details(permissions: &[Permission]) -> Vec<(String, Vec<String>)> {
    let mut details: Vec<(String, Vec<String>)> = Vec::new();
    for permission in permissions {
        let resource = permission.resource.to_string();
        let action = permission.action.to_string();
        match details.iter_mut().find(|(known, _)| *known == resource) {
            Some((_, actions)) => actions.push(action),
            None => details.push((resource, vec![action])),
        }
    }
    details
}

/// The JSON bytes that `details` take at most when [`write_details`] writes them.
fn details_bytes(details: &[(String, Vec<String>)]) -> usize {
    details
        .iter()
        .map(|(resource, actions)| {
            64 + 6 * resource.len() + actions.iter().map(|action| 3 + 6 * action.len()).sum::<usize>()
        })
        .sum::<usize>()
        + 2
}

/// Writes the array of the authorization details `details` at `place`.
fn write_details(place: json::Place<'_>, details: &[(String, Vec<String>)]) -> Result<(), json::Error> {
    place.array(|array| {
        details.iter().try_for_each(|(resource, actions)| {
            array.item().object(|object| {
                object.member("type").str(DETAILS_TYPE)?;
                object.member("identifier").str(resource)?;
                object
                    .member("actions")
                    .array(|items| actions.iter().try_for_each(|action| items.item().str(action)))
            })
        })
    })
}

/// The cause of a refused operation of the bearer bridge, with its OAuth error code ([`Error::code`]). No error holds
/// a code, a verifier, a token, or a byte of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The issuer URI is not an `https://` URI with no query and no fragment.
    Issuer,
    /// A client, a resource, or a scope of the configuration is not of its form, or is there twice.
    Config,
    /// The request is not form encoding within [`REQUEST_BYTES_MAX`], or repeats a parameter, or lacks one. The
    /// `state` is longer than [`STATE_BYTES_MAX`].
    Malformed,
    /// The client is not a configured client or the client of its document, or the code is of another client. Or a
    /// request of a client with no assertion carries one.
    Client,
    /// The client metadata document refused ([`Document::parse`]).
    Document(DocumentError),
    /// The client assertion of a `private_key_jwt` client is missing, or refused its checks: the JWT error names the
    /// cause.
    Assertion(jose::Error),
    /// The client assertion serves no more: it was used before, or it is from before the replay floor of the store.
    /// The client makes a new assertion.
    AssertionUsed,
    /// The redirect URI is missing, is not a redirect URI of the client, or is not the redirect URI of the code.
    Redirect,
    /// The response type is not `code`.
    ResponseType,
    /// The grant type of a token request is not `authorization_code` or `refresh_token`.
    GrantType,
    /// The code challenge is missing, or its method is not `S256`.
    Challenge,
    /// The resource is missing, or is not a configured resource of the request or of the grant.
    Target,
    /// A scope value is not a configured scope.
    Scope,
    /// The authorization details are not an array of objects of [`DETAILS_TYPE`] within the limits.
    Details,
    /// The code is unknown, ended, used, or of another client. A second use revokes the grant of the code.
    Code,
    /// The code verifier is not of RFC 7636, or its digest is not the code challenge.
    Verifier,
    /// The refresh token is not the current token of an open family of the client: its tag does not verify, or it is
    /// unknown, ended, used, or of another client. A token of an earlier generation revokes the grant of its family.
    /// The client asks the human again.
    Refresh,
    /// This build on this CPU cannot handle a refresh token with data-independent timing.
    Dit,
    /// The access token is not the base64url text of a credential.
    Token,
    /// The DPoP proof of the request refused its checks ([`dpop::Proof::check`]).
    Dpop(dpop::Error),
    /// The DPoP proof serves no more: it was used before, or it is from before the replay floor of the store, or the
    /// store cannot record it before its end. The client makes a new proof.
    ProofUsed,
    /// The store has no room for the record of the DPoP proof now, or contention stopped its insert. The client sends
    /// the request again later with a new proof.
    ProofBusy,
    /// The token or the refresh token binds a DPoP key, and the request proves another key or none. Or the request
    /// proves a key for a token that binds none.
    Binding,
    /// The caller of the introspection endpoint gave no HTTP Basic credentials of a resource with reference tokens, or
    /// a wrong secret. Answer `401` with `WWW-Authenticate: Basic` (RFC 7662, section 2.1).
    Unauthorized,
    /// The grant refused: its deadline passed, the policy changed, or a revocation ended it. The human approves again.
    Grant(grant::Error),
    /// The ID-JAG refused: a check of [`crate::oidc::Issuer::verify_id_jag`], an issuer that the bridge does not trust,
    /// a resource that it does not serve, or a `client_id` other than the client of the request. The client gets a new
    /// ID-JAG from its identity provider.
    IdJag(jose::Error),
    /// An earlier token request spent the ID-JAG, or it is from before the replay floor of the store. The client gets a
    /// new ID-JAG from its identity provider.
    IdJagUsed,
    /// The issuer and the subject of the ID-JAG link no account. The person signs in with the identity provider once
    /// and links it to the account.
    Unlinked,
    /// The ID-JAG is valid, but the client agent of the owner has no live grant of the resource, and no pre-approval
    /// applies. The owner approves the client once with the authorization code flow.
    Denied,
    /// The credential format refused the access token, or the signature of custody.
    Credential(credential::Error),
    /// The JWT format refused the access token.
    Jwt(jose::Error),
    /// The time of the reading has no bound, or a time overflows.
    Time(TimeError),
    /// A record has no valid form. Restore the store from a snapshot.
    Record,
    /// The commit driver gives no serial.
    Driver(driver::Error),
    /// The proposal refuses. The error gives the recovery.
    Transition(transition::Error),
}

crate::store::converts! {
    Error:
        Document(DocumentError),
        Dpop(dpop::Error),
        Grant(grant::Error),
        Grant(authz::Undecided),
        Credential(credential::Error),
        Time(TimeError),
        Driver(driver::Error),
        Transition(transition::Error),
}

impl Error {
    /// The OAuth error code of the refusal for the response to the client (RFC 6749, sections 4.1.2.1 and 5.2,
    /// RFC 8707, and RFC 9396).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Malformed | Self::Redirect | Self::Challenge => "invalid_request",
            Self::Client | Self::Document(_) | Self::Assertion(_) | Self::AssertionUsed | Self::Unauthorized => {
                "invalid_client"
            }
            Self::ResponseType => "unsupported_response_type",
            Self::GrantType => "unsupported_grant_type",
            Self::Target => "invalid_target",
            Self::Scope => "invalid_scope",
            Self::Details => "invalid_authorization_details",
            Self::Code | Self::Verifier | Self::Refresh | Self::Grant(_) | Self::IdJag(_) | Self::IdJagUsed => {
                "invalid_grant"
            }
            Self::Unlinked | Self::Denied => "access_denied",
            Self::Token | Self::Credential(_) | Self::Jwt(_) => "invalid_token",
            Self::Dpop(_) | Self::ProofUsed | Self::ProofBusy | Self::Binding => "invalid_dpop_proof",
            Self::Issuer
            | Self::Config
            | Self::Dit
            | Self::Time(_)
            | Self::Record
            | Self::Driver(_)
            | Self::Transition(_) => "server_error",
        }
    }
}

impl Recover for Error {
    /// The recovery of the proposal after [`Error::Transition`] and of the driver after [`Error::Driver`]. A refused
    /// request refuses again: the client starts a new authorization.
    fn recovery(&self) -> Recovery {
        match self {
            Self::Transition(error) => error.recovery(),
            Self::Driver(error) => error.recovery(),
            Self::Grant(error) => error.recovery(),
            Self::IdJag(_) | Self::IdJagUsed => Recovery::Restart,
            Self::ProofBusy => Recovery::Wait,
            _ => Recovery::Refuse,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Issuer => f.write_str("the issuer is not an https URI with no query and no fragment"),
            Self::Config => f.write_str("a client, a resource, or a scope of the bridge is not valid"),
            Self::Malformed => f.write_str("the request is not of its form"),
            Self::Client => f.write_str("the client is not a client of the bridge, or the code is of another client"),
            Self::Document(error) => write!(f, "the client metadata document refused: {error}"),
            Self::Assertion(error) => write!(f, "the client assertion refused: {error}"),
            Self::AssertionUsed => f.write_str("the client assertion was used before, or serves no more"),
            Self::Redirect => f.write_str("the redirect URI is not the redirect URI of the client or of the code"),
            Self::ResponseType => f.write_str("the response type is not code"),
            Self::GrantType => f.write_str("the grant type is not a grant type of the bridge"),
            Self::Challenge => f.write_str("the code challenge is missing, or its method is not S256"),
            Self::Target => f.write_str("the resource is not a resource of the request or of the grant"),
            Self::Scope => f.write_str("a scope value is not a scope of the bridge"),
            Self::Details => f.write_str("the authorization details are not of their form"),
            Self::Code => f.write_str("the code is unknown, ended, or used"),
            Self::IdJag(error) => write!(f, "the ID-JAG refused: {error}"),
            Self::IdJagUsed => f.write_str("the ID-JAG was used before, or serves no more"),
            Self::Unlinked => f.write_str("the identity of the ID-JAG links no account: link the identity provider first"),
            Self::Denied => f.write_str(
                "the client has no grant of the owner for the resource: the owner approves the client with the authorization code flow",
            ),
            Self::Verifier => f.write_str("the code verifier does not match the code challenge"),
            Self::Refresh => {
                f.write_str("the refresh token has no valid tag, or is unknown, ended, used, or of another client")
            }
            Self::Dit => f.write_str("this CPU cannot handle a refresh token with data-independent timing"),
            Self::Token => f.write_str("the access token is not of its form"),
            Self::Dpop(error) => write!(f, "the DPoP proof refused: {error}"),
            Self::ProofUsed => f.write_str("the DPoP proof was used before, or serves no more"),
            Self::ProofBusy => f.write_str("the store cannot record the DPoP proof now"),
            Self::Binding => f.write_str("the token binds another DPoP key, or none"),
            Self::Unauthorized => f.write_str("the caller is not a resource of the bridge with its secret"),
            Self::Grant(error) => write!(f, "the grant refused: {error}"),
            Self::Credential(error) => write!(f, "the credential refused: {error}"),
            Self::Jwt(error) => write!(f, "the JWT refused: {error}"),
            Self::Time(error) => write!(f, "the time refused: {error}"),
            Self::Record => f.write_str("a record of the bridge has no valid form"),
            Self::Driver(error) => write!(f, "the commit driver refused: {error}"),
            Self::Transition(error) => write!(f, "the proposal refused: {error}"),
        }
    }
}

impl core::error::Error for Error {}

/// The failure of an operation of the bridge that reads the store.
pub type Failure<E> = crate::store::Failure<Error, E>;

/// The release of an artifact of `operation` with the digest `digest` from `outcome`, as [`credential::Awaiting`] does.
fn release(
    outcome: transition::Outcome,
    operation: &transition::OperationId,
    digest: &[u8; 32],
) -> Result<Vec<u8>, Release> {
    match outcome {
        transition::Outcome::Accepted(receipt) if receipt.operation() == operation => {
            let bytes = receipt.artifact().ok_or(Release::Committed)?;
            (crate::crypto::sha256(bytes) == *digest).ok_or(Release::Operation)?;
            Ok(bytes.to_vec())
        }
        transition::Outcome::Accepted(_) => Err(Release::Operation),
        transition::Outcome::Conflict => Err(Release::Conflict),
        transition::Outcome::Refused(error) => Err(Release::Refused(error)),
        transition::Outcome::Unknown(operation) => Err(Release::Unknown(operation)),
    }
}
