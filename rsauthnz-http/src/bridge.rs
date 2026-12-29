//! The endpoints of the bearer bridge ([`rsauthnz::bridge`]): the authorization endpoint, the token endpoint, the
//! metadata documents, and the bearer token and challenge of a resource server. Also the short secret of a request
//! ([`short_secret`]).

use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderValue, LOCATION, WWW_AUTHENTICATE};
use http::{Request, Response, StatusCode};
use rsauthnz::bridge::{self, REQUEST_BYTES_MAX, Refusal as BridgeRefusal, Token};
use rsauthnz::grant;
use rscrypto::SecretString;

use crate::response::NO_STORE;
use crate::{Problem, Refusal, json, one};

/// The field of a DPoP proof.
const DPOP: &str = "dpop";

/// The path of the authorization server metadata (RFC 8414) at the issuer: `/.well-known/oauth-authorization-server`.
/// Serve [`bridge::Bridge::server_metadata`] there with [`json`].
pub const SERVER_METADATA: &str = "/.well-known/oauth-authorization-server";

/// The path of the key set of the JWTs of the site ([`Auth::key_set`](rsauthnz::auth::Auth::key_set)), its `jwks_uri`.
pub const KEY_SET: &str = "/.well-known/jwks.json";

/// The first part of the path of the protected resource metadata (RFC 9728): `/.well-known/oauth-protected-resource`,
/// then the path of the resource. Serve [`bridge::Bridge::resource_metadata`] there with [`json`].
pub const RESOURCE_METADATA: &str = "/.well-known/oauth-protected-resource";

/// The response of `refusal`, the refusal of an authorization request ([`bridge::Bridge::authorization`] of the query of a
/// `GET` of the authorization endpoint). A request with no form, an unknown client, or an unknown redirect URI gets
/// `400 Bad Request` with the body `{"error":"<code>"}`, because no redirect is safe. Each other refusal redirects to
/// the client with `303 See Other`.
///
/// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
#[must_use]
pub fn refusal(refusal: BridgeRefusal) -> Response<Vec<u8>> {
    match refusal {
        BridgeRefusal::Show(error) => error_response(StatusCode::BAD_REQUEST, error.code()),
        BridgeRefusal::Redirect { location, .. } => {
            client_redirect(&location).unwrap_or_else(|_| error_response(StatusCode::BAD_REQUEST, "invalid_request"))
        }
    }
}

/// A `303 See Other` response to `location`, the address of a client: the redirect that an approval releases
/// ([`bridge::Approved::release`]), or the refusal of [`bridge::Authorization::deny`].
///
/// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
///
/// # Errors
///
/// [`Refusal::Redirect`] if `location` has a byte that a field value cannot have.
pub fn client_redirect(location: &str) -> Result<Response<Vec<u8>>, Refusal> {
    let location = HeaderValue::try_from(location).map_err(|_| Refusal::Redirect)?;
    let mut response = Response::new(Vec::new());
    *response.status_mut() = StatusCode::SEE_OTHER;
    response.headers_mut().insert(CACHE_CONTROL, NO_STORE);
    response.headers_mut().insert(LOCATION, location);
    Ok(response)
}

/// The form body of `request`, a token request: a `POST` with `Content-Type: application/x-www-form-urlencoded` and at
/// most [`REQUEST_BYTES_MAX`] bytes. Give it to [`bridge::Bridge::exchange`]. Read the body with the body limit of the framework
/// first.
///
/// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
///
/// # Errors
///
/// [`Refusal::Method`] for a safe method, [`Refusal::ContentType`] for another media type, and
/// [`Refusal::BodyBytes`] for a longer body.
pub fn token_body<B: AsRef<[u8]>>(request: &Request<B>) -> Result<&[u8], Refusal> {
    if request.method().is_safe() {
        return Err(Refusal::Method);
    }
    let form = one(request.headers(), CONTENT_TYPE).is_some_and(|value| {
        let media = value.as_bytes().split(|&byte| byte == b';').next().unwrap_or_default();
        media
            .trim_ascii()
            .eq_ignore_ascii_case(b"application/x-www-form-urlencoded")
    });
    if !form {
        return Err(Refusal::ContentType);
    }
    let body = request.body().as_ref();
    if body.len() > REQUEST_BYTES_MAX {
        return Err(Refusal::BodyBytes);
    }
    Ok(body)
}

/// The token response of `token` (RFC 6749, section 5.1): `200 OK` with the JSON of [`Token::json`] and
/// `Cache-Control: no-store`, or the error response of [`token_error`] when the JSON refuses.
#[must_use]
pub fn token(token: &Token) -> Response<Vec<u8>> {
    match token.json() {
        Ok(body) => json(body),
        Err(error) => token_error(&error),
    }
}

/// The error response of the token endpoint or of the introspection endpoint for `error` (RFC 6749, section 5.2):
/// `401 Unauthorized` for `invalid_client`, and `400 Bad Request` for each other code, with the body
/// `{"error":"<code>"}`. A caller of introspection with no valid credentials also gets `WWW-Authenticate: Basic`
/// (RFC 7662, section 2.1). The extensions of the response hold the [`Problem`] of `error` for the log.
#[must_use]
pub fn token_error(error: &bridge::Error) -> Response<Vec<u8>> {
    let status = match error {
        bridge::Error::Client | bridge::Error::Unauthorized => StatusCode::UNAUTHORIZED,
        _ => StatusCode::BAD_REQUEST,
    };
    let mut response = error_response(status, error.code());
    response.extensions_mut().insert(Problem::from(*error));
    if *error == bridge::Error::Unauthorized {
        response
            .headers_mut()
            .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Basic"));
    }
    response
}

/// The value of the one `Authorization` field of `request`, or `None`: the HTTP Basic credentials of a resource at
/// the introspection endpoint. Give it to [`bridge::Bridge::introspect`].
///
/// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
#[must_use]
pub fn authorization<B>(request: &Request<B>) -> Option<&str> {
    one(request.headers(), AUTHORIZATION)?.to_str().ok()
}

/// The bearer token of `request` (RFC 6750, section 2.1): the text after `Bearer ` of its one `Authorization` field,
/// or `None`. Give it to [`bridge::bearer`].
#[must_use]
pub fn bearer_token<B>(request: &Request<B>) -> Option<&str> {
    let value = one(request.headers(), AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("Bearer") && !token.is_empty()).then_some(token)
}

/// The short secret of an enrolled agent in the one `Authorization` field of `request` ([`grant::short_secret`]), or
/// `None`: an HTTP Basic password with any user name, or a bearer token. [`Routes::agent`](crate::Routes::agent) takes
/// the request itself. A token endpoint of the protocol of the client gives this text back as the token.
///
/// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
#[must_use]
pub fn short_secret<B>(request: &Request<B>) -> Option<SecretString> {
    grant::short_secret(authorization(request)?)
}

/// The access token of a request that a DPoP key binds (RFC 9449, section 7.1): the text after `DPoP ` of its one
/// `Authorization` field, or `None`.
///
/// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
#[must_use]
pub fn dpop_token<B>(request: &Request<B>) -> Option<&str> {
    let value = one(request.headers(), AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("DPoP") && !token.is_empty()).then_some(token)
}

/// The DPoP proof of a request (RFC 9449, section 4.1): the value of its one `DPoP` field, or `None` for a request with
/// no such field, with more than one, or with a value that is not text. Check it with
/// [`Proof::check`](rsauthnz::jose::dpop::Proof::check).
///
/// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
#[must_use]
pub fn dpop_proof<B>(request: &Request<B>) -> Option<&str> {
    one(request.headers(), DPOP)?.to_str().ok()
}

/// The `401 Unauthorized` response of a resource server (RFC 9728, section 5.1), with the challenge of
/// [`bridge::challenge`]: the address `metadata` of the protected resource metadata, if the site has one, and
/// `invalid_token` when the request had a token. A `metadata` address with a byte that a field value cannot have
/// gives the bare `Bearer` challenge.
#[must_use]
pub fn unauthorized(metadata: Option<&str>, token: bool) -> Response<Vec<u8>> {
    let mut response = Response::new(Vec::new());
    *response.status_mut() = StatusCode::UNAUTHORIZED;
    response.headers_mut().insert(CACHE_CONTROL, NO_STORE);
    let challenge = HeaderValue::try_from(bridge::challenge(metadata, token))
        .unwrap_or_else(|_| HeaderValue::from_static("Bearer"));
    response.headers_mut().insert(WWW_AUTHENTICATE, challenge);
    response
}

/// A response of `status` with the JSON body `{"error":"<code>"}`. Each code is a fixed ASCII name.
fn error_response(status: StatusCode, code: &str) -> Response<Vec<u8>> {
    let mut response = json(format!(r#"{{"error":"{code}"}}"#).into_bytes());
    *response.status_mut() = status;
    response
}
