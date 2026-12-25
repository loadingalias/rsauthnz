//! The contracts of the endpoints of the bearer bridge: a token request is a form within its bound, a resource server
//! reads only a `Bearer` token and answers with the challenge of RFC 9728, and a refused authorization request
//! redirects only to a known client.

use http::{Request, StatusCode};
use rsauthnz::bridge::{Error, REQUEST_BYTES_MAX, Refusal as BridgeRefusal};
use rsauthnz_http::Refusal;
use rsauthnz_http::bridge::{bearer_token, refusal, token_body, token_error, unauthorized};

/// A token request with the method `method`, the media type `media`, and `bytes` bytes of body.
fn token_request(method: &str, media: &str, bytes: usize) -> Request<Vec<u8>> {
    Request::builder()
        .method(method)
        .uri("/token")
        .header("content-type", media)
        .body(vec![b'a'; bytes])
        .expect("a request")
}

/// A token request is a `POST` of form encoding within [`REQUEST_BYTES_MAX`] bytes. The token endpoint answers
/// `invalid_client` with `401`, and each other error with `400`, with only the code in the body (RFC 6749, 5.2).
#[test]
fn a_token_request_is_a_bounded_form_post_and_its_errors_hold_only_their_code() {
    let form = "application/x-www-form-urlencoded";
    let post = token_request("POST", form, REQUEST_BYTES_MAX);
    assert_eq!(token_body(&post).map(<[u8]>::len), Ok(REQUEST_BYTES_MAX));
    let charset = token_request("POST", "Application/X-WWW-Form-URLEncoded; charset=utf-8", 1);
    token_body(&charset).unwrap();
    for (request, refused) in [
        (token_request("GET", form, 1), Refusal::Method),
        (token_request("POST", "application/json", 1), Refusal::ContentType),
        (token_request("POST", form, REQUEST_BYTES_MAX + 1), Refusal::BodyBytes),
    ] {
        assert_eq!(token_body(&request).err(), Some(refused));
    }

    let client = token_error(&Error::Client);
    assert_eq!(client.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(client.body(), br#"{"error":"invalid_client"}"#);
    let code = token_error(&Error::Code);
    assert_eq!(code.status(), StatusCode::BAD_REQUEST);
    assert_eq!(code.body(), br#"{"error":"invalid_grant"}"#);
    assert_eq!(code.headers()["cache-control"], "no-store");
}

/// A resource server reads the token of one `Authorization` field with the `Bearer` scheme, in any case (RFC 6750,
/// 2.1), and answers a request with no valid token with `401`, the address of its metadata (RFC 9728, 5.1), and the
/// `DPoP` scheme with its algorithms (RFC 9449, 7.1).
#[test]
fn a_resource_server_reads_one_bearer_token_and_names_its_metadata_in_the_challenge() {
    let with = |values: &[&str]| {
        let mut request = Request::get("/mcp");
        for value in values {
            request = request.header("authorization", *value);
        }
        request.body(()).expect("a request")
    };
    assert_eq!(bearer_token(&with(&["Bearer abc"])), Some("abc"));
    assert_eq!(bearer_token(&with(&["bearer abc"])), Some("abc"));
    for values in [&[][..], &["Basic abc"], &["Bearer "], &["Bearer abc", "Bearer def"]] {
        assert_eq!(bearer_token(&with(values)), None, "{values:?}");
    }

    let metadata = "https://mcp.acme.test/.well-known/oauth-protected-resource/mcp";
    let none = unauthorized(Some(metadata), false);
    assert_eq!(none.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        none.headers()["www-authenticate"],
        r#"Bearer resource_metadata="https://mcp.acme.test/.well-known/oauth-protected-resource/mcp", DPoP algs="ES256 Ed25519 EdDSA ML-DSA-65""#
    );
    assert_eq!(
        unauthorized(Some(metadata), true).headers()["www-authenticate"],
        r#"Bearer resource_metadata="https://mcp.acme.test/.well-known/oauth-protected-resource/mcp", error="invalid_token", DPoP algs="ES256 Ed25519 EdDSA ML-DSA-65""#
    );
    // A site that is no protected resource has no metadata.
    for (token, challenge) in [
        (false, r#"Bearer, DPoP algs="ES256 Ed25519 EdDSA ML-DSA-65""#),
        (
            true,
            r#"Bearer error="invalid_token", DPoP algs="ES256 Ed25519 EdDSA ML-DSA-65""#,
        ),
    ] {
        assert_eq!(unauthorized(None, token).headers()["www-authenticate"], challenge);
    }
}

/// A refusal before the client is known shows the code with `400`, and each later refusal redirects to the client
/// with `303 See Other` (RFC 6749, 4.1.2.1).
#[test]
fn a_refused_authorization_redirects_only_to_a_known_client() {
    let shown = refusal(BridgeRefusal::Show(Error::Redirect));
    assert_eq!(shown.status(), StatusCode::BAD_REQUEST);
    assert_eq!(shown.body(), br#"{"error":"invalid_request"}"#);
    assert!(shown.headers().get("location").is_none());

    let location = "http://127.0.0.1:33418/callback?error=invalid_target&state=xyz&iss=https%3A%2F%2Facme.test";
    let redirected = refusal(BridgeRefusal::Redirect {
        error: Error::Target,
        location: location.into(),
    });
    assert_eq!(redirected.status(), StatusCode::SEE_OTHER);
    assert_eq!(redirected.headers()["location"], location);
}
