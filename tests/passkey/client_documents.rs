//! Clients of metadata documents at the bearer bridge (draft-ietf-oauth-client-id-metadata-document-03): the rules of
//! a document, a client of a document with no secret, a client that authenticates with `private_key_jwt`
//! (RFC 7523), and the redirect URIs of loopback addresses (RFC 8252, section 7.3).

use rsauthnz::bridge::{self, ASSERTION_TYPE, Document, DocumentError, Documents, Error as BridgeError, Refusal};
use rsauthnz::jose;
use rsauthnz::limits::Limits;

use super::{
    CLIENT, DpopKey, Grantor, ISSUER, MCP, Mcp, REDIRECT, TOKEN_URI, VERIFIER, encode, member, parameter, query_of,
    time,
};

/// The client identifier of the document: its URL.
const URL: &str = "https://agent.example/oauth/client.json";

/// The document of [`URL`] with the members of `extra` after its redirect URIs.
fn body(extra: &str) -> String {
    format!(r#"{{"client_id":"{URL}","client_name":"Build agent","redirect_uris":["{REDIRECT}"]{extra}}}"#)
}

/// The base64url text of `bytes`.
fn base64url(bytes: &[u8]) -> String {
    let profile = rscodec::base64::Profile::Url;
    let mut out = vec![0; profile.encoded_len(bytes.len()).expect("a length")];
    profile.encode(bytes, &mut out).expect("base64url");
    String::from_utf8(out).expect("ASCII")
}

/// The members of a document of a `private_key_jwt` client whose key is the Ed25519 key of `key`.
fn private(key: &DpopKey) -> String {
    let x = base64url(&key.0.public_key().to_bytes());
    format!(
        r#","token_endpoint_auth_methods_supported":["private_key_jwt"],"jwks":{{"keys":[{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}]}}"#
    )
}

/// A client assertion that `key` signs with the claims `claims`.
fn assertion(key: &DpopKey, claims: &str) -> String {
    let input = format!(
        "{}.{}",
        base64url(br#"{"alg":"EdDSA","typ":"JWT"}"#),
        base64url(claims.as_bytes())
    );
    format!("{input}.{}", base64url(&key.0.sign(input.as_bytes()).to_bytes()))
}

/// The claims of a client assertion with the `jti` `jti` at `seconds` for the audience `aud`, with `sub` and `exp`
/// after `seconds`.
fn claims(jti: &str, seconds: u64, aud: &str, sub: &str, exp: u64) -> String {
    let iat = time(seconds).as_secs();
    format!(
        r#"{{"iss":"{URL}","sub":"{sub}","aud":"{aud}","iat":{iat},"exp":{},"jti":"{jti}"}}"#,
        iat + exp
    )
}

/// The form members of the client assertion `assertion`.
fn asserted(assertion: &str) -> String {
    format!(
        "&client_assertion_type={}&client_assertion={assertion}",
        encode(ASSERTION_TYPE)
    )
}

/// Alice and a bridge that serves documents, with the client of the document `document`.
fn documented(document: &str) -> Mcp {
    let grantor = Grantor::new();
    let bridge = super::bridge(&grantor.grants, Documents::On);
    let document = Document::parse(URL, document.as_bytes(), Limits::default()).expect("a document");
    Mcp {
        grantor,
        bridge,
        client: URL,
        document: Some(document),
    }
}

/// Contract: a client of a document with no secret gets a token through the same approval and exchange as a configured
/// client, and the resource checks it. The authorization gives the host of the URL beside the name that the client
/// claims, and the server metadata announces documents. A bridge with no documents refuses the same client.
#[test]
fn a_client_of_a_document_gets_a_token_that_the_resource_checks() {
    let mut mcp = documented(&body(""));
    let query = query_of(URL, REDIRECT, MCP, "");
    let authorization = mcp
        .bridge
        .authorization(&query, mcp.document.as_ref())
        .expect("a request");
    assert_eq!(
        (authorization.client().name.as_str(), authorization.described()),
        ("Build agent", Some("agent.example"))
    );
    let metadata = mcp.bridge.server_metadata("https://acme.test/consent", TOKEN_URI, "");
    let metadata = String::from_utf8(metadata).expect("UTF-8");
    assert!(
        metadata.contains(r#""token_endpoint_auth_methods_supported":["none","private_key_jwt"]"#)
            && metadata.contains(r#""client_id_metadata_document_supported":true"#),
        "{metadata}"
    );

    let (token, _) = mcp.connect(MCP, time(3600), 30);
    mcp.check(token.access_token(), MCP, 40).unwrap();

    let off = super::bridge(&mcp.grantor.grants, Documents::Off);
    assert_eq!(
        off.authorization(&query, mcp.document.as_ref()).err(),
        Some(Refusal::Show(BridgeError::Client))
    );
}

/// Contract: a document refuses for each rule of the draft and of the bridge, with the error of the rule: the form of
/// the URL, the size bound, the form of the body, `client_id`, a secret, the redirect URIs, the text check of the name,
/// a method with a shared secret, `jwks_uri`, `private_key_jwt` with no key, a private key, and the grant types.
#[test]
fn a_document_refuses_for_each_rule_of_the_draft() {
    let key = DpopKey::new(31);
    let x = base64url(&key.0.public_key().to_bytes());
    let long = format!(
        r#","client_uri":"https://agent.example/{}""#,
        "a".repeat(bridge::DOCUMENT_BYTES_MAX)
    );
    let documents = [
        ("https://agent.example/", body(""), DocumentError::Url),
        ("https://user@agent.example/c.json", body(""), DocumentError::Url),
        ("https://agent.example/a/../c.json", body(""), DocumentError::Url),
        ("https://agent.example/a/%2E/c.json", body(""), DocumentError::Url),
        ("https://agent.example/c.json?v=1", body(""), DocumentError::Url),
        ("http://agent.example/c.json", body(""), DocumentError::Url),
        (URL, body(&long), DocumentError::Size),
        (URL, "[1]".into(), DocumentError::Form),
        (
            URL,
            body("").replace("client.json", "other.json"),
            DocumentError::ClientId,
        ),
        (URL, body(r#","client_secret":"s""#), DocumentError::Secret),
        (
            URL,
            body("").replace(REDIRECT, "ftp://agent.example/cb"),
            DocumentError::Redirect,
        ),
        (
            URL,
            body("").replace(r#""redirect_uris":["#, r#""redirect_uris":[],"x":["#),
            DocumentError::Redirect,
        ),
        (
            URL,
            body("").replace("Build agent", "Build\u{202e}agent"),
            DocumentError::Name,
        ),
        (
            URL,
            body(r#","token_endpoint_auth_methods_supported":["client_secret_basic"]"#),
            DocumentError::Method,
        ),
        (
            URL,
            body(r#","jwks_uri":"https://agent.example/jwks""#),
            DocumentError::Method,
        ),
        (
            URL,
            body(r#","token_endpoint_auth_methods_supported":["private_key_jwt"]"#),
            DocumentError::Method,
        ),
        (
            URL,
            body(&format!(
                r#","token_endpoint_auth_methods_supported":["private_key_jwt"],"jwks":{{"keys":[{{"kty":"OKP","crv":"Ed25519","x":"{x}","d":"{x}"}}]}}"#
            )),
            DocumentError::Secret,
        ),
        (
            URL,
            body(r#","grant_types":["client_credentials"]"#),
            DocumentError::Grant,
        ),
    ];
    for (url, document, error) in documents {
        assert_eq!(
            Document::parse(url, document.as_bytes(), Limits::default()).err(),
            Some(error),
            "{url} {document}"
        );
    }
    let named = Document::parse(URL, body(&private(&key)).as_bytes(), Limits::default()).expect("a document");
    assert_eq!(named.authentication(), bridge::Authentication::PrivateKeyJwt);
    let unnamed = body("").replace(r#""client_name":"Build agent","#, "");
    let unnamed = Document::parse(URL, unnamed.as_bytes(), Limits::default()).expect("a document");
    assert_eq!(
        (unnamed.client().name.as_str(), unnamed.authentication()),
        ("agent.example", bridge::Authentication::None)
    );
}

/// Contract: a `private_key_jwt` client authenticates each token request with a new assertion of its key. A request
/// with no assertion, an assertion of another audience, subject, or key, and one that lives too long refuse before the
/// code is used. An assertion serves one request: a second commit of it conflicts, and a new assertion refreshes.
#[test]
fn a_private_key_jwt_client_needs_a_new_assertion_in_each_token_request() {
    let key = DpopKey::new(31);
    let mut mcp = documented(&body(&private(&key)));
    let (redirect, _) = mcp.approve(MCP, time(3600), 100);
    let code = parameter(&redirect, "code").expect("a code").to_owned();
    let form = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&client_id={}&code_verifier={VERIFIER}&resource={}",
        encode(REDIRECT),
        encode(URL),
        encode(MCP),
    );
    let refused = [
        (String::new(), jose::Error::Malformed),
        (
            asserted(&assertion(&key, &claims("a-1", 101, TOKEN_URI, URL, 60))),
            jose::Error::Audience,
        ),
        (
            asserted(&assertion(&key, &claims("a-1", 101, ISSUER, CLIENT, 60))),
            jose::Error::Issuer,
        ),
        (
            asserted(&assertion(&key, &claims("a-1", 101, ISSUER, URL, 400))),
            jose::Error::Claims,
        ),
        (
            asserted(&assertion(&DpopKey::new(32), &claims("a-1", 101, ISSUER, URL, 60))),
            jose::Error::Signature,
        ),
    ];
    for (assertion, error) in refused {
        let refusal = mcp.post(&format!("{form}{assertion}"), 101).err();
        assert_eq!(refusal, Some(BridgeError::Assertion(error)), "{error:?}");
    }

    let first = asserted(&assertion(&key, &claims("a-1", 101, ISSUER, URL, 60)));
    let exchange = mcp.post(&format!("{form}{first}"), 101).expect("an exchange");
    let token = mcp.token(exchange);
    let json = String::from_utf8(token.json().expect("a body")).expect("UTF-8");
    let refresh = format!(
        "grant_type=refresh_token&refresh_token={}&client_id={}",
        member(&json, "refresh_token"),
        encode(URL)
    );
    assert_eq!(
        mcp.post(&format!("{refresh}{first}"), 102).err(),
        Some(BridgeError::AssertionUsed),
        "the record of the first assertion stops its second use"
    );
    let second = asserted(&assertion(&key, &claims("a-2", 103, ISSUER, URL, 60)));
    let exchange = mcp.post(&format!("{refresh}{second}"), 103).expect("a refresh");
    mcp.token(exchange);
}

/// Contract: a redirect URI on a loopback address matches with any port, because a native application opens a free one, and
/// the redirect goes to that port. Another path, a 6-digit port, or a host that only starts with the address refuses. The
/// metadata document of Claude Code (2027-01-02) names `localhost` with no port.
#[test]
fn a_loopback_redirect_matches_with_any_port() {
    let mcp = Mcp::new();
    let at = |redirect: &str| mcp.bridge.authorization(&query_of(CLIENT, redirect, MCP, ""), None);
    let moved = at("http://127.0.0.1:50123/callback").expect("a request");
    assert!(moved.deny().starts_with("http://127.0.0.1:50123/callback?"));
    for redirect in [
        "http://127.0.0.1:50123/other",
        "http://127.0.0.1:123456/callback",
        "http://127.0.0.1.evil.example:50123/callback",
    ] {
        assert_eq!(
            at(redirect).err(),
            Some(Refusal::Show(BridgeError::Redirect)),
            "{redirect}"
        );
    }

    let document = body("").replace(
        &format!(r#""{REDIRECT}""#),
        r#""http://localhost/callback","http://127.0.0.1/callback","http://[::1]:4000/cb""#,
    );
    let documented = documented(&document);
    let at = |redirect: &str| {
        documented
            .bridge
            .authorization(&query_of(URL, redirect, MCP, ""), documented.document.as_ref())
    };
    at("http://[::1]:5000/cb").unwrap();
    at("http://localhost:54545/callback").unwrap();
    for redirect in [
        "http://localhost:54545/other",
        "http://localhost.evil.example:54545/callback",
    ] {
        assert_eq!(
            at(redirect).err(),
            Some(Refusal::Show(BridgeError::Redirect)),
            "{redirect}"
        );
    }
}

/// Contract: the issuer and the resources of a bridge are `https://`, or `http://` on the computer of a developer. On each
/// other `http://` address, another computer reads the codes and the tokens.
#[test]
fn a_bridge_refuses_an_address_that_another_computer_can_read() {
    let grantor = Grantor::new();
    let at = |issuer: &str, uri: &str| {
        let resource = bridge::Resource {
            uri: uri.into(),
            audience: super::audience("mcp"),
            format: bridge::Format::Native,
        };
        let grants = grantor.grants.clone();
        bridge::Bridge::new(
            grants,
            issuer,
            [7; 32],
            Vec::new(),
            vec![resource],
            Vec::new(),
            Documents::On,
        )
        .err()
    };
    assert_eq!(at("http://localhost:8080", "http://localhost:8080/mcp"), None);
    for other in [
        "http://app.example",
        "http://localhost.evil.example",
        "http://localhost@evil.example",
    ] {
        assert_eq!(at(other, MCP), Some(BridgeError::Issuer), "{other}");
        assert_eq!(
            at(ISSUER, &format!("{other}/mcp")),
            Some(BridgeError::Config),
            "{other}"
        );
    }
}
