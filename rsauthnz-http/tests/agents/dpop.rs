//! DPoP through the route set (RFC 9449): a client that proves a key at the token endpoint gets a token that the key
//! binds, and the site accepts that token only with a new proof of the key.

use rscrypto::auth::Ed25519SecretKey;

use super::*;

/// The MCP endpoint of these tests, at another host than the `Auth`.
const MCP: &str = "https://mcp.example/mcp";

/// The proof of `key` for `method` to `uri` with the `jti` `jti` at the time of `site`, with the `ath` of `token`.
fn proof(site: &Site, key: &Ed25519SecretKey, method: &str, uri: &str, token: Option<&str>, jti: &str) -> String {
    let x = base64url(&key.public_key().to_bytes());
    let header = format!(r#"{{"typ":"dpop+jwt","alg":"EdDSA","jwk":{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}}}"#);
    let ath = token.map_or(String::new(), |token| {
        format!(r#","ath":"{}""#, base64url(&rscrypto::Sha256::digest(token.as_bytes())))
    });
    let iat = site.now().estimate().as_secs();
    let claims = format!(r#"{{"jti":"{jti}","htm":"{method}","htu":"{uri}","iat":{iat}{ath}}}"#);
    let input = format!("{}.{}", base64url(header.as_bytes()), base64url(claims.as_bytes()));
    format!("{input}.{}", base64url(&key.sign(input.as_bytes()).to_bytes()))
}

/// Contract: through the route set, a client that sends a DPoP proof to the token endpoint gets a token of the type
/// `DPoP`. The site accepts the token only with the `DPoP` scheme and a new proof of the same key: as a bearer token it
/// refuses with a challenge that names the DPoP algorithms, and a proof of another key or a repeated proof refuses. The
/// resource can be at another host than the `Auth`: a proof names that host, and the route set serves its metadata.
#[test]
fn an_oauth_client_with_a_dpop_key_calls_the_site_only_with_a_proof_of_that_key() {
    let site = Site::with("dpop", |build| bridged(build, MCP, Format::Native));
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    // The memory binding refuses each proof from before its start plus the skew and twice the bound.
    site.advance(60);
    let query = format!(
        "?response_type=code&client_id={CLIENT}&redirect_uri={}&state=xyz&code_challenge={CHALLENGE}\
         &code_challenge_method=S256&resource={}&scope=doc.read",
        encode(REDIRECT),
        encode(MCP)
    );
    let approve = format!(
        r#"{{"query":"{query}","deadline":{},"permissions":[{{"resource":"test:doc-1","action":"test:doc.read"}}]}}"#,
        START + 3_600
    );
    let approved = site.post(&mut browser, "/oauth/approve", approve.as_bytes());
    let code = parameter(member(&approved, "redirect"), "code").to_owned();

    let key = Ed25519SecretKey::from_bytes([7; 32]);
    let form = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&client_id={CLIENT}&code_verifier={VERIFIER}&resource={}",
        encode(REDIRECT),
        encode(MCP)
    );
    let token_uri = format!("{ORIGIN}/oauth/token");
    let at_token = proof(&site, &key, "POST", &token_uri, None, "t-1");
    let media = "application/x-www-form-urlencoded";
    let (status, issued) = site.machine_with("/oauth/token", media, form.as_bytes(), &[("dpop", &at_token)]);
    assert_eq!(status, StatusCode::OK, "{issued}");
    assert_eq!(member(&issued, "token_type"), "DPoP");
    let token = member(&issued, "access_token");

    let call = |scheme: &str, proof: Option<&str>| {
        let mut request = Request::get(MCP).header("authorization", format!("{scheme} {token}"));
        if let Some(proof) = proof {
            request = request.header("dpop", proof);
        }
        request.body(Vec::new()).expect("a request")
    };
    let refused = site
        .agent(&call("Bearer", None))
        .expect_err("a bound token as a bearer token");
    let response = Problem::from(refused).response(site.routes.site());
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let challenge = response.headers()["www-authenticate"].to_str().expect("a challenge");
    assert_eq!(
        challenge,
        r#"Bearer resource_metadata="https://mcp.example/.well-known/oauth-protected-resource/mcp", error="invalid_token", DPoP algs="ES256 Ed25519 EdDSA ML-DSA-65""#
    );
    let metadata = "/.well-known/oauth-protected-resource/mcp";
    let (status, metadata) = site.send(&mut Browser::default(), "GET", metadata, b"");
    assert_eq!((status, member(&metadata, "resource")), (StatusCode::OK, MCP));

    let first = proof(&site, &key, "GET", MCP, Some(token), "r-1");
    assert_eq!(site.agent(&call("DPoP", Some(&first))), Ok(()));
    assert!(site.agent(&call("DPoP", Some(&first))).is_err(), "a proof serves once");
    let other = Ed25519SecretKey::from_bytes([8; 32]);
    let stolen = proof(&site, &other, "GET", MCP, Some(token), "r-2");
    assert_eq!(
        site.agent(&call("DPoP", Some(&stolen))),
        Err(ProblemKind::Unauthorized { token: true }),
        "a proof of another key refuses"
    );
}

/// Contract: the token endpoint commits the replay record of its DPoP proof with the token. When the share of the key
/// holds only live records, the next token request gets `503` and no token, so the client sends it again later with a
/// new proof.
#[test]
fn a_token_request_at_a_full_replay_share_gets_503_and_no_token() {
    let site = Site::with("dpop-full", |build| bridged(build, MCP, Format::Native));
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    // The memory binding refuses each proof from before its start plus the skew and twice the bound.
    site.advance(60);
    let _one = site.routes.auth().store().with_capacity(Capacity {
        records_max: 16,
        share_max: 1,
        shards: NonZeroUsize::MIN,
    });
    let query = format!(
        "?response_type=code&client_id={CLIENT}&redirect_uri={}&state=xyz&code_challenge={CHALLENGE}\
         &code_challenge_method=S256&resource={}&scope=doc.read",
        encode(REDIRECT),
        encode(MCP)
    );
    let approve = format!(
        r#"{{"query":"{query}","deadline":{},"permissions":[{{"resource":"test:doc-1","action":"test:doc.read"}}]}}"#,
        START + 3_600
    );
    let key = Ed25519SecretKey::from_bytes([7; 32]);
    let token_uri = format!("{ORIGIN}/oauth/token");
    let media = "application/x-www-form-urlencoded";
    let mut request = |jti: &str| {
        let approved = site.post(&mut browser, "/oauth/approve", approve.as_bytes());
        let code = parameter(member(&approved, "redirect"), "code").to_owned();
        let form = format!(
            "grant_type=authorization_code&code={code}&redirect_uri={}&client_id={CLIENT}&code_verifier={VERIFIER}&resource={}",
            encode(REDIRECT),
            encode(MCP)
        );
        let proof = proof(&site, &key, "POST", &token_uri, None, jti);
        site.machine_with("/oauth/token", media, form.as_bytes(), &[("dpop", &proof)])
    };
    let (status, issued) = request("t-1");
    assert_eq!(status, StatusCode::OK, "{issued}");
    let (status, refused) = request("t-2");
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{refused}");
    assert!(!refused.contains("access_token"), "{refused}");
}
