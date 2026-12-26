//! Signed statements from a provider, its intermediates and pinned anchors.

use rsauthnz::oidc::{Federation, TrustAnchor};

use super::{
    A, Algorithm, ClientAuth, Config, Error, FRESHNESS, Handle, Issuer, JWKS_A, Jar, Limits, Metadata, Par, REDIRECT_A,
    Refresh, ResponseMode, Security, World, at, b64, client_key, downgraded, fapi_discovery, field, jose, key, set,
    trust,
};

const RP: &str = "https://app.example";
const ROOT: &str = "https://root.example";
const MIDDLE: &str = "https://middle.example";
const ROOT_CONFIG: &str = "https://root.example/.well-known/openid-federation";
const LEAF_CONFIG: &str = "https://a.example/.well-known/openid-federation";
const ROOT_LEAF: &str = "https://root.example/fetch?sub=https%3A%2F%2Fa.example";

fn config<'a>(
    client_id: &'a str,
    security: Security<'a>,
    anchors: &'a [TrustAnchor<'a>],
    intermediates: &'a [&'a str],
) -> Config<'a> {
    Config {
        issuer: A,
        client_id,
        security,
        redirect_uri: REDIRECT_A,
        verification: rsauthnz::oidc::Verification::Recent,
        response_mode: ResponseMode::Query,
        algorithms: &[Algorithm::Ed25519],
        metadata: Metadata::Federation(Federation {
            freshness: FRESHNESS,
            anchors,
            intermediates,
            algorithms: &[Algorithm::Ed25519],
        }),
    }
}

fn issuer(
    client_id: &str,
    security: Security<'_>,
    anchors: &[TrustAnchor<'_>],
    intermediates: &[&str],
) -> Result<Issuer, Error> {
    Issuer::new(&config(client_id, security, anchors, intermediates), Limits::default())
}

fn pushed(key: &Handle) -> Security<'_> {
    Security {
        par: Par::Pushed,
        ..downgraded(ClientAuth::PrivateKeyJwt(key))
    }
}

fn world(intermediates: &[&str]) -> (World, Handle) {
    let client = client_key(b"client-federated", Algorithm::Ed25519);
    let pins = set(&[3]);
    let anchor = TrustAnchor {
        id: ROOT,
        key_set: pins.as_bytes(),
    };
    let issuer = issuer(RP, pushed(&client), &[anchor], intermediates).expect("federation configuration");
    (World::with(vec![issuer]), client)
}

fn sign(seed: u8, payload: &str) -> String {
    let header = format!(r#"{{"alg":"EdDSA","kid":"k{seed}","typ":"entity-statement+jwt"}}"#);
    let input = format!("{}.{}", b64(header.as_bytes()), b64(payload.as_bytes()));
    jose::compact(&input, &key(seed).sign(input.as_bytes()).to_bytes())
}

fn statement(issuer: &str, subject: &str, keys: &[u8], extra: &str) -> String {
    format!(
        r#"{{"iss":"{issuer}","sub":"{subject}","iat":1799999990,"exp":1800001200,"jwks":{}{extra}}}"#,
        set(keys)
    )
}

fn leaf(hints: &str) -> String {
    let provider = fapi_discovery(&[]);
    statement(
        A,
        A,
        &[1],
        &format!(r#","authority_hints":[{hints}],"metadata":{{"openid_provider":{provider}}}"#),
    )
}

fn authority(id: &str, keys: &[u8], hints: &str) -> String {
    let extra = format!(r#"{hints},"metadata":{{"federation_entity":{{"federation_fetch_endpoint":"{id}/fetch"}}}}"#);
    statement(id, id, keys, &extra)
}

fn root() -> String {
    sign(3, &authority(ROOT, &[3], ""))
}

fn give(world: &mut World, url: &str, body: &str, seconds: u64) -> Result<(), Error> {
    let fetch = world.due(seconds).expect("a due fetch");
    assert_eq!(fetch.url(), url);
    world.give(fetch, Ok(body), seconds)
}

fn direct(world: &mut World, signed_leaf: &str) {
    give(world, LEAF_CONFIG, signed_leaf, 0).expect("leaf");
    give(world, ROOT_CONFIG, &root(), 0).expect("anchor");
}

const AUTOMATIC: &str = r#","metadata":{"openid_provider":{"client_registration_types_supported":["automatic"]}}"#;

#[test]
fn the_site_resolves_a_cold_chain_before_par_and_reuses_it_on_the_next_sign_in() {
    use std::sync::{Arc, Mutex};

    use rsauthnz::auth::{Auth, ProviderAction, ProviderReply, ProviderRequest};

    let client = client_key(b"client-federated", Algorithm::Ed25519);
    let pins = set(&[3]);
    let anchors = [TrustAnchor {
        id: ROOT,
        key_set: pins.as_bytes(),
    }];
    let replies = Mutex::new(
        [
            (LEAF_CONFIG, sign(1, &leaf(r#""https://root.example""#))),
            (ROOT_CONFIG, root()),
            (ROOT_LEAF, sign(3, &statement(ROOT, A, &[1], AUTOMATIC))),
            (JWKS_A, set(&[5])),
        ]
        .into_iter(),
    );
    let builder = Auth::builder(RP, "Example")
        .random(super::ChaCha20Rng::from_seed([8; 32]))
        .identity_providers(
            &[config(RP, pushed(&client), &anchors, &[])],
            super::custody(),
            move |request| {
                let mut replies = replies.lock().expect("host");
                let reply = match request {
                    ProviderRequest::UserInfo(_) | ProviderRequest::Api(..) => panic!("unexpected request"),
                    ProviderRequest::Get(url) => {
                        let (expected, body) = replies.next().expect("no extra fetch");
                        assert_eq!(url, expected);
                        ProviderReply::new(200, body.into_bytes(), None)
                    }
                    ProviderRequest::Post(request) => {
                        assert_eq!(replies.len(), 0);
                        assert_eq!(request.url(), "https://a.example/par");
                        ProviderReply::new(
                            201,
                            br#"{"request_uri":"urn:example:par","expires_in":60}"#.to_vec(),
                            None,
                        )
                    }
                };
                Box::pin(async move { Ok(reply) })
            },
        )
        .expect("provider");
    let clock = || at(10);
    let store = super::Memory::new(super::Schedule::None).with_clock(Arc::new(clock));
    let auth = super::ready(builder.build(store, &super::custody(), clock)).expect("site");
    for _ in 0..2 {
        let start = super::ready(auth.provider_start(A, ProviderAction::SignIn)).expect("pushed sign-in");
        assert!(start.address.starts_with("https://a.example/authorize?"));
        assert!(start.address.contains("request_uri=urn%3Aexample%3Apar"));
    }
    drop(auth);
    std::fs::remove_dir_all(super::custody_dir()).expect("test custody");
}

#[test]
fn automatic_registration_uses_the_published_client_key_and_only_the_resolved_provider_metadata() {
    let (mut world, client) = world(&[MIDDLE]);
    let leaf = sign(1, &leaf(r#""https://unknown.example","https://middle.example""#));
    give(&mut world, LEAF_CONFIG, &leaf, 0).expect("leaf");
    let middle = authority(MIDDLE, &[2], r#","authority_hints":["https://root.example"]"#);
    give(
        &mut world,
        "https://middle.example/.well-known/openid-federation",
        &sign(2, &middle),
        0,
    )
    .expect("middle");
    give(&mut world, ROOT_CONFIG, &root(), 0).expect("anchor");
    let upper = statement(ROOT, MIDDLE, &[2], r#",
        "constraints":{"max_path_length":1,"naming_constraints":{"permitted":[".example"]},"allowed_entity_types":["openid_provider"]},
        "metadata_policy":{"openid_provider":{
            "client_registration_types_supported":{"add":["automatic"],"superset_of":["automatic"]},
            "jwks_uri":{"one_of":["https://allowed.example/keys","https://other.example/keys"]},
            "id_token_signing_alg_values_supported":{"subset_of":["EdDSA","ES256"]},
            "pushed_authorization_request_endpoint":{"value":"https://approved.example/par"},
            "end_session_endpoint":{"default":"https://a.example/end","essential":true}
        }}"#).replace("1800001200", "1800000200");
    give(
        &mut world,
        "https://root.example/fetch?sub=https%3A%2F%2Fmiddle.example",
        &sign(3, &upper),
        0,
    )
    .expect("delegation");
    let lower = statement(
        MIDDLE,
        A,
        &[1],
        r#",
        "metadata":{"openid_provider":{"jwks_uri":"https://allowed.example/keys","pushed_authorization_request_endpoint":"https://wrong.example/par"}},
        "metadata_policy":{"openid_provider":{
            "jwks_uri":{"one_of":["https://allowed.example/keys"],"essential":true},
            "id_token_signing_alg_values_supported":{"subset_of":["EdDSA"],"superset_of":["EdDSA"]},
            "client_registration_types_supported":{"add":["explicit"],"superset_of":["explicit"]}
        }}"#,
    );
    give(
        &mut world,
        "https://middle.example/fetch?sub=https%3A%2F%2Fa.example",
        &sign(2, &lower),
        0,
    )
    .expect("resolved metadata");
    give(&mut world, "https://allowed.example/keys", &set(&[5]), 0).expect("provider keys");
    assert!(matches!(world.due(10), Err(Refresh::Fresh)));
    let (_, request) = world.push(10);
    assert_eq!(request.request().url(), "https://approved.example/par");
    let form = core::str::from_utf8(request.request().body()).expect("form");
    assert_eq!(field(form, "client_id").as_deref(), Some(RP));
    let assertion = field(form, "client_assertion").expect("proof of control");
    let published = jose::key_set(&[&client]).expect("published key");
    let jwt = jose::Profile::new(Algorithm::Ed25519, jose::Kind::Jwt, RP, A, Limits::default())
        .and_then(|profile| profile.with_key_set(published.as_bytes()))
        .and_then(|profile| profile.verify_jwt(&assertion, at(10)))
        .expect("issuer, audience, signature and time");
    assert_eq!(jwt.claims().sub.as_deref(), Some(RP));
    let provider = &world.rp.issuers()[0];
    assert!(provider.authorization_origin(A, at(198)));
    assert!(!provider.authorization_origin(A, at(199)));
    assert!(!provider.authorization_origin(A, at(10)));
}

/// Contract: a provider and an anchor of a federation that uses trust marks resolve as they do without them. The site
/// evaluates no mark.
#[test]
fn a_chain_with_trust_marks_resolves() {
    let (mut world, _) = world(&[]);
    let mark = r#""trust_marks":[{"trust_mark_type":"https://root.example/member","trust_mark":"a.b.c"}],"metadata":"#;
    let leaf = leaf(r#""https://root.example""#).replace(r#""metadata":"#, mark);
    give(&mut world, LEAF_CONFIG, &sign(1, &leaf), 0).expect("a provider with a mark");
    let lists = r#","trust_mark_issuers":{"https://root.example/member":[]},"trust_mark_owners":{}"#;
    give(&mut world, ROOT_CONFIG, &sign(3, &authority(ROOT, &[3], lists)), 0).expect("an anchor with its mark issuers");
    give(&mut world, ROOT_LEAF, &sign(3, &statement(ROOT, A, &[1], AUTOMATIC)), 0).expect("delegation");
    give(&mut world, JWKS_A, &set(&[5]), 0).expect("provider keys");
}

#[test]
fn registration_refuses_secrets_non_entity_ids_unsigned_requests_and_explicit_only_providers() {
    let client = client_key(b"client-federated", Algorithm::Ed25519);
    let pins = set(&[3]);
    let anchors = [TrustAnchor {
        id: ROOT,
        key_set: pins.as_bytes(),
    }];
    for (id, profile) in [
        (RP, downgraded(ClientAuth::Basic("secret"))),
        (RP, downgraded(ClientAuth::PrivateKeyJwt(&client))),
        ("opaque-client", pushed(&client)),
    ] {
        assert!(matches!(issuer(id, profile, &anchors, &[]), Err(Error::Config)));
    }
    let signed = Security {
        jar: Jar::Signed,
        ..downgraded(ClientAuth::PrivateKeyJwt(&client))
    };
    let mut world = World::with(vec![
        issuer(RP, signed, &anchors, &[]).expect("a signed request object"),
    ]);
    direct(&mut world, &sign(1, &leaf(r#""https://root.example""#)));
    let explicit = statement(ROOT, A, &[1], &AUTOMATIC.replace("automatic", "explicit"));
    assert_eq!(
        give(&mut world, ROOT_LEAF, &sign(3, &explicit), 0),
        Err(Error::Federation)
    );
}

#[test]
fn expired_broken_or_unanchored_statements_never_select_a_fetch() {
    let valid = leaf(r#""https://root.example""#);
    let mut broken = sign(1, &valid);
    let signature = broken.rfind('.').expect("signature") + 1;
    let replacement = if broken.as_bytes()[signature] == b'A' { "B" } else { "A" };
    broken.replace_range(signature..=signature, replacement);
    for token in [
        broken,
        sign(1, &valid.replace("1800001200", "1800000001")),
        sign(1, &valid.replace("1799999990", "1800000060")),
        sign(1, &leaf(r#""https://evil.example""#)),
        sign(1, &valid.replace(&set(&[1]), &set(&[1, 1]))),
        sign(
            1,
            &valid.replace(r#""iss":"https://a.example""#, r#""iss":"https://b.example""#),
        ),
        sign(1, &valid.replace(r#""iat":"#, r#""crit":["custom"],"iat":"#)),
    ] {
        let (mut world, _) = world(&[]);
        assert_eq!(give(&mut world, LEAF_CONFIG, &token, 0), Err(Error::Federation));
        assert!(matches!(world.due(0), Err(Refresh::Pending)));
        assert!(!world.rp.issuers()[0].authorization_origin(A, at(0)));
    }
}

#[test]
fn a_statement_that_an_entity_signs_at_the_request_is_fresh() {
    let (mut world, _) = world(&[]);
    let ahead = leaf(r#""https://root.example""#).replace("1799999990", "1800000059");
    give(&mut world, LEAF_CONFIG, &sign(1, &ahead), 0).expect("a clock 60 s ahead of the earliest time");
}

#[test]
fn an_unpinned_first_anchor_cannot_direct_a_fetch_and_the_next_anchor_can_register_with_jar() {
    let client = client_key(b"client-federated", Algorithm::Ed25519);
    let pins = set(&[3]);
    let anchors = [
        TrustAnchor {
            id: "https://first.example",
            key_set: pins.as_bytes(),
        },
        TrustAnchor {
            id: ROOT,
            key_set: pins.as_bytes(),
        },
    ];
    let signed = Security {
        jar: Jar::Signed,
        ..downgraded(ClientAuth::PrivateKeyJwt(&client))
    };
    let mut world = World::with(vec![issuer(RP, signed, &anchors, &[]).expect("signed request object")]);
    let payload = leaf(r#""https://first.example","https://root.example""#)
        .replace(r#""issuer":"#, r#""request_parameter_supported":true,"issuer":"#)
        .replace(
            r#""request_object_signing_alg_values_supported":["EdDSA","#,
            r#""request_object_signing_alg_values_supported":["Ed25519","#,
        );
    give(&mut world, LEAF_CONFIG, &sign(1, &payload), 0).expect("provider");
    let wrong = authority("https://first.example", &[7], "");
    give(
        &mut world,
        "https://first.example/.well-known/openid-federation",
        &sign(7, &wrong),
        0,
    )
    .expect("skip the first anchor");
    give(&mut world, ROOT_CONFIG, &root(), 0).expect("second anchor");
    give(&mut world, ROOT_LEAF, &sign(3, &statement(ROOT, A, &[1], AUTOMATIC)), 0).expect("delegation");
    give(&mut world, JWKS_A, &set(&[5]), 0).expect("keys");
    let login = world.start(A, None, 10);
    assert_eq!(login.param("client_id"), RP);
    // OpenID Connect Core 1.0, section 6.1: a provider needs these two outside the request object too.
    assert_eq!(login.param("response_type"), "code");
    assert_eq!(login.param("scope"), "openid");
    assert!(!login.url.contains("&state="));
    let request = login.param("request");
    let (header, _) = request.split_once('.').expect("a compact signature");
    let mut decoded = [0; 256];
    let decoded = super::Url.decode(header.as_bytes(), &mut decoded).expect("base64url");
    assert!(
        core::str::from_utf8(decoded)
            .expect("header")
            .contains(r#""alg":"Ed25519""#)
    );
    let published = jose::key_set(&[&client]).expect("published key");
    let jwt = jose::Profile::new(Algorithm::Ed25519, jose::Kind::Jwt, RP, A, Limits::default())
        .and_then(|profile| profile.with_key_set(published.as_bytes()))
        .and_then(|profile| profile.verify_jwt(&request, at(10)))
        .expect("signed request");
    assert_eq!(jwt.claims().client_id.as_deref(), Some(RP));
    assert!(jwt.claims().sub.is_none());
}

#[test]
fn alternate_paths_share_one_fetch_budget_and_stop_before_request_seventeen() {
    let ids: Vec<_> = (0..8).map(|index| format!("https://root{index}.example")).collect();
    let pins = set(&[3]);
    let anchors: Vec<_> = ids
        .iter()
        .map(|id| TrustAnchor {
            id,
            key_set: pins.as_bytes(),
        })
        .collect();
    let client = client_key(b"client-federated", Algorithm::Ed25519);
    let mut world = World::with(vec![issuer(RP, pushed(&client), &anchors, &[]).expect("eight anchors")]);
    let hints = ids.iter().map(|id| format!(r#""{id}""#)).collect::<Vec<_>>().join(",");
    give(&mut world, LEAF_CONFIG, &sign(1, &leaf(&hints)), 0).expect("provider");
    for (index, id) in ids.iter().enumerate() {
        let url = format!("{id}/.well-known/openid-federation");
        let reply = give(&mut world, &url, &sign(3, &authority(id, &[3], "")), 0);
        if index == 7 {
            assert_eq!(reply, Err(Error::FederationLimit));
            break;
        }
        reply.expect("valid anchor");
        let url = format!("{id}/fetch?sub=https%3A%2F%2Fa.example");
        give(&mut world, &url, "invalid", 0).expect("next path");
    }
    assert!(matches!(world.due(0), Err(Refresh::Pending)));
}

#[test]
fn a_middle_key_outside_the_delegation_cannot_sign_for_the_provider() {
    let (mut world, _) = world(&[MIDDLE]);
    give(
        &mut world,
        LEAF_CONFIG,
        &sign(1, &leaf(r#""https://middle.example""#)),
        0,
    )
    .expect("provider");
    let middle = authority(MIDDLE, &[2, 7], r#","authority_hints":["https://root.example"]"#);
    give(
        &mut world,
        "https://middle.example/.well-known/openid-federation",
        &sign(2, &middle),
        0,
    )
    .expect("middle");
    give(&mut world, ROOT_CONFIG, &root(), 0).expect("anchor");
    let delegation = statement(ROOT, MIDDLE, &[2], "");
    give(
        &mut world,
        "https://root.example/fetch?sub=https%3A%2F%2Fmiddle.example",
        &sign(3, &delegation),
        0,
    )
    .expect("only key 2");
    let leaf = statement(MIDDLE, A, &[1], AUTOMATIC);
    assert_eq!(
        give(
            &mut world,
            "https://middle.example/fetch?sub=https%3A%2F%2Fa.example",
            &sign(7, &leaf),
            0
        ),
        Err(Error::Federation)
    );
}

#[test]
fn a_chain_beyond_two_intermediates_stops_before_the_next_fetch() {
    let (mut world, _) = world(&[MIDDLE, "https://two.example", "https://three.example"]);
    give(
        &mut world,
        LEAF_CONFIG,
        &sign(1, &leaf(r#""https://middle.example""#)),
        0,
    )
    .expect("leaf");
    let first = authority(MIDDLE, &[2], r#","authority_hints":["https://two.example"]"#);
    give(
        &mut world,
        "https://middle.example/.well-known/openid-federation",
        &sign(2, &first),
        0,
    )
    .expect("first");
    let second = authority(
        "https://two.example",
        &[4],
        r#","authority_hints":["https://middle.example","https://three.example"]"#,
    );
    assert_eq!(
        give(
            &mut world,
            "https://two.example/.well-known/openid-federation",
            &sign(4, &second),
            0
        ),
        Err(Error::FederationLimit)
    );
    assert!(matches!(world.due(0), Err(Refresh::Pending)));
}

#[test]
fn a_delegation_must_cover_the_exact_signing_key_even_when_the_key_name_matches() {
    let (mut world, _) = world(&[]);
    direct(&mut world, &sign(1, &leaf(r#""https://root.example""#)));
    let wrong = statement(ROOT, A, &[4], AUTOMATIC).replace("k4", "k1");
    assert_eq!(give(&mut world, ROOT_LEAF, &sign(3, &wrong), 0), Err(Error::Federation));
    assert!(!world.rp.issuers()[0].authorization_origin(A, at(0)));
}

#[test]
fn incompatible_policy_or_constraints_cannot_silently_fall_back_to_leaf_metadata() {
    for restriction in [
        r#""constraints":{"allowed_entity_types":["openid_relying_party"]}"#,
        r#""constraints":{"naming_constraints":{"permitted":[".example"],"excluded":["a.example"]}}"#,
        r#""metadata_policy_crit":["new_operator"]"#,
        r#""trust_marks":[]"#,
        r#""metadata_policy":{"openid_provider":{"jwks_uri":{"value":"https://a.example/key","one_of":["https://other.example"]}}}"#,
        r#""metadata_policy":{"openid_provider":{"unknown":{"essential":true}}}"#,
        r#""metadata_policy":{"openid_provider":{"id_token_signing_alg_values_supported":{"subset_of":["ES256"]}}}"#,
        r#""metadata_policy":{"openid_provider":{"token_endpoint":{"value":null,"essential":true}}}"#,
    ] {
        let (mut world, _) = world(&[]);
        direct(&mut world, &sign(1, &leaf(r#""https://root.example""#)));
        let blocked = statement(ROOT, A, &[1], &format!("{AUTOMATIC},{restriction}"));
        assert!(
            give(&mut world, ROOT_LEAF, &sign(3, &blocked), 0).is_err(),
            "{restriction}"
        );
        assert!(!world.rp.issuers()[0].authorization_origin(A, at(0)));
    }
}

#[test]
fn one_ticket_covers_the_chain_and_a_late_reply_cannot_replace_it_or_extend_its_lifetime() {
    let (mut world, _) = world(&[]);
    let late = world.due(0).expect("leaf");
    assert!(matches!(world.due(1), Err(Refresh::Pending)));
    let leaf = leaf(r#""https://root.example""#);
    give(&mut world, LEAF_CONFIG, &sign(1, &leaf), 60).expect("new fetch");
    assert_eq!(
        world.give(late, Ok(&sign(1, &leaf)), 60),
        Err(Error::Trust(trust::Error::Ticket))
    );
    give(&mut world, ROOT_CONFIG, &root(), 60).expect("pinned anchor");
    let direct = statement(ROOT, A, &[1], AUTOMATIC);
    give(&mut world, ROOT_LEAF, &sign(3, &direct), 60).expect("provider metadata");
    give(&mut world, JWKS_A, &set(&[4]), 60).expect("provider keys");
    for (at, changed) in [
        (631, leaf.replace("1799999990", "1799999989")),
        (691, leaf.replace("1800001200", "1800009999")),
    ] {
        assert_eq!(
            give(&mut world, LEAF_CONFIG, &sign(1, &changed), at),
            Err(Error::Federation)
        );
    }
    assert!(world.rp.issuers()[0].authorization_origin(A, at(720)));
    assert!(!world.rp.issuers()[0].authorization_origin(A, at(1199)));
}

#[test]
fn an_expired_anchor_cannot_supply_the_next_fetch_address() {
    let (mut world, _) = world(&[]);
    give(&mut world, LEAF_CONFIG, &sign(1, &leaf(r#""https://root.example""#)), 0).expect("provider");
    let anchor = authority(ROOT, &[3], "").replace("1800001200", "1800000030");
    give(&mut world, ROOT_CONFIG, &sign(3, &anchor), 0).expect("anchor");
    assert!(matches!(
        world.rp.refresh(A, at(29)),
        Err(Error::Trust(trust::Error::Stale))
    ));
    assert!(matches!(world.due(0), Err(Refresh::Pending)));
}

#[test]
fn compact_statement_accepts_its_byte_limit_and_refuses_one_more() {
    let mut payload = leaf(r#""https://root.example""#);
    // 74 header bytes, 16,222 payload bytes, 86 signature bytes and two separators.
    let padding = 12_166 - payload.len();
    payload.extend(core::iter::repeat_n(' ', padding));
    let mut token = sign(1, &payload);
    assert_eq!(token.len(), jose::TOKEN_BYTES_MAX);
    let (mut world, _) = world(&[]);
    token.push('A');
    assert_eq!(give(&mut world, LEAF_CONFIG, &token, 0), Err(Error::FederationLimit));
    token.pop();
    give(&mut world, LEAF_CONFIG, &token, 60).expect("statement at its limit");
}
