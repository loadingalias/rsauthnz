//! The site registers itself at the providers of its federations with its signed Entity Configuration.

use std::path::{Path, PathBuf};

use rsauthnz::auth::Error;
use rsauthnz::custody::Handle;
use rsauthnz::jose;
use rsauthnz::limits::{Limits, SignatureBudget};
use rsauthnz::oidc::{
    self, ClientAuth, Entity, Federation, Jar, Jarm, Metadata, Par, ResponseMode, TokenBinding, TrustAnchor,
    Verification,
};

use super::*;

const ROOT: &str = "https://root.example";
/// The start of each site.
const START: u64 = 1_800_000_000;
const HOUR: u64 = 60 * 60;

/// The site with the client ID `client_id` at one provider of a federation, and the client key and two more keys.
fn build(
    dir: &Path,
    seconds: &Arc<AtomicU64>,
    client_id: &str,
    entity: impl FnOnce(&[Handle; 3]) -> Entity,
) -> (
    [Handle; 3],
    Result<Auth<Memory>, Error<rsauthnz_conformance::memory::Error>>,
) {
    let keys = FileCustody::open(dir, Isolation::User).expect("custody");
    let mut random = ChaCha20Rng::from_seed([8; 32]);
    let handles = [1, 2, 3].map(|id| {
        ready(keys.key(KeyId::from_bytes([id; 16]), Algorithm::Ed25519, &mut random)).expect("a key of the custody")
    });
    let pins = set(3);
    let anchor = TrustAnchor {
        id: ROOT,
        key_set: pins.as_bytes(),
    };
    let config = Config {
        issuer: A,
        client_id,
        redirect_uri: "https://app.example/provider/callback/a",
        verification: Verification::Recent,
        response_mode: ResponseMode::Query,
        security: Security {
            client_auth: ClientAuth::PrivateKeyJwt(&handles[0]),
            token_binding: TokenBinding::Off,
            par: Par::Pushed,
            jar: Jar::Off,
            jarm: Jarm::Off,
        },
        algorithms: &[Algorithm::Ed25519],
        metadata: Metadata::Federation(Federation {
            freshness: Freshness::within(Duration::from_secs(301), Duration::from_secs(1)),
            anchors: &[anchor],
            intermediates: &[],
            algorithms: &[Algorithm::Ed25519],
        }),
    };
    let time = clock(seconds);
    let store = Memory::new(Schedule::None).with_clock(Arc::new(time.clone()));
    let auth = Auth::builder(ORIGIN, "Example")
        .random(random)
        .identity_providers(&[config], keys, |_| Box::pin(async { Err(FetchError::Transport) }))
        .expect("a provider of a federation")
        .federation_entity(entity(&handles))
        .expect("a site with a provider");
    let custody = FileCustody::open(dir, Isolation::User).expect("custody");
    (handles, ready(auth.build(store, &custody, time)))
}

/// The entity of a site with the federation keys 1 and 2 of `handles`.
fn entity(handles: &[Handle; 3]) -> Entity {
    Entity {
        keys: vec![handles[1].clone(), handles[2].clone()],
        superiors: vec![ROOT.into()],
        client_keys: Vec::new(),
    }
}

fn directory() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("federation-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("a directory");
    dir
}

/// Contract: each provider of a federation reads the client from the address of its client ID. The statement has the
/// signature of the federation key, the keys that the site signs with, and the addresses that the route set serves.
/// A request in the second half of its life gets the next one, so a provider never waits for an expired statement.
/// While the custody is away, the last statement serves until its end.
#[test]
fn the_site_serves_a_signed_registration_that_renews_itself_and_outlives_a_custody_that_is_away() {
    let dir = directory();
    let seconds = Arc::new(AtomicU64::new(START));
    let ([client, first, next], auth) = build(&dir, &seconds, ORIGIN, entity);
    let site = Site {
        routes: Routes::new(auth.expect("a site")).expect("routes"),
        seconds,
    };
    let read = |seconds: u64| {
        site.seconds.store(START + seconds, Ordering::SeqCst);
        let request = Request::get("/.well-known/openid-federation")
            .body("")
            .expect("a request");
        let response = ready(site.routes.serve(request));
        let kind = &response.headers()["content-type"];
        let ok = response.status() == StatusCode::OK && kind == "application/entity-statement+jwt";
        ok.then(|| String::from_utf8(response.into_body()).expect("a compact statement"))
    };
    let statement = read(0).expect("the statement of the build");

    let keys = |handles: &[&Handle]| jose::key_set(handles).expect("a key set");
    let (iat, exp) = (START - 1, START - 1 + 24 * HOUR);
    assert_eq!(
        claims(&statement),
        format!(
            r#"{{"iss":"{ORIGIN}","sub":"{ORIGIN}","iat":{iat},"exp":{exp},"authority_hints":["{ROOT}"],"jwks":{},"metadata":{{"openid_relying_party":{{"client_name":"Example","client_registration_types":["automatic"],"redirect_uris":["{ORIGIN}/provider/callback/a"],"response_types":["code"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"private_key_jwt","id_token_signed_response_alg":"EdDSA","post_logout_redirect_uris":["{ORIGIN}/provider/logged-out"],"backchannel_logout_uri":"{ORIGIN}/provider/backchannel-logout","jwks":{}}}}}}}"#,
            keys(&[&first, &next]),
            keys(&[&client]),
        )
    );
    let (input, signature) = statement.rsplit_once('.').expect("a signature");
    let published = keys(&[&first]);
    let kid = published
        .split_once(r#""kid":""#)
        .expect("a key ID")
        .1
        .split('"')
        .next()
        .unwrap();
    let header = format!(r#"{{"alg":"EdDSA","kid":"{kid}","typ":"entity-statement+jwt"}}"#);
    assert!(input.starts_with(&format!("{}.", b64(header.as_bytes()))));
    let mut bytes = [0; 64];
    let signature = Url.decode(signature.as_bytes(), &mut bytes).expect("base64url");
    let mut budget = SignatureBudget::new(&Limits::default());
    assert_eq!(first.verify(input.as_bytes(), signature, &mut budget), Ok(true));

    assert_eq!(read(11 * HOUR).as_ref(), Some(&statement));
    let renewed = read(12 * HOUR).expect("the next statement");
    assert!(claims(&renewed).contains(&format!(r#""iat":{}"#, iat + 12 * HOUR)));
    let away = dir.with_extension("away");
    std::fs::rename(&dir, &away).unwrap();
    assert_eq!(read(35 * HOUR).as_ref(), Some(&renewed));
    assert_eq!(read(36 * HOUR), None);
    std::fs::rename(&away, &dir).unwrap();
    let last = read(36 * HOUR).expect("a statement after the custody is back");
    assert!(claims(&last).contains(&format!(r#""iat":{}"#, iat + 36 * HOUR)));
    std::fs::remove_dir_all(dir).unwrap();
}

/// Contract: a configuration that no provider of the federation accepts stops the build, not the first sign-in.
#[test]
fn a_registration_that_no_provider_accepts_stops_the_build() {
    type Change = fn(&mut Entity, &[Handle; 3]);
    let dir = directory();
    let seconds = Arc::new(AtomicU64::new(START));
    let cases: [(&str, &str, Change); 5] = [
        ("no federation key", ORIGIN, |entity, _| entity.keys.clear()),
        ("no superior", ORIGIN, |entity, _| entity.superiors.clear()),
        ("a superior that is no entity", ORIGIN, |entity, _| {
            entity.superiors.push("http://root.example".into());
        }),
        ("a client key that signs statements", ORIGIN, |entity, handles| {
            entity.keys.push(handles[0].clone());
        }),
        ("the client ID of another entity", "https://other.example", |_, _| {}),
    ];
    for (name, client_id, change) in cases {
        let (_, auth) = build(&dir, &seconds, client_id, |handles| {
            let mut entity = entity(handles);
            change(&mut entity, handles);
            entity
        });
        assert!(matches!(auth, Err(Error::Provider(oidc::Error::Config))), "{name}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}
