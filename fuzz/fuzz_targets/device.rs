//! Feed a device authorization reply to a committed public login.
#![no_main]

use core::time::Duration;

use libfuzzer_sys::fuzz_target;
use rsauthnz::crypto::Algorithm;
use rsauthnz::id::{Id, Principal, Workload};
use rsauthnz::limits::Limits;
use rsauthnz::oidc::{Config, DEVICE_RESPONSE_BYTES_MAX, Error, Fetched, Intent, Issuer, Refresh};
use rsauthnz::trust::Freshness;
use rsauthnz_fuzz::{Site, now};

const OP: &str = "https://a.example";
const DISCOVERY: &[u8] = br#"{"issuer":"https://a.example","authorization_endpoint":"https://a.example/auth","token_endpoint":"https://a.example/token","jwks_uri":"https://a.example/keys","id_token_signing_alg_values_supported":["EdDSA"],"device_authorization_endpoint":"https://a.example/device","grant_types_supported":["urn:ietf:params:oauth:grant-type:device_code"]}"#;

fn reply(body: &[u8]) -> Fetched<'_> {
    Fetched {
        status: 200,
        body,
        presented: None,
    }
}

fuzz_target!(|body: &[u8]| {
    let config = Config::native(
        OP,
        "client-a",
        "https://app.example/callback",
        &[Algorithm::Ed25519],
        Freshness {
            max_age: Duration::from_secs(3600),
            uncertainty: Duration::from_secs(5),
            propagation: Duration::from_secs(3605),
            retry: Duration::from_secs(60),
        },
    );
    let mut site = Site::new(vec![Issuer::new(&config, Limits::default()).expect("the fixed issuer")]);
    for document in [DISCOVERY, include_bytes!("../seeds/jose/key-set")] {
        let Refresh::Fetch(fetch) = site.rp.refresh(OP, now()).expect("a refresh") else {
            panic!("a missing provider document");
        };
        site.rp
            .install(fetch, Ok(reply(document)), now())
            .expect("a provider document");
    }
    let actor = Principal::Workload(Id::<Workload>::new("acme", "app").expect("an identifier"));
    let start = site
        .rp
        .start_device(OP, Intent::SignIn(actor), now(), &mut site.random)
        .expect("a device start");
    let (binding, request) = site.release(start);
    let result = request.finish(binding, Ok(reply(body)), now());
    if body.len() > DEVICE_RESPONSE_BYTES_MAX {
        assert!(matches!(result, Err(Error::Malformed)), "oversize device reply");
    }
});
