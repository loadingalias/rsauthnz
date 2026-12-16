//! OpenID discovery: `oidc::RelyingParty::install` of an untrusted discovery document, and of an untrusted key set
//! after a fixed discovery document. The first byte of the input selects the document; the rest is its body. A
//! discovery document over `oidc::DISCOVERY_BYTES_MAX` refuses with `Error::Document`, and a key set over 128 KiB
//! refuses.
#![no_main]

use core::time::Duration;

use libfuzzer_sys::fuzz_target;
use rsauthnz::crypto::Algorithm;
use rsauthnz::id::Id;
use rsauthnz::limits::Limits;
use rsauthnz::oidc::{
    ClientAuth, Config, DISCOVERY_BYTES_MAX, Error, Fetched, Issuer, Jar, Jarm, Metadata, Par, Refresh, RelyingParty,
    ResponseMode, Security, TokenBinding,
};
use rsauthnz::trust::Freshness;
use rsauthnz_fuzz::{KEY_SET_BYTES_MAX, now};

/// The issuer of the seeds.
const ISSUER: &str = "https://a.example";

/// The discovery document of the key-set inputs.
const DISCOVERY: &[u8] = br#"{"issuer":"https://a.example","authorization_endpoint":"https://a.example/authorize","token_endpoint":"https://a.example/token","jwks_uri":"https://keys.a.example/jwks","response_types_supported":["code"],"id_token_signing_alg_values_supported":["EdDSA"]}"#;

/// The relying party with one issuer of discovered metadata.
fn relying_party() -> RelyingParty {
    let config = Config {
        issuer: ISSUER,
        client_id: "client-a",
        security: Security {
            client_auth: ClientAuth::Basic("secret a"),
            token_binding: TokenBinding::Off,
            par: Par::Off,
            jar: Jar::Off,
            jarm: Jarm::Off,
        },
        redirect_uri: "https://app.example/oidc/a",
        response_mode: ResponseMode::Query,
        algorithms: &[Algorithm::Ed25519],
        metadata: Metadata::Discovery(Freshness {
            max_age: Duration::from_secs(3600),
            uncertainty: Duration::from_secs(5),
            propagation: Duration::from_secs(3605),
            retry: Duration::from_secs(60),
        }),
    };
    let issuer = Issuer::new(&config, Limits::default()).expect("a configuration of the target");
    let authority = Id::new("acme", "oidc").expect("an identifier");
    RelyingParty::new(authority, vec![issuer], Limits::default()).expect("a relying party")
}

/// Installs `body` as the next document that the relying party fetches.
fn install(rp: &mut RelyingParty, body: &[u8]) -> Result<(), Error> {
    let Ok(Refresh::Fetch(fetch)) = rp.refresh(ISSUER, now()) else {
        return Err(Error::Issuer);
    };
    rp.install(
        fetch,
        Ok(Fetched {
            presented: None,
            status: 200,
            body,
        }),
        now(),
    )
}

fuzz_target!(|input: &[u8]| {
    let Some((&select, body)) = input.split_first() else {
        return;
    };
    let mut rp = relying_party();
    if select & 1 == 0 {
        let installed = install(&mut rp, body);
        if body.len() > DISCOVERY_BYTES_MAX {
            assert!(
                matches!(installed, Err(Error::Document)),
                "a discovery document over the bound passed its limit"
            );
        }
    } else {
        install(&mut rp, DISCOVERY).expect("the discovery document of the target");
        let installed = install(&mut rp, body);
        if body.len() > KEY_SET_BYTES_MAX {
            assert!(installed.is_err(), "a key set over the bound passed its limit");
        }
    }
});
