//! Exercise raw statements and signed JSON at each position in a direct chain.
#![no_main]

use core::time::Duration;
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Handle, KeyId};
use rsauthnz::id::Id;
use rsauthnz::jose;
use rsauthnz::limits::Limits;
use rsauthnz::oidc::{
    ClientAuth, Config, Federation, Fetched, Issuer, Jar, Jarm, Metadata, Par, Refresh, RelyingParty, ResponseMode,
    Security, TokenBinding, TrustAnchor,
};
use rsauthnz::trust::Freshness;
use rsauthnz_fuzz::{ISSUER, now, signed};

const OP: &str = "https://a.example";

fn sign(body: &[u8]) -> Option<String> {
    signed(Some("entity-statement+jwt"), body)
}

static LEAF: LazyLock<String> = LazyLock::new(|| sign(include_bytes!("../seeds/federation/leaf")).expect("leaf"));
static ANCHOR: LazyLock<String> = LazyLock::new(|| sign(include_bytes!("../seeds/federation/anchor")).expect("anchor"));

fn party() -> RelyingParty {
    let client = Handle::new(KeyId::from_bytes([1; 16]), Algorithm::Ed25519, &ISSUER).expect("client");
    let config = Config {
        issuer: OP,
        client_id: "https://app.example",
        security: Security {
            client_auth: ClientAuth::PrivateKeyJwt(&client),
            token_binding: TokenBinding::Off,
            par: Par::Pushed,
            jar: Jar::Off,
            jarm: Jarm::Off,
        },
        redirect_uri: "https://app.example/oidc/a",
        verification: rsauthnz::oidc::Verification::Recent,
        response_mode: ResponseMode::Query,
        algorithms: &[Algorithm::Ed25519],
        metadata: Metadata::Federation(Federation {
            freshness: Freshness {
                max_age: Duration::from_secs(3600),
                uncertainty: Duration::from_secs(5),
                propagation: Duration::from_secs(3605),
                retry: Duration::from_secs(60),
            },
            anchors: &[TrustAnchor {
                id: "https://root.example",
                key_set: include_bytes!("../seeds/jose/key-set"),
            }],
            intermediates: &[],
            algorithms: &[Algorithm::Ed25519],
        }),
    };
    let issuer = Issuer::new(&config, Limits::default()).expect("valid issuer");
    RelyingParty::new(
        Id::new("acme", "oidc").expect("authority"),
        vec![issuer],
        Limits::default(),
    )
    .expect("party")
}

fn install(party: &RelyingParty, body: &[u8]) -> bool {
    let Ok(Refresh::Fetch(fetch)) = party.refresh(OP, now()) else {
        return false;
    };
    party
        .install(
            fetch,
            Ok(Fetched {
                presented: None,
                status: 200,
                body,
            }),
            now(),
        )
        .is_ok()
}

fuzz_target!(|input: &[u8]| {
    let rp = party();
    let signed = (input.first() == Some(&b'{') && input.len() <= jose::TOKEN_BYTES_MAX)
        .then(|| sign(input))
        .flatten();
    let body = signed.as_ref().map_or(input, String::as_bytes);
    let accepted = install(&rp, body);
    if body.len() > jose::TOKEN_BYTES_MAX {
        assert!(!accepted, "oversized entity statement");
    } else if signed.is_some() {
        let rp = party();
        assert!(install(&rp, LEAF.as_bytes()));
        let _ = install(&rp, body);
        let rp = party();
        assert!(install(&rp, LEAF.as_bytes()) && install(&rp, ANCHOR.as_bytes()));
        let _ = install(&rp, body);
    }
});
