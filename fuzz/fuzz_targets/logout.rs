//! Exercise both the form reader and the signed logout claims with a fixed provider.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use rsauthnz::crypto::Algorithm;
use rsauthnz::limits::Limits;
use rsauthnz::oidc::{
    ClientAuth, Config, IssParameter, Issuer, Jar, Jarm, LOGOUT_BYTES_MAX, Metadata, Par, ResponseMode, Security,
    TokenBinding,
};
use rsauthnz_fuzz::{now, signed};

static PROVIDER: LazyLock<Issuer> = LazyLock::new(|| {
    let config = Config {
        issuer: "https://a.example",
        client_id: "client-a",
        security: Security {
            client_auth: ClientAuth::Basic("secret"),
            token_binding: TokenBinding::Off,
            par: Par::Off,
            jar: Jar::Off,
            jarm: Jarm::Off,
        },
        redirect_uri: "https://app.example/oidc/a",
        verification: rsauthnz::oidc::Verification::Recent,
        response_mode: ResponseMode::Query,
        algorithms: &[Algorithm::Ed25519],
        metadata: Metadata::Static {
            authorization_endpoint: "https://a.example/auth",
            token_endpoint: "https://a.example/token",
            pushed_authorization_request_endpoint: None,
            end_session_endpoint: None,
            backchannel_logout_supported: true,
            iss_parameter: IssParameter::Required,
            key_set: include_bytes!("../seeds/jose/key-set"),
        },
    };
    Issuer::new(&config, Limits::default()).expect("the fixed issuer")
});

fuzz_target!(|body: &[u8]| {
    let checked = PROVIDER.verify_logout(body, now());
    if body.len() > LOGOUT_BYTES_MAX {
        assert!(checked.is_err(), "accepted an oversized logout form");
    }
    if body.first() == Some(&b'{')
        && let Some(jwt) = signed(Some("logout+jwt"), body)
    {
        let _ = PROVIDER.verify_logout(format!("logout_token={jwt}").as_bytes(), now());
    }
});
