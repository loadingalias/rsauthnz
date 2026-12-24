//! A provider with static keys, a `form_post` callback at `/provider/callback/b`, and bearer tokens.

use rsauthnz::crypto::Algorithm;
use rsauthnz::oidc::{
    ClientAuth, Config, IssParameter, Jar, Jarm, Metadata, Par, ResponseMode, Security, TokenBinding, Verification,
};
use rscodec::base64::Profile::Url;
use rscrypto::auth::Ed25519SecretKey;

pub(crate) const B: &str = "https://b.example";

pub(crate) fn b64(bytes: &[u8]) -> String {
    let mut out = vec![0; Url.encoded_len(bytes.len()).expect("a length")];
    Url.encode(bytes, &mut out).expect("base64url");
    String::from_utf8(out).expect("ASCII")
}

/// The key set of the key of `seed`.
pub(crate) fn set(seed: u8) -> String {
    let x = b64(&Ed25519SecretKey::from_bytes([seed; 32]).public_key().to_bytes());
    format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k{seed}","x":"{x}"}}]}}"#)
}

/// The configuration of the provider with the keys `key_set`.
pub(crate) fn config(key_set: &str) -> Config<'_> {
    Config {
        issuer: B,
        client_id: "app",
        redirect_uri: "https://app.example/provider/callback/b",
        verification: Verification::Recent,
        response_mode: ResponseMode::FormPost,
        security: Security {
            client_auth: ClientAuth::Basic("secret"),
            par: Par::Off,
            token_binding: TokenBinding::Off,
            jar: Jar::Off,
            jarm: Jarm::Off,
        },
        algorithms: &[Algorithm::Ed25519],
        metadata: Metadata::Static {
            authorization_endpoint: "https://b.example/auth",
            token_endpoint: "https://b.example/token",
            pushed_authorization_request_endpoint: None,
            end_session_endpoint: Some("https://b.example/logout"),
            backchannel_logout_supported: true,
            iss_parameter: IssParameter::Required,
            key_set: key_set.as_bytes(),
        },
    }
}

pub(crate) fn id_token(issuer: &str, seed: u8, nonce: &str, now: u64, sid: Option<&str>) -> String {
    let session = sid.map_or_else(String::new, |sid| format!(r#","sid":"{sid}""#));
    let claims = format!(
        r#"{{"iss":"{issuer}","aud":"app","sub":"user","iat":{now},"auth_time":{now},"exp":{},"nonce":"{nonce}"{session}}}"#,
        now + 300
    );
    signed(seed, &claims)
}

pub(crate) fn signed(seed: u8, claims: &str) -> String {
    let header = format!(r#"{{"alg":"EdDSA","kid":"k{seed}"}}"#);
    let input = format!("{}.{}", b64(header.as_bytes()), b64(claims.as_bytes()));
    let key = Ed25519SecretKey::from_bytes([seed; 32]);
    rsauthnz::jose::compact(&input, &key.sign(input.as_bytes()).to_bytes())
}

/// The value of the form parameter `name` in `text`.
pub(crate) fn field(text: &str, name: &str) -> String {
    let (_, value) = text.split_once(&format!("{name}=")).expect("parameter");
    value.split(['&', '"']).next().expect("value").to_owned()
}
