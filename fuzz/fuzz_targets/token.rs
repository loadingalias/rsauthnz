//! The token response: `oidc::Exchange::finish` of an untrusted body, as the answer `200` and as the refusal `400` of
//! a token request with a DPoP proof. A body over `oidc::TOKEN_RESPONSE_BYTES_MAX` refuses with `Error::Token`. The
//! target also signs a JSON input as the claims of the ID token of a response, after the nonce of the login.
#![no_main]

use core::cell::RefCell;

use libfuzzer_sys::fuzz_target;
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Handle, KeyId};
use rsauthnz::limits::Limits;
use rsauthnz::oidc::{
    Callback, ClientAuth, Config, Error, Exchange, Fetched, IssParameter, Issuer, Jar, Jarm, Metadata, Par,
    RelyingParty, ResponseMode, Security, SignIn, TOKEN_RESPONSE_BYTES_MAX, TokenBinding,
};
use rsauthnz_fuzz::{ISSUER, Keys, Site, now, parameter, ready, signed};

const OP: &str = "https://a.example";
const REDIRECT: &str = "https://app.example/oidc/a";

/// The relying party, the exchange of a callback that sent its token request, and the nonce of its login.
struct World {
    rp: RelyingParty,
    exchange: Exchange,
    nonce: String,
}

impl World {
    /// The world, after the claims of the seed gave a sign-in.
    fn new() -> Self {
        let dpop = Handle::new(KeyId::from_bytes([1; 16]), Algorithm::Ed25519, &ISSUER).expect("a DPoP key");
        let config = Config {
            issuer: OP,
            client_id: "client-a",
            security: Security {
                client_auth: ClientAuth::Basic("secret"),
                token_binding: TokenBinding::Dpop(&dpop),
                par: Par::Off,
                jar: Jar::Off,
                jarm: Jarm::Off,
            },
            redirect_uri: REDIRECT,
            verification: rsauthnz::oidc::Verification::Recent,
            response_mode: ResponseMode::FormPost,
            algorithms: &[Algorithm::Ed25519],
            metadata: Metadata::Static {
                authorization_endpoint: "https://a.example/auth",
                token_endpoint: "https://a.example/token",
                pushed_authorization_request_endpoint: None,
                end_session_endpoint: None,
                backchannel_logout_supported: false,
                iss_parameter: IssParameter::Optional,
                key_set: include_bytes!("../seeds/jose/key-set"),
            },
        };
        let mut site = Site::new(vec![Issuer::new(&config, Limits::default()).expect("the fixed issuer")]);
        let (binding, url) = site.login(OP);
        let form = format!("code=code-a&state={}", parameter(&url, "state"));
        let callback = Callback::Form(form.as_bytes());
        let callback = site.rp.callback(&mut site.memory, REDIRECT, callback, &binding, now());
        let mut exchange = ready(callback).expect("a callback");
        ready(exchange.request(&site.rp, None, &Keys, now(), &mut site.random)).expect("a token request");
        let mut world = Self {
            rp: site.rp,
            exchange,
            nonce: parameter(&url, "nonce").into(),
        };
        world
            .signed(include_bytes!("../seeds/token/claims"))
            .expect("a token within its bound")
            .expect("the seed of the claims");
        world
    }

    fn finish(&mut self, status: u16, body: &[u8]) -> Result<SignIn, Error> {
        self.exchange.finish(
            &self.rp,
            Ok(Fetched {
                presented: None,
                status,
                body,
            }),
            now(),
        )
    }

    /// The finish of the response whose ID token the provider signs for the JSON object `claims` and the nonce of the
    /// login. `None` if `claims` starts no object, or the token would pass its bound.
    fn signed(&mut self, claims: &[u8]) -> Option<Result<SignIn, Error>> {
        let claims = [
            br#"{"nonce":""#,
            self.nonce.as_bytes(),
            br#"","#,
            claims.strip_prefix(b"{")?,
        ]
        .concat();
        let response = format!(r#"{{"token_type":"DPoP","id_token":"{}"}}"#, signed(None, &claims)?);
        Some(self.finish(200, response.as_bytes()))
    }
}

thread_local! {
    static WORLD: RefCell<World> = RefCell::new(World::new());
}

fuzz_target!(|body: &[u8]| {
    WORLD.with_borrow_mut(|world| {
        for status in [200, 400] {
            let finished = world.finish(status, body);
            if body.len() > TOKEN_RESPONSE_BYTES_MAX {
                assert!(
                    matches!(finished, Err(Error::Token)),
                    "a token response over the bound passed its limit"
                );
            }
        }
        let _ = world.signed(body);
    });
});
