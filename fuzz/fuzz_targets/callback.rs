//! The callback of a login: `oidc::RelyingParty::callback` of an untrusted form, for an issuer of plain responses and
//! an issuer of signed responses (JARM). A form over `oidc::CALLBACK_BYTES_MAX` refuses with `Error::Malformed`. The
//! target also gives each input after the state of its login, and signs a JSON input as the claims of a response.
#![no_main]

use core::cell::RefCell;

use libfuzzer_sys::fuzz_target;
use rsauthnz::crypto::Algorithm;
use rsauthnz::limits::Limits;
use rsauthnz::oidc::{
    Binding, CALLBACK_BYTES_MAX, Callback, ClientAuth, Config, Error, Exchange, Failure, IssParameter, Issuer, Jar,
    Jarm, Metadata, Par, ResponseMode, Security, TokenBinding,
};
use rsauthnz_conformance::memory;
use rsauthnz_fuzz::{Site, now, parameter, ready, signed};

type Checked = Result<Exchange, Failure<memory::Error>>;

/// A committed login of an issuer: its redirect URI, its binding, and its state.
struct Login {
    redirect: &'static str,
    binding: Binding,
    state: String,
}

/// The relying party of an issuer of plain responses and an issuer of signed responses, with one login of each.
struct World {
    site: Site,
    plain: Login,
    signed: Login,
}

fn issuer(id: &str, redirect_uri: &str, jarm: Jarm) -> Issuer {
    let config = Config {
        issuer: id,
        client_id: "client-a",
        security: Security {
            client_auth: ClientAuth::Basic("secret"),
            token_binding: TokenBinding::Off,
            par: Par::Off,
            jar: Jar::Off,
            jarm,
        },
        redirect_uri,
        verification: rsauthnz::oidc::Verification::Recent,
        response_mode: ResponseMode::FormPost,
        algorithms: &[Algorithm::Ed25519],
        metadata: Metadata::Static {
            authorization_endpoint: "https://a.example/auth",
            token_endpoint: "https://a.example/token",
            pushed_authorization_request_endpoint: None,
            end_session_endpoint: None,
            backchannel_logout_supported: false,
            iss_parameter: IssParameter::Required,
            key_set: include_bytes!("../seeds/jose/key-set"),
        },
    };
    Issuer::new(&config, Limits::default()).expect("the fixed issuer")
}

impl World {
    /// The world, after each seed with a code gave its exchange.
    fn new() -> Self {
        const ISSUERS: [(&str, &str); 2] = [
            ("https://a.example", "https://app.example/oidc/a"),
            ("https://b.example", "https://app.example/oidc/b"),
        ];
        let mut site = Site::new(vec![
            issuer(ISSUERS[0].0, ISSUERS[0].1, Jarm::Off),
            issuer(ISSUERS[1].0, ISSUERS[1].1, Jarm::Signed),
        ]);
        let [plain, signed] = ISSUERS.map(|(issuer, redirect)| {
            let (binding, url) = site.login(issuer);
            Login {
                redirect,
                binding,
                state: parameter(&url, "state").into(),
            }
        });
        let mut world = Self { site, plain, signed };
        world
            .stated(include_bytes!("../seeds/callback/code"))
            .expect("the seed of a plain response");
        world
            .response(include_bytes!("../seeds/callback/response"))
            .expect("a token within its bound")
            .expect("the seed of a signed response");
        world
    }

    fn callback(site: &mut Site, login: &Login, form: &[u8]) -> Checked {
        let callback = Callback::Form(form);
        ready(
            site.rp
                .callback(&mut site.memory, login.redirect, callback, &login.binding, now()),
        )
    }

    /// The callback of the plain login with `form` after its state.
    fn stated(&mut self, form: &[u8]) -> Checked {
        let form = [b"state=", self.plain.state.as_bytes(), b"&", form].concat();
        Self::callback(&mut self.site, &self.plain, &form)
    }

    /// The callback of the signed login with the response that the provider signs for the JSON object `claims` and the
    /// state of the login. `None` if `claims` starts no object, or the response would pass its bound.
    fn response(&mut self, claims: &[u8]) -> Option<Checked> {
        let claims = [
            br#"{"state":""#,
            self.signed.state.as_bytes(),
            br#"","#,
            claims.strip_prefix(b"{")?,
        ]
        .concat();
        let form = format!("response={}", signed(None, &claims)?);
        Some(Self::callback(&mut self.site, &self.signed, form.as_bytes()))
    }
}

thread_local! {
    static WORLD: RefCell<World> = RefCell::new(World::new());
}

fuzz_target!(|input: &[u8]| {
    WORLD.with_borrow_mut(|world| {
        for login in [&world.plain, &world.signed] {
            let checked = World::callback(&mut world.site, login, input);
            if input.len() > CALLBACK_BYTES_MAX {
                assert!(
                    matches!(checked, Err(Failure::Refused(Error::Malformed))),
                    "a callback over the bound passed its limit"
                );
            }
        }
        let _ = world.stated(input);
        let _ = world.response(input);
    });
});
