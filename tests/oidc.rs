//! The OpenID Connect relying-party engine: a login transaction, its callback, the token request, and the
//! verification of the ID token, against two providers whose keys the tests hold. Issuer A answers in the query and
//! advertises the `iss` response parameter. Issuer B answers with form_post and does not advertise it. Each issuer
//! with static metadata turns the FAPI 2.0 protections off, and the FAPI 2.0 tests run issuer A with discovery and
//! the client keys of a file custody.

#![cfg(all(feature = "native-custody", any(target_os = "linux", target_os = "macos", windows)))]

#[path = "oidc/federation.rs"]
mod federation;
#[path = "oidc/foundation.rs"]
mod foundation;
#[path = "oidc/native.rs"]
mod native;
#[path = "oidc/profiles.rs"]
mod profiles;
#[path = "oidc/tls.rs"]
mod tls;

use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;

use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody as _, FileCustody, Handle, Isolation, KeyId};
use rsauthnz::id::{Id, Principal, Workload};
use rsauthnz::jose;
use rsauthnz::limits::{Limits, SignatureBudget};
use rsauthnz::oidc::{
    Authorization, Binding, Callback, ClientAuth, Config, DISCOVERY_BYTES_MAX, Error, Exchange, Federated, Fetch,
    FetchError, Fetched, Intent, IssParameter, Issuer, Jar, Jarm, LOGIN_LIFETIME, Metadata, Par, Protection, Pushed,
    Refresh, RelyingParty, Request, ResponseMode, Security, TokenBinding,
};
use rsauthnz::store::driver::{Answer, Driver, Plan};
use rsauthnz::store::{Profile, Store as _};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::{Outcome, Proposal};
use rsauthnz::trust::{self, Freshness};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rscodec::base64::Profile::{Standard, Url};
use rscrypto::ChaCha20Rng;
use rscrypto::auth::{EcdsaP256SecretKey, Ed25519SecretKey};

const START: u64 = 1_800_000_000;
const A: &str = "https://a.example";
const B: &str = "https://b.example";
const REDIRECT_A: &str = "https://app.example/oidc/a";
const REDIRECT_B: &str = "https://app.example/oidc/b";

/// The reading at `seconds` past [`START`], with an uncertainty of one second.
fn at(seconds: u64) -> Reading {
    Reading::new(
        Duration::from_secs(START + seconds),
        Some(Duration::from_secs(1)),
        ReadingSource::Caller,
    )
}

/// The output of `future`. The futures of the memory binding are ready at their first poll.
fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the memory binding does no I/O"),
    }
}

fn b64(bytes: &[u8]) -> String {
    let mut out = vec![0; Url.encoded_len(bytes.len()).expect("a length")];
    let text = Url.encode(bytes, &mut out).expect("base64url");
    String::from_utf8(text.to_vec()).expect("ASCII")
}

/// The signing key of the provider of `issuer`, and its JWK.
fn provider(issuer: &str) -> (Ed25519SecretKey, String) {
    let key = Ed25519SecretKey::from_bytes(if issuer == A { [1; 32] } else { [2; 32] });
    let x = b64(&key.public_key().to_bytes());
    (key, format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}"#))
}

/// The client protections of a client secret, with each FAPI 2.0 protection turned off.
fn downgraded(client_auth: ClientAuth<'_>) -> Security<'_> {
    Security {
        client_auth,
        token_binding: TokenBinding::Off,
        par: Par::Off,
        jar: Jar::Off,
        jarm: Jarm::Off,
    }
}

/// The configuration of issuer A or B, with the ID token algorithms `algorithms` and the key set `set`.
fn config<'a>(issuer: &'a str, algorithms: &'a [Algorithm], set: &'a str) -> Config<'a> {
    let a = issuer == A;
    Config {
        issuer,
        client_id: if a { "client-a" } else { "client-b" },
        security: downgraded(if a {
            ClientAuth::Basic("secret a")
        } else {
            ClientAuth::Post("secret-b")
        }),
        redirect_uri: if a { REDIRECT_A } else { REDIRECT_B },
        verification: rsauthnz::oidc::Verification::Recent,
        response_mode: if a { ResponseMode::Query } else { ResponseMode::FormPost },
        algorithms,
        metadata: Metadata::Static {
            authorization_endpoint: if a {
                "https://a.example/authorize"
            } else {
                "https://b.example/auth?tenant=1"
            },
            token_endpoint: if a {
                "https://a.example/token"
            } else {
                "https://b.example/token"
            },
            pushed_authorization_request_endpoint: None,
            end_session_endpoint: None,
            backchannel_logout_supported: a,
            iss_parameter: if a {
                IssParameter::Required
            } else {
                IssParameter::Optional
            },
            key_set: set.as_bytes(),
        },
    }
}

fn issuer(issuer: &str) -> Issuer {
    let set = format!(r#"{{"keys":[{}]}}"#, provider(issuer).1);
    Issuer::new(&config(issuer, &[Algorithm::Ed25519], &set), Limits::default()).expect("an issuer")
}

/// The memory binding, the commit driver on it, the relying party of issuers A and B, and the file custody of the client
/// keys.
struct World {
    memory: Memory,
    driver: Driver,
    rp: RelyingParty,
    custody: FileCustody,
    random: ChaCha20Rng,
}

/// The directory of the file custody of the test process.
fn custody_dir() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("rsauthnz-oidc-{}", std::process::id()))
}

/// The file custody of the test process, which holds the client keys.
fn custody() -> FileCustody {
    let dir = custody_dir();
    std::fs::create_dir_all(&dir).expect("the directory of the custody");
    FileCustody::open(&dir, Isolation::User).expect("a file custody")
}

/// The client key `id` of `algorithm` in the file custody of the test process.
fn client_key(id: &[u8; 16], algorithm: Algorithm) -> Handle {
    let mut random = ChaCha20Rng::from_seed([9; 32]);
    ready(custody().key(KeyId::from_bytes(*id), algorithm, &mut random)).expect("a client key")
}

/// The value of the parameter `name` of the form `form`, decoded, or `None`.
fn field(form: &str, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    let value = form.split('&').find_map(|pair| pair.strip_prefix(&prefix))?;
    let mut out = Vec::new();
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        out.push(match byte {
            b'+' => b' ',
            b'%' => {
                let hex = [bytes.next()?, bytes.next()?];
                u8::from_str_radix(core::str::from_utf8(&hex).ok()?, 16).ok()?
            }
            byte => byte,
        });
    }
    String::from_utf8(out).ok()
}

/// A started login: its binding, and the parameters of its authorization request.
struct Started {
    binding: Binding,
    url: String,
}

impl Started {
    /// The value of the parameter `name` of the authorization request.
    fn param(&self, name: &str) -> String {
        let (_, query) = self.url.split_once('?').expect("a query");
        field(query, name).unwrap_or_else(|| panic!("no parameter {name}"))
    }
}

impl Drop for World {
    fn drop(&mut self) {
        // Each test runs in its own process, so no other test uses the directory.
        std::fs::remove_dir_all(custody_dir()).unwrap_or_default();
    }
}

impl World {
    fn new() -> Self {
        Self::with(vec![issuer(A), issuer(B)])
    }

    fn with(issuers: Vec<Issuer>) -> Self {
        let memory = Memory::new(Schedule::None);
        let driver = Driver::new(
            Profile::new(memory.declaration()).expect("a profile"),
            Limits::default(),
            &mut ChaCha20Rng::from_seed([17; 32]),
        )
        .expect("a driver");
        let rp = RelyingParty::new(
            Id::new("acme", "oidc").expect("an identifier"),
            issuers,
            Limits::default(),
        )
        .expect("a relying party");
        let mut world = Self {
            memory,
            driver,
            rp,
            custody: custody(),
            random: ChaCha20Rng::from_seed([5; 32]),
        };
        world.driver.start(at(0));
        world.run();
        world
    }

    fn run(&mut self) {
        ready(self.driver.run(&mut self.memory)).expect("the driver takes the output");
    }

    fn commit(&mut self, proposal: Proposal, plan: Plan) -> Outcome {
        let ticket = self.driver.submit(proposal, plan).expect("a submission");
        self.run();
        match self.driver.take(ticket) {
            Some(Answer::Outcome(outcome)) => outcome,
            answer => panic!("the commit gave {answer:?}"),
        }
    }

    /// Commits a login with `issuer` at `seconds`, which asks for an authentication no older than `max_age`, and gives
    /// its binding and its authorization request.
    fn authorize(&mut self, issuer: &str, max_age: Option<Duration>, seconds: u64) -> (Binding, Authorization) {
        let site = Principal::Workload(Id::<Workload>::new("acme", "app").expect("an identifier"));
        let start = self.rp.start(
            issuer,
            Intent::SignIn(site),
            max_age,
            &self.custody,
            at(seconds),
            &mut self.random,
        );
        let (proposal, plan, login) = ready(start).expect("a start");
        let outcome = self.commit(proposal, plan);
        login.release(&outcome).expect("an accepted start")
    }

    /// Commits a login with `issuer` at `seconds` whose browser goes to the authorization endpoint at once.
    fn start(&mut self, issuer: &str, max_age: Option<Duration>, seconds: u64) -> Started {
        let (binding, Authorization::Redirect(url)) = self.authorize(issuer, max_age, seconds) else {
            panic!("a request in the address");
        };
        Started { binding, url }
    }

    fn fedcm_start(&mut self) -> (Binding, String) {
        self.rp.enable_fedcm(A, "https://a.example/fedcm.json").unwrap();
        let site = Principal::Workload(Id::<Workload>::new("acme", "app").unwrap());
        let (proposal, plan, login) = self
            .rp
            .start_fedcm(A, site, Some(Duration::from_secs(60)), at(10), &mut self.random)
            .unwrap();
        let (binding, options) = login.release(&self.commit(proposal, plan)).unwrap();
        (binding, options.nonce.into())
    }

    fn fedcm_finish(&mut self, binding: &Binding, token: &str) -> Result<Federated, Error> {
        ready(self.rp.fedcm(&mut self.memory, binding, at(20)))
            .expect("an open FedCM transaction")
            .finish(token, at(20))
            .map(|sign_in| sign_in.evidence().clone())
    }

    /// The first token request of `exchange` at `seconds`.
    fn request(&mut self, exchange: &mut Exchange, seconds: u64) -> Request {
        ready(exchange.request(&self.rp, None, &self.custody, at(seconds), &mut self.random)).expect("a token request")
    }

    fn callback(
        &mut self,
        redirect_uri: &str,
        callback: Callback<'_>,
        binding: &Binding,
        seconds: u64,
    ) -> Result<Exchange, Error> {
        let callback = self
            .rp
            .callback(&mut self.memory, redirect_uri, callback, binding, at(seconds));
        ready(callback).map_err(|failure| match failure {
            rsauthnz::oidc::Failure::Refused(error) => error,
            rsauthnz::oidc::Failure::Store(error) => panic!("the read failed: {error:?}"),
        })
    }

    /// The callback of issuer A for `login`, with the code `code-a`, at `seconds`, and its token request.
    fn callback_a(&mut self, login: &Started, seconds: u64) -> Result<Exchange, Error> {
        let query = format!("code=code-a&state={}&iss=https%3A%2F%2Fa.example", login.param("state"));
        let mut exchange = self.callback(REDIRECT_A, Callback::Query(&query), &login.binding, seconds)?;
        self.request(&mut exchange, seconds);
        Ok(exchange)
    }
}

/// The claims of a valid ID token of issuer A for `login` at `seconds`: `sub`, `aud`, `iat`, `exp`, `nonce`,
/// `auth_time`, `acr`, `amr`, and an `email`, which no evidence takes.
fn claims(login: &Started, seconds: u64) -> serde_like::Claims {
    serde_like::Claims {
        iss: A.into(),
        sub: Some("248289761001".into()),
        aud: vec!["client-a".into()],
        azp: None,
        iat: START + seconds,
        exp: START + seconds + 300,
        nonce: Some(login.param("nonce")),
        auth_time: Some(START + seconds - 5),
    }
}

/// A small JSON writer of the claims of the tests.
mod serde_like {
    pub(super) struct Claims {
        pub(super) iss: String,
        pub(super) sub: Option<String>,
        pub(super) aud: Vec<String>,
        pub(super) azp: Option<String>,
        pub(super) iat: u64,
        pub(super) exp: u64,
        pub(super) nonce: Option<String>,
        pub(super) auth_time: Option<u64>,
    }

    impl Claims {
        pub(super) fn json(&self) -> String {
            let aud: Vec<String> = self.aud.iter().map(|aud| format!(r#""{aud}""#)).collect();
            let mut out = format!(
                r#"{{"iss":"{}","aud":[{}],"iat":{},"exp":{},"acr":"urn:mace:incommon:iap:silver","amr":["pwd","otp"],"email":"alice@example.com""#,
                self.iss,
                aud.join(","),
                self.iat,
                self.exp
            );
            for (name, value) in [("sub", &self.sub), ("azp", &self.azp), ("nonce", &self.nonce)] {
                if let Some(value) = value {
                    out.push_str(&format!(r#","{name}":"{value}""#));
                }
            }
            if let Some(auth_time) = self.auth_time {
                out.push_str(&format!(r#","auth_time":{auth_time}"#));
            }
            out.push('}');
            out
        }
    }
}

/// The ID token of `claims`, signed by `key`.
fn id_token(key: &Ed25519SecretKey, claims: &serde_like::Claims) -> String {
    let input = jose::signing_input(Algorithm::Ed25519, None, None, claims.json().as_bytes()).expect("an input");
    jose::compact(&input, &key.sign(input.as_bytes()).to_bytes())
}

#[test]
fn logout_requires_a_signed_short_lived_event_for_this_issuer_and_client() {
    const CLAIMS: &str = r#"{"iss":"https://a.example","aud":"client-a","sid":"browser","iat":1800000000,"exp":1800000300,"jti":"one","events":{"http://schemas.openid.net/event/backchannel-logout":{}}}"#;
    let a = issuer(A);
    let signed = |provider_id: &str, typ: &str, claims: &str| {
        let input = jose::signing_input(Algorithm::Ed25519, None, Some(typ), claims.as_bytes()).unwrap();
        let token = jose::compact(&input, &provider(provider_id).0.sign(input.as_bytes()).to_bytes());
        format!("logout_token={token}")
    };
    let valid = signed(A, "logout+jwt", CLAIMS);
    let check = |body: &str| a.verify_logout(body.as_bytes(), at(100));
    check(&valid).expect("a valid session-only event");
    assert_eq!(
        issuer(B).verify_logout(valid.as_bytes(), at(100)).unwrap_err(),
        Error::LogoutUnavailable
    );
    a.verify_logout(valid.as_bytes(), at(299)).unwrap_err();
    check(&signed(B, "logout+jwt", CLAIMS)).unwrap_err();
    check(&signed(A, "at+jwt", CLAIMS)).unwrap_err();
    check(&format!("{valid}&{valid}")).unwrap_err();
    for (from, to) in [
        ("a.example", "b.example"),
        ("client-a", "client-b"),
        ("backchannel-logout", "other"),
        (":{}", ":null"),
        ("1800000300", "1800000301"),
        ("1800000000", "1800000161"),
        (r#""one""#, r#""""#),
        (r#""jti""#, r#""other""#),
        (r#""sid""#, r#""other""#),
        (r#""browser""#, r#""""#),
        (r#""browser""#, r#""browser","nonce":null"#),
        (r#""browser""#, r#""browser","nonce":"extra""#),
    ] {
        let body = signed(A, "logout+jwt", &CLAIMS.replace(from, to));
        assert_eq!(check(&body).unwrap_err(), Error::Logout, "{from} to {to}");
    }
    let mut body = format!("{valid}&extension=");
    body.extend(core::iter::repeat_n('x', rsauthnz::oidc::LOGOUT_BYTES_MAX - body.len()));
    check(&body).expect("a form at the byte limit");
    body.push('x');
    assert_eq!(check(&body).unwrap_err(), Error::Logout);
}

/// The token response of the ID token `token`.
fn response(token: &str) -> String {
    format!(r#"{{"access_token":"at-1","token_type":"Bearer","expires_in":3600,"id_token":"{token}"}}"#)
}

/// The result of the finish of `exchange` with the response that the provider of A signs for `claims` at `seconds`.
fn finish(
    rp: &RelyingParty,
    exchange: &mut Exchange,
    claims: &serde_like::Claims,
    seconds: u64,
) -> Result<Federated, Error> {
    let body = response(&id_token(&provider(A).0, claims));
    let fetched = Fetched {
        presented: None,
        status: 200,
        body: body.as_bytes(),
    };
    exchange
        .finish(rp, Ok(fetched), at(seconds))
        .map(|sign_in| sign_in.evidence().clone())
}

#[test]
fn a_valid_callback_gives_evidence_with_exactly_the_verified_claims() {
    let mut world = World::new();
    let login = world.start(A, Some(Duration::from_secs(600)), 10);
    for (name, value) in [
        ("response_type", "code"),
        ("client_id", "client-a"),
        ("redirect_uri", REDIRECT_A),
        ("scope", "openid"),
        ("code_challenge_method", "S256"),
    ] {
        assert_eq!(login.param(name), value);
    }
    assert!(login.url.starts_with("https://a.example/authorize?response_type=code&"));
    assert_eq!(login.param("max_age"), "600");

    let query = format!("code=code-a&state={}&iss=https%3A%2F%2Fa.example", login.param("state"));
    let mut exchange = world
        .callback(REDIRECT_A, Callback::Query(&query), &login.binding, 20)
        .expect("a callback");
    let request = world.request(&mut exchange, 20);
    assert_eq!(request.url(), "https://a.example/token");
    assert_eq!(request.dpop(), None);
    // client_secret_basic: the base64 of the form encodings of the client ID and the secret.
    let mut basic = vec![0; Standard.encoded_len(17).expect("a length")];
    let basic = Standard
        .encode(b"client-a:secret+a", &mut basic)
        .expect("base64")
        .to_vec();
    assert_eq!(
        request.authorization(),
        Some([b"Basic ".as_slice(), &basic].concat().as_slice())
    );
    let body = core::str::from_utf8(request.body()).expect("ASCII");
    let verifier = body
        .split('&')
        .find_map(|pair| pair.strip_prefix("code_verifier="))
        .expect("a verifier");
    assert_eq!(
        body,
        format!(
            "grant_type=authorization_code&code=code-a&redirect_uri=https%3A%2F%2Fapp.example%2Foidc%2Fa&code_verifier={verifier}"
        )
    );
    // PKCE S256: the challenge of the request is the base64url of the SHA-256 digest of the verifier.
    assert_eq!(
        login.param("code_challenge"),
        b64(&rscrypto::Sha256::digest(verifier.as_bytes()))
    );

    let body = response(&id_token(&provider(A).0, &claims(&login, 19)));
    let fetched = Fetched {
        presented: None,
        status: 200,
        body: body.as_bytes(),
    };
    let sign_in = exchange.finish(&world.rp, Ok(fetched), at(20)).expect("a sign-in");
    assert_eq!(
        sign_in.evidence(),
        &Federated {
            assertion: rsauthnz::oidc::Assertion::IdToken,
            issuer: A.into(),
            subject: "248289761001".into(),
            sid: None,
            auth_time: Some(Duration::from_secs(START + 14)),
            acr: Some("urn:mace:incommon:iap:silver".into()),
            amr: vec!["pwd".into(), "otp".into()],
            protections: Vec::new(),
            time: at(20),
        }
    );
}

/// The mix-up defense: the issuer of a callback comes from its transaction. A response of issuer A that comes to the
/// redirect URI of a transaction of issuer B refuses before the code goes to the token endpoint of B, and so does a
/// response of A that has no `iss` while A advertises it.
#[test]
fn a_mix_up_callback_refuses_before_its_token_request() {
    let mut world = World::new();
    let login = world.start(B, None, 10);
    let form = format!("code=code-a&state={}&iss=https%3A%2F%2Fa.example", login.param("state"));
    assert_eq!(
        world
            .callback(REDIRECT_B, Callback::Form(form.as_bytes()), &login.binding, 20)
            .err(),
        Some(Error::Mixup)
    );
    // Issuer B does not advertise `iss`, so its own response with no `iss` passes.
    let form = format!("code=code-b&state={}", login.param("state"));
    let mut exchange = world
        .callback(REDIRECT_B, Callback::Form(form.as_bytes()), &login.binding, 20)
        .expect("a callback");
    let request = world.request(&mut exchange, 20);
    assert_eq!(request.url(), "https://b.example/token");
    assert!(
        core::str::from_utf8(request.body())
            .expect("ASCII")
            .ends_with("&client_id=client-b&client_secret=secret-b")
    );
    assert!(
        login
            .url
            .starts_with("https://b.example/auth?tenant=1&response_type=code&")
    );
    assert_eq!(login.param("response_mode"), "form_post");

    let login = world.start(A, None, 10);
    let query = format!("code=code-a&state={}", login.param("state"));
    assert_eq!(
        world
            .callback(REDIRECT_A, Callback::Query(&query), &login.binding, 20)
            .err(),
        Some(Error::Mixup)
    );
    // The response of A at the redirect URI of B refuses, also with the `iss` of A.
    let query = format!("{query}&iss=https%3A%2F%2Fa.example");
    assert_eq!(
        world
            .callback(REDIRECT_B, Callback::Query(&query), &login.binding, 20)
            .err(),
        Some(Error::RedirectUri)
    );
}

#[test]
fn each_wrong_claim_of_the_id_token_refuses_with_its_outcome() {
    let mut world = World::new();
    let login = world.start(A, Some(Duration::from_secs(60)), 10);
    let other = provider(B).0;
    let (binding, nonce) = world.fedcm_start();
    let fedcm_claims = || {
        let mut claims = claims(&login, 19);
        claims.nonce = Some(nonce.clone());
        claims
    };
    type Change = fn(&mut serde_like::Claims);
    let cases: [(&str, Change, Error); 13] = [
        ("no sub", |claims| claims.sub = None, Error::Claims),
        ("no auth_time", |claims| claims.auth_time = None, Error::AuthTime),
        ("nonce", |claims| claims.nonce = Some("another".into()), Error::Nonce),
        ("no nonce", |claims| claims.nonce = None, Error::Nonce),
        (
            "audience",
            |claims| claims.aud = vec!["client-b".into()],
            Error::IdToken(jose::Error::Audience),
        ),
        (
            "two audiences",
            |claims| claims.aud.push("client-b".into()),
            Error::AuthorizedParty,
        ),
        (
            "azp",
            |claims| claims.azp = Some("client-b".into()),
            Error::AuthorizedParty,
        ),
        (
            "untrusted audience with the client as azp",
            |claims| {
                claims.aud.push("client-b".into());
                claims.azp = Some("client-a".into());
            },
            Error::AuthorizedParty,
        ),
        (
            "expired",
            |claims| claims.exp = START + 20,
            Error::IdToken(jose::Error::Expired),
        ),
        (
            "issuer",
            |claims| claims.iss = B.into(),
            Error::IdToken(jose::Error::Issuer),
        ),
        // The start is the earliest time of its reading: 10 seconds, less its bound of 1.
        (
            "iat before the start",
            |claims| claims.iat = START + 9 - 61,
            Error::IssuedAt,
        ),
        (
            "future auth_time",
            |claims| claims.auth_time = Some(START + 21 + 61),
            Error::AuthTime,
        ),
        (
            "old auth_time",
            |claims| claims.auth_time = Some(START + 20 - 121),
            Error::AuthTime,
        ),
    ];
    for (name, change, expected) in cases {
        let mut claims = claims(&login, 19);
        change(&mut claims);
        let mut exchange = world.callback_a(&login, 20).expect("a callback");
        assert_eq!(finish(&world.rp, &mut exchange, &claims, 20), Err(expected), "{name}");
        let mut fedcm = fedcm_claims();
        change(&mut fedcm);
        let token = id_token(&provider(A).0, &fedcm);
        assert_eq!(world.fedcm_finish(&binding, &token), Err(expected), "FedCM {name}");
    }
    // The client as the only audience and the authorized party passes.
    let mut claims = self::claims(&login, 19);
    claims.azp = Some("client-a".into());
    let mut exchange = world.callback_a(&login, 20).expect("a callback");
    let evidence = finish(&world.rp, &mut exchange, &claims, 20).unwrap();
    claims.nonce = Some(nonce.clone());
    assert_eq!(
        world.fedcm_finish(&binding, &id_token(&provider(A).0, &claims)),
        Ok(evidence)
    );

    // A token of another key refuses at its signature.
    assert_eq!(
        world.fedcm_finish(&binding, &id_token(&other, &fedcm_claims())),
        Err(Error::IdToken(jose::Error::Signature))
    );
    let body = response(&id_token(&other, &self::claims(&login, 19)));
    let mut exchange = world.callback_a(&login, 20).expect("a callback");
    let fetched = Fetched {
        presented: None,
        status: 200,
        body: body.as_bytes(),
    };
    assert_eq!(
        exchange.finish(&world.rp, Ok(fetched), at(20)).err(),
        Some(Error::IdToken(jose::Error::Signature))
    );
}

/// The algorithm list comes from the trusted metadata of the issuer: an ID token of an algorithm outside it refuses,
/// also when the key set of the issuer holds its key.
#[test]
fn an_id_token_of_an_algorithm_outside_the_list_of_its_issuer_refuses() {
    let p256 = EcdsaP256SecretKey::from_bytes([3; 32]).expect("a P-256 scalar");
    let point = p256.public_key().to_sec1_bytes();
    let ec = format!(
        r#"{{"kty":"EC","crv":"P-256","x":"{}","y":"{}"}}"#,
        b64(&point[1..33]),
        b64(&point[33..])
    );
    let set = format!(r#"{{"keys":[{ec},{}]}}"#, provider(A).1);
    let only_es256 = Issuer::new(&config(A, &[Algorithm::Es256], &set), Limits::default()).expect("an issuer");
    let mut world = World::with(vec![only_es256]);
    let (binding, nonce) = world.fedcm_start();
    let mut fedcm = claims_with(nonce, 19);
    fedcm.auth_time = Some(START + 14);
    assert_eq!(
        world.fedcm_finish(&binding, &id_token(&provider(A).0, &fedcm)),
        Err(Error::IdToken(jose::Error::Algorithm))
    );
    let login = world.start(A, None, 10);
    let mut exchange = world.callback_a(&login, 20).expect("a callback");
    assert_eq!(
        finish(&world.rp, &mut exchange, &claims(&login, 19), 20),
        Err(Error::IdToken(jose::Error::Algorithm))
    );
}

#[test]
fn an_expired_transaction_refuses() {
    let mut world = World::new();
    let login = world.start(A, None, 10);
    assert_eq!(
        world.callback_a(&login, 10 + LOGIN_LIFETIME.as_secs()).err(),
        Some(Error::Expired)
    );
}

/// A fetch gives a complete body or a typed failure. A failure gives no evidence, and a complete JSON prefix with more
/// bytes after it is no token response.
#[test]
fn a_failed_token_fetch_gives_no_evidence_even_after_a_complete_json_prefix() {
    let mut world = World::new();
    let login = world.start(A, None, 10);
    let mut exchange = world.callback_a(&login, 20).expect("a callback");
    assert_eq!(
        exchange.finish(&world.rp, Err(FetchError::Truncated), at(20)).err(),
        Some(Error::Fetch(FetchError::Truncated))
    );

    let body = response(&id_token(&provider(A).0, &claims(&login, 19)));
    for (status, body) in [(200, format!("{body}{{")), (400, body)] {
        let mut exchange = world.callback_a(&login, 20).expect("a callback");
        let fetched = Fetched {
            presented: None,
            status,
            body: body.as_bytes(),
        };
        assert_eq!(
            exchange.finish(&world.rp, Ok(fetched), at(20)).err(),
            Some(Error::Token),
            "{status}"
        );
    }
}

/// The state of a response is the state of the binding of the browser that started the transaction, in the response
/// mode of its issuer, so a response in another browser or another mode refuses.
#[test]
fn a_callback_in_another_browser_or_mode_or_with_an_error_refuses() {
    let mut world = World::new();
    let login = world.start(A, None, 10);
    let other = world.start(A, None, 10);
    let query = format!("code=code-a&state={}&iss=https%3A%2F%2Fa.example", login.param("state"));
    for (callback, binding, expected) in [
        (Callback::Query(&query), &other.binding, Error::State),
        (Callback::Form(query.as_bytes()), &login.binding, Error::ResponseMode),
    ] {
        assert_eq!(world.callback(REDIRECT_A, callback, binding, 20).err(), Some(expected));
    }
    let denied = format!(
        "error=access_denied&state={}&iss=https%3A%2F%2Fa.example",
        login.param("state")
    );
    let twice = format!("{query}&code=code-b");
    for (query, expected) in [(denied, Error::Provider), (twice, Error::Malformed)] {
        assert_eq!(
            world
                .callback(REDIRECT_A, Callback::Query(&query), &login.binding, 20)
                .err(),
            Some(expected)
        );
    }
}

/// The PKCE verifier, the `state`, the `nonce`, the code, and the client secret never enter `Debug`.
#[test]
fn the_secrets_of_a_transaction_never_enter_debug() {
    let mut world = World::new();
    let login = world.start(A, None, 10);
    let (state, nonce) = (login.param("state"), login.param("nonce"));
    let binding = format!("{:?}", login.binding);
    let rp = format!("{:?}", world.rp);
    let query = format!("code=code-a&state={}&iss=https%3A%2F%2Fa.example", login.param("state"));
    let mut exchange = world
        .callback(REDIRECT_A, Callback::Query(&query), &login.binding, 20)
        .expect("a callback");
    let request = world.request(&mut exchange, 20);
    let body = core::str::from_utf8(request.body()).expect("ASCII").to_owned();
    let verifier = body.rsplit_once("code_verifier=").expect("a verifier").1.to_owned();
    let reply = Fetched {
        status: 200,
        body: b"provider-secret",
        presented: None,
    };
    assert!(!format!("{reply:?}").contains(&format!("{:?}", reply.body)));
    let output = format!("{exchange:?} {rp} {binding} {request:?}");
    for secret in [
        &state,
        &nonce,
        &verifier,
        &"code-a".to_owned(),
        &"secret".to_owned(),
        &b64(login.binding.as_bytes()),
    ] {
        assert!(!output.contains(secret.as_str()), "{secret}");
    }
}

/// Each issuer has its own redirect URI, so a response at a redirect URI names one issuer.
#[test]
fn a_relying_party_refuses_two_issuers_with_one_redirect_uri() {
    let set = format!(r#"{{"keys":[{}]}}"#, provider(B).1);
    let mut shared = config(B, &[Algorithm::Ed25519], &set);
    shared.redirect_uri = REDIRECT_A;
    let shared = Issuer::new(&shared, Limits::default()).expect("an issuer");
    let authority = Id::new("acme", "oidc").expect("an identifier");
    assert_eq!(
        RelyingParty::new(authority, vec![issuer(A), shared], Limits::default()).err(),
        Some(Error::Config)
    );
}

/// The times of discovery and of the key sets of the tests: each ends after one hour, and a fetch waits 60 seconds after
/// the start of the one before it.
const FRESHNESS: Freshness = Freshness::within(Duration::from_secs(3605), Duration::from_secs(5));

const JWKS_A: &str = "https://keys.a.example/jwks";

/// The discovery document of A that names `issuer`, with the JOSE names `algorithms`.
fn discovery(issuer: &str, algorithms: &str) -> String {
    format!(
        r#"{{"issuer":"{issuer}","authorization_endpoint":"https://a.example/authorize","token_endpoint":"https://a.example/token","jwks_uri":"{JWKS_A}","response_types_supported":["code"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":[{algorithms}],"authorization_response_iss_parameter_supported":true}}"#
    )
}

/// The Ed25519 key `k{seed}`.
fn key(seed: u8) -> Ed25519SecretKey {
    Ed25519SecretKey::from_bytes([seed; 32])
}

/// The JWK set of the Ed25519 keys of `seeds`, each with the `kid` `k{seed}`.
fn set(seeds: &[u8]) -> String {
    let keys: Vec<String> = seeds
        .iter()
        .map(|seed| {
            let x = b64(&key(*seed).public_key().to_bytes());
            format!(r#"{{"kty":"OKP","crv":"Ed25519","kid":"k{seed}","x":"{x}"}}"#)
        })
        .collect();
    format!(r#"{{"keys":[{}]}}"#, keys.join(","))
}

/// The ID token of `claims` with the header `header`, signed by `key`.
fn signed(key: &Ed25519SecretKey, header: &str, claims: &serde_like::Claims) -> String {
    let input = format!("{}.{}", b64(header.as_bytes()), b64(claims.json().as_bytes()));
    jose::compact(&input, &key.sign(input.as_bytes()).to_bytes())
}

/// Issuer A with discovery and the configured algorithms `algorithms`.
fn discovered(algorithms: &[Algorithm]) -> Issuer {
    let config = Config {
        issuer: A,
        client_id: "client-a",
        security: downgraded(ClientAuth::Basic("secret a")),
        redirect_uri: REDIRECT_A,
        verification: rsauthnz::oidc::Verification::Recent,
        response_mode: ResponseMode::Query,
        algorithms,
        metadata: Metadata::Discovery(FRESHNESS),
    };
    Issuer::new(&config, Limits::default()).expect("an issuer")
}

impl World {
    /// The fetch that A asks for at `seconds`, or the other answer of its refresh.
    fn due(&mut self, seconds: u64) -> Result<Fetch, Refresh> {
        match self.rp.refresh(A, at(seconds)).expect("a refresh") {
            Refresh::Fetch(fetch) => Ok(fetch),
            other => Err(other),
        }
    }

    /// Gives `body`, or `failure`, to `fetch` at `seconds`.
    fn give(&mut self, fetch: Fetch, body: Result<&str, FetchError>, seconds: u64) -> Result<(), Error> {
        let fetched = body.map(|body| Fetched {
            presented: None,
            status: 200,
            body: body.as_bytes(),
        });
        self.rp.install(fetch, fetched, at(seconds))
    }

    /// Installs the discovery document of A and the key set of `seeds` at `seconds`.
    fn discover(&mut self, seeds: &[u8], seconds: u64) {
        let fetch = self.due(seconds).expect("the fetch of the discovery document");
        assert_eq!(fetch.url(), "https://a.example/.well-known/openid-configuration");
        self.give(fetch, Ok(&discovery(A, r#""EdDSA","RS256""#)), seconds)
            .expect("the discovery document");
        let fetch = self.due(seconds).expect("the fetch of the key set");
        assert_eq!(fetch.url(), JWKS_A);
        self.give(fetch, Ok(&set(seeds)), seconds).expect("the key set");
    }

    /// The finish at `seconds` of a callback of `login` with the token response of `token`.
    fn finish_with(&mut self, login: &Started, token: &str, seconds: u64) -> Result<Federated, Error> {
        let mut exchange = self.callback_a(login, seconds)?;
        let body = response(token);
        let fetched = Fetched {
            presented: None,
            status: 200,
            body: body.as_bytes(),
        };
        exchange
            .finish(&self.rp, Ok(fetched), at(seconds))
            .map(|sign_in| sign_in.evidence().clone())
    }
}

/// Contract: metadata comes from discovery pinned to the configured issuer. A document that names another issuer
/// installs nothing, and the configured algorithms bound the ones that discovery names.
#[test]
fn discovery_for_another_issuer_installs_nothing_and_discovery_only_narrows_the_algorithms() {
    let mut world = World::with(vec![discovered(&[Algorithm::Ed25519, Algorithm::Es256])]);
    let fetch = world.due(0).expect("a fetch");
    assert_eq!(
        world.give(fetch, Ok(&discovery("https://evil.example", r#""EdDSA""#)), 0),
        Err(Error::Discovered)
    );
    let site = Principal::Workload(Id::<Workload>::new("acme", "app").expect("an identifier"));
    let refused = world
        .rp
        .start(A, Intent::SignIn(site), None, &world.custody, at(1), &mut world.random);
    assert!(matches!(ready(refused), Err(Error::Trust(trust::Error::Missing))));
    // The failed fetch waits for the retry time.
    assert!(matches!(world.due(30), Err(Refresh::Pending)));

    // A document with no configured algorithm installs nothing either.
    let fetch = world.due(60).expect("a fetch after the retry time");
    assert_eq!(
        world.give(fetch, Ok(&discovery(A, r#""RS256""#)), 60),
        Err(Error::Document)
    );

    // Discovery names EdDSA only, so an ES256 token refuses although the key set holds its P-256 key.
    let p256 = EcdsaP256SecretKey::from_bytes([3; 32]).expect("a P-256 scalar");
    let point = p256.public_key().to_sec1_bytes();
    let ec = format!(
        r#"{{"kty":"EC","crv":"P-256","kid":"p","x":"{}","y":"{}"}}"#,
        b64(&point[1..33]),
        b64(&point[33..])
    );
    let fetch = world.due(120).expect("a fetch after the retry time");
    world
        .give(fetch, Ok(&discovery(A, r#""EdDSA""#)), 120)
        .expect("a document");
    let fetch = world.due(120).expect("the fetch of the key set");
    let keys = format!(r#"{{"keys":[{ec}]}}"#);
    world.give(fetch, Ok(&keys), 120).expect("a key set");
    let login = world.start(A, None, 130);
    let claims = claims(&login, 131);
    let input = jose::signing_input(Algorithm::Es256, Some("p"), None, claims.json().as_bytes()).expect("an input");
    // The algorithm refuses before signature work, so the signature can be any bytes.
    let token = jose::compact(&input, &[0; 64]);
    assert_eq!(
        world.finish_with(&login, &token, 131),
        Err(Error::IdToken(jose::Error::Algorithm))
    );
}

/// Contract: a discovery document of `DISCOVERY_BYTES_MAX` bytes installs, and one byte more refuses.
#[test]
fn a_discovery_document_at_its_bound_installs_and_one_byte_more_refuses() {
    let mut world = World::with(vec![discovered(&[Algorithm::Ed25519])]);
    let document = discovery(A, r#""EdDSA""#);
    // JSON allows whitespace after the value, so the padding changes no member.
    let padded = |len: usize| format!("{document}{}", " ".repeat(len - document.len()));
    let fetch = world.due(0).expect("a fetch");
    assert_eq!(
        world.give(fetch, Ok(&padded(DISCOVERY_BYTES_MAX + 1)), 0),
        Err(Error::Document)
    );
    let fetch = world.due(60).expect("a fetch after the retry time");
    assert_eq!(world.give(fetch, Ok(&padded(DISCOVERY_BYTES_MAX)), 60), Ok(()));
}

#[test]
fn changing_jwks_uri_discards_old_keys_and_their_outstanding_fetch() {
    let mut world = World::with(vec![discovered(&[Algorithm::Ed25519])]);
    world.discover(&[1], 0);
    let Refresh::Fetch(old) = world.rp.unknown_key(A, at(1799)).expect("refresh") else {
        panic!("a fetch for the old address");
    };
    let metadata = world.due(1800).expect("metadata");
    let changed = discovery(A, r#""EdDSA""#).replace(JWKS_A, "https://new.example/keys");
    world.give(metadata, Ok(&changed), 1800).expect("valid metadata");
    let login = world.start(A, None, 1801);
    let jwt = signed(&key(1), r#"{"alg":"EdDSA","kid":"k1"}"#, &claims(&login, 1802));
    assert_eq!(
        world.finish_with(&login, &jwt, 1802),
        Err(Error::Trust(trust::Error::Missing))
    );
    let new = world.due(1802).expect("replacement keys");
    assert_eq!(new.url(), "https://new.example/keys");
    assert_eq!(
        world.give(old, Ok(&set(&[1])), 1802),
        Err(Error::Trust(trust::Error::Ticket))
    );
    world.give(new, Ok(&set(&[2])), 1802).expect("new keys");
    assert_eq!(world.finish_with(&login, &jwt, 1802), Err(Error::UnknownKey));
}

/// Contract: only a complete `200` body installs. A truncated, oversized, or invalid document leaves the installed
/// discovery document and key set, and a token of a key outside the set refuses. The refreshes at 1900, 1960, and 2020
/// fail the discovery document, the key set, and the discovery document again.
#[test]
fn a_failed_refresh_keeps_the_installed_documents_and_a_key_outside_the_set_refuses() {
    let mut world = World::with(vec![discovered(&[Algorithm::Ed25519])]);
    world.discover(&[1], 0);
    let login = world.start(A, None, 10);
    let header = |kid: &str| format!(r#"{{"alg":"EdDSA","kid":"{kid}"}}"#);
    // A key that is not in the set refuses, also after a refresh of the set.
    let outside = signed(&key(9), &header("k9"), &claims(&login, 11));
    assert_eq!(world.finish_with(&login, &outside, 11), Err(Error::UnknownKey));
    let Refresh::Fetch(fetch) = world.rp.unknown_key(A, at(70)).expect("a refresh") else {
        panic!("a fetch of the key set");
    };
    world.give(fetch, Ok(&set(&[1])), 70).expect("the same key set");
    assert_eq!(world.finish_with(&login, &outside, 71), Err(Error::UnknownKey));

    for (at_seconds, body) in [
        (1900, Err(FetchError::Truncated)),
        (1960, Err(FetchError::TooLarge)),
        (2020, Ok(r#"{"keys":[]}{"#)),
    ] {
        let fetch = world.due(at_seconds).expect("a due refresh");
        assert!(world.give(fetch, body, at_seconds).is_err(), "{body:?}");
    }
    let login = world.start(A, None, 2030);
    let valid_later = signed(&key(1), &header("k1"), &claims(&login, 2031));
    world.finish_with(&login, &valid_later, 2031).unwrap();
}

/// Contract: a flood of tokens with unknown keys makes at most one fetch in each retry time, and a rotation of the keys
/// of the provider verifies its first token within one retry time. The rotation installs once.
#[test]
fn a_key_rotation_installs_once_and_a_flood_of_unknown_keys_makes_one_fetch() {
    let mut world = World::with(vec![discovered(&[Algorithm::Ed25519])]);
    world.discover(&[1], 0);
    let login = world.start(A, None, 100);
    let rotated = signed(&key(2), r#"{"alg":"EdDSA","kid":"k2"}"#, &claims(&login, 101));
    assert_eq!(world.finish_with(&login, &rotated, 101), Err(Error::UnknownKey));
    let mut fetches = Vec::new();
    for _ in 0..50 {
        if let Refresh::Fetch(fetch) = world.rp.unknown_key(A, at(101)).expect("a refresh") {
            fetches.push(fetch);
        }
    }
    assert_eq!(fetches.len(), 1);
    let fetch = fetches.pop().expect("one fetch");
    assert_eq!(fetch.url(), JWKS_A);
    world.give(fetch, Ok(&set(&[1, 2])), 102).expect("the rotated key set");
    world.finish_with(&login, &rotated, 103).unwrap();
    // The next token of the new key verifies with no fetch.
    assert!(matches!(world.due(104), Err(Refresh::Fresh)));
    assert!(matches!(world.rp.unknown_key(A, at(104)), Ok(Refresh::Pending)));
    world.finish_with(&login, &rotated, 105).unwrap();
}

/// Contract: no address in a token selects a fetch. A token that names a key URL refuses, and a refresh fetches only the
/// `jwks_uri` of the pinned discovery document.
#[test]
fn a_key_url_in_a_token_selects_no_fetch() {
    let mut world = World::with(vec![discovered(&[Algorithm::Ed25519])]);
    world.discover(&[1], 0);
    let login = world.start(A, None, 100);
    let token = signed(
        &key(9),
        r#"{"alg":"EdDSA","kid":"k9","jku":"https://evil.example/keys"}"#,
        &claims(&login, 101),
    );
    assert_eq!(
        world.finish_with(&login, &token, 101),
        Err(Error::IdToken(jose::Error::Header))
    );
    let Refresh::Fetch(fetch) = world.rp.unknown_key(A, at(101)).expect("a refresh") else {
        panic!("a fetch of the key set");
    };
    assert_eq!(fetch.url(), JWKS_A);
}

/// The members of the FAPI 2.0 discovery document of A: each protection, with the JOSE names of the provider. A test
/// changes a member with `change`, or drops it with an empty value.
fn fapi_discovery(change: &[(&str, &str)]) -> String {
    let members = [
        ("issuer", format!(r#""{A}""#)),
        ("authorization_endpoint", r#""https://a.example/authorize""#.into()),
        ("token_endpoint", r#""https://a.example/token""#.into()),
        (
            "pushed_authorization_request_endpoint",
            r#""https://a.example/par""#.into(),
        ),
        ("jwks_uri", format!(r#""{JWKS_A}""#)),
        ("id_token_signing_alg_values_supported", r#"["EdDSA"]"#.into()),
        ("authorization_response_iss_parameter_supported", "true".into()),
        ("token_endpoint_auth_methods_supported", r#"["private_key_jwt"]"#.into()),
        (
            "token_endpoint_auth_signing_alg_values_supported",
            r#"["PS256","ES256","EdDSA","ML-DSA-65"]"#.into(),
        ),
        ("dpop_signing_alg_values_supported", r#"["ES256","ML-DSA-65"]"#.into()),
        (
            "request_object_signing_alg_values_supported",
            r#"["EdDSA","ML-DSA-65"]"#.into(),
        ),
        ("response_modes_supported", r#"["query","query.jwt"]"#.into()),
        ("authorization_signing_alg_values_supported", r#"["EdDSA"]"#.into()),
    ];
    let members: Vec<String> = members
        .into_iter()
        .filter_map(|(name, value)| {
            let value = change
                .iter()
                .find(|(changed, _)| *changed == name)
                .map_or(value, |(_, value)| (*value).to_owned());
            (!value.is_empty()).then(|| format!(r#""{name}":{value}"#))
        })
        .collect();
    format!("{{{}}}", members.join(","))
}

/// Issuer A with discovery, the client protections `security`, and the response mode `mode`.
fn fapi(security: Security<'_>) -> Issuer {
    let config = Config {
        issuer: A,
        client_id: "client-a",
        security,
        redirect_uri: REDIRECT_A,
        verification: rsauthnz::oidc::Verification::Recent,
        response_mode: ResponseMode::Query,
        algorithms: &[Algorithm::Ed25519],
        metadata: Metadata::Discovery(FRESHNESS),
    };
    Issuer::new(&config, Limits::default()).expect("an issuer")
}

impl World {
    /// Installs the discovery document `document` of A and the key set of the key `k1` at `seconds`.
    fn discover_fapi(&mut self, document: &str, seconds: u64) -> Result<(), Error> {
        let fetch = self.due(seconds).expect("the fetch of the discovery document");
        self.give(fetch, Ok(document), seconds)?;
        let fetch = self.due(seconds).expect("the fetch of the key set");
        self.give(fetch, Ok(&set(&[1])), seconds)
    }

    /// Commits a login with A at `seconds`, and gives its binding and its pushed request.
    fn push(&mut self, seconds: u64) -> (Binding, Pushed) {
        let (binding, Authorization::Push(pushed)) = self.authorize(A, None, seconds) else {
            panic!("a pushed request");
        };
        (binding, pushed)
    }
}

/// The verified claims of the JWT `token` of the client key `key` for the audience A, as a provider checks a client
/// assertion or a request object: the issuer is the client, and the `kid` names the key in the registered key set.
fn client_jwt(key: &Handle, token: &str, seconds: u64) -> jose::Jwt {
    let registered = jose::key_set(&[key]).expect("a key set");
    jose::Profile::new(key.algorithm(), jose::Kind::Jwt, "client-a", A, Limits::default())
        .and_then(|profile| profile.with_key_set(registered.as_bytes()))
        .and_then(|profile| profile.verify_jwt(token, at(seconds)))
        .expect("a JWT of the client key")
}

/// The base64url thumbprint of the key of the DPoP proof `proof` of a `POST` to the token endpoint of A, as a provider
/// checks it.
fn dpop_thumbprint(proof: &str, seconds: u64) -> String {
    let checked = jose::dpop::Proof::check(
        proof,
        "POST",
        "https://a.example/token",
        None,
        at(seconds),
        &mut SignatureBudget::new(&Limits::default()),
    )
    .expect("a proof of the DPoP key");
    b64(checked.thumbprint())
}

/// The token response of `token` with the token type `kind`, and a provider access token and refresh token.
fn typed_response(token: &str, kind: &str) -> String {
    format!(
        r#"{{"access_token":"provider-access-token","refresh_token":"provider-refresh-token","token_type":"{kind}","expires_in":3600,"id_token":"{token}"}}"#
    )
}

/// The claims of an ID token of A for the nonce `nonce` at `seconds`.
fn claims_with(nonce: String, seconds: u64) -> serde_like::Claims {
    serde_like::Claims {
        iss: A.into(),
        sub: Some("248289761001".into()),
        aud: vec!["client-a".into()],
        azp: None,
        iat: START + seconds,
        exp: START + seconds + 300,
        nonce: Some(nonce),
        auth_time: None,
    }
}

#[test]
fn fedcm_cannot_bypass_the_protected_code_flow() {
    let client = client_key(b"client-key-mldsa", Algorithm::MlDsa65);
    let dpop = client_key(b"dpop-key-es256..", Algorithm::Es256);
    let mut world = World::with(vec![fapi(Security::fapi2(&client, &dpop))]);
    assert_eq!(
        world.rp.enable_fedcm(A, "https://a.example/fedcm.json"),
        Err(Error::Config)
    );
}

/// Contract: against a provider with each protection, a sign-in of the FAPI 2.0 profile pushes its request with a
/// client assertion of the client key, the browser takes only the client ID and the `request_uri`, the token request
/// has a client assertion and a proof of the DPoP key that the request bound the code to, and the evidence names PAR,
/// `private_key_jwt`, and DPoP. A token that DPoP does not bind refuses. No proof and no assertion enters `Debug`.
#[test]
fn a_fapi2_sign_in_pushes_its_request_authenticates_by_the_client_key_and_binds_its_token_by_dpop() {
    let client = client_key(b"client-key-mldsa", Algorithm::MlDsa65);
    let dpop = client_key(b"dpop-key-es256..", Algorithm::Es256);
    let mut world = World::with(vec![fapi(Security::fapi2(&client, &dpop))]);
    world
        .discover_fapi(&fapi_discovery(&[]), 0)
        .expect("the discovery document");
    let (binding, pushed) = world.push(10);

    let request = pushed.request();
    assert_eq!(request.url(), "https://a.example/par");
    assert_eq!((request.authorization(), request.dpop()), (None, None));
    let body = core::str::from_utf8(request.body()).expect("ASCII").to_owned();
    assert_eq!(field(&body, "client_id").as_deref(), Some("client-a"));
    assert_eq!(
        field(&body, "client_assertion_type").as_deref(),
        Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
    );
    let assertion = field(&body, "client_assertion").expect("a client assertion");
    let jwt = client_jwt(&client, &assertion, 10);
    assert_eq!(jwt.claims().sub.as_deref(), Some("client-a"));
    assert_eq!(jwt.claims().exp, Some(START + 10 + 60));
    let jkt = field(&body, "dpop_jkt").expect("the code binds to the DPoP key");
    let state = field(&body, "state").expect("a state");
    let nonce = field(&body, "nonce").expect("a nonce");

    let answer = r#"{"request_uri":"urn:ietf:params:oauth:request_uri:6esc_11ACC5bwc014ltc14eY22c","expires_in":60}"#;
    let debug = format!("{pushed:?}");
    let url = pushed
        .finish(Ok(Fetched {
            presented: None,
            status: 201,
            body: answer.as_bytes(),
        }))
        .expect("the address of the browser");
    assert_eq!(
        url,
        "https://a.example/authorize?client_id=client-a&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3A6esc_11ACC5bwc014ltc14eY22c"
    );

    let query = format!("code=code-a&state={state}&iss=https%3A%2F%2Fa.example");
    let mut exchange = world
        .callback(REDIRECT_A, Callback::Query(&query), &binding, 20)
        .expect("a callback");
    let request = world.request(&mut exchange, 20);
    let body = core::str::from_utf8(request.body()).expect("ASCII").to_owned();
    assert_eq!(field(&body, "client_id").as_deref(), Some("client-a"));
    let token_assertion = field(&body, "client_assertion").expect("a client assertion");
    client_jwt(&client, &token_assertion, 20);
    let proof = request.dpop().expect("a DPoP proof").to_owned();
    assert_eq!(dpop_thumbprint(&proof, 20), jkt);
    let debug = format!("{debug} {request:?} {exchange:?} {:?}", world.rp);
    for secret in [&assertion, &token_assertion, &proof, &state, &"code-a".to_owned()] {
        assert!(!debug.contains(secret.as_str()), "{secret}");
    }

    let token = id_token(&key(1), &claims_with(nonce, 19));
    for (kind, expected) in [
        ("Bearer", Err(Error::Protection(Protection::Dpop))),
        (
            "DPoP",
            Ok(vec![Protection::Par, Protection::PrivateKeyJwt, Protection::Dpop]),
        ),
    ] {
        let body = typed_response(&token, kind);
        let fetched = Fetched {
            presented: None,
            status: 200,
            body: body.as_bytes(),
        };
        let finished = exchange.finish(&world.rp, Ok(fetched), at(20));
        assert_eq!(
            finished.map(|sign_in| sign_in.evidence().protections.clone()),
            expected,
            "{kind}"
        );
    }
    // Without API consent, the custody holds only the client keys. The store check is in `tests/passkey/federated.rs`.
    let files: Vec<Vec<u8>> = std::fs::read_dir(custody_dir())
        .expect("the custody directory")
        .map(|file| std::fs::read(file.expect("a file").path()).expect("a file of the custody"))
        .collect();
    assert_eq!(files.len(), 2, "the positive control: the client key and the DPoP key");
    for token in ["provider-access-token", "provider-refresh-token"] {
        assert!(
            !files
                .iter()
                .any(|file| file.windows(token.len()).any(|window| window == token.as_bytes()))
        );
    }
}

/// Contract: a provider that advertises PAR and then refuses the pushed request fails the sign-in with a typed outcome,
/// and the browser gets no address: the engine never sends the request in the address in its place.
#[test]
fn a_provider_that_advertises_par_and_refuses_it_fails_the_sign_in_with_no_request_in_the_address() {
    let client = client_key(b"client-key-es256", Algorithm::Es256);
    let dpop = client_key(b"dpop-key-es256..", Algorithm::Es256);
    let mut world = World::with(vec![fapi(Security::fapi2(&client, &dpop))]);
    world
        .discover_fapi(&fapi_discovery(&[]), 0)
        .expect("the discovery document");
    let refusal = r#"{"error":"invalid_request","error_description":"PAR is not available"}"#;
    for (status, body) in [
        (400, refusal),
        (200, r#"{"request_uri":"urn:x","expires_in":60}"#),
        (201, r#"{"expires_in":60}"#),
    ] {
        let (_, pushed) = world.push(10);
        let fetched = Fetched {
            presented: None,
            status,
            body: body.as_bytes(),
        };
        assert_eq!(
            pushed.finish(Ok(fetched)),
            Err(Error::Protection(Protection::Par)),
            "{status} {body}"
        );
    }
    let (_, pushed) = world.push(10);
    assert_eq!(
        pushed.finish(Err(FetchError::Deadline)),
        Err(Error::Fetch(FetchError::Deadline))
    );
}

/// Contract: metadata that lacks a protection of the profile refuses the issuer with the protection, until the
/// configuration turns it off. Discovery only confirms the algorithm of the configured key: a provider that takes
/// ES256 and not ML-DSA-65 refuses the ML-DSA-65 key, and never selects a classical key in its place.
#[test]
fn metadata_that_lacks_a_protection_refuses_the_issuer_and_never_selects_another_key_algorithm() {
    let client = client_key(b"client-key-mldsa", Algorithm::MlDsa65);
    let dpop = client_key(b"dpop-key-mldsa..", Algorithm::MlDsa65);
    let strict = Security::fapi2(&client, &dpop);
    for (change, protection) in [
        ([("pushed_authorization_request_endpoint", "")], Protection::Par),
        (
            [("token_endpoint_auth_methods_supported", r#"["client_secret_basic"]"#)],
            Protection::PrivateKeyJwt,
        ),
        (
            [(
                "token_endpoint_auth_signing_alg_values_supported",
                r#"["PS256","ES256"]"#,
            )],
            Protection::PrivateKeyJwt,
        ),
        ([("dpop_signing_alg_values_supported", "")], Protection::Dpop),
    ] {
        let mut world = World::with(vec![fapi(strict)]);
        let fetch = world.due(0).expect("a fetch");
        assert_eq!(
            world.give(fetch, Ok(&fapi_discovery(&change)), 0),
            Err(Error::Unsupported(protection)),
            "{change:?}"
        );
    }
    // The same document installs when the configuration turns the protection off.
    let off = Security {
        par: Par::Off,
        ..strict
    };
    let mut world = World::with(vec![fapi(off)]);
    let document = fapi_discovery(&[("pushed_authorization_request_endpoint", "")]);
    world.discover_fapi(&document, 0).expect("a downgraded issuer");
    let started = world.start(A, None, 10);
    assert!(
        started
            .url
            .starts_with("https://a.example/authorize?response_type=code&")
    );
    assert_eq!(started.param("dpop_jkt").len(), 43);
}

/// Contract: a provider can leave out the list of the algorithms of a client assertion (OpenID Connect Discovery 1.0,
/// section 3). Then the configured key signs the assertion.
#[test]
fn a_provider_with_no_list_of_assertion_algorithms_gets_the_assertion_of_the_configured_key() {
    let client = client_key(b"client-key-ed255", Algorithm::Ed25519);
    let dpop = client_key(b"dpop-key-es256..", Algorithm::Es256);
    let mut world = World::with(vec![fapi(Security::fapi2(&client, &dpop))]);
    let document = fapi_discovery(&[("token_endpoint_auth_signing_alg_values_supported", "")]);
    world.discover_fapi(&document, 0).expect("an issuer with no list");
    let (_, pushed) = world.push(10);
    let form = core::str::from_utf8(pushed.request().body()).expect("a form");
    client_jwt(&client, &field(form, "client_assertion").expect("an assertion"), 10);
}

/// Contract: a `use_dpop_nonce` refusal gives one more token request, whose proof holds the nonce. A second refusal,
/// and a second request with no refusal, give no more requests, so the code goes to the provider at most twice.
#[test]
fn a_use_dpop_nonce_refusal_gives_one_more_request_with_the_nonce() {
    let client = client_key(b"client-key-ed255", Algorithm::Ed25519);
    let dpop = client_key(b"dpop-key-ed255..", Algorithm::Ed25519);
    let mut world = World::with(vec![fapi(Security {
        par: Par::Off,
        ..Security::fapi2(&client, &dpop)
    })]);
    let document = fapi_discovery(&[("dpop_signing_alg_values_supported", r#"["EdDSA"]"#)]);
    world.discover_fapi(&document, 0).expect("the discovery document");
    let login = world.start(A, None, 10);
    let query = format!("code=code-a&state={}&iss=https%3A%2F%2Fa.example", login.param("state"));
    let mut exchange = world
        .callback(REDIRECT_A, Callback::Query(&query), &login.binding, 20)
        .expect("a callback");
    let first = world.request(&mut exchange, 20);
    assert_eq!(
        ready(exchange.request(&world.rp, None, &world.custody, at(20), &mut world.random)).err(),
        Some(Error::Requested)
    );
    let refusal =
        r#"{"error":"use_dpop_nonce","error_description":"Authorization server requires nonce in DPoP proof"}"#;
    let refused = || Fetched {
        presented: None,
        status: 400,
        body: refusal.as_bytes(),
    };
    assert_eq!(
        exchange.finish(&world.rp, Ok(refused()), at(20)).err(),
        Some(Error::DpopNonce)
    );
    let second = ready(exchange.request(
        &world.rp,
        Some("eyJ7S_zG.eyJH0-Z.HX4w-7v"),
        &world.custody,
        at(21),
        &mut world.random,
    ))
    .expect("one more request");
    let proof = second.dpop().expect("a proof");
    dpop_thumbprint(proof, 21);
    let payload = proof.split('.').nth(1).expect("claims");
    let mut claims = vec![0; Url.decoded_len(payload.as_bytes()).expect("base64url")];
    Url.decode(payload.as_bytes(), &mut claims).expect("base64url");
    let claims = String::from_utf8(claims).expect("JSON");
    assert!(claims.contains(r#""nonce":"eyJ7S_zG.eyJH0-Z.HX4w-7v""#), "{claims}");
    assert!(!first.dpop().expect("a proof").contains(payload));

    assert_eq!(
        exchange.finish(&world.rp, Ok(refused()), at(21)).err(),
        Some(Error::DpopNonce)
    );
    assert_eq!(
        ready(exchange.request(&world.rp, Some("another"), &world.custody, at(22), &mut world.random)).err(),
        Some(Error::Requested)
    );
}

/// Contract: with JAR and JARM, the pushed request is the client ID and a request object of the client key, and the
/// response is a JWT of the provider whose claims give the state and the code. A plain response refuses, and so does
/// a response of another key. The evidence names each protection that ran.
#[test]
fn a_signed_request_and_a_signed_response_run_and_a_plain_response_refuses() {
    let client = client_key(b"client-key-ed255", Algorithm::Ed25519);
    let dpop = client_key(b"dpop-key-es256..", Algorithm::Es256);
    let mut world = World::with(vec![fapi(Security {
        jar: Jar::Signed,
        jarm: Jarm::Signed,
        ..Security::fapi2(&client, &dpop)
    })]);
    world
        .discover_fapi(&fapi_discovery(&[]), 0)
        .expect("the discovery document");
    let (binding, pushed) = world.push(10);
    let body = core::str::from_utf8(pushed.request().body()).expect("ASCII").to_owned();
    assert_eq!(field(&body, "state"), None, "each parameter is in the request object");
    let object = client_jwt(&client, &field(&body, "request").expect("a request object"), 10);
    assert_eq!(object.jws().typ(), Some("oauth-authz-req+jwt"));
    let payload = core::str::from_utf8(object.jws().payload()).expect("JSON").to_owned();
    assert!(payload.contains(r#""response_mode":"jwt""#), "{payload}");
    assert!(payload.contains(r#""code_challenge_method":"S256""#), "{payload}");
    let quoted = |name: &str| {
        let (_, rest) = payload.split_once(&format!(r#""{name}":""#)).expect("a claim");
        rest.split('"').next().expect("a value").to_owned()
    };
    let (state, nonce) = (quoted("state"), quoted("nonce"));
    let answer = r#"{"request_uri":"urn:ietf:params:oauth:request_uri:jar","expires_in":60}"#;
    pushed
        .finish(Ok(Fetched {
            presented: None,
            status: 201,
            body: answer.as_bytes(),
        }))
        .expect("the address of the browser");

    let plain = format!("code=code-a&state={state}&iss=https%3A%2F%2Fa.example");
    assert_eq!(
        world.callback(REDIRECT_A, Callback::Query(&plain), &binding, 20).err(),
        Some(Error::Protection(Protection::Jarm))
    );
    let response = |signer: &Ed25519SecretKey, state: &str| {
        let claims = format!(
            r#"{{"iss":"{A}","aud":"client-a","exp":{},"state":"{state}","code":"code-a"}}"#,
            START + 80
        );
        let input = format!("{}.{}", b64(br#"{"alg":"EdDSA","kid":"k1"}"#), b64(claims.as_bytes()));
        format!(
            "response={}",
            jose::compact(&input, &signer.sign(input.as_bytes()).to_bytes())
        )
    };
    assert_eq!(
        world
            .callback(REDIRECT_A, Callback::Query(&response(&key(9), &state)), &binding, 20)
            .err(),
        Some(Error::Response(jose::Error::Signature))
    );
    assert_eq!(
        world
            .callback(REDIRECT_A, Callback::Query(&response(&key(1), "another")), &binding, 20)
            .err(),
        Some(Error::State)
    );
    let mut exchange = world
        .callback(REDIRECT_A, Callback::Query(&response(&key(1), &state)), &binding, 20)
        .expect("a signed response");
    world.request(&mut exchange, 20);
    let body = typed_response(&id_token(&key(1), &claims_with(nonce, 19)), "DPoP");
    let fetched = Fetched {
        presented: None,
        status: 200,
        body: body.as_bytes(),
    };
    let sign_in = exchange.finish(&world.rp, Ok(fetched), at(20)).expect("a sign-in");
    assert_eq!(
        sign_in.evidence().protections,
        [
            Protection::Par,
            Protection::PrivateKeyJwt,
            Protection::Dpop,
            Protection::Jar,
            Protection::Jarm
        ]
    );
}
