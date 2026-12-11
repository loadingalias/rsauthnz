//! The journey of a backend in another process: with its workload credential, it gets the assertion keys of its
//! audience from the route set, and checks each assertion of a browser through a key rotation. A workload of another
//! audience, a stale proof, and a credential that the snapshot does not admit get no key.

// `cfg(test)` marks the shared test authenticator as test code for Clippy.
#[cfg(test)]
#[path = "../../../tests/passkey/authenticator.rs"]
#[expect(dead_code, reason = "the journey uses a part of the test authenticator of the core")]
mod authenticator;

use core::pin::pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::sync::{Arc, Mutex};

use authenticator::{Get, Passkey, Registration as Created};
use backend::Backend;
use http::{HeaderMap, HeaderValue, Request, StatusCode};
use rsauthnz::account::Name;
use rsauthnz::auth::Auth;
use rsauthnz::cbor::Value;
use rsauthnz::cose::{Key, PublicKey, TrustedKey};
use rsauthnz::credential::{Claims, Draft, Serial, Subject};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody, FileCustody, Handle, Isolation, KeyId};
use rsauthnz::id::{Audience, Authority, Id, Kind, Principal, Workload};
use rsauthnz::limits::{Limits, SignatureBudget};
use rsauthnz::session::assertion::Checked;
use rsauthnz::store::driver::{Answer, Driver, Plan};
use rsauthnz::store::{Profile, Store as _};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::{Audit, OperationId, Outcome, Proposal};
use rsauthnz::trust::{self, Freshness, Trust};
use rsauthnz::workload::{self, Ceiling, Issuer, Registration};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_http::{Problem, Routes};
use rscrypto::ChaCha20Rng;
use rscrypto::auth::{MlDsa65EcdsaP256, MlDsa65EcdsaP256SecretKey};

const ORIGIN: &str = "https://app.example";
const RP_ID: &str = "app.example";

/// A UTC midnight, where a key epoch starts, in milliseconds.
const MIDNIGHT: u64 = 1_800_057_600_000;

/// A snapshot ends 10 minutes after its issue, and a refresh is due after 5 minutes.
const FRESHNESS: Freshness = Freshness {
    max_age: Duration::from_secs(600),
    uncertainty: Duration::from_secs(2),
    propagation: Duration::from_secs(660),
    retry: Duration::from_secs(60),
};

/// The output of a future of the memory binding and of the route set in process, which is ready at its first poll.
fn ready<T>(future: impl Future<Output = T>) -> T {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
    .expect("the test does no I/O")
}

/// The reading of the site at the true time `ms`: the true time, with a bound of 100 ms.
fn site_reading(ms: u64) -> Reading {
    Reading::new(
        Duration::from_millis(ms),
        Some(Duration::from_millis(100)),
        ReadingSource::Caller,
    )
}

/// The reading of the backend at the true time `ms`. Its clock runs 1 s ahead with a bound of 1 s, so its latest time
/// is 2 s after the true time.
fn backend_reading(ms: u64) -> Reading {
    Reading::new(
        Duration::from_millis(ms + 1_000),
        Some(Duration::from_secs(1)),
        ReadingSource::Caller,
    )
}

fn id<T: Kind>(value: &str) -> Id<T> {
    Id::new("acme", value).expect("an identifier")
}

/// The assertion audience of the site.
fn app() -> Id<Audience> {
    id("app")
}

/// The authority of the snapshots, and the authority that issues the workload credentials.
fn domain() -> Id<Authority> {
    id("trust")
}

fn issuer_id() -> Id<Authority> {
    id("workload-issuer")
}

/// A composite key that rscrypto makes from `seed`, in place of custody.
struct Signer {
    public: Vec<u8>,
    secret: MlDsa65EcdsaP256SecretKey,
}

impl Signer {
    fn new(seed: u8) -> Self {
        let (public, secret) = MlDsa65EcdsaP256::generate_keypair(|out| {
            out.fill(seed);
            Ok(())
        })
        .expect("a key pair");
        Self {
            public: public.to_bytes().to_vec(),
            secret,
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature = self.secret.sign_deterministic(message, &[]).expect("a signature");
        signature.as_bytes().to_vec()
    }
}

/// The ML-DSA-65 + ECDSA P-256 public key of `bytes`.
fn public(bytes: &[u8]) -> PublicKey<'_> {
    PublicKey::MlDsa65EcdsaP256(bytes.try_into().expect("a composite public key"))
}

/// The workload authority: its store and commit driver, its issuer key, and the root of its snapshots.
struct WorkloadAuthority {
    memory: Memory,
    driver: Driver,
    issuer: Signer,
    root: Arc<Signer>,
}

impl WorkloadAuthority {
    /// The authority whose issuer has the audiences `acme:app` and `acme:deploy`, and which registers the workload
    /// `acme:backend` with the key `key`.
    fn new(key: &[u8], now: Reading) -> Self {
        let memory = Memory::new(Schedule::None);
        let profile = Profile::new(memory.declaration()).expect("a profile");
        let driver = Driver::new(profile, Limits::default(), &mut ChaCha20Rng::from_seed([16; 32]));
        let mut authority = Self {
            memory,
            driver: driver.expect("a driver"),
            issuer: Signer::new(1),
            root: Arc::new(Signer::new(2)),
        };
        authority.driver.start(now);
        ready(authority.driver.run(&mut authority.memory)).expect("a start");
        let ceiling = Ceiling {
            lifetime_max: Duration::from_secs(86_400),
            not_after: now.estimate() + Duration::from_secs(86_400),
        };
        let audiences = vec![app(), id("deploy")];
        let issuer = Issuer::new(issuer_id(), public(&authority.issuer.public), audiences, ceiling).expect("an issuer");
        let mut setup = proposal("setup", now);
        issuer
            .register(&mut setup, &mut authority.driver)
            .expect("the issuer record");
        let registration =
            Registration::register(&mut setup, id("backend"), public(key), &issuer, &mut authority.driver);
        registration.expect("the registration");
        assert!(matches!(authority.commit(setup), Outcome::Accepted(_)));
        authority
    }

    /// The workload credential of `workload` for `audience` with the `cnf` key `key`, which its commit releases.
    fn credential(&mut self, workload: &str, audience: Id<Audience>, key: &[u8], now: Reading) -> Vec<u8> {
        let serial = Serial(self.driver.allocate().expect("a serial"));
        let subject = Subject::Workload(id::<Workload>(workload));
        let expires = now.estimate() + Duration::from_secs(3_600);
        let claims = Claims::new(issuer_id(), audience, subject, workload::purpose(), serial, expires);
        let issuer = trusted(&self.issuer.public);
        let draft = Draft::credential(&issuer, &claims, Some(public(key)), now).expect("a draft");
        let signature = self.issuer.sign(&draft.to_be_signed());
        let mut issue = proposal(workload, now);
        draft.record(&mut issue).expect("the issuance record");
        let budget = &mut SignatureBudget::new(&Limits::default());
        issue
            .prepare(draft.finish(&signature, budget).expect("a credential"))
            .expect("a prepared credential");
        let receipt = match self.commit(issue) {
            Outcome::Accepted(receipt) => Some(receipt),
            _ => None,
        };
        receipt
            .expect("the issuance commits")
            .artifact()
            .expect("the credential")
            .to_vec()
    }

    fn commit(&mut self, proposal: Proposal) -> Outcome {
        let ticket = self.driver.submit(proposal, Plan::default()).expect("a ticket");
        ready(self.driver.run(&mut self.memory)).expect("a run");
        let outcome = match self.driver.take(ticket) {
            Some(Answer::Outcome(outcome)) => Some(outcome),
            _ => None,
        };
        outcome.expect("the commit gives its outcome")
    }
}

fn trusted(key: &[u8]) -> TrustedKey {
    let key = Key {
        kid: None,
        alg: None,
        public: public(key),
    };
    TrustedKey::new(Algorithm::MlDsa65EcdsaP256, &key).expect("a trusted key")
}

/// The handle of the snapshot root `root`.
fn root_handle(root: &Signer) -> Handle {
    Handle::new(KeyId::from_bytes([20; 16]), Algorithm::MlDsa65EcdsaP256, &root.public).expect("a root handle")
}

/// A proposal of the operator of the authority that writes its records.
fn proposal(name: &str, now: Reading) -> Proposal {
    let audit = Audit {
        actor: Principal::Human(id("operator")),
        action: id("records.write"),
        time: now,
    };
    let operation = OperationId::new(name.as_bytes()).expect("an operation");
    Proposal::new(operation, audit, &Value::Null, Limits::default()).expect("a proposal")
}

/// The site, the true time in milliseconds, the custody of the site secret and of the backend key, and the status of
/// each answer of the key route.
struct World {
    routes: Arc<Routes<Memory>>,
    time: Arc<AtomicU64>,
    custody: Arc<FileCustody>,
    key: Handle,
    authority: WorkloadAuthority,
    statuses: Answers,
    dir: std::path::PathBuf,
}

impl World {
    /// The site at the true time `start`, whose `Auth` trusts the snapshots of a new workload authority. Each fetch
    /// of a snapshot gets one that the authority issues at the time of the fetch.
    fn new(name: &str, start: u64) -> Self {
        let dir = std::env::temp_dir().join(format!("rsauthnz-backend-{name}-{}", std::process::id()));
        std::fs::create_dir(&dir).expect("a directory");
        let custody = Arc::new(FileCustody::open(&dir, Isolation::User).expect("a custody"));
        let mut random = ChaCha20Rng::from_seed([3; 32]);
        let key = custody.key(KeyId::from_bytes([3; 16]), Algorithm::MlDsa65EcdsaP256, &mut random);
        let key = ready(key).expect("the backend key");
        let time = Arc::new(AtomicU64::new(start));
        let authority = WorkloadAuthority::new(&key.public_key(), site_reading(start));
        let fetch = {
            let (memory, root, time) = (authority.memory.clone(), Arc::clone(&authority.root), Arc::clone(&time));
            move || {
                let (mut memory, now) = (memory.clone(), site_reading(time.load(Ordering::SeqCst)));
                let handle = root_handle(&root);
                let draft = ready(trust::Draft::read(
                    &mut memory,
                    &domain(),
                    &handle,
                    now,
                    Limits::default(),
                ));
                let draft = draft.expect("a snapshot draft");
                let budget = &mut SignatureBudget::new(&Limits::default());
                let signature = root.sign(&draft.to_be_signed());
                let snapshot = draft.finish(&signature, budget);
                let snapshot = snapshot.expect("a snapshot");
                async move { Some(snapshot) }
            }
        };
        let trust = trust::Profile::new(domain(), root_handle(&authority.root), FRESHNESS, Limits::default());
        let clock = {
            let time = Arc::clone(&time);
            move || site_reading(time.load(Ordering::SeqCst))
        };
        let store = Memory::new(Schedule::None).with_clock(Arc::new(clock.clone()));
        let build = Auth::builder(ORIGIN, "Example")
            .assertions(app(), Duration::from_secs(60))
            .workloads(
                Trust::new(trust.expect("a trust profile")),
                issuer_id(),
                id("agents"),
                fetch,
            )
            .random(ChaCha20Rng::from_seed([1; 32]))
            .build(store, &*custody, clock);
        let routes = Routes::new(ready(build).expect("an auth")).expect("the routes");
        // The first sign-in challenge comes after the replay floor of the start.
        time.fetch_add(10_000, Ordering::SeqCst);
        Self {
            routes: Arc::new(routes),
            time,
            custody,
            key,
            authority,
            statuses: Arc::default(),
            dir,
        }
    }

    fn now(&self) -> u64 {
        self.time.load(Ordering::SeqCst)
    }

    /// The backend with `credential` for the audience `audience`, which fetches its keys from the route set.
    fn backend(&self, audience: Id<Audience>, credential: Vec<u8>) -> Backend<impl Fn(Vec<u8>) -> Fetch> {
        let (routes, statuses) = (Arc::clone(&self.routes), Arc::clone(&self.statuses));
        let fetch = move |body: Vec<u8>| -> Fetch {
            let (routes, statuses) = (Arc::clone(&routes), Arc::clone(&statuses));
            Box::pin(async move {
                let request = Request::post("/sessions/keys")
                    .header("content-type", "application/cbor")
                    .body(body)
                    .expect("a request");
                let response = routes.serve(request).await;
                let (status, body) = (response.status(), response.into_body());
                statuses.lock().expect("the statuses").push((status, body.clone()));
                (status == StatusCode::OK).then_some(body)
            })
        };
        let custody = Arc::clone(&self.custody) as Arc<dyn Custody + Send + Sync>;
        let site = self.routes.site().clone();
        let random = ChaCha20Rng::from_seed([4; 32]);
        Backend::new(site, audience, credential, (custody, self.key.clone()), random, fetch).expect("a backend")
    }

    /// The credential of the workload `workload` for `audience`, with the backend key as its `cnf` key.
    fn credential(&mut self, workload: &str, audience: Id<Audience>) -> Vec<u8> {
        let now = site_reading(self.now());
        self.authority
            .credential(workload, audience, &self.key.public_key(), now)
    }

    /// The status and the body of each answer of the key route since the last call.
    fn answers(&self) -> Vec<(StatusCode, Vec<u8>)> {
        core::mem::take(&mut *self.statuses.lock().expect("the statuses"))
    }

    /// The response of the route set to a page of the site that `browser` sends. The browser keeps its cookies.
    fn send(&self, browser: &mut Browser, path: &str, body: &[u8]) -> String {
        let mut request = Request::post(path)
            .header("origin", ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json");
        if let Some(cookie) = &browser.session {
            request = request.header("cookie", format!("__Host-session={cookie}"));
        }
        let response = ready(self.routes.serve(request.body(body.to_vec()).expect("a request")));
        for header in response.headers().get_all("set-cookie") {
            let (pair, _) = header.to_str().expect("a cookie").split_once(';').expect("attributes");
            match pair.split_once('=').expect("a pair") {
                ("__Host-session", value) => browser.session = Some(value.to_owned()),
                ("__Host-assertion", value) => browser.assertion = Some(value.to_owned()),
                _ => {}
            }
        }
        let status = response.status();
        let text = String::from_utf8(response.into_body()).expect("text");
        assert_eq!(status, StatusCode::OK, "{path} gives {text}");
        text
    }

    /// A browser that signs up and signs in with a new passkey.
    fn browser(&self) -> Browser {
        let mut browser = Browser::default();
        let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
        let options = self.send(&mut browser, "/sign-up/options", br#"{"name":"Alice"}"#);
        let created = Created::new(&passkey, RP_ID, ORIGIN, authenticator::challenge(options.as_bytes()));
        self.send(&mut browser, "/sign-up/finish", &created.json());
        let auth = self.routes.auth();
        let account = ready(
            auth.relying_party()
                .find(&mut auth.store(), &Name::new("alice").expect("a name")),
        );
        let account = account.expect("a read").expect("the account");
        browser.account = account.account().to_string();
        let handle = account.handle().to_bytes();
        let options = self.send(&mut browser, "/sign-in/options", b"{}");
        let challenge = authenticator::challenge(options.as_bytes());
        self.send(
            &mut browser,
            "/sign-in/finish",
            &Get::new(&passkey, RP_ID, ORIGIN, challenge, handle).json(),
        );
        assert!(browser.assertion.is_some(), "the sign-in sets an assertion");
        browser
    }

    /// A request of `browser` to `backend` at the current true time, as the browser adapter sends it: after a refresh
    /// recovery, the browser refreshes its assertion and sends the request once more.
    fn request<F: Fn(Vec<u8>) -> Fetch>(
        &self,
        backend: &Backend<F>,
        browser: &mut Browser,
    ) -> Result<Checked, Problem> {
        let checked = check(backend, browser.assertion.as_deref(), self.now());
        if !matches!(checked, Err(Problem::RefreshAssertion)) {
            return checked;
        }
        self.send(browser, "/sessions/assertion", b"{}");
        check(backend, browser.assertion.as_deref(), self.now())
    }

    /// Sets the true time to `ms`.
    fn at(&self, ms: u64) {
        self.time.store(ms, Ordering::SeqCst);
    }
}

impl Drop for World {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.dir).expect("remove the directory");
    }
}

/// The status and the body of each answer of the key route.
type Answers = Arc<Mutex<Vec<(StatusCode, Vec<u8>)>>>;

/// The future of a fetch of the backend.
type Fetch = core::pin::Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send>>;

/// A browser: its session cookie, its assertion cookie, and its account.
#[derive(Default)]
struct Browser {
    session: Option<String>,
    assertion: Option<String>,
    account: String,
}

/// The check by `backend` of a request with the assertion cookie `assertion` at the true time `ms`.
fn check<F: Fn(Vec<u8>) -> Fetch>(backend: &Backend<F>, assertion: Option<&str>, ms: u64) -> Result<Checked, Problem> {
    let mut headers = HeaderMap::new();
    if let Some(assertion) = assertion {
        let cookie = HeaderValue::from_str(&format!("__Host-assertion={assertion}")).expect("a cookie");
        headers.insert("cookie", cookie);
    }
    ready(backend.check(&headers, backend_reading(ms)))
}

fn seconds(n: u64) -> u64 {
    n * 1_000
}

/// Contract: a backend with a workload credential of the assertion audience gets the keys from the route set, and
/// checks each assertion of a browser through the rotation at UTC midnight with no refused assertion. Its clock runs
/// ahead of the clock of the site. It has the key of the next day before the site signs with it, and it keeps the key
/// of the previous day for the assertions that the site issued before midnight. It fetches the keys only when they are
/// due.
#[test]
fn a_backend_checks_each_assertion_through_a_rotation_at_midnight() {
    let mut world = World::new("rotation", MIDNIGHT - seconds(420));
    let credential = world.credential("backend", app());
    let backend = world.backend(app(), credential);
    let mut browser = world.browser();
    let account = browser.account.clone();
    let accepted = |checked: Result<Checked, Problem>| {
        let checked = checked.expect("the backend accepts the assertion");
        let (namespace, value) = checked.account();
        assert_eq!(format!("{namespace}:{value}"), account);
    };

    // The first request fetches the keys of the day. Five minutes before midnight, they hold the next key too.
    world.at(MIDNIGHT - seconds(400));
    accepted(world.request(&backend, &mut browser));
    world.at(MIDNIGHT - seconds(250));
    accepted(world.request(&backend, &mut browser));

    // The site signs with the key of the day before midnight, and with the key of the next day after it.
    world.at(MIDNIGHT - 500);
    world.send(&mut browser, "/sessions/assertion", b"{}");
    let before = browser.assertion.clone();
    accepted(world.request(&backend, &mut browser));
    world.at(MIDNIGHT + 250);
    world.send(&mut browser, "/sessions/assertion", b"{}");
    accepted(world.request(&backend, &mut browser));
    accepted(check(&backend, before.as_deref(), world.now()));
    world.at(MIDNIGHT + seconds(30));
    accepted(check(&backend, before.as_deref(), world.now()));
    accepted(world.request(&backend, &mut browser));

    // After the overlap, the backend fetches the key set of the new day, and each assertion refreshes at its end.
    world.at(MIDNIGHT + seconds(59));
    accepted(world.request(&backend, &mut browser));
    world.at(MIDNIGHT + seconds(120));
    accepted(world.request(&backend, &mut browser));
    let statuses: Vec<StatusCode> = world.answers().into_iter().map(|(status, _)| status).collect();
    assert_eq!(statuses, [StatusCode::OK; 4], "one fetch at each due time");
}

/// Contract: the key route gives no key to a workload credential of another audience of the same issuer, also with a
/// valid proof for that audience. The refusal holds only its recovery.
#[test]
fn a_workload_of_another_audience_gets_no_key() {
    let mut world = World::new("audience", MIDNIGHT);
    let credential = world.credential("backend", id("deploy"));
    let backend = world.backend(id("deploy"), credential);
    let browser = world.browser();

    let checked = check(&backend, browser.assertion.as_deref(), world.now());
    assert_eq!(checked.err(), Some(Problem::Busy), "the backend has no key");
    let answers = world.answers();
    let refused = (StatusCode::FORBIDDEN, br#"{"recovery":"refuse"}"#.to_vec());
    assert_eq!(answers, [refused]);
}

/// Contract: the key route refuses a proof older than the DPoP window, a proof from the future, and a credential of a
/// workload that the snapshot does not register. A proof in the window gets the keys.
#[test]
fn the_key_route_refuses_a_stale_proof_and_an_unadmitted_workload() {
    let mut world = World::new("fresh", MIDNIGHT);
    let credential = world.credential("backend", app());
    let unregistered = world.credential("other", app());
    let browser = world.browser();
    let refused = (StatusCode::FORBIDDEN, br#"{"recovery":"refuse"}"#.to_vec());
    let now = world.now();

    // The reading of the backend gives the `iat` of its proof: 2 minutes ago, 1 minute ahead, then 59 seconds ago.
    let stale = check(
        &world.backend(app(), credential.clone()),
        browser.assertion.as_deref(),
        now - seconds(121),
    );
    assert_eq!(stale.err(), Some(Problem::Busy), "the backend has no key");
    let early = check(
        &world.backend(app(), credential.clone()),
        browser.assertion.as_deref(),
        now + seconds(59),
    );
    assert_eq!(early.err(), Some(Problem::Busy), "the backend has no key");
    assert_eq!(world.answers(), [refused.clone(), refused]);
    world.at(now + seconds(61));
    let late = check(
        &world.backend(app(), credential),
        browser.assertion.as_deref(),
        now + seconds(1),
    );
    late.expect("the keys of a proof of 59 seconds ago check the assertion");

    let other = world.backend(app(), unregistered);
    let checked = check(&other, browser.assertion.as_deref(), world.now());
    assert_eq!(checked.err(), Some(Problem::Busy));
    let answers: Vec<StatusCode> = world.answers().into_iter().map(|(status, _)| status).collect();
    assert_eq!(answers, [StatusCode::OK, StatusCode::FORBIDDEN]);
}
