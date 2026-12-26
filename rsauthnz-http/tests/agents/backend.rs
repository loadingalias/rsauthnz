//! A backend of the application in another process than its `Auth`: its client [`Backend`] and the route
//! `POST /backend` check the assertions of browsers and the requests of agents, and hold the cost of their operations.

use http::{HeaderMap, HeaderValue, Response};
use rsauthnz::approval::InstanceId;
use rsauthnz::cbor;
use rsauthnz::custody::Handle;
use rsauthnz::grant::{DEADLINE_DEFAULT, Hold, Settlement};
use rsauthnz::id::{Audience, Unit};
use rsauthnz::transition::{Cause, Recovery};
use rsauthnz_http::routes::BACKEND_BYTES_MAX;
use rsauthnz_http::{Backend, Caller, Refusal};

use super::approvals::{PERMISSIONS, THRESHOLD, approval, publish, publish_type, published};
use super::custody::{Remote, Service};
use super::holds::{Shop, operation, refusal};
use super::*;

mod authority;

use authority::Workloads;

/// A UTC midnight, where a key epoch starts.
const MIDNIGHT: u64 = START + 57_600;

/// The time of the first records of the workload authority.
fn start() -> Reading {
    clock(&Arc::new(AtomicU64::new(START)))()
}

/// The answer of `routes` to a call of a backend with the body `body`.
fn post(routes: &Routes<Memory>, body: Vec<u8>) -> Response<Vec<u8>> {
    let request = Request::post("/backend").header("content-type", "application/cbor");
    ready(routes.serve(request.body(body).expect("a request")))
}

/// The CBOR form of the array of `items`.
fn form(items: Vec<Value<'_>>) -> Vec<u8> {
    cbor::encode(&Value::Array(items), Limits::default()).expect("a CBOR form")
}

/// The link of a backend to its site.
#[derive(Default)]
struct Link {
    /// The status of each answer of the site.
    statuses: Vec<StatusCode>,
    /// What the network gives in place of each answer of the site: the response of a proxy, or `None` for no response.
    instead: Option<Option<Response<Vec<u8>>>>,
}

/// A site, and the key and the workload credential of a backend of its application.
struct World {
    site: Site,
    workloads: Workloads,
    service: Arc<Mutex<Service>>,
    custody: Arc<Remote>,
    key: Handle,
    credential: Vec<u8>,
}

impl World {
    fn new(name: &str) -> Self {
        let mut workloads = Workloads::new(vec![auth::audience()], start());
        let site = Site::with(name, |build| workloads.configure(build.operation(publish_type())));
        let service = Arc::new(Mutex::new(Service::Serves));
        let custody = Remote {
            files: FileCustody::open(&site.dir, Isolation::User).expect("the custody of the site"),
            service: Arc::clone(&service),
        };
        let (id, mut random) = (KeyId::from_bytes([3; 16]), ChaCha20Rng::from_seed([3; 32]));
        let key = ready(custody.key(id, Algorithm::MlDsa65EcdsaP256, &mut random)).expect("the key of the backend");
        workloads.register(&key.public_key(), start());
        let credential = workloads.credential("acme:backend", &auth::audience(), &key.public_key(), start());
        Self {
            site,
            workloads,
            service,
            custody: Arc::new(custody),
            key,
            credential,
        }
    }

    /// A client of the backend, and its link. The clock of the backend runs 1 s ahead of the clock of the site.
    fn backend(&self) -> (Backend, Arc<Mutex<Link>>) {
        let (link, now) = (Arc::<Mutex<Link>>::default(), clock(&self.site.seconds));
        let (routes, wire) = (self.site.routes.clone(), Arc::clone(&link));
        let ahead = move || {
            let time = now().estimate() + Duration::from_secs(1);
            Reading::new(time, now().bound(), ReadingSource::Caller)
        };
        let send = move |body| {
            let mut wire = wire.lock().expect("the link");
            let answer = wire.instead.clone().unwrap_or_else(|| {
                let answer = post(&routes, body);
                wire.statuses.push(answer.status());
                Some(answer)
            });
            async move { answer }
        };
        let backend = Backend::new(
            rsauthnz_http::Site::new(ORIGIN).expect("a site"),
            auth::audience(),
            Arc::clone(&self.custody) as Arc<dyn Custody>,
            (self.credential.clone(), self.key.clone()),
            ahead,
            || ChaCha20Rng::from_seed([4; 32]),
            send,
        );
        (backend, link)
    }

    /// Sets the time of the site, at which the workload authority publishes a snapshot.
    fn at(&self, seconds: u64) {
        self.site.seconds.store(seconds, Ordering::SeqCst);
        self.workloads.publish(self.site.now());
    }

    /// The assertion cookie that the site gives to `browser` now.
    fn assertion(&self, browser: &Browser) -> String {
        let refresh = page(browser, "POST", "/sessions/assertion", b"{}");
        let response = ready(self.site.routes.serve(refresh));
        let set = response.headers()["set-cookie"].to_str().expect("a cookie");
        set.split_once(';').expect("the attributes").0.to_owned()
    }
}

/// The account of the assertion in the cookie `cookie` of a request, as `backend` checks it.
fn account(backend: &Backend, cookie: &str) -> Result<String, ProblemKind> {
    let mut headers = HeaderMap::new();
    headers.insert("cookie", HeaderValue::try_from(cookie).expect("a cookie"));
    let checked = kind(ready(backend.assertion(&headers)))?;
    let (namespace, value) = checked.account();
    Ok(format!("{namespace}:{value}"))
}

/// Contract: a backend checks each assertion of a browser through the rotation at UTC midnight, also with a clock ahead
/// of the clock of the site. It has the key of the next day before the site signs with it, and it keeps the key of the
/// previous day for the assertions from before midnight. It asks for the keys only when they are due, and at most once
/// each second. A backend that gets no keys then checks with the keys that it has. It answers `Busy` for an assertion of
/// the next key, so the browser can send the request again.
#[test]
fn a_backend_checks_each_assertion_through_a_rotation_at_midnight() {
    let world = World::new("backend-rotation");
    world.at(MIDNIGHT - 420);
    let (browser, _) = world.site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let alice = access(&world.site, &browser).session().account().to_string();
    let ((backend, link), (cut, cut_link)) = (world.backend(), world.backend());

    // The first request asks for the keys of the day. Five minutes before midnight, they hold the next key too.
    world.at(MIDNIGHT - 400);
    let first = world.assertion(&browser);
    for backend in [&backend, &cut] {
        assert_eq!(account(backend, &first), Ok(alice.clone()));
    }
    cut_link.lock().expect("the link").instead = Some(None);
    world.at(MIDNIGHT - 250);
    assert_eq!(account(&backend, &world.assertion(&browser)), Ok(alice.clone()));

    // The site signs with the key of the day before midnight, and with the key of the next day after it.
    world.at(MIDNIGHT);
    let before = world.assertion(&browser);
    world.at(MIDNIGHT + 1);
    let after = world.assertion(&browser);
    assert_eq!(account(&cut, &before), Ok(alice.clone()));
    assert_eq!(account(&cut, &after), Err(ProblemKind::Recovery(Recovery::Wait)));
    cut_link.lock().expect("the link").instead = None;
    world.at(MIDNIGHT + 30);
    for (backend, assertion) in [(&backend, &before), (&backend, &after), (&cut, &after)] {
        assert_eq!(account(backend, assertion), Ok(alice.clone()));
    }

    // The set of the overlap is due again at its end, and the next set holds only the key of the new day.
    for seconds in [58, 58, 120] {
        world.at(MIDNIGHT + seconds);
        assert_eq!(account(&backend, &world.assertion(&browser)), Ok(alice.clone()));
    }
    assert_eq!(link.lock().expect("the link").statuses, [StatusCode::OK; 4]);
}

/// Contract: `POST /backend` answers only a registered workload with a credential for the assertion audience. A proof
/// serves only the call that it covers, for 60 seconds. Each refusal of the backend itself has the status `400`, which
/// no refusal of an agent has, so a backend never tells an agent that its grant refuses. A body of more than
/// `BACKEND_BYTES_MAX` gets `413`.
#[test]
fn the_route_refuses_each_call_that_no_registered_backend_proves() {
    let (app, deploy) = (auth::audience(), id::<Audience>("acme:deploy"));
    let mut workloads = Workloads::new(vec![app.clone(), deploy.clone()], start());
    // The key of the backend is the key of the agent too, so only the credential of the agent refuses.
    let key = AgentKey::new(9);
    workloads.register(&key.public, start());
    let shop = Shop::new(Site::with("backend-refusals", |build| workloads.configure(build)));
    let (routes, now) = (&shop.site.routes, shop.site.now());
    let mut issue = |workload, audience| workloads.credential(workload, audience, &key.public, start());
    let (own, unknown) = (issue("acme:backend", &app), issue("acme:unknown", &app));
    let elsewhere = issue("acme:backend", &deploy);

    let keys = form(vec![Value::Text("keys")]);
    let [capture, settle] = ["capture", "settle"].map(|name| form(vec![Value::Text(name), Value::Bytes(b"release-1")]));
    let at = |time| Reading::new(time, now.bound(), ReadingSource::Caller);
    let ago = |seconds| at(now.estimate().saturating_sub(Duration::from_secs(seconds)));
    let ahead = at(now.estimate() + Duration::from_secs(60));
    // The body with a proof over the call `proved`.
    let body = |credential: &[u8], audience, proved: &[u8], call: &[u8], time| {
        let challenge = auth::call_challenge(proved);
        let draft = ProofDraft::new(&key.trusted(), credential, audience, &challenge, time).expect("a proof draft");
        let signature = key.sign(&draft.to_be_signed());
        let proof = draft.finish(&signature, &mut SignatureBudget::new(&Limits::default()));
        let proof = proof.expect("a proof");
        form(vec![Value::Bytes(credential), Value::Bytes(&proof), Value::Bytes(call)])
    };
    assert_eq!(
        post(routes, body(&own, &app, &keys, &keys, ago(59))).status(),
        StatusCode::OK
    );
    for (refused, body) in [
        ("a proof of another call", body(&own, &app, &capture, &keys, now)),
        (
            "the credential of an agent",
            body(&shop.credential, &app, &keys, &keys, now),
        ),
        (
            "a credential for another audience",
            body(&elsewhere, &deploy, &keys, &keys, now),
        ),
        (
            "a workload that is not registered",
            body(&unknown, &app, &keys, &keys, now),
        ),
        ("a stale proof", body(&own, &app, &keys, &keys, ago(121))),
        ("a proof from the future", body(&own, &app, &keys, &keys, ahead)),
        ("a call with no valid form", body(&own, &app, &settle, &settle, now)),
        ("a body with no valid form", keys),
    ] {
        let answer = post(routes, body);
        assert_eq!(answer.status(), StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(answer.body(), br#"{"recovery":"refuse"}"#, "{refused}");
    }
    let long = post(routes, vec![0; BACKEND_BYTES_MAX + 1]);
    assert_eq!(long.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

/// Contract: a backend holds, captures, voids, and looks up the cost of an operation, and gets the hold of its `Auth`.
/// It forwards the signed request of the agent, so it cannot spend the budget of an agent with no request of that agent:
/// a request whose body changed refuses, and a repeated one refuses at its replay record. A new request for the same
/// operation gives the first hold, also when the budget has no room for its cost twice. A request with 32 KiB of fields
/// passes, and one that does not fit in the bound of the route gets `413`.
#[test]
fn a_backend_holds_and_settles_only_with_the_signed_request_of_the_agent() {
    let world = World::new("backend-holds");
    let (backend, _) = world.backend();
    let shop = Shop::new(world.site);
    let (action, resource, unit) = (id("test:doc.read"), id("test:doc-1"), id::<Unit>("iso4217:EUR"));
    let hold = |request: &Request<Vec<u8>>, name: &str, cost| {
        let (operation, deadline) = (operation(name), DEADLINE_DEFAULT);
        kind(ready(backend.hold(
            request, &action, &resource, &operation, &unit, cost, deadline, None,
        )))
    };
    let kept = |name: &str| ready(shop.auth().hold_outcome(&operation(name))).expect("a lookup");
    let refused = Err(ProblemKind::Recovery(Recovery::Refuse));

    let request = shop.request(1);
    let held = hold(&request, "release-1", 60).expect("a hold");
    assert_eq!(
        (held.amount, &held.agent, held.settlement),
        (60, &shop.agent, Settlement::Open)
    );
    assert_eq!(kept("release-1"), Some(held.clone()));
    assert_eq!(hold(&shop.request(2), "release-1", 60), Ok(held.clone()));
    assert_eq!(hold(&request, "release-2", 10), refused, "a repeated request");
    let mut changed = shop.request(3);
    *changed.body_mut() = b"release 2".to_vec();
    assert_eq!(hold(&changed, "release-2", 10), refused, "a changed body");

    let settlement = Settlement::Captured;
    let captured = Hold { settlement, ..held };
    let outcome = |name| kind(ready(backend.hold_outcome(&operation(name))));
    assert_eq!(
        kind(ready(backend.capture(&operation("release-1")))),
        Ok(captured.clone())
    );
    assert_eq!(outcome("release-1"), Ok(Some(captured)));
    let (held, settlement) = (
        hold(&shop.request(4), "release-2", 10).expect("a hold"),
        Settlement::Voided,
    );
    let void = |name| kind(ready(backend.void(&operation(name), refusal("refusal:late"))));
    assert_eq!(void("release-2"), Ok(Some(Hold { settlement, ..held })));
    assert_eq!(void("release-3"), Ok(None));
    assert_eq!(outcome("release-3"), Ok(None));

    let filled = |nonce, bytes| {
        let mut request = shop.request(nonce);
        let fill = HeaderValue::try_from("a".repeat(bytes)).expect("a field");
        request.headers_mut().insert("x-fill", fill);
        hold(&request, "release-4", 10)
    };
    filled(5, 32 * 1024).unwrap();
    assert_eq!(
        filled(6, BACKEND_BYTES_MAX),
        Err(ProblemKind::Refusal(Refusal::BodyBytes))
    );
}

/// Contract: a backend checks the request of an agent, and learns its agent, its owner, and the revision of its grant,
/// as the `Auth` does. A repeated request refuses. `agent` refuses an action that the owner limits with a budget or
/// approves each time, because it charges nothing and consumes no approval. `agent_limited` admits it, for a request that
/// comes before its operation, such as an upload. The hold of the operation takes the approval with the typed operation
/// that the backend executes: it refuses with no approval, and for another operation than the approved one. A repeated
/// hold gives the first one, and never for another operation, whose content the owner did not see.
#[test]
fn a_backend_checks_each_request_and_holds_only_for_the_operation_that_the_owner_approved() {
    let world = World::new("backend-checks");
    let (site, (backend, _)) = (&world.site, world.backend());
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    let free = r#"{"resource":"test:doc-1","action":"test:doc.read"}"#;
    let [free, marked, priced] = [(7, free), (8, PERMISSIONS), (9, THRESHOLD)].map(|(seed, permissions)| {
        let key = AgentKey::new(seed);
        let (_, credential) = site.granted(&mut alice, &key, permissions);
        (key, credential)
    });
    // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
    site.advance(60);
    let signed = |(key, credential): &(AgentKey, Vec<u8>), nonce| {
        let request = Request::post("https://app.example/docs/doc-1/publish").body(b"release 7".to_vec());
        site.signed(key, credential, request.expect("a request"), nonce)
    };
    let (action, resource, unit) = (id("test:doc.read"), id("test:doc-1"), id::<Unit>("iso4217:EUR"));
    let agent = |request: &Request<Vec<u8>>| kind(ready(backend.agent(request, &action, &resource)));
    let refused = ProblemKind::Recovery(Recovery::Refuse);

    let request = signed(&free, 1);
    let scope = ready(site.routes.agent(&signed(&free, 2), &action, &resource)).expect("a scope");
    let caller = Caller {
        agent: scope.agent().clone(),
        owner: scope.owner().clone(),
        revision: scope.revision(),
    };
    assert_eq!(agent(&request), Ok(caller));
    assert_eq!(agent(&request), Err(refused), "a repeated request");
    for (limited, nonce) in [(&marked, 3), (&priced, 5)] {
        assert_eq!(agent(&signed(limited, nonce)), Err(refused));
        let early = signed(limited, nonce + 1);
        ready(backend.agent_limited(&early, &action, &resource)).unwrap();
    }

    let (_, asked) = site.ask(&priced.0, &priced.1, publish("7", 60), 7);
    let instance = member(&asked, "instance");
    let review = format!(r#"{{"query":"?instance={instance}"}}"#);
    let (approve, challenge) = approval(&site.post(&mut alice, "/approvals/review", review.as_bytes()));
    let by_alice = Get::new(&passkey, RP_ID, ORIGIN, challenge, handle).json();
    site.post(&mut alice, &approve, &by_alice);
    let instance = InstanceId::from_bytes(decoded(instance).try_into().expect("an instance of 16 bytes"));
    let hold = |nonce, release: Option<&str>| {
        let executed = release.map(|release| published(site.routes.auth(), release, 60));
        let (request, operation) = (signed(&priced, nonce), operation("release-7"));
        let approval = executed.as_ref().map(|executed| (&instance, executed));
        kind(ready(backend.hold(
            &request,
            &action,
            &resource,
            &operation,
            &unit,
            60,
            DEADLINE_DEFAULT,
            approval,
        )))
    };
    let required = ProblemKind::Caused(Recovery::Refuse, Cause::ApprovalRequired);
    assert_eq!(hold(8, None), Err(required));
    assert!(hold(9, Some("8")).is_err(), "the approval of another operation");
    let held = hold(10, Some("7")).expect("a hold");
    assert_eq!(hold(11, Some("7")), Ok(held));
    assert!(
        hold(12, Some("8")).is_err(),
        "another operation in the hold of the approved one"
    );
}

/// Contract: a problem of the `Auth` reaches the caller of a backend as it is, so an application gives the same response
/// in each process. No answer, and the answer of another server such as a proxy, refuse nothing: a check is `Busy`, so
/// the agent asks again with a new signature. A hold is unknown, because the `Auth` can have committed it, so the
/// application looks it up. The hold of another operation is no answer. A custody that cannot sign now is `Busy` too.
/// A refusal of the backend itself gives `503`, because the request of the agent is not its cause.
#[test]
fn a_backend_gives_the_problem_of_its_auth_and_does_not_guess_a_lost_answer() {
    let world = World::new("backend-problems");
    let (backend, link) = world.backend();
    let (site, service) = (
        rsauthnz_http::Site::new(ORIGIN).expect("a site"),
        Arc::clone(&world.service),
    );
    let shop = Shop::new(world.site);
    let (action, resource, unit) = (id("test:doc.read"), id("test:doc-1"), id::<Unit>("iso4217:EUR"));
    let instead = |answer| link.lock().expect("the link").instead = Some(answer);
    let agent = || kind(ready(backend.agent_limited(&shop.request(1), &action, &resource)));
    let (first, second) = (operation("release-1"), operation("release-2"));
    let hold = |nonce| {
        let request = shop.request(nonce);
        kind(ready(backend.hold(
            &request,
            &action,
            &resource,
            &first,
            &unit,
            10,
            DEADLINE_DEFAULT,
            None,
        )))
    };
    let held = hold(2).expect("a hold");

    let recoveries = [
        Recovery::Restart,
        Recovery::Lookup,
        Recovery::Verify,
        Recovery::Forget,
        Recovery::Refuse,
    ];
    let problems = [
        ProblemKind::Recovery(Recovery::Wait),
        ProblemKind::Unauthorized { token: false },
        ProblemKind::Unauthorized { token: true },
        ProblemKind::Refusal(Refusal::BodyBytes),
    ];
    let caused = Cause::ALL.map(|cause| ProblemKind::Caused(Recovery::Refuse, cause));
    for problem in problems
        .into_iter()
        .chain(recoveries.map(ProblemKind::Recovery))
        .chain(caused)
    {
        instead(Some(Problem::from(problem).response(&site)));
        assert_eq!(agent(), Err(problem));
    }

    let mut gateway = Response::new(b"<html>".to_vec());
    *gateway.status_mut() = StatusCode::BAD_GATEWAY;
    for lost in [None, Some(gateway), Some(Response::new(b"<html>".to_vec()))] {
        instead(lost);
        assert_eq!(
            account(&backend, "__Host-assertion=a"),
            Err(ProblemKind::Recovery(Recovery::Wait))
        );
        assert_eq!(agent(), Err(ProblemKind::Recovery(Recovery::Wait)));
        assert_eq!(hold(3), Err(ProblemKind::Recovery(Recovery::Lookup)));
        assert_eq!(
            kind(ready(backend.capture(&first))),
            Err(ProblemKind::Recovery(Recovery::Lookup))
        );
    }
    let form = cbor::encode(&held.to_cbor(), Limits::default()).expect("the form of the hold");
    instead(Some(Response::new(form)));
    assert_eq!(kind(ready(backend.hold_outcome(&first))), Ok(Some(held)));
    assert_eq!(
        kind(ready(backend.hold_outcome(&second))),
        Err(ProblemKind::Recovery(Recovery::Lookup))
    );

    link.lock().expect("the link").instead = None;
    backend.renew(shop.credential.clone(), world.key.clone());
    assert_eq!(agent(), Err(ProblemKind::Backend));
    let response = Problem::from(ProblemKind::Backend).response(&site);
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    backend.renew(world.credential, world.key);
    agent().unwrap();
    *service.lock().expect("the service") = Service::Down;
    assert_eq!(agent(), Err(ProblemKind::Recovery(Recovery::Wait)));
}
