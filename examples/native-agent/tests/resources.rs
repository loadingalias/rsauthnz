//! The resource runs of the native agent example: one flood for each presentation profile of an agent. Each flood
//! sends forged requests of one class, which the record verifies and refuses: signed requests with a changed
//! signature, bearer requests with a changed token, and native sessions with a wrong proof. During each flood, a
//! legitimate client of another nurse keeps its latency, and the flood leaves no record. The runs of the web example
//! and of the operation approval example (`docs/content/host-limits.md`) hold the other items.
//!
//! A run measures, so it does not run with the other tests. Run each one alone, in a release build, on a quiet host:
//!
//! ```sh
//! cargo xtask test --release -p native-agent --run-ignored only --no-capture -E 'test(<name>)'
//! ```
//!
//! Each run first prints its risk, its budget, its bounds, and its stop condition. Then it prints its results.

// `cfg(test)` marks the shared test authenticator as test code for Clippy.
#[cfg(test)]
#[path = "../../../tests/passkey/authenticator.rs"]
#[expect(dead_code, reason = "the runs use a part of the test authenticator of the core")]
mod authenticator;
#[path = "../../shared/load.rs"]
#[expect(dead_code, reason = "the runs use a part of the load generator of the examples")]
mod load;
#[expect(dead_code, reason = "the runs use a part of the steps of the nurse")]
mod support;

use core::net::SocketAddr;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use authenticator::Passkey;
use axum::body::Bytes;
use http::{HeaderMap, Method, Request, StatusCode, Uri, header};
use load::{Sample, percentile, records, times};
use native_agent::agent::{Agent, Client, Enrollment, Reply};
use native_agent::assistant::Authorization;
use native_agent::link::{self, Frame, Link};
use native_agent::{Clock, HealthRecord, ORIGIN, bedside};
use rsauthnz::crypto::Algorithm;
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rscodec::base64::Profile::Standard;
use rscrypto::ChaCha20Rng;
use support::{Nurse, follow};

/// The most time of the 99th percentile of a request of the legitimate client during a flood.
const P99_MAX: Duration = Duration::from_millis(50);

/// The offered rate of a flood of forged HTTP requests, in requests in each second.
const FLOOD_RATE: u32 = 40_000;

/// The offered rate of a flood of forged native sessions, in TLS connections in each second.
const SESSION_RATE: u32 = 100;

/// The rate of the legitimate client, in requests in each second, and the time of its load.
const LEGITIMATE_RATE: u32 = 10;
const LEGITIMATE_TIME: Duration = Duration::from_secs(8);

/// The time of a flood alone, which counts the records, and of a flood under the legitimate load.
const ALONE: Duration = Duration::from_secs(3);
const UNDER_LOAD: Duration = Duration::from_secs(10);

/// The ward of each grant of a run.
const WARD: &str = "north-general/ward-4b";

/// The public test identity of rsnetwork's TLS fixtures: a root, and the certificate of `server.test` with its key.
const ROOT: &[u8] = include_bytes!("../../../rsauthnz-rsnetwork/tests/support/ca.der");
const CERTIFICATE: &[u8] = include_bytes!("../../../rsauthnz-rsnetwork/tests/support/server.der");
const KEY: &[u8] = include_bytes!("../../../rsauthnz-rsnetwork/tests/support/server.key.der");

/// The record on loopback ports, as its binary serves it: the router and the bedside port on a thread with a runtime of
/// a worker for each core. Its clock is the clock of the system, ahead by the seconds of `offset`.
struct Host {
    record: HealthRecord,
    address: SocketAddr,
    bedside: SocketAddr,
    offset: Arc<AtomicU64>,
    clock: Clock,
    directory: PathBuf,
}

impl Host {
    /// Starts the record. The servers serve until the process of the run ends.
    async fn start() -> Self {
        let directory = std::env::temp_dir().join(format!("rsauthnz-native-agent-load-{}", std::process::id()));
        std::fs::create_dir(&directory).expect("a run directory");
        let offset = Arc::new(AtomicU64::new(0));
        let ahead = Arc::clone(&offset);
        let clock: Clock = Arc::new(move || {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("a time after 1970");
            let now = now + Duration::from_secs(ahead.load(Ordering::SeqCst));
            Reading::new(now, Some(Duration::from_secs(1)), ReadingSource::Caller)
        });
        let keys = directory.join("record");
        let record = HealthRecord::start(ORIGIN, &keys, Memory::new(Schedule::None), Arc::clone(&clock));
        let record = record.await.expect("a record");
        let listener = |()| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
            listener.set_nonblocking(true).expect("a listener that does not block");
            listener
        };
        let (http, beds) = (listener(()), listener(()));
        let (address, bedside) = (
            http.local_addr().expect("an address"),
            beds.local_addr().expect("an address"),
        );
        let config = bedside::config(vec![CERTIFICATE.to_vec()], KEY.to_vec(), &clock).expect("a TLS configuration");
        let (router, served) = (record.router(), record.clone());
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("a runtime");
            runtime.block_on(async move {
                let beds = tokio::net::TcpListener::from_std(beds).expect("a listener");
                tokio::spawn(bedside::serve(beds, served, Arc::new(config)));
                let http = tokio::net::TcpListener::from_std(http).expect("a listener");
                axum::serve(http, router).await
            })
        });
        Self {
            record,
            address,
            bedside,
            offset,
            clock,
            directory,
        }
    }

    /// Moves the clock of the record `seconds` ahead.
    fn advance(&self, seconds: u64) {
        self.offset.fetch_add(seconds, Ordering::SeqCst);
    }

    /// The time of the clock of the record, in seconds.
    fn seconds(&self) -> u64 {
        (self.clock)().estimate().as_secs()
    }

    /// The number of records in the store of the record.
    async fn records(&self) -> usize {
        records(&self.record.routes().auth().store()).await
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.directory).expect("the removal of the run directory");
    }
}

/// The record with two nurses, each with an agent with a grant on [`WARD`] for one shift: the agent of the victim, whose
/// captured requests the flood sends, and the agent of the other nurse, the legitimate client.
struct World {
    host: Host,
    router: axum::Router,
    victim: Agent,
    legitimate: Agent,
    nurse: Nurse,
}

impl World {
    async fn start() -> Self {
        let host = Host::start().await;
        let router = host.record.router();
        // The first sign-in challenge comes after the replay floor of the start.
        host.advance(10);
        let passkey = |seed| Passkey::new(Algorithm::Es256, -7, seed);
        let mut victim_nurse = Nurse::sign_up(&host.record, &router, "victim", passkey(1)).await;
        let mut nurse = Nurse::sign_up(&host.record, &router, "nurse", passkey(2)).await;
        let victim = enroll(&host, &router, &mut victim_nurse, "victim", 3).await;
        let legitimate = enroll(&host, &router, &mut nurse, "legitimate", 4).await;
        let deadline = host.seconds() + 12 * 60 * 60;
        for (nurse, agent) in [(&mut victim_nurse, &victim), (&mut nurse, &legitimate)] {
            nurse.grant(&router, &agent.id().to_string(), &[WARD], deadline).await;
        }
        // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
        host.advance(60);
        Self {
            host,
            router,
            victim,
            legitimate,
            nurse,
        }
    }

    /// The signed chart read of `agent`: its URI and its headers.
    async fn signed_read(agent: &mut Agent) -> (Uri, HeaderMap) {
        let path = format!("/chart?ward={WARD}");
        let request = agent.signed_request(Method::GET, &path, Vec::new()).await;
        let (parts, _) = request.expect("a signed request").into_parts();
        (parts.uri, parts.headers)
    }
}

/// The agent of `nurse` in the directory `name` of the run, with a generator from `seed`.
async fn enroll(host: &Host, router: &axum::Router, nurse: &mut Nurse, name: &str, seed: u8) -> Agent {
    let mut client = Client::connect(host.address, Duration::from_secs(10))
        .await
        .expect("a connection");
    let mut random = ChaCha20Rng::from_seed([seed; 32]);
    let directory = host.directory.join(name);
    let enrollment = Enrollment::start(&directory, &mut client, &mut random).await;
    let enrollment = enrollment.expect("an enrollment request");
    let code = enrollment.code().to_owned();
    let clock = Arc::clone(&host.clock);
    let finish = tokio::spawn(async move { enrollment.finish(&directory, client, random, clock).await });
    let redirect = nurse.approve_agent(router, &code).await;
    follow(&redirect).await;
    finish.await.expect("the task").expect("an enrolled agent")
}

/// The GET request of `uri` with `headers`.
fn request(uri: &Uri, headers: &HeaderMap) -> Request<()> {
    let mut request = Request::get(uri.clone()).body(()).expect("a request");
    *request.headers_mut() = headers.clone();
    request
}

/// `text` with the character at `at` changed, so a signature over it, or of it, no longer verifies.
fn changed(text: &str, at: usize) -> String {
    let mut bytes = text.as_bytes().to_vec();
    bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
    String::from_utf8(bytes).expect("ASCII")
}

/// A flood of `rate` requests in each second for `time` on its own thread and connection. Each request is `request`.
fn flood(
    address: SocketAddr,
    rate: u32,
    time: Duration,
    uri: Uri,
    headers: HeaderMap,
) -> std::thread::JoinHandle<Vec<Sample>> {
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .expect("a runtime");
        runtime.block_on(async move {
            let client = load::Client::connect(address).await;
            load::load(rate, time, |_| {
                let (client, request) = (client.clone(), request(&uri, &headers));
                async move { client.send(request, Bytes::new()).await.0 }
            })
            .await
        })
    })
}

/// Runs a flood of the forged request `uri` with `headers` alone, and then under the legitimate load of `legitimate`,
/// and checks the bounds: each forged request refuses with `refused`, the flood alone leaves no record, and each
/// legitimate request gets `200` within [`P99_MAX`].
#[expect(
    clippy::print_stdout,
    reason = "a resource run prints its results, as each run of the examples does"
)]
async fn check_http_flood(
    host: &Host,
    uri: Uri,
    headers: HeaderMap,
    refused: StatusCode,
    legitimate: impl Fn() -> Legitimate,
) {
    let before = host.records().await;
    let alone = flood(host.address, FLOOD_RATE, ALONE, uri.clone(), headers.clone())
        .join()
        .expect("the flood");
    let after = host.records().await;
    let refusals = times(&alone, |status| status == refused);
    println!(
        "result: the flood alone: {} requests, {} refused ({refused}), p50 {:?}, p99 {:?}",
        alone.len(),
        refusals.len(),
        percentile(&refusals, 50),
        percentile(&refusals, 99)
    );
    println!("result: {before} records before and {after} after the flood alone");
    assert_eq!(
        refusals.len(),
        alone.len(),
        "a forged request that did not refuse with {refused}"
    );
    assert_eq!(after, before, "the flood left a record");

    let under = flood(host.address, FLOOD_RATE, UNDER_LOAD, uri, headers);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let client = load::Client::connect(host.address).await;
    let samples = load::load(LEGITIMATE_RATE, LEGITIMATE_TIME, |_| {
        let (next, client) = (legitimate(), client.clone());
        async move { client.send(next.await, Bytes::new()).await.0 }
    })
    .await;
    let under = under.join().expect("the flood");
    assert_eq!(
        times(&under, |status| status == refused).len(),
        under.len(),
        "a forged request that did not refuse with {refused}"
    );
    let served = times(&samples, |status| status == StatusCode::OK);
    let (p50, p99) = (percentile(&served, 50), percentile(&served, 99));
    println!(
        "result: the flood under load: {} requests; {} of {} legitimate requests served, p50 {p50:?}, p99 {p99:?}, most {:?}",
        under.len(),
        served.len(),
        samples.len(),
        percentile(&served, 100)
    );
    let statuses: std::collections::BTreeSet<_> = samples.iter().map(|(status, _)| *status).collect();
    assert_eq!(
        served.len(),
        samples.len(),
        "a legitimate request that was not served: {statuses:?}"
    );
    assert!(p99 <= P99_MAX, "p99 {p99:?}");
}

/// The next request of the legitimate client, which it makes at its planned time.
type Legitimate = core::pin::Pin<Box<dyn Future<Output = Request<()>> + Send>>;

/// The number of legitimate requests of one load.
fn legitimate_count() -> usize {
    usize::try_from(LEGITIMATE_RATE * u32::try_from(LEGITIMATE_TIME.as_secs()).expect("a short load")).expect("a count")
}

/// Contract: a flood of captured signed requests of one agent with a changed signature refuses each request after its
/// verification, and leaves no record. During the flood, the signed reads of an agent of another nurse keep their
/// latency.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a resource run: run it alone, in a release build, on a quiet host"]
async fn a_flood_of_forged_signatures_keeps_no_state_and_another_agent_keeps_its_latency() {
    println!("risk: a flood of forged signatures of an agent leaves state, or delays the requests of another agent");
    println!(
        "budget: {FLOOD_RATE} signed reads with a changed signature in each second, {ALONE:?} alone and {UNDER_LOAD:?} under the load; {LEGITIMATE_RATE} signed reads of another agent in each second for {LEGITIMATE_TIME:?}"
    );
    println!(
        "bounds: each forged read gets 403; no new record; each legitimate read gets 200 with a p99 of at most {P99_MAX:?}"
    );
    println!("stop: one result");
    let mut world = World::start().await;
    let (uri, mut headers) = World::signed_read(&mut world.victim).await;
    let signature = headers["signature"].to_str().expect("ASCII").to_owned();
    let forged = changed(&signature, signature.len() / 2);
    headers.insert("signature", forged.parse().expect("a field value"));
    // The agent signs each legitimate read at its planned time, within the window of its signature, with its own nonce.
    let agent = Arc::new(tokio::sync::Mutex::new(world.legitimate));
    let legitimate = move || -> Legitimate {
        let agent = Arc::clone(&agent);
        Box::pin(async move {
            let (uri, headers) = World::signed_read(&mut *agent.lock().await).await;
            request(&uri, &headers)
        })
    };
    check_http_flood(&world.host, uri, headers, StatusCode::FORBIDDEN, legitimate).await;
}

/// Contract: a flood of chart reads with a changed access token of the clinical assistant refuses each read, and leaves
/// no record. During the flood, the reads of the assistant of another nurse keep their latency.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a resource run: run it alone, in a release build, on a quiet host"]
async fn a_flood_of_forged_tokens_keeps_no_state_and_another_assistant_keeps_its_latency() {
    println!("risk: a flood of forged access tokens leaves state, or delays the requests of another client");
    println!(
        "budget: {FLOOD_RATE} bearer reads with a changed token in each second, {ALONE:?} alone and {UNDER_LOAD:?} under the load; {LEGITIMATE_RATE} bearer reads of another assistant in each second for {LEGITIMATE_TIME:?}"
    );
    println!(
        "bounds: each forged read gets 401; no new record; each legitimate read gets 200 with a p99 of at most {P99_MAX:?}"
    );
    println!("stop: one result");
    let mut world = World::start().await;
    let mut random = ChaCha20Rng::from_seed([5; 32]);
    let mut client = Client::connect(world.host.address, Duration::from_secs(10))
        .await
        .expect("a connection");
    let authorization = Authorization::start(&mut random).await.expect("a listener");
    let url = authorization.url().to_owned();
    let finish = tokio::spawn(async move { authorization.finish(&mut client).await });
    world.nurse.sign_in(&world.router).await;
    let deadline = world.host.seconds() + 12 * 60 * 60;
    let redirect = world.nurse.approve_client(&world.router, &url, WARD, deadline).await;
    follow(&redirect).await;
    let token = finish.await.expect("the task").expect("an access token");
    let uri: Uri = format!("{ORIGIN}/chart?ward={WARD}").parse().expect("a URI");
    let bearer = |token: &str| {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().expect("a field value"),
        );
        headers
    };
    // A change near the end of the token changes its signature, so each forged read reaches the signature check.
    let forged = bearer(&changed(&token, token.len() - 40));
    let read = request(&uri, &bearer(&token));
    let (read_uri, read_headers) = (read.uri().clone(), read.headers().clone());
    let legitimate = move || -> Legitimate {
        let read = request(&read_uri, &read_headers);
        Box::pin(async move { read })
    };
    check_http_flood(&world.host, uri, forged, StatusCode::UNAUTHORIZED, legitimate).await;
}

/// The outcome of one forged native session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Session {
    /// The record refused the proof.
    Refused,
    /// The connection ended before a refusal, as the listener ends each connection over its limit.
    Ended,
}

/// One forged native session on `address` with the root `config`: the captured credential `credential` and a proof
/// that no key signed.
async fn forged_session(
    address: SocketAddr,
    config: Arc<rsnetwork::tls::ClientConfig>,
    credential: Arc<[u8]>,
) -> Session {
    let forged = async {
        let mut link = Link::connect(&config, "server.test", address).await?;
        let Some((Frame::Instance, _)) = link.receive().await? else {
            return Ok(Session::Ended);
        };
        let len = u32::try_from(credential.len())?;
        let proof = [&len.to_be_bytes()[..], &credential, &[7; 3_400]].concat();
        link.send(Frame::Proof, &proof).await?;
        Ok::<_, native_agent::Error>(match link.receive().await? {
            Some((Frame::Refused, _)) => Session::Refused,
            _ => Session::Ended,
        })
    };
    forged.await.unwrap_or(Session::Ended)
}

/// Contract: a flood of native sessions with a captured credential and a wrong proof refuses each session, holds at
/// most the connections of the bedside port, and leaves no record. During the flood, the open session of an agent of
/// another nurse keeps the latency of its readings.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a resource run: run it alone, in a release build, on a quiet host"]
async fn a_flood_of_forged_native_sessions_keeps_no_state_and_an_open_session_keeps_its_latency() {
    println!(
        "risk: a flood of native sessions with a wrong proof leaves state, or delays the readings of an open session"
    );
    println!(
        "budget: {SESSION_RATE} TLS connections with a wrong proof in each second, {ALONE:?} alone and {UNDER_LOAD:?} under the load; {LEGITIMATE_RATE} readings of an open session in each second for {LEGITIMATE_TIME:?}"
    );
    println!(
        "bounds: each forged session refuses, or ends at the limit of {} connections; no new record; each reading is kept with a p99 of at most {P99_MAX:?}",
        bedside::CONNECTIONS_MAX
    );
    println!("stop: one result");
    let mut world = World::start().await;
    let (_, headers) = World::signed_read(&mut world.victim).await;
    let field = headers[rsauthnz::httpsig::CREDENTIAL].to_str().expect("ASCII");
    let encoded = field.trim_matches(':').as_bytes();
    let mut credential = vec![0; Standard.decoded_len(encoded).expect("base64")];
    let len = Standard.decode(encoded, &mut credential).expect("base64").len();
    credential.truncate(len);
    let credential: Arc<[u8]> = credential.into();
    let config = Arc::new(link::client(ROOT.to_vec(), &world.host.clock, [9; 32]).expect("a TLS configuration"));
    let address = world.host.bedside;
    let sessions = |time: Duration| {
        let (config, credential) = (Arc::clone(&config), Arc::clone(&credential));
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("a runtime");
            runtime.block_on(async move {
                let outcomes = Arc::new(std::sync::Mutex::new(Vec::new()));
                let samples = load::load(SESSION_RATE, time, |_| {
                    let (config, credential, outcomes) =
                        (Arc::clone(&config), Arc::clone(&credential), Arc::clone(&outcomes));
                    async move {
                        let outcome = forged_session(address, config, credential).await;
                        outcomes.lock().expect("the outcomes").push(outcome);
                        StatusCode::FORBIDDEN
                    }
                })
                .await;
                let outcomes = outcomes.lock().expect("the outcomes").clone();
                (samples.len(), outcomes)
            })
        })
    };
    let count = |outcomes: &[Session], kind| outcomes.iter().filter(|outcome| **outcome == kind).count();

    let before = world.host.records().await;
    let (sent, outcomes) = sessions(ALONE).join().expect("the flood");
    let after = world.host.records().await;
    let (refused, ended) = (count(&outcomes, Session::Refused), count(&outcomes, Session::Ended));
    println!("result: the flood alone: {sent} sessions, {refused} refused, {ended} ended at the limit");
    println!("result: {before} records before and {after} after the flood alone");
    assert!(refused > 0, "no forged session reached its proof");
    assert_eq!(refused + ended, sent);
    assert_eq!(after, before, "the flood left a record");

    let bedside = world.legitimate.bedside(address, "server.test", ROOT.to_vec()).await;
    let mut bedside = bedside.expect("a native session");
    let flood = sessions(UNDER_LOAD);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let start = tokio::time::Instant::now();
    let interval = Duration::from_secs(1) / LEGITIMATE_RATE;
    let mut samples: Vec<Sample> = Vec::with_capacity(legitimate_count());
    for number in 0..u32::try_from(legitimate_count()).expect("a count") {
        let planned = start + interval * number;
        tokio::time::sleep_until(planned).await;
        let reply = bedside.reading(WARD, "4b-01", 72, 98).await.expect("a reply");
        let status = if reply == Reply::Kept {
            StatusCode::OK
        } else {
            StatusCode::FORBIDDEN
        };
        samples.push((status, planned.elapsed()));
    }
    let (sent, outcomes) = flood.join().expect("the flood");
    let kept = times(&samples, |status| status == StatusCode::OK);
    let (p50, p99) = (percentile(&kept, 50), percentile(&kept, 99));
    println!(
        "result: the flood under load: {sent} sessions, {} refused; {} of {} readings kept, p50 {p50:?}, p99 {p99:?}, most {:?}",
        count(&outcomes, Session::Refused),
        kept.len(),
        samples.len(),
        percentile(&kept, 100)
    );
    assert_eq!(kept.len(), samples.len(), "a reading that was not kept");
    assert!(p99 <= P99_MAX, "p99 {p99:?}");
}
