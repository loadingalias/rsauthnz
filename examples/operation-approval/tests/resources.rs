//! The resource runs of the operation approval example at the limits of its `Auth`: a flood of approval verifications
//! with one passkey, the latency of the approvals of another owner during that flood, and concurrent payments of one
//! agent on its budget. The runs of the web example (`docs/content/host-limits.md`) hold the other items: malformed
//! input, a store that does not answer, retained records, and the shutdown.
//!
//! A run measures, so it does not run with the other tests. Run each one alone, in a release build, on a quiet host:
//!
//! ```sh
//! cargo xtask test --release -p operation-approval --run-ignored only --no-capture -E 'test(<name>)'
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
mod support;

use core::net::SocketAddr;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use authenticator::Passkey;
use axum::body::Bytes;
use http::StatusCode;
use load::{Client, Sample, percentile, records, times};
use operation_approval::agent::{Agent, Answer, Connection};
use operation_approval::{Bank, Clock, ORIGIN, Payment, PaymentId};
use rsauthnz::approval::{OWNER_PENDING_MAX, PENDING_MAX};
use rsauthnz::crypto::Algorithm;
use rsauthnz::time::{Reading, ReadingSource};
use rscrypto::ChaCha20Rng;
use support::{ANSWER_TIMEOUT, Owner, WEEK, member, payments};

/// The most time of the 99th percentile of a refusal over the share, and of an approval of another owner during a
/// flood. Each run declares its bound before it starts.
const P99_MAX: Duration = Duration::from_millis(50);

/// The offered rate of a flood of approval verifications, in requests in each second. One thread verifies fewer.
const FLOOD_RATE: u32 = 40_000;

/// The IBAN of the payee of each payment of a run.
const PAYEE: &str = "DE89370400440532013000";

/// The processes of one agent that pay at one time.
const PAYERS: u8 = 8;

/// The payments of one process of the agent: 10 in each second for 10 seconds.
const PAYMENTS: u32 = 100;

/// The time between two planned payments of one process.
const PAYMENT_INTERVAL: Duration = Duration::from_millis(100);

/// The bank on a loopback port, as its binary serves it: `axum::serve` of its router on a thread with a runtime of a
/// worker for each core. Its clock is the clock of the system, ahead by the seconds of `offset`.
struct Host {
    bank: Bank,
    address: SocketAddr,
    offset: Arc<AtomicU64>,
    clock: Clock,
    directory: std::path::PathBuf,
}

impl Host {
    /// Starts the bank. The server serves until the process of the run ends.
    async fn start() -> Self {
        let directory = std::env::temp_dir().join(format!("rsauthnz-approval-load-{}", std::process::id()));
        std::fs::create_dir(&directory).expect("a run directory");
        let offset = Arc::new(AtomicU64::new(0));
        let ahead = Arc::clone(&offset);
        let clock: Clock = Arc::new(move || {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("a time after 1970");
            let now = now + Duration::from_secs(ahead.load(Ordering::SeqCst));
            Reading::new(now, Some(Duration::from_secs(1)), ReadingSource::Caller)
        });
        let bank = Bank::start(ORIGIN, &directory.join("bank"), Arc::clone(&clock))
            .await
            .expect("a bank");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
        listener.set_nonblocking(true).expect("a listener that does not block");
        let address = listener.local_addr().expect("an address");
        let router = bank.router();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("a runtime");
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("a listener");
                axum::serve(listener, router).await
            })
        });
        Self {
            bank,
            address,
            offset,
            clock,
            directory,
        }
    }

    /// Moves the clock of the bank `seconds` ahead.
    fn advance(&self, seconds: u64) {
        self.offset.fetch_add(seconds, Ordering::SeqCst);
    }

    /// The time of the clock of the bank, in seconds.
    fn seconds(&self) -> u64 {
        (self.clock)().estimate().as_secs()
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.directory).expect("the removal of the run directory");
    }
}

/// The session of an owner and the body of an approval of one instance: one request to the approval route.
#[derive(Clone)]
struct Approval {
    cookie: Arc<str>,
    path: Arc<str>,
    body: Bytes,
}

impl Approval {
    /// The approval of the set of `review` with `body`, from the browser of `owner`.
    fn new(owner: &Owner, review: &str, body: Vec<u8>) -> Self {
        let session = owner.browser.0.as_deref().expect("a session");
        Self {
            cookie: format!("__Host-session={session}").into(),
            path: format!("/approvals/approve?set={}", member(review, "set")).into(),
            body: body.into(),
        }
    }

    /// The status of the answer of the bank to the approval over `client`.
    async fn send(self, client: Client) -> StatusCode {
        let headers = [
            ("origin", ORIGIN),
            ("sec-fetch-site", "same-origin"),
            ("content-type", "application/json"),
            ("cookie", &*self.cookie),
        ];
        client.post(&self.path, &headers, self.body).await.0
    }
}

/// The bank with an attacker, the tenant owners, and their agents. Each agent has a weekly budget of 500.00 EUR and a threshold of
/// 100.00 EUR. Each pending instance asks to pay another amount over the threshold to the same payee.
struct World {
    host: Host,
    /// The approval of the one instance of the attacker, with a signature of another key over its challenge: the bank
    /// verifies the signature, and then refuses it.
    forged: Approval,
    /// The approval of the same instance with the passkey of the attacker.
    attacker: Approval,
    /// The approvals of the instances of the tenant owners, each with the passkey of its owner.
    tenant: Vec<Approval>,
}

impl World {
    /// The bank, the attacker with one pending instance, and the tenant owners with `instances` pending instances of
    /// their agents.
    async fn start(instances: usize) -> Self {
        let host = Host::start().await;
        let router = host.bank.router();
        // The first sign-in challenge comes after the replay floor of the start.
        host.advance(10);
        let passkey = |seed| Passkey::new(Algorithm::Es256, -7, seed);
        let mut attacker = Owner::sign_up(&host.bank, &router, "attacker", passkey(1)).await;
        let grant = payments(host.seconds() + 4 * WEEK, 50_000, 10_000);
        let (address, clock) = (host.address, &host.clock);
        let attacker_directory = host.directory.join("attacker");
        let attacker_agent = attacker.pair(&router, address, &attacker_directory, Arc::clone(clock), &grant);
        let attacker_agent = attacker_agent.await;
        // An owner holds at most `OWNER_PENDING_MAX` pending instances, and an agent at most `PENDING_MAX`, so each
        // tenant owner pairs one agent for each `PENDING_MAX` of its instances.
        let mut tenants = Vec::with_capacity(instances.div_ceil(OWNER_PENDING_MAX));
        for index in 0..instances.div_ceil(OWNER_PENDING_MAX) {
            let seed = 2 + u8::try_from(index).expect("at most 32 tenants");
            tenants.push(Owner::sign_up(&host.bank, &router, &format!("tenant-{index}"), passkey(seed)).await);
        }
        let mut tenant_agents = Vec::with_capacity(instances.div_ceil(PENDING_MAX));
        for index in 0..instances.div_ceil(PENDING_MAX) {
            let tenant = &mut tenants[index * PENDING_MAX / OWNER_PENDING_MAX];
            let directory = host.directory.join(format!("tenant-agent-{index}"));
            let agent = tenant.pair(&router, address, &directory, Arc::clone(clock), &grant);
            tenant_agents.push(agent.await);
        }
        // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
        host.advance(60);

        let id = PaymentId::draw(&mut ChaCha20Rng::from_seed([0; 32]));
        let payment = Payment::new(id, "120.00", PAYEE).expect("a payment");
        let instance = asked(attacker_agent.pay(&payment).await);
        let review = attacker.review(&router, &instance).await;
        let mut forger = Passkey::new(Algorithm::Es256, -7, 200);
        forger.id.clone_from(&attacker.passkey.id);
        let forged = Approval::new(&attacker, &review, attacker.approval(&review, &forger));
        let real = Approval::new(&attacker, &review, attacker.approval(&review, &attacker.passkey));
        let mut approvals = Vec::with_capacity(instances);
        for index in 0..instances {
            let agent = &mut tenant_agents[index / PENDING_MAX];
            let cents = payment.cents + u64::try_from(index).expect("a small number");
            let payment = Payment {
                cents,
                ..payment.clone()
            };
            let instance = asked(agent.pay(&payment).await);
            let tenant = &mut tenants[index / OWNER_PENDING_MAX];
            let review = tenant.review(&router, &instance).await;
            approvals.push(Approval::new(
                tenant,
                &review,
                tenant.approval(&review, &tenant.passkey),
            ));
        }
        Self {
            host,
            forged,
            attacker: real,
            tenant: approvals,
        }
    }

    /// The number of records in the store of the bank.
    async fn records(&self) -> usize {
        records(&self.host.bank.routes().auth().store()).await
    }

    /// A flood on its own thread and connection: `FLOOD_RATE` forged approvals in each second for `time`.
    fn flood(&self, time: Duration) -> std::thread::JoinHandle<Vec<Sample>> {
        let (address, forged) = (self.host.address, self.forged.clone());
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .expect("a runtime");
            runtime.block_on(async move {
                let client = Client::connect(address).await;
                load::load(FLOOD_RATE, time, |_| forged.clone().send(client.clone())).await
            })
        })
    }
}

/// The instance of the answer of the bank to a payment over the threshold.
fn asked(answer: Result<Answer, operation_approval::Error>) -> String {
    let instance = match answer.expect("an answer") {
        Answer::Asked(asked) => Some(asked.instance.text()),
        Answer::Paid(_) | Answer::Refused(..) => None,
    };
    instance.expect("the bank asks the owner to approve a payment over the threshold")
}

/// Contract: a flood of approval verifications with one passkey holds at most its share of the queue. Each approval
/// over the share gets `503` within the declared time. The flood leaves no record, and its owner approves the instance
/// with the passkey after it.
#[tokio::test]
#[ignore = "a resource run: run it alone, in a release build, on a quiet host"]
async fn a_flood_of_approval_verifications_stays_in_its_share_and_keeps_no_state() {
    println!("risk: a flood of approval verifications with one passkey fills the queue, or leaves state");
    println!("budget: {FLOOD_RATE} approvals with a wrong signature in each second, for 3 seconds");
    println!("bounds: each response is 403 or 503; the 99th percentile of a 503 is at most {P99_MAX:?}; no new record");
    println!("stop: one result");
    let world = World::start(0).await;
    let before = world.records().await;

    let samples = world.flood(Duration::from_secs(3)).join().expect("the flood");
    let (verified, over) = (
        times(&samples, |status| status == StatusCode::FORBIDDEN),
        times(&samples, |status| status == StatusCode::SERVICE_UNAVAILABLE),
    );
    assert_eq!(
        verified.len() + over.len(),
        samples.len(),
        "a response that is not 403 or 503"
    );
    println!(
        "result: {} approvals verified and refused (403), p50 {:?}, p99 {:?}",
        verified.len(),
        percentile(&verified, 50),
        percentile(&verified, 99)
    );
    println!(
        "result: {} approvals over the share (503), p50 {:?}, p99 {:?}",
        over.len(),
        percentile(&over, 50),
        percentile(&over, 99)
    );
    assert!(
        !verified.is_empty() && !over.is_empty(),
        "the flood did not reach the share"
    );
    assert!(percentile(&over, 99) <= P99_MAX);
    assert_eq!(world.records().await, before, "the flood left a record");
    println!("result: {before} records before and after the flood");
    // Each place of the passkey is free again, and the instance is still pending.
    let client = Client::connect(world.host.address).await;
    assert_eq!(world.attacker.clone().send(client).await, StatusCode::OK);
}

/// Contract: during a flood of approval verifications with one passkey, each approval of another owner commits, within
/// the declared time.
#[tokio::test]
#[ignore = "a resource run: run it alone, in a release build, on a quiet host"]
async fn an_approval_of_another_owner_keeps_its_latency_during_a_flood_of_verifications() {
    println!("risk: a flood of approval verifications with one passkey delays the approval of another owner");
    println!(
        "budget: the flood of {FLOOD_RATE} approvals in each second for 12 seconds; 10 approvals of another owner in each second for 10 seconds"
    );
    println!(
        "bounds: each approval of the other owner gets 200; its 99th percentile, from the planned start to the answer, is at most {P99_MAX:?}"
    );
    println!("stop: one result");
    let world = World::start(100).await;
    let client = Client::connect(world.host.address).await;

    let flood = world.flood(Duration::from_secs(12));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let tenant = Arc::new(world.tenant);
    let samples = load::load(10, Duration::from_secs(10), |number| {
        let at = usize::try_from(number).expect("a small number");
        tenant[at].clone().send(client.clone())
    })
    .await;
    let flood = flood.join().expect("the flood");

    let over = times(&flood, |status| status == StatusCode::SERVICE_UNAVAILABLE).len();
    println!(
        "result: the flood: {} approvals, {over} of them over the share (503)",
        flood.len()
    );
    assert!(over > 0, "the flood did not reach the share");
    let approved = times(&samples, |status| status == StatusCode::OK);
    let (p50, p99) = (percentile(&approved, 50), percentile(&approved, 99));
    println!(
        "result: {} of {} approvals of the other owner committed, p50 {p50:?}, p99 {p99:?}, most {:?}",
        approved.len(),
        samples.len(),
        percentile(&approved, 100)
    );
    assert_eq!((approved.len(), samples.len()), (100, 100));
    assert!(p99 <= P99_MAX, "p99 {p99:?}");
}

/// Contract: the concurrent payments of one agent under the threshold each pay while the budget has room, and none
/// conflicts. With room for half of them, half pay. The spent sum is the sum of the payments that the bank paid.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a resource run: run it alone, in a release build, on a quiet host"]
async fn concurrent_payments_of_one_agent_each_pay_while_the_budget_has_room() {
    let rate = u32::from(PAYERS) * 1_000 / u32::try_from(PAYMENT_INTERVAL.as_millis()).expect("a short interval");
    let (time, all) = (PAYMENT_INTERVAL * PAYMENTS, u32::from(PAYERS) * PAYMENTS);
    println!("risk: concurrent payments of one agent charge the budget twice, lose a charge, or refuse with room left");
    println!(
        "budget: {PAYERS} processes of one agent pay 1.00 EUR under the threshold at the same planned times: {PAYERS} payments at once, {rate} in each second for {time:?}, with room for all {all}, and then for half of them"
    );
    println!(
        "bounds: each payment with room gets 200, and each other one 403; the spent sum grows by 100 cents for each 200; the 99th percentile of a payment, from its planned time to the answer, is at most {P99_MAX:?}"
    );
    println!("stop: one result for each budget");
    let host = Host::start().await;
    let router = host.bank.router();
    // The first sign-in challenge comes after the replay floor of the start.
    host.advance(10);
    for (seed, room) in [(1, all), (2, all / 2)] {
        let name = format!("owner-{seed}");
        let mut owner = Owner::sign_up(&host.bank, &router, &name, Passkey::new(Algorithm::Es256, -7, seed)).await;
        let directory = host.directory.join(format!("agent-{seed}"));
        // The room comes after the first payment of each process.
        let limit = 100 * u64::from(u32::from(PAYERS) + room);
        let grant = payments(host.seconds() + 4 * WEEK, limit, limit);
        let first = owner.pair(&router, host.address, &directory, Arc::clone(&host.clock), &grant);
        let mut payers = vec![first.await];
        // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
        host.advance(60);
        // Each other process of the agent has the key and the identity in the directory of the agent, and its own
        // connection.
        for _ in 1..PAYERS {
            let connection = Connection::connect(host.address, ANSWER_TIMEOUT).await;
            let connection = connection.expect("a connection");
            let payer = Agent::open(&directory, connection, Arc::clone(&host.clock)).await;
            payers.push(payer.expect("a process of the agent"));
        }
        // Each process takes its credential with one payment before the load.
        let mut random = ChaCha20Rng::from_seed([seed; 32]);
        for payer in &payers {
            let payment = Payment::new(PaymentId::draw(&mut random), "1.00", PAYEE).expect("a payment");
            let answer = payer.pay(&payment).await.expect("an answer");
            assert!(matches!(answer, Answer::Paid(_)), "{answer:?}");
        }
        let before = owner.spent(&router).await;

        // Each process plans its payments at the same times, so the payments of the agent come together, as the requests
        // of one agent that works in parallel do. Each payment starts at its planned time, also when an earlier answer is
        // late, and its time counts from that plan.
        let start = tokio::time::Instant::now();
        let runs = payers.into_iter().zip(0..PAYERS).map(|(payer, index)| {
            tokio::spawn(async move {
                let mut random = ChaCha20Rng::from_seed([100 * seed + index; 32]);
                let mut samples: Vec<Sample> = Vec::with_capacity(usize::try_from(PAYMENTS).expect("a small count"));
                for number in 0..PAYMENTS {
                    let planned = start + PAYMENT_INTERVAL * number;
                    tokio::time::sleep_until(planned).await;
                    let payment = Payment::new(PaymentId::draw(&mut random), "1.00", PAYEE).expect("a payment");
                    let status = match payer.pay(&payment).await.expect("an answer") {
                        Answer::Paid(_) => StatusCode::OK,
                        Answer::Asked(_) => panic!("a payment under the threshold asks the owner"),
                        Answer::Refused(status, _) => status,
                    };
                    samples.push((status, planned.elapsed()));
                }
                samples
            })
        });
        let mut samples = Vec::new();
        for run in runs.collect::<Vec<_>>() {
            samples.extend(run.await.expect("the payments of a process"));
        }
        let spent = owner.spent(&router).await - before;

        let count = |status| times(&samples, |answer| answer == status).len();
        let (paid, refused) = (count(StatusCode::OK), count(StatusCode::FORBIDDEN));
        println!(
            "result: {} payments with room for {room}: {paid} paid (200), {refused} found no room (403), {} conflicted (409)",
            samples.len(),
            count(StatusCode::CONFLICT)
        );
        let answers = times(&samples, |_| true);
        let [p50, p99, most] = [50, 99, 100].map(|percent| percentile(&answers, percent));
        println!("result: each payment p50 {p50:?}, p99 {p99:?}, most {most:?}; the spent sum grew by {spent} cents");
        assert_eq!((paid, refused), (count_of(room), count_of(all - room)));
        assert_eq!(spent, 100 * u64::from(room));
        assert!(p99 <= P99_MAX);
    }
}

/// The count `count` of a run as a length.
fn count_of(count: u32) -> usize {
    usize::try_from(count).expect("a small count")
}
