//! The journeys of the native agent example: a nurse enrolls a ward agent on the loopback route, and grants it the
//! actions of the record on one ward until the end of the shift. The agent streams vital signs over a native session
//! on TLS, records doses and reads the chart with HTTP message signatures, and a clinical assistant reads the chart
//! with a token of the bearer bridge. The record and its bedside port run on sockets, and the steps of the browser
//! run in process.

// `cfg(test)` marks the shared test authenticator as test code for Clippy.
#[cfg(test)]
#[path = "../../../tests/passkey/authenticator.rs"]
#[expect(dead_code, reason = "the journey uses a part of the test authenticator of the core")]
mod authenticator;
mod support;

use core::net::SocketAddr;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::path::PathBuf;
use std::sync::Arc;

use authenticator::Passkey;
use axum::Router;
use http::StatusCode;
use native_agent::agent::{Agent, Answer, Client, Dose, DoseId, Enrollment, Outcome, Reply};
use native_agent::assistant::{self, Authorization};
use native_agent::{Clock, HealthRecord, ORIGIN, bedside};
use rsauthnz::crypto::Algorithm;
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_conformance::suite::Fault;
use rscrypto::ChaCha20Rng;
use support::{Nurse, follow, member};

/// 2027-01-15, within the validity of the test certificate of the bedside port.
const START: u64 = 1_800_000_000;

/// The length of a shift, the deadline of each grant.
const SHIFT: u64 = 12 * 60 * 60;

/// The longest wait of a client for one answer of the record.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

const WARD_4B: &str = "north-general/ward-4b";
const WARD_5A: &str = "north-general/ward-5a";
const SOUTH: &str = "south-regional/ward-1";

/// The public test identity of rsnetwork's TLS fixtures: a root, and the certificate of `server.test` with its key.
const ROOT: &[u8] = include_bytes!("../../../rsauthnz-rsnetwork/tests/support/ca.der");
const CERTIFICATE: &[u8] = include_bytes!("../../../rsauthnz-rsnetwork/tests/support/server.der");
const KEY: &[u8] = include_bytes!("../../../rsauthnz-rsnetwork/tests/support/server.key.der");

/// The record on its sockets with the clock of the test, and a nurse of North General, signed in.
struct Site {
    directory: PathBuf,
    seconds: Arc<AtomicU64>,
    clock: Clock,
    record: HealthRecord,
    router: Router,
    address: SocketAddr,
    bedside: SocketAddr,
    nurse: Nurse,
}

impl Site {
    /// Starts the record in a new directory for the test `name`, and signs up its nurse.
    async fn start(name: &str) -> Self {
        let directory = std::env::temp_dir().join(format!("rsauthnz-native-agent-{name}-{}", std::process::id()));
        std::fs::create_dir(&directory).expect("a test directory");
        let seconds = Arc::new(AtomicU64::new(START));
        let time = Arc::clone(&seconds);
        let clock: Clock = Arc::new(move || {
            let now = Duration::from_secs(time.load(Ordering::SeqCst));
            Reading::new(now, Some(Duration::from_secs(1)), ReadingSource::Caller)
        });
        let store = Memory::new(Schedule::None);
        let keys = directory.join("record");
        let record = HealthRecord::start(ORIGIN, &keys, store, Arc::clone(&clock));
        let record = record.await.expect("a record");
        let router = record.router();
        let localhost = core::net::Ipv4Addr::LOCALHOST;
        let http = tokio::net::TcpListener::bind((localhost, 0)).await.expect("a socket");
        let address = http.local_addr().expect("an address");
        tokio::spawn(axum::serve(http, router.clone()).into_future());
        let beds = tokio::net::TcpListener::bind((localhost, 0)).await.expect("a socket");
        let bedside = beds.local_addr().expect("an address");
        let config = bedside::config(vec![CERTIFICATE.to_vec()], KEY.to_vec(), &clock).expect("a TLS configuration");
        tokio::spawn(bedside::serve(beds, record.clone(), Arc::new(config)));
        // The first sign-in challenge comes after the replay floor of the start.
        seconds.fetch_add(10, Ordering::SeqCst);
        let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
        let nurse = Nurse::sign_up(&record, &router, "amara", passkey).await;
        Self {
            directory,
            seconds,
            clock,
            record,
            router,
            address,
            bedside,
            nurse,
        }
    }

    /// The directory of the agent.
    fn agent_directory(&self) -> PathBuf {
        self.directory.join("agent")
    }

    /// The time of the clock of the test, in seconds.
    fn now(&self) -> u64 {
        self.seconds.load(Ordering::SeqCst)
    }

    /// A connection to the record that waits at most `timeout` for each answer.
    async fn client(&self, timeout: Duration) -> Client {
        Client::connect(self.address, timeout).await.expect("a connection")
    }

    /// Enrolls the agent with a generator from `seed`: it starts on the loopback route, the nurse approves it on the
    /// approval page, and the browser brings the approval back to the listener of the agent.
    async fn enroll(&mut self, seed: u8) -> Agent {
        let mut client = self.client(ANSWER_TIMEOUT).await;
        let mut random = ChaCha20Rng::from_seed([seed; 32]);
        let directory = self.agent_directory();
        let enrollment = Enrollment::start(&directory, &mut client, &mut random).await;
        let enrollment = enrollment.expect("an enrollment request");
        assert!(enrollment.page().starts_with(&format!("{ORIGIN}/agent?code=")));
        let code = enrollment.code().to_owned();
        let clock = Arc::clone(&self.clock);
        let finish = tokio::spawn(async move { enrollment.finish(&directory, client, random, clock).await });
        let redirect = self.nurse.approve_agent(&self.router, &code).await;
        follow(&redirect).await;
        finish.await.expect("the task").expect("an enrolled agent")
    }

    /// Grants the agent `agent` each action of the record on `wards` for one shift. The memory binding refuses each
    /// signature from before its start plus the skew of an agent and twice the bound, so the clock goes on 60 seconds.
    async fn grant(&mut self, agent: &str, wards: &[&str]) -> u64 {
        let deadline = self.now() + SHIFT;
        self.nurse.sign_in(&self.router).await;
        self.nurse.grant(&self.router, agent, wards, deadline).await;
        self.seconds.fetch_add(60, Ordering::SeqCst);
        deadline
    }

    /// The access token of the clinical assistant, which the nurse approves for chart reads of `ward` until `deadline`.
    async fn assistant(&mut self, random: &mut ChaCha20Rng, ward: &str, deadline: u64) -> (Client, String) {
        let mut client = self.client(ANSWER_TIMEOUT).await;
        let authorization = Authorization::start(random).await.expect("a listener");
        let url = authorization.url().to_owned();
        let finish = tokio::spawn(async move {
            let token = authorization.finish(&mut client).await;
            (client, token)
        });
        self.nurse.sign_in(&self.router).await;
        let redirect = self.nurse.approve_client(&self.router, &url, ward, deadline).await;
        follow(&redirect).await;
        let (client, token) = finish.await.expect("the task");
        (client, token.expect("an access token"))
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.directory).expect("the removal of the test directory");
    }
}

/// A new dose of `drug` of `mg` milligrams for `patient` of ward 4B.
fn dose(random: &mut ChaCha20Rng, patient: &str, drug: &str, mg: &str) -> Dose {
    Dose::new(DoseId::draw(random), WARD_4B, patient, drug, mg).expect("a dose")
}

/// Contract: an enrolled agent has no access before a grant. With a grant on ward 4B, it streams vital signs over a
/// native session and records a dose with a signed request, and the chart names the agent and the nurse apart in each
/// entry. Ward 5A and a ward of another hospital refuse. After the nurse adds ward 5A, the credential of the earlier
/// revision refuses, and the session renews on the same connection for ward 5A. The clinical assistant reads the
/// chart of its approved ward with a token, and no other ward. A revocation stops the stream at its next reading.
#[tokio::test(flavor = "multi_thread")]
async fn a_ward_agent_works_on_its_wards_through_each_profile_until_the_nurse_revokes_it() {
    let mut site = Site::start("journey").await;
    let mut agent = site.enroll(2).await;
    let id = agent.id().to_string();
    let refused = agent.chart(WARD_4B).await.expect_err("no grant");
    assert!(
        refused.to_string().contains("the nurse grants a ward first"),
        "{refused}"
    );

    site.grant(&id, &[WARD_4B]).await;
    let bedside = agent.bedside(site.bedside, "server.test", ROOT.to_vec()).await;
    let mut bedside = bedside.expect("a native session");
    assert_eq!(
        bedside.reading(WARD_4B, "4b-01", 72, 98).await.expect("a reply"),
        Reply::Kept
    );
    bedside.close().await.expect("a close");
    let mut random = ChaCha20Rng::from_seed([7; 32]);
    let given = dose(&mut random, "4b-02", "paracetamol", "1000");
    assert_eq!(agent.dose(&given).await.expect("an answer"), Answer::Recorded);
    let (status, chart) = agent.chart(WARD_4B).await.expect("an answer");
    assert_eq!(status, StatusCode::OK, "{chart}");
    let (_, vitals) = chart.split_once(r#""vitals":"#).expect("the vital signs");
    let (vitals, doses) = vitals.split_once(r#""doses":"#).expect("the doses");
    assert!(
        vitals.contains(r#""patient":"4b-01","text":"pulse 72, SpO2 98""#),
        "{chart}"
    );
    assert!(
        doses.contains(r#""patient":"4b-02","text":"paracetamol 1000 mg""#),
        "{chart}"
    );
    // The agent and its nurse stay apart in each entry.
    for entry in [vitals, doses] {
        assert_eq!(member(entry, "agent"), id);
        assert!(member(entry, "nurse").starts_with("rsauthnz:"), "{entry}");
    }
    assert_ne!(member(vitals, "nurse"), id);
    for ward in [WARD_5A, SOUTH] {
        let (status, _) = agent.chart(ward).await.expect("an answer");
        assert_eq!(status, StatusCode::FORBIDDEN, "{ward}");
    }

    let bedside = agent.bedside(site.bedside, "server.test", ROOT.to_vec()).await;
    let mut bedside = bedside.expect("a native session");
    site.grant(&id, &[WARD_4B, WARD_5A]).await;
    bedside
        .renew()
        .await
        .expect("a renewal with the credential of the new revision");
    assert_eq!(
        bedside.reading(WARD_5A, "5a-01", 80, 97).await.expect("a reply"),
        Reply::Kept
    );
    bedside.close().await.expect("a close");

    let deadline = site.now() + SHIFT;
    let (mut assistant, token) = site.assistant(&mut random, WARD_4B, deadline).await;
    let (status, chart) = assistant::chart(&mut assistant, &token, WARD_4B)
        .await
        .expect("an answer");
    assert_eq!(status, StatusCode::OK, "{chart}");
    assert!(chart.contains("paracetamol 1000 mg"), "{chart}");
    let (status, _) = assistant::chart(&mut assistant, &token, WARD_5A)
        .await
        .expect("an answer");
    assert_eq!(status, StatusCode::FORBIDDEN, "the nurse approved ward 4B only");

    let bedside = agent.bedside(site.bedside, "server.test", ROOT.to_vec()).await;
    let mut bedside = bedside.expect("a native session");
    assert_eq!(
        bedside.reading(WARD_4B, "4b-03", 76, 99).await.expect("a reply"),
        Reply::Kept
    );
    site.nurse.revoke(&site.router, &id).await;
    let stopped = bedside.reading(WARD_4B, "4b-03", 77, 99).await.expect("a reply");
    assert_eq!(stopped, Reply::Refused("the agent has no grant".into()));
}

/// Contract: a lost reply of the commit of a dose resolves through the lookup of the record, and the dose commits once.
/// A lost reply to the agent is an unknown outcome: the agent sends the dose no more, and its lookup finds the dose
/// once. A lookup commits nothing, and a dose that never reached the record stays unknown.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_reply_of_a_dose_resolves_through_its_lookup_and_the_dose_commits_once() {
    let mut site = Site::start("lost").await;
    let mut agent = site.enroll(3).await;
    site.grant(&agent.id().to_string(), &[WARD_4B]).await;
    let mut random = ChaCha20Rng::from_seed([8; 32]);

    // The credential is a one-use artifact: the agent takes it first, so the fault hits the commit of the dose.
    let (status, _) = agent.chart(WARD_4B).await.expect("a credential and an answer");
    assert_eq!(status, StatusCode::OK);
    site.record
        .routes()
        .auth()
        .store()
        .inject_application(Fault::LostResponse);
    let first = dose(&mut random, "4b-01", "heparin", "5000");
    assert_eq!(agent.dose(&first).await.expect("an answer"), Answer::Recorded);
    assert_eq!(site.record.chart().doses(WARD_4B), 1);

    // A second process of the same agent that waits one second for each answer.
    let client = site.client(Duration::from_secs(1)).await;
    let random_hasty = ChaCha20Rng::from_seed([9; 32]);
    let directory = site.agent_directory();
    let hasty = Agent::open(&directory, client, random_hasty, Arc::clone(&site.clock));
    let mut hasty = hasty.await.expect("the agent");
    let (status, _) = hasty.chart(WARD_4B).await.expect("a credential and an answer");
    assert_eq!(status, StatusCode::OK);
    // The test holds the one commit driver, so the dose waits until the agent stops waiting.
    let held = site.record.routes().auth().slot().await.expect("the one driver");
    let second = dose(&mut random, "4b-02", "heparin", "5000");
    assert_eq!(hasty.dose(&second).await.expect("an answer"), Answer::Unknown);
    drop(held);
    for _ in 0..2 {
        assert_eq!(agent.outcome(&second).await.expect("a lookup"), Outcome::Recorded);
        assert_eq!(site.record.chart().doses(WARD_4B), 2);
    }
    let never = dose(&mut random, "4b-03", "heparin", "5000");
    assert_eq!(agent.outcome(&never).await.expect("a lookup"), Outcome::Unknown);
    assert_eq!(site.record.chart().doses(WARD_4B), 2);
}

/// Contract: at the end of the shift, the grant stops each profile: the next reading of an open native session, a
/// signed chart read, and a chart read of the assistant each refuse.
#[tokio::test(flavor = "multi_thread")]
async fn the_end_of_the_shift_stops_each_profile() {
    let mut site = Site::start("expiry").await;
    let mut agent = site.enroll(4).await;
    let deadline = site.grant(&agent.id().to_string(), &[WARD_4B]).await;
    let mut random = ChaCha20Rng::from_seed([10; 32]);
    let (mut assistant, token) = site.assistant(&mut random, WARD_4B, deadline).await;
    let (status, _) = assistant::chart(&mut assistant, &token, WARD_4B)
        .await
        .expect("an answer");
    assert_eq!(status, StatusCode::OK);
    let (status, _) = agent.chart(WARD_4B).await.expect("an answer");
    assert_eq!(status, StatusCode::OK);
    let bedside = agent.bedside(site.bedside, "server.test", ROOT.to_vec()).await;
    let mut bedside = bedside.expect("a native session");
    assert_eq!(
        bedside.reading(WARD_4B, "4b-01", 70, 98).await.expect("a reply"),
        Reply::Kept
    );

    site.seconds.store(deadline, Ordering::SeqCst);
    let stopped = bedside.reading(WARD_4B, "4b-01", 71, 98).await.expect("a reply");
    assert_eq!(stopped, Reply::Refused("the deadline of the grant passed".into()));
    drop(bedside);
    let signed = agent.chart(WARD_4B).await.expect("an answer");
    assert_eq!(signed, (StatusCode::FORBIDDEN, r#"{"recovery":"refuse"}"#.into()));
    let (status, _) = assistant::chart(&mut assistant, &token, WARD_4B)
        .await
        .expect("an answer");
    assert_eq!(status, StatusCode::UNAUTHORIZED, "an access token after its end");
}
