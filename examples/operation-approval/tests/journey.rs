//! The journeys of the operation approval example: the owner pairs the payment agent and allows its payments with a
//! weekly budget and a threshold. The agent pays at or under the threshold with no approval. For a payment over it, the
//! bank asks the owner, who approves the card of the payment with a passkey, and the payment consumes the approval.
//! The agent runs over HTTP/2 to a bank on a socket, and the steps of the browser run in process.

// `cfg(test)` marks the shared test authenticator as test code for Clippy.
#[cfg(test)]
#[path = "../../../tests/passkey/authenticator.rs"]
#[expect(dead_code, reason = "the journey uses a part of the test authenticator of the core")]
mod authenticator;
mod support;

use core::assert_matches;
use core::net::SocketAddr;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::path::PathBuf;
use std::sync::Arc;

use authenticator::Passkey;
use axum::Router;
use http::StatusCode;
use operation_approval::agent::{Agent, Answer, Client};
use operation_approval::notifier::Notifier;
use operation_approval::{Bank, Clock, NOTIFIER_SECRET, ORIGIN, Payment, PaymentId};
use rsauthnz::approval::LIFETIME_MAX;
use rsauthnz::crypto::Algorithm;
use rsauthnz::time::{Reading, ReadingSource};
use rscrypto::ChaCha20Rng;
use support::{Owner, WEEK, member, payments};

const START: u64 = 1_800_000_000;

/// The IBAN of the payee of each payment.
const PAYEE: &str = "DE89370400440532013000";

/// The bank on a socket with the clock of the test, and its owner, signed in.
struct Site {
    directory: PathBuf,
    seconds: Arc<AtomicU64>,
    clock: Clock,
    bank: Bank,
    router: Router,
    address: SocketAddr,
    owner: Owner,
}

impl Site {
    /// Starts the bank in a new directory for the test `name`, and signs up its owner.
    async fn start(name: &str) -> Self {
        let directory = std::env::temp_dir().join(format!("rsauthnz-approval-{name}-{}", std::process::id()));
        std::fs::create_dir(&directory).expect("a test directory");
        let seconds = Arc::new(AtomicU64::new(START));
        let time = Arc::clone(&seconds);
        let clock: Clock = Arc::new(move || {
            let now = Duration::from_secs(time.load(Ordering::SeqCst));
            Reading::new(now, Some(Duration::from_secs(1)), ReadingSource::Caller)
        });
        let bank = Bank::start(ORIGIN, &directory.join("bank"), Arc::clone(&clock))
            .await
            .expect("a bank");
        let router = bank.router();
        let listener = tokio::net::TcpListener::bind((core::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("a socket");
        let address = listener.local_addr().expect("an address");
        tokio::spawn(axum::serve(listener, router.clone()).into_future());
        // The first sign-in challenge comes after the replay floor of the start.
        seconds.fetch_add(10, Ordering::SeqCst);
        let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
        let owner = Owner::sign_up(&bank, &router, "alice", passkey).await;
        Self {
            directory,
            seconds,
            clock,
            bank,
            router,
            address,
            owner,
        }
    }

    /// The directory of the agent.
    fn agent_directory(&self) -> PathBuf {
        self.directory.join("agent")
    }

    /// Pairs the agent, and allows its payments for 4 weeks: at most `limit` cents in each week, and an approval of
    /// each payment over `threshold` cents.
    async fn agent(&mut self, limit: u64, threshold: u64) -> Agent {
        let (directory, clock) = (self.agent_directory(), Arc::clone(&self.clock));
        let grant = payments(self.seconds.load(Ordering::SeqCst) + 4 * WEEK, limit, threshold);
        let agent = self
            .owner
            .pair(&self.router, self.address, &directory, 2, clock, &grant);
        let agent = agent.await;
        // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
        self.seconds.fetch_add(60, Ordering::SeqCst);
        agent
    }

    /// The sum of the payments of the agent in the current week, in cents.
    async fn spent(&mut self) -> u64 {
        self.owner.spent(&self.router).await
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.directory).expect("the removal of the test directory");
    }
}

/// A new payment of `amount` euros to [`PAYEE`], with an identity from `random`.
fn payment(random: &mut ChaCha20Rng, amount: &str) -> Payment {
    Payment::new(PaymentId::draw(random), amount, PAYEE).expect("a payment")
}

/// The answer of the bank to a payment that it paid.
fn paid(amount: &str) -> Answer {
    Answer::Paid(format!(r#"{{"paid":{{"amount":"{amount}","payee":"{PAYEE}"}}}}"#))
}

/// Contract: the owner allows the payments of the agent with a weekly budget of 500.00 EUR and a threshold of
/// 100.00 EUR. A payment under the threshold commits with no approval, and the spent sum grows by its amount. For a
/// payment over the threshold, the bank asks the owner. The notifier gives the address of the approval page of that
/// payment one time, also after a restart, and never after the end of the approval. The review gives the typed card of
/// the payment. After the passkey approval, a changed amount or payee refuses, and the approved payment commits once:
/// the same payment again gets its answer, and another payment with the approval refuses. A payment over the rest of the
/// budget refuses with no approval and charges nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_payment_under_the_threshold_needs_no_approval_and_one_over_it_needs_the_approval_of_its_card() {
    let mut site = Site::start("journey").await;
    let mut agent = site.agent(50_000, 10_000).await;
    let mut random = ChaCha20Rng::from_seed([9; 32]);

    let secret = std::fs::read_to_string(site.directory.join("bank").join(NOTIFIER_SECRET)).expect("the secret");
    let address = site.address;
    let notifier = async || {
        let client = Client::connect(address).await.expect("a connection");
        Notifier::start(client, &secret).await.expect("a notifier")
    };
    notifier().await;

    let small = payment(&mut random, "40.00");
    assert_eq!(agent.pay(&small, None).await.expect("an answer"), paid("40.00"));
    assert_eq!(site.spent().await, 4_000);

    let large = payment(&mut random, "120.00");
    let Answer::Asked(asked) = agent.pay(&large, None).await.expect("an answer") else {
        panic!("the bank asks the owner to approve a payment over the threshold");
    };
    let instance = asked.instance.as_str();
    assert_eq!(asked.page, format!("{ORIGIN}/approve?instance={instance}"));
    let now = Duration::from_secs(site.seconds.load(Ordering::SeqCst));
    let ended = notifier().await.pages(now + LIFETIME_MAX).await;
    assert_eq!(ended.expect("a poll"), [""; 0]);
    let mut notifier = notifier().await;
    assert_eq!(notifier.pages(now).await.expect("a poll"), [asked.page]);
    assert_eq!(notifier.pages(now).await.expect("a poll"), [""; 0]);
    let review = site.owner.review(&site.router, instance).await;
    // The card of the review shows the payment from the declared type: its title, and each label with its value.
    for shown in [
        r#""title":"Payment""#,
        r#""name":"amount","label":"Amount","unit":"iso4217:EUR","decimals":2,"kind":"amount","value":"12000""#,
        r#""name":"payee","label":"Payee","kind":"iban","value":"DE89370400440532013000""#,
    ] {
        assert!(review.contains(shown), "{review}");
    }
    let approval = site.owner.approval(&review, &site.owner.passkey);
    let approve = format!("/approvals/approve?set={}", member(&review, "set"));
    assert_eq!(
        site.owner.browser.accepted(&site.router, &approve, &approval).await,
        format!(r#"{{"instances":["{instance}"]}}"#)
    );
    agent.wait(instance).await.expect("the approval");

    let more = Payment {
        cents: 12_100,
        ..large.clone()
    };
    let elsewhere = Payment {
        payee: "GB33BUKB20201555555555".into(),
        ..large.clone()
    };
    for changed in [more, elsewhere] {
        let answer = agent.pay(&changed, Some(instance)).await.expect("an answer");
        assert_matches!(
            answer,
            Answer::Refused(StatusCode::FORBIDDEN, _),
            "a changed payment: {changed:?}"
        );
    }
    for _ in 0..2 {
        let answer = agent.pay(&large, Some(instance)).await.expect("an answer");
        assert_eq!(answer, paid("120.00"));
    }
    let another = payment(&mut random, "120.00");
    let refused = agent.pay(&another, Some(instance)).await.expect("an answer");
    assert_matches!(
        refused,
        Answer::Refused(StatusCode::CONFLICT, _),
        "the approval served one payment"
    );
    assert_eq!(site.spent().await, 16_000);

    // 340.00 EUR of the week stay. The bank refuses the payment before it asks the owner.
    let over = payment(&mut random, "340.01");
    let refused = agent.pay(&over, None).await.expect("an answer");
    assert_matches!(refused, Answer::Refused(StatusCode::FORBIDDEN, _));
    assert_eq!(site.spent().await, 16_000);
}

/// Contract: two concurrent payments of one agent that each need the last 80.00 EUR of its weekly budget cannot both
/// commit. One pays, the other refuses, and the spent sum is the limit. The paid one gets its answer again, also with no
/// room in the budget.
#[tokio::test(flavor = "multi_thread")]
async fn two_concurrent_payments_cannot_both_spend_the_last_unit_of_the_budget() {
    let mut site = Site::start("concurrent").await;
    let mut first = site.agent(10_000, 10_000).await;
    // A second process of the same agent, with the key and the identity in the directory of the agent.
    let client = Client::connect(site.address).await.expect("a connection");
    let random = ChaCha20Rng::from_seed([3; 32]);
    let directory = site.agent_directory();
    let second = Agent::open(&directory, client, random, Arc::clone(&site.clock));
    let mut second = second.await.expect("the agent");
    let mut random = ChaCha20Rng::from_seed([9; 32]);
    // Each process takes its credential with a payment of 10.00 EUR, so 80.00 EUR of the week stay.
    for agent in [&mut first, &mut second] {
        let answer = agent.pay(&payment(&mut random, "10.00"), None).await;
        assert_eq!(answer.expect("an answer"), paid("10.00"));
    }

    // The test holds the one commit driver, so each payment usually charges the same sum before either commits.
    let held = site.bank.routes().auth().slot().await.expect("the one driver");
    let mut twice = |mut agent: Agent| {
        let payment = payment(&mut random, "80.00");
        tokio::spawn(async move {
            let first = agent.pay(&payment, None).await.expect("an answer");
            (first, agent.pay(&payment, None).await.expect("an answer"))
        })
    };
    let (a, b) = (twice(first), twice(second));
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(held);
    let answers = [a.await.expect("a payment"), b.await.expect("a payment")];
    let both = (paid("80.00"), paid("80.00"));
    assert_eq!(
        answers.iter().filter(|answer| **answer == both).count(),
        1,
        "{answers:?}"
    );
    // The other one conflicts at its commit, or, when it read the sum after the commit, refuses at its charge. Its
    // second try finds no room.
    let refused = answers.iter().filter(|(first, again)| {
        matches!(first, Answer::Refused(StatusCode::CONFLICT | StatusCode::FORBIDDEN, _))
            && matches!(again, Answer::Refused(StatusCode::FORBIDDEN, _))
    });
    assert_eq!(refused.count(), 1, "{answers:?}");
    assert_eq!(site.spent().await, 10_000);
}

/// Contract: the owner denies a payment over the threshold on the approval page. The agent that waits learns the denial,
/// the bank charges nothing, and the next payment of the agent over the threshold refuses until the end of the
/// cool-down.
#[tokio::test(flavor = "multi_thread")]
async fn the_owner_denies_a_payment_and_the_agent_stops() {
    let mut site = Site::start("denial").await;
    let mut agent = site.agent(50_000, 10_000).await;
    let mut random = ChaCha20Rng::from_seed([10; 32]);
    let large = payment(&mut random, "120.00");
    let Answer::Asked(asked) = agent.pay(&large, None).await.expect("an answer") else {
        panic!("the bank asks the owner to approve a payment over the threshold");
    };
    let instance = asked.instance.as_str();
    let review = site.owner.review(&site.router, instance).await;
    let body = format!(r#"{{"set":"{}"}}"#, member(&review, "set"));
    let denied = site
        .owner
        .browser
        .accepted(&site.router, "/approvals/deny", body.as_bytes());
    assert_eq!(denied.await, "{}");
    let stopped = agent.wait(instance).await.expect_err("a denial");
    assert_eq!(stopped.to_string(), "the owner denied the payment");
    assert_eq!(site.spent().await, 0);
    let again = payment(&mut random, "130.00");
    let refused = agent.pay(&again, None).await.expect("an answer");
    assert_matches!(refused, Answer::Refused(StatusCode::CONFLICT, _));
}
