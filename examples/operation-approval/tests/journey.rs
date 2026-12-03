//! The journey of the operation approval example: the owner pairs the payment agent and allows payments with approval,
//! the agent asks for the approval of one payment, the owner approves it with a passkey, and the payment consumes the
//! approval. The agent runs over HTTP/2 to a bank on a socket, and the steps of the browser run in process.

// `cfg(test)` marks the shared test authenticator as test code for Clippy.
#[cfg(test)]
#[path = "../../../tests/passkey/authenticator.rs"]
#[expect(dead_code, reason = "the journey uses a part of the test authenticator of the core")]
mod authenticator;
mod support;

use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::sync::Arc;

use authenticator::Passkey;
use http::StatusCode;
use operation_approval::{Bank, Clock, ORIGIN, Payment};
use rsauthnz::crypto::Algorithm;
use rsauthnz::time::{Reading, ReadingSource};
use support::Owner;

const START: u64 = 1_800_000_000;

/// Contract: through the bank of the example, the owner pairs the agent and allows its payments with approval. The
/// agent asks for the approval of one payment, the owner approves it with a passkey, and the payment consumes the
/// approval in its own commit. A changed amount or payee refuses, and a second payment with the approval refuses.
#[tokio::test(flavor = "multi_thread")]
async fn a_payment_that_its_owner_approves_runs_once_and_a_changed_payment_refuses() {
    let directory = std::env::temp_dir().join(format!("rsauthnz-approval-example-{}", std::process::id()));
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
    let mut owner = Owner::sign_up(&bank, &router, "alice", passkey).await;
    let agent_directory = directory.join("agent");
    let clock_agent = Arc::clone(&clock);
    let mut agent = owner
        .pair(&router, address, &agent_directory, 2, clock_agent, START + 3_600)
        .await;
    // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
    seconds.fetch_add(60, Ordering::SeqCst);

    let payment = Payment::new("120.00", "DE89370400440532013000").expect("a payment");
    let asked = agent.ask(&payment).await.expect("an approval request");
    let instance = asked.instance.as_str();
    assert_eq!(asked.page, format!("{ORIGIN}/approve?instance={instance}"));
    let review = owner.review(&router, instance).await;
    // The card of the review shows the payment from the declared type: its title, and each label with its value.
    for shown in [
        r#""title":"Payment""#,
        r#""name":"amount","label":"Amount","unit":"iso4217:EUR","decimals":2,"kind":"amount","value":"12000""#,
        r#""name":"payee","label":"Payee","kind":"iban","value":"DE89370400440532013000""#,
    ] {
        assert!(review.contains(shown), "{review}");
    }
    let approval = owner.approval(&review, &owner.passkey);
    let approve = format!("/approvals/approve?instance={instance}");
    assert_eq!(owner.browser.accepted(&router, &approve, &approval).await, "{}");
    agent.wait(instance).await.expect("the approval");

    let more = Payment::new("1200.00", "DE89370400440532013000").expect("a payment");
    let elsewhere = Payment::new("120.00", "GB33BUKB20201555555555").expect("a payment");
    for changed in [more, elsewhere] {
        let (status, _) = agent.pay(instance, &changed).await.expect("an answer");
        assert_eq!(status, StatusCode::FORBIDDEN, "a changed payment refuses: {changed:?}");
    }
    let (status, paid) = agent.pay(instance, &payment).await.expect("an answer");
    assert_eq!(status, StatusCode::OK, "{paid}");
    assert_eq!(paid, r#"{"paid":{"amount":"120.00","payee":"DE89370400440532013000"}}"#);
    let (status, _) = agent.pay(instance, &payment).await.expect("an answer");
    assert_eq!(status, StatusCode::CONFLICT, "the approval served one payment");

    std::fs::remove_dir_all(&directory).expect("the removal of the test directory");
}
