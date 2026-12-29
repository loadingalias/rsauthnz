//! The revocation of an agent that does not stop to ask, through the short path. The tests of the memory binding and of
//! the PostgreSQL binding run [`journey`].

use core::future::poll_fn;
use core::pin::pin;
use core::task::Poll;
use core::time::Duration;

use rsauthnz::account::Name;
use rsauthnz::agent::{Pairing, PairingCode};
use rsauthnz::approval::{Ask, ask_statement};
use rsauthnz::auth::{self, Auth};
use rsauthnz::credential::ProofDraft;
use rsauthnz::crypto::Algorithm;
use rsauthnz::grant::{Approval, Draft, Permission};
use rsauthnz::id::Id;
use rsauthnz::limits::{Limits, SignatureBudget};
use rsauthnz::session::Access;
use rsauthnz::store::{Journal, Store};
use rsauthnz_conformance::suite::Subject;
use rscrypto::ChaCha20Rng;

use super::authenticator::Passkey;
use super::clock::{Clock, START};
use super::credential::{keypair, trusted};
use super::erasure::{sign_in, sign_up};
use super::held::Held;
use super::vault::Vault;

/// The session of the new account "alice".
pub(crate) async fn owner<S: Store + Journal + Clone>(auth: &Auth<S>) -> Access {
    let name = Name::new("alice").expect("a name");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 0xa1);
    sign_up(auth, &name, &passkey).await;
    let account = auth.relying_party().find(&mut auth.store(), &name).await;
    let handle = account.expect("a read").expect("the account").handle().to_bytes();
    let opened = sign_in(auth, &passkey, handle).await.expect("a sign-in");
    let (access, _) = auth.session(opened.session.identifier()).await.expect("the session");
    access
}

/// Contract: an agent cannot delay its own end with its requests. A grant request of the agent commits between the read
/// and the commit of the revocation, and the revocation commits at its first attempt. Then no request of the agent
/// waits for its owner, also not that one.
pub(crate) async fn journey<S: Subject>(store: S) {
    let (custody, clock, held) = (Vault::default(), Clock::new(), Held::new(store.clone()));
    let builder = |seed: u8| Auth::builder("https://app.example", "Example").random(ChaCha20Rng::from_seed([seed; 32]));
    store.set_clock(clock.now());
    let auth = builder(1).build(held.clone(), &custody, clock.reading()).await;
    let auth = auth.expect("the server of the owner");
    let peer = builder(2).build(store.clone(), &custody, clock.reading()).await;
    let peer = peer.expect("the server of the agent");
    // The first sign-in challenge comes after the replay floor of the start.
    clock.advance(10);
    store.set_clock(clock.now());

    let access = owner(&auth).await;
    let (public, secret) = keypair(9);
    let code = auth.agent_offer(&access, None).await.expect("a pairing code");
    let pairing = Pairing {
        code: PairingCode::parse(code.as_str().as_bytes()).expect("the code"),
        key: Box::new(public),
        name: "build-agent".into(),
    };
    let agent = auth.agent_pair(&pairing).await.expect("the agent").agent;

    let permission = Permission {
        resource: Id::new("test", "doc-1").expect("a resource"),
        action: Id::new("test", "doc.read").expect("an action"),
        approval: Approval::NotRequired,
        budget: None,
    };
    let (audience, reason) = (auth::audience(), "Triage the docs");
    let draft = Draft {
        audiences: core::slice::from_ref(&audience),
        permissions: &[permission],
        deadline: Duration::from_secs(START + 3_600),
        allowance: None,
    };
    let statement = ask_statement(&auth::authority(), &agent, &draft, reason);
    let ask = async |nonce: [u8; 32]| {
        let proof = ProofDraft::new(&trusted(&public), &statement, &audience, &nonce, clock.now());
        let proof = proof.expect("a proof draft");
        let signature = secret
            .sign_deterministic(&proof.to_be_signed(), &[])
            .expect("a signature");
        let proof = proof.finish(signature.as_bytes(), &mut SignatureBudget::new(&Limits::default()));
        let ask = Ask {
            agent: &agent,
            key: &public,
            draft,
            reason,
            nonce: &nonce,
            proof: &proof.expect("a proof"),
        };
        peer.grant_request(&ask).await.expect("a request of the agent");
    };
    ask([1; 32]).await;

    held.pass(0);
    let mut revocation = pin!(auth.revoke_agent(&access, &agent));
    let arrives = poll_fn(|context| match revocation.as_mut().poll(context) {
        Poll::Pending if held.arrived() == 0 => Poll::Pending,
        first => Poll::Ready(first.is_pending()),
    });
    assert!(arrives.await, "the commit of the revocation waits");
    ask([2; 32]).await;
    held.open();
    revocation.await.expect("the first attempt of the revocation");
    let waiting = auth.approval_list(&access).await.expect("the list of the owner");
    assert_eq!(waiting, (Vec::new(), Vec::new()));
}
