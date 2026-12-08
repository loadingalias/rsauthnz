//! Real composite keys and committed credentials for the presentation profile tests.

use core::pin::pin;
use core::task::{Context, Poll, Waker};

use rsauthnz::cbor::Value;
use rsauthnz::cose::{Key, PublicKey, TrustedKey};
use rsauthnz::credential::{Claims, Draft};
use rsauthnz::crypto::Algorithm;
use rsauthnz::id::{Id, Principal};
use rsauthnz::limits::{Limits, SignatureBudget};
use rsauthnz::store::driver::{Answer, Driver, Plan};
use rsauthnz::store::{self, Store as _};
use rsauthnz::time::Reading;
use rsauthnz::transition::{Audit, OperationId, Outcome, Proposal};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rscrypto::ChaCha20Rng;
use rscrypto::auth::{MlDsa65EcdsaP256, MlDsa65EcdsaP256SecretKey};

/// The output of `future`, which the memory binding makes ready at its first poll.
fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
    .expect("the memory binding does no I/O")
}

/// The composite key pair of `seed`: the public key and the secret key.
pub(super) fn keypair(seed: u8) -> ([u8; 2017], MlDsa65EcdsaP256SecretKey) {
    let (public, secret) = MlDsa65EcdsaP256::generate_keypair(|out| {
        let _: () = out.fill(seed);
        Ok(())
    })
    .expect("the setup of the test");
    (public.to_bytes(), secret)
}

/// The trusted key of the composite public key `public`.
pub(super) fn trusted(public: &[u8; 2017]) -> TrustedKey {
    let key = Key {
        kid: None,
        alg: None,
        public: PublicKey::MlDsa65EcdsaP256(public),
    };
    TrustedKey::new(Algorithm::MlDsa65EcdsaP256, &key).expect("the setup of the test")
}

/// The credential with `claims` and the `cnf` key `holder`, which the issuer key of the seed 1 signs and a memory
/// binding commits at `now`.
pub(super) fn issued(claims: &Claims, holder: &[u8; 2017], now: Reading) -> Vec<u8> {
    let (issuer, secret) = keypair(1);
    let mut memory = Memory::new(Schedule::None);
    let mut driver = Driver::new(
        store::Profile::new(memory.declaration()).expect("the setup of the test"),
        Limits::default(),
        &mut ChaCha20Rng::from_seed([15; 32]),
    )
    .expect("the setup of the test");
    let mut settle = |driver: &mut Driver| {
        ready(driver.run(&mut memory)).expect("the setup of the test");
    };
    driver.start(now);
    settle(&mut driver);
    let draft = Draft::credential(
        &trusted(&issuer),
        claims,
        Some(PublicKey::MlDsa65EcdsaP256(holder)),
        now,
    )
    .expect("the setup of the test");
    let signature = secret
        .sign_deterministic(&draft.to_be_signed(), &[])
        .expect("the setup of the test");
    let audit = Audit {
        actor: Principal::Workload(Id::new("acme", "issuer").expect("the setup of the test")),
        action: Id::new("acme", "credential.issue").expect("the setup of the test"),
        time: now,
    };
    let mut proposal = Proposal::new(
        OperationId::new(b"issue-1").expect("the setup of the test"),
        audit,
        &Value::Null,
        Limits::default(),
    )
    .expect("the setup of the test");
    draft.record(&mut proposal).expect("the setup of the test");
    let prepared = draft
        .finish(signature.as_bytes(), &mut SignatureBudget::new(&Limits::default()))
        .expect("the setup of the test");
    proposal.prepare(prepared).expect("the setup of the test");
    let ticket = driver.submit(proposal, Plan::default()).expect("the setup of the test");
    settle(&mut driver);
    let receipt = match driver.take(ticket) {
        Some(Answer::Outcome(Outcome::Accepted(receipt))) => Some(receipt),
        _ => None,
    };
    receipt
        .expect("the issue commits")
        .artifact()
        .expect("the credential")
        .to_vec()
}
