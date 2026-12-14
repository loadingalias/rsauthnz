//! A workload authority for the tests of a backend: its store and commit driver, its issuer key, the root of its
//! snapshots, and the credentials of its workloads. The journey of the backend example and the hold routes of
//! `rsauthnz-http` share it.

use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::sync::Arc;

use rsauthnz::auth::Builder;
use rsauthnz::cbor::Value;
use rsauthnz::cose::{Key, PublicKey, TrustedKey};
use rsauthnz::credential::{Claims, Draft, Serial, Subject};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Handle, KeyId};
use rsauthnz::id::{Audience, Authority, Id, Kind, Principal, Workload};
use rsauthnz::limits::{Limits, SignatureBudget};
use rsauthnz::store::driver::{Answer, Driver, Plan};
use rsauthnz::store::{Profile, Store as _};
use rsauthnz::time::Reading;
use rsauthnz::transition::{Audit, OperationId, Outcome, Proposal};
use rsauthnz::trust::{self, Freshness, Trust};
use rsauthnz::workload::{self, Ceiling, Issuer, Registration};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rscrypto::ChaCha20Rng;
use rscrypto::auth::{MlDsa65EcdsaP256, MlDsa65EcdsaP256SecretKey};

fn ready<T>(future: impl Future<Output = T>) -> T {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
    .expect("the authority does no I/O")
}

fn id<T: Kind>(value: &str) -> Id<T> {
    Id::new("acme", value).expect("an identifier")
}

const FRESHNESS: Freshness = Freshness {
    max_age: Duration::from_secs(600),
    uncertainty: Duration::from_secs(2),
    propagation: Duration::from_secs(660),
    retry: Duration::from_secs(60),
};

/// The output of a future of the memory binding and of the route set in process, which is ready at its first poll.
/// The authority of the snapshots, and the authority that issues the workload credentials.
fn domain() -> Id<Authority> {
    id("trust")
}

fn issuer_id() -> Id<Authority> {
    id("workload-issuer")
}

/// A composite key that rscrypto makes from `seed`, in place of custody.
pub(crate) struct Signer {
    pub(crate) public: Vec<u8>,
    secret: MlDsa65EcdsaP256SecretKey,
}

impl Signer {
    pub(crate) fn new(seed: u8) -> Self {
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

    pub(crate) fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature = self.secret.sign_deterministic(message, &[]).expect("a signature");
        signature.as_bytes().to_vec()
    }
}

/// The ML-DSA-65 + ECDSA P-256 public key of `bytes`.
fn public(bytes: &[u8]) -> PublicKey<'_> {
    PublicKey::MlDsa65EcdsaP256(bytes.try_into().expect("a composite public key"))
}

/// The workload authority: its store and commit driver, its issuer key, and the root of its snapshots.
pub(crate) struct WorkloadAuthority {
    memory: Memory,
    driver: Driver,
    issuer: Signer,
    root: Arc<Signer>,
}

impl WorkloadAuthority {
    /// The authority whose issuer has the audiences `audiences`, and which registers the workload
    /// `acme:backend` with the key `key`.
    pub(crate) fn new(key: &[u8], audiences: Vec<Id<Audience>>, now: Reading) -> Self {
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
    pub(crate) fn credential(&mut self, workload: &str, audience: Id<Audience>, key: &[u8], now: Reading) -> Vec<u8> {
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

pub(crate) fn trusted(key: &[u8]) -> TrustedKey {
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

impl WorkloadAuthority {
    /// `build` with the assertion audience that it has, and with the workloads of this authority: each fetch of a
    /// snapshot gets one that the authority issues at the reading of `clock`.
    pub(crate) fn configure(&self, build: Builder, clock: impl Fn() -> Reading + Send + Sync + 'static) -> Builder {
        let (memory, root) = (self.memory.clone(), Arc::clone(&self.root));
        let fetch = move || {
            let (mut memory, now) = (memory.clone(), clock());
            let draft = ready(trust::Draft::read(
                &mut memory,
                &domain(),
                &root_handle(&root),
                now,
                Limits::default(),
            ));
            let draft = draft.expect("a snapshot draft");
            let signature = root.sign(&draft.to_be_signed());
            let snapshot = draft.finish(&signature, &mut SignatureBudget::new(&Limits::default()));
            let snapshot = snapshot.expect("a snapshot");
            async move { Some(snapshot) }
        };
        let trust = trust::Profile::new(domain(), root_handle(&self.root), FRESHNESS, Limits::default());
        build.workloads(
            Trust::new(trust.expect("a trust profile")),
            issuer_id(),
            id("agents"),
            fetch,
        )
    }
}
