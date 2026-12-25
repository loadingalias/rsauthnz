//! The workload authority of a backend: its records, its issuer key, the root of its snapshots, and the credentials of
//! its workloads.

use rsauthnz::credential::{Claims, Draft, Serial, Subject};
use rsauthnz::custody::Handle;
use rsauthnz::id::{Audience, Authority, Principal};
use rsauthnz::store::driver::{Answer, Plan};
use rsauthnz::transition::{Audit, Outcome, Proposal};
use rsauthnz::trust::{self, Freshness, Trust};
use rsauthnz::workload::{self, Ceiling, Issuer, Registration};

use super::super::*;

/// A snapshot ends 10 minutes after its issue, and a refresh is due after 5 minutes.
const FRESHNESS: Freshness = Freshness {
    max_age: Duration::from_secs(600),
    uncertainty: Duration::from_secs(2),
    propagation: Duration::from_secs(660),
    retry: Duration::from_secs(60),
};

/// The authority of the snapshots.
fn domain() -> Id<Authority> {
    id("acme:trust")
}

pub(super) struct Workloads {
    memory: Memory,
    driver: Driver,
    key: AgentKey,
    issuer: Issuer,
    root: AgentKey,
    /// The latest snapshot, which each fetch of a site gets.
    snapshot: Arc<Mutex<Vec<u8>>>,
}

impl Workloads {
    /// The authority whose issuer has the audiences `audiences`, with no workload.
    pub(super) fn new(audiences: Vec<Id<Audience>>, now: Reading) -> Self {
        let mut memory = Memory::new(Schedule::None);
        let profile = Profile::new(memory.declaration()).expect("a profile");
        let driver = Driver::new(profile, Limits::default(), &mut ChaCha20Rng::from_seed([16; 32]));
        let mut driver = driver.expect("a driver");
        driver.start(now);
        ready(driver.run(&mut memory)).expect("a start");
        let ceiling = Ceiling {
            lifetime_max: Duration::from_secs(24 * 60 * 60),
            not_after: now.estimate() + Duration::from_secs(24 * 60 * 60),
        };
        let key = AgentKey::new(1);
        let public = PublicKey::MlDsa65EcdsaP256(&key.public);
        let issuer = Issuer::new(id("acme:workload-issuer"), public, audiences, ceiling).expect("an issuer");
        let mut authority = Self {
            memory,
            driver,
            key,
            issuer,
            root: AgentKey::new(2),
            snapshot: Arc::default(),
        };
        let mut setup = proposal("setup", now);
        let registered = authority.issuer.register(&mut setup, &mut authority.driver);
        registered.expect("the issuer record");
        authority.commit(setup);
        authority
    }

    /// Registers the workload `acme:backend` with the key `key`, and publishes the next snapshot.
    pub(super) fn register(&mut self, key: &[u8], now: Reading) {
        let (mut setup, workload) = (proposal("registration", now), id("acme:backend"));
        let registration = Registration::register(&mut setup, workload, public(key), &self.issuer, &mut self.driver);
        registration.expect("the registration");
        self.commit(setup);
        self.publish(now);
    }

    /// Publishes the snapshot of the records at `now`.
    pub(super) fn publish(&self, now: Reading) {
        let (mut memory, root, limits) = (self.memory.clone(), self.root(), Limits::default());
        let draft = ready(trust::Draft::read(&mut memory, &domain(), &root, now, limits));
        let draft = draft.expect("a snapshot draft");
        let signature = self.root.sign(&draft.to_be_signed());
        let snapshot = draft.finish(&signature, &mut SignatureBudget::new(&limits));
        *self.snapshot.lock().expect("the snapshot") = snapshot.expect("a snapshot");
    }

    /// The credential of `workload` for `audience` with the `cnf` key `key` for 24 hours, which its commit releases.
    pub(super) fn credential(&mut self, workload: &str, audience: &Id<Audience>, key: &[u8], now: Reading) -> Vec<u8> {
        let serial = Serial(self.driver.allocate().expect("a serial"));
        let (subject, purpose) = (Subject::Workload(id(workload)), workload::purpose());
        let expires = now.estimate() + Duration::from_secs(24 * 60 * 60);
        let issuer = id("acme:workload-issuer");
        let claims = Claims::new(issuer, audience.clone(), subject, purpose, serial, expires);
        let draft = Draft::credential(&self.key.trusted(), &claims, Some(public(key)), now).expect("a draft");
        let signature = self.key.sign(&draft.to_be_signed());
        let mut issue = proposal(&format!("{workload} for {audience}"), now);
        draft.record(&mut issue).expect("the issuance record");
        let credential = draft.finish(&signature, &mut SignatureBudget::new(&Limits::default()));
        issue
            .prepare(credential.expect("a credential"))
            .expect("a prepared credential");
        let receipt = self.commit(issue);
        receipt.artifact().expect("the credential").to_vec()
    }

    /// `build` with the workloads of this authority.
    pub(super) fn configure(&self, build: auth::Builder) -> auth::Builder {
        let (trust, snapshot) = (
            trust::Profile::new(domain(), self.root(), FRESHNESS, Limits::default()),
            Arc::clone(&self.snapshot),
        );
        let fetch = move || {
            let snapshot = snapshot.lock().expect("the snapshot").clone();
            async move { Some(snapshot) }
        };
        let trust = Trust::new(trust.expect("a trust profile"));
        build.workloads(trust, id("acme:workload-issuer"), id("acme:agents"), fetch)
    }

    /// The handle of the root of the snapshots.
    fn root(&self) -> Handle {
        let id = KeyId::from_bytes([20; 16]);
        Handle::new(id, Algorithm::MlDsa65EcdsaP256, &self.root.public).expect("a root handle")
    }

    fn commit(&mut self, proposal: Proposal) -> rsauthnz::transition::Receipt {
        let ticket = self.driver.submit(proposal, Plan::default()).expect("a ticket");
        ready(self.driver.run(&mut self.memory)).expect("a run");
        match self.driver.take(ticket) {
            Some(Answer::Outcome(Outcome::Accepted(receipt))) => Some(receipt),
            _ => None,
        }
        .expect("an accepted commit")
    }
}

/// The ML-DSA-65 + ECDSA P-256 public key of `bytes`.
fn public(bytes: &[u8]) -> PublicKey<'_> {
    PublicKey::MlDsa65EcdsaP256(bytes.try_into().expect("a composite public key"))
}

/// A proposal of the operator of the authority.
fn proposal(name: &str, now: Reading) -> Proposal {
    let audit = Audit {
        actor: Principal::Human(id("acme:operator")),
        action: id("acme:records.write"),
        time: now,
    };
    let operation = OperationId::new(name.as_bytes()).expect("an operation");
    Proposal::new(operation, audit, &Value::Null, Limits::default()).expect("a proposal")
}
