//! The grant of an agent: its owner gives named resource actions at named audiences until a deadline. Each request of
//! the agent presents a credential that names its owner and the revision of its grant, and each use checks the
//! current authority of the owner. Each change needs a fresh verification of the owner, and a restore releases no
//! revision twice.

use core::num::NonZeroUsize;
use core::time::Duration;

use rsauthnz::account::{FRESH_MAX, Fresh};
use rsauthnz::authz::{self, Granted, Permit, Policy, Records, Request, Requirements, Step};
use rsauthnz::cbor::{self, Value};
use rsauthnz::cose::{self, Key, PublicKey, TrustedKey};
use rsauthnz::credential::{self, Claims, Draft as CredentialDraft, ProofDraft, Released, Serial, Subject};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Handle, KeyId};
use rsauthnz::evidence::Evidence;
use rsauthnz::grant::{
    self, Approval, Draft, Error, Failure, Grant, Grants, History, LIFETIME_MAX, Listed, PERIOD_MIN, Page, Permission,
    Usage,
};
use rsauthnz::id::{Action, Audience, Authority, AuthorityVersion, Human, Id, Principal, Resource, Workload};
use rsauthnz::limits::{Limit, Limits, SignatureBudget};
use rsauthnz::session::Access;
use rsauthnz::store::driver::Plan;
use rsauthnz::store::driver::Stamp;
use rsauthnz::store::{self, Store as _};
use rsauthnz::transition::{self, Audit, OperationId, Outcome, Proposal};
use rsauthnz_conformance::suite::Subject as _;
use rscrypto::auth::{MlDsa65EcdsaP256, MlDsa65EcdsaP256PublicKey, MlDsa65EcdsaP256SecretKey};

use rsauthnz::agent::FirstGrant;

use super::agent::{Agent, World, base64url, key, keypair, rotation};
use super::{START, alice, at, ready};

/// The audience of the grants of the tests.
const API: &str = "api";

/// The authority of the agents and of their grants, which issues the credentials of its agents.
const AUTHORITY: &str = "agents";

/// The challenge of the verifier that each proof of possession binds.
const CHALLENGE: [u8; 32] = [5; 32];

/// The policy of the tests: alice holds each permission of `held` under `version`, until one day after [`START`]. A
/// stored policy also needs the tuple record of the permission in the store ([`stored::tuple`]).
struct Held {
    version: AuthorityVersion,
    held: Vec<(Id<Resource>, Id<Action>)>,
    stored: bool,
}

impl Policy for Held {
    fn version(&self) -> &AuthorityVersion {
        &self.version
    }

    fn resolve(&self, request: &Request<'_>) -> Option<Permit> {
        let held = *request.principal == Principal::Human(alice())
            && self
                .held
                .iter()
                .any(|(resource, action)| resource == request.resource && action == request.action);
        held.then(|| Permit {
            requires: Requirements {
                max_age: FRESH_MAX,
                ..Requirements::PASSKEY
            },
            expires: START + Duration::from_secs(86_400),
            ..request.permit(&self.version)
        })
    }

    fn step(&self, request: &Request<'_>, records: Records<'_>) -> Step {
        let Principal::Human(human) = request.principal else {
            return Step::Decide(None);
        };
        if !self.stored {
            return Step::Decide(self.resolve(request));
        }
        let key = stored::tuple(human, request.resource, request.action);
        match records.get(&key) {
            None => Step::Read(vec![key]),
            Some(tuple) => Step::Decide(tuple.and_then(|_| self.resolve(request))),
        }
    }
}

fn resource(name: &str) -> Id<Resource> {
    Id::new("acme", name).expect("an identifier")
}

fn action(name: &str) -> Id<Action> {
    Id::new("acme", name).expect("an identifier")
}

fn audience(name: &str) -> Id<Audience> {
    Id::new("acme", name).expect("an identifier")
}

/// The permission of `name` on `on`, with no approval mark.
fn permission(on: &str, name: &str) -> Permission {
    Permission {
        resource: resource(on),
        action: action(name),
        approval: Approval::NotRequired,
        budget: None,
    }
}

/// The time `seconds` past [`START`].
fn time(seconds: u64) -> Duration {
    START + Duration::from_secs(seconds)
}

/// The composite key of an issuer of credentials. rscrypto signs in place of custody.
struct Issuer {
    public: MlDsa65EcdsaP256PublicKey,
    secret: MlDsa65EcdsaP256SecretKey,
}

impl Issuer {
    fn new(seed: u8) -> Self {
        let (public, secret) = MlDsa65EcdsaP256::generate_keypair(|out| {
            let _: () = out.fill(seed);
            Ok(())
        })
        .expect("a key pair");
        Self { public, secret }
    }

    fn key(&self) -> TrustedKey {
        trusted(PublicKey::MlDsa65EcdsaP256(&self.public.to_bytes()))
    }

    /// The handle of the issuer key in custody.
    fn handle(&self) -> Handle {
        Handle::new(
            KeyId::from_bytes([7; 16]),
            Algorithm::MlDsa65EcdsaP256,
            &self.public.to_bytes(),
        )
        .expect("a handle")
    }

    /// The signature of custody over `message`.
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature = self.secret.sign_deterministic(message, &[]).expect("a signature");
        signature.as_bytes().to_vec()
    }
}

/// The authority of the agents and of their grants.
fn authority() -> Id<Authority> {
    Id::new("acme", AUTHORITY).expect("an identifier")
}

/// The signature budget of one artifact.
fn budget() -> SignatureBudget {
    SignatureBudget::new(&Limits::default())
}

/// The proof of possession of the agent key of `holder` over `bytes` for `audience` and `challenge` at `seconds`.
fn prove(holder: u8, bytes: &[u8], audience: &Id<Audience>, challenge: &[u8], seconds: u64) -> Vec<u8> {
    let draft = ProofDraft::new(
        &trusted(PublicKey::MlDsa65EcdsaP256(&key(holder))),
        bytes,
        audience,
        challenge,
        at(seconds),
    )
    .expect("a proof draft");
    let signature = keypair(holder)
        .1
        .sign_deterministic(&draft.to_be_signed(), &[])
        .expect("a signature");
    draft.finish(signature.as_bytes(), &mut budget()).expect("a proof")
}

/// The trusted key of the composite public key `public`.
fn trusted(public: PublicKey<'_>) -> TrustedKey {
    let key = Key {
        kid: None,
        alg: None,
        public,
    };
    TrustedKey::new(Algorithm::MlDsa65EcdsaP256, &key).expect("a composite key")
}

/// A credential of the agent that a test presents: its bytes, its issuer, its audience, and the seed of the agent key
/// that proves its possession.
struct Shown<'a> {
    bytes: Vec<u8>,
    issuer: &'a str,
    audience: &'a str,
    holder: u8,
}

/// What a forged credential of the agent names: its issuer, the owner, and the grant revision. The issuer key of the
/// tests signs it with the generic credential draft, as an issuer that does not read the grant would.
struct Forged<'a> {
    issuer: &'a str,
    owner: Id<Human>,
    revision: Stamp,
}

/// Alice, her agent enrolled at 23 with the key of seed 2, the grants of its authority, and the policy at version 1,
/// under which she holds the read of `repo-x`. The authority issues the credentials of the agent.
struct Grantor {
    world: World,
    agent: Agent,
    grants: Grants,
    policy: Held,
    issuer: Issuer,
    /// The seed of the current key of the agent.
    holder: u8,
    /// The number of the last credential: the nonce of an issue, or the serial of a forged credential.
    count: u64,
}

impl Grantor {
    fn new() -> Self {
        let mut world = World::new();
        let agent = world.enrolled(2);
        let version = world.site.node.policy(None, 1);
        Self {
            world,
            agent,
            grants: Grants::new(authority(), Limits::default()),
            policy: Held {
                version,
                held: vec![(resource("repo-x"), action("repo.read"))],
                stored: false,
            },
            issuer: Issuer::new(7),
            holder: 2,
            count: 0,
        }
    }
    /// The proposal of the grant of `permissions` at [`API`] until `deadline` by the human of `fresh` at `seconds`.
    fn propose(
        &mut self,
        fresh: &Fresh,
        permissions: &[Permission],
        deadline: Duration,
        seconds: u64,
    ) -> Result<(transition::Proposal, rsauthnz::store::driver::Plan, Grant), Error> {
        let draft = Draft {
            audiences: &[audience(API)],
            permissions,
            deadline,
            allowance: None,
        };
        self.draft(fresh, &draft, seconds)
    }

    fn draft(
        &mut self,
        fresh: &Fresh,
        draft: &Draft<'_>,
        seconds: u64,
    ) -> Result<(transition::Proposal, rsauthnz::store::driver::Plan, Grant), Error> {
        let node = &mut self.world.site.node;
        let issue = self.grants.issue(
            &mut node.memory,
            fresh,
            &self.agent.started.agent,
            draft,
            &self.policy,
            at(seconds),
            &mut self.world.site.random,
            &mut node.driver,
        );
        ready(issue).map_err(refused)
    }

    /// Commits the grant of [`Self::propose`], and gives the grant.
    fn issue(&mut self, fresh: &Fresh, permissions: &[Permission], deadline: Duration, seconds: u64) -> Grant {
        let (proposal, plan, grant) = self.propose(fresh, permissions, deadline, seconds).expect("a grant");
        assert!(matches!(self.world.commit((proposal, plan)), Outcome::Accepted(_)));
        grant
    }

    /// The credential of the agent for `at_audience` and `lifetime`, which the authority issues at `seconds` from the
    /// grant ([`Grants::credential`]). The key of `holder` proves the request, and custody signs with the issuer key.
    fn issued(
        &mut self,
        holder: u8,
        at_audience: &str,
        lifetime: Option<Duration>,
        seconds: u64,
    ) -> Result<Released, Error> {
        self.count += 1;
        let (agent, audience) = (self.agent.started.agent.clone(), audience(at_audience));
        let mut nonce = [0; 32];
        nonce[..8].copy_from_slice(&self.count.to_be_bytes());
        let statement = grant::statement(&authority(), &agent, &audience, lifetime);
        let proof = prove(holder, &statement, &audience, &nonce, seconds);
        // The body of the agent, with a member that names an owner, which names none.
        let lifetime = lifetime.map_or_else(String::new, |lifetime| format!(r#""lifetime":{},"#, lifetime.as_secs()));
        let body = format!(
            r#"{{"agent":"{agent}","key":"{}","audience":"{audience}",{lifetime}"nonce":"{}","proof":"{}","owner":"acme:bob"}}"#,
            base64url(&key(holder)),
            base64url(&nonce),
            base64url(&proof),
        );
        let body = grant::Body::parse(body.as_bytes()).expect("a body");
        self.request(body.request(None), seconds)
    }

    /// The credential of `request`, which the authority issues at `seconds` and its commit releases.
    fn request(&mut self, request: grant::Request<'_>, seconds: u64) -> Result<Released, Error> {
        let handle = self.issuer.handle();
        let node = &mut self.world.site.node;
        let credential = self.grants.credential(
            &mut node.memory,
            request,
            &handle,
            &self.policy,
            at(seconds),
            &mut node.driver,
        );
        let pending = ready(credential).map_err(refused)?;
        let signature = self.issuer.sign(&pending.to_be_signed());
        let (proposal, plan, awaiting) = pending.finish(&signature, &mut budget())?;
        let outcome = self.world.commit((proposal, plan));
        Ok(awaiting.release(outcome).expect("the commit releases the credential"))
    }

    /// The credential of `forged` at `at_audience` for the current key of the agent, which the issuer key signs at
    /// `seconds` with the generic credential draft, and which ends one day after [`START`].
    fn forged<'a>(&mut self, forged: &Forged<'a>, at_audience: &'a str, seconds: u64) -> Shown<'a> {
        self.count += 1;
        let claims = Claims::new(
            Id::new("acme", forged.issuer).expect("an identifier"),
            audience(at_audience),
            Subject::Agent {
                agent: self.agent.started.agent.clone(),
                owner: forged.owner.clone(),
                revision: forged.revision,
            },
            grant::purpose(),
            Serial(self.world.site.node.driver.allocate().expect("a serial")),
            time(86_400),
        );
        let holder = key(self.holder);
        let draft = CredentialDraft::credential(
            &self.issuer.key(),
            &claims,
            Some(PublicKey::MlDsa65EcdsaP256(&holder)),
            at(seconds),
        )
        .expect("a draft");
        let signature = self.issuer.sign(&draft.to_be_signed());
        let audit = Audit {
            actor: Principal::Workload(Id::<Workload>::new("acme", forged.issuer).expect("an identifier")),
            action: Id::new("acme", "credential.issue").expect("an identifier"),
            time: at(seconds),
        };
        let operation = OperationId::new(format!("forged-{}", self.count).as_bytes()).expect("an identity");
        let mut proposal = Proposal::new(operation, audit, &Value::Null, Limits::default()).expect("a proposal");
        draft.record(&mut proposal).expect("the issuance record");
        let prepared = draft.finish(&signature, &mut budget()).expect("a credential");
        proposal.prepare(prepared).expect("the issuance record");
        let bytes = match self.world.commit((proposal, Plan::default())) {
            Outcome::Accepted(receipt) => receipt.artifact().expect("the credential").to_vec(),
            outcome => panic!("the issuance gave {outcome:?}"),
        };
        Shown {
            bytes,
            issuer: forged.issuer,
            audience: at_audience,
            holder: self.holder,
        }
    }

    /// The check of the action `name` on `on` by the agent that presents `shown` at `seconds`: the profile of the issuer
    /// and the audience of `shown` verifies it, and the agent key of `shown` proves its possession.
    fn present(&mut self, shown: &Shown<'_>, on: &str, name: &str, seconds: u64) -> Result<Granted, Error> {
        let evidence = self.evidence(shown, seconds);
        let store = &mut self.world.site.node.memory;
        let named = [(&action(name), &resource(on))];
        ready(authz::check_agent(
            &self.grants,
            store,
            &evidence,
            &named,
            &self.policy,
            at(seconds),
        ))
        .map_err(refused)
    }

    /// The evidence of the agent that presents `shown` at `seconds`: the profile of the issuer and the audience of
    /// `shown` verifies it, and the agent key of `shown` proves its possession.
    fn evidence(&self, shown: &Shown<'_>, seconds: u64) -> Evidence {
        let audience = audience(shown.audience);
        let grants = Grants::new(Id::new("acme", shown.issuer).expect("an identifier"), Limits::default());
        let profile = grants.profile(self.issuer.key(), &audience).expect("a profile");
        let verified = profile
            .verify(&shown.bytes, at(seconds), &mut budget())
            .expect("a credential");
        let proof = prove(shown.holder, &shown.bytes, &audience, &CHALLENGE, seconds);
        verified
            .possession(&proof, &CHALLENGE, at(seconds), &mut budget())
            .expect("the evidence")
    }

    /// The credential `released` of the agent at `at_audience`, as its current key shows it.
    fn shown<'a>(&self, released: &Released, at_audience: &'a str) -> Shown<'a> {
        Shown {
            bytes: released.as_bytes().to_vec(),
            issuer: AUTHORITY,
            audience: at_audience,
            holder: self.holder,
        }
    }

    /// The check of the action `name` on `on` at `at_audience` by the agent at `seconds`, with a new credential of its
    /// current key.
    fn check(&mut self, at_audience: &str, on: &str, name: &str, seconds: u64) -> Result<Granted, Error> {
        let released = self.issued(self.holder, at_audience, None, seconds)?;
        let shown = self.shown(&released, at_audience);
        self.present(&shown, on, name, seconds)
    }

    /// Notes the use of `scope` in `usage` at `seconds`. It gives `None` when `usage` gives no last use. Else it
    /// commits the record of the last use when the store holds no later one, and gives whether a record committed.
    fn note(&mut self, usage: &mut Usage, scope: &Granted, seconds: u64) -> Option<bool> {
        let last_use = usage.note(scope, at(seconds))?;
        let record = self
            .grants
            .record(&mut self.world.site.node.memory, &last_use, at(seconds));
        Some(match ready(record).map_err(refused).expect("a proposal") {
            Some(proposal) => matches!(self.world.commit(proposal), Outcome::Accepted(_)),
            None => false,
        })
    }

    /// Enforces `scope` on its one action on a resource at `seconds`.
    fn enforce(&mut self, scope: &Granted, seconds: u64) -> Result<(), Error> {
        let store = &mut self.world.site.node.memory;
        let [permission] = scope.permissions() else {
            panic!("a scope of one permission");
        };
        let (action, resource) = (&permission.action, &permission.resource);
        ready(scope.enforce(store, action, resource, &self.policy, at(seconds))).map_err(refused)
    }

    /// The proposal of the revocation of the grant by the human of `access` at `seconds`.
    fn revocation(
        &mut self,
        access: &Access,
        seconds: u64,
    ) -> Result<(transition::Proposal, rsauthnz::store::driver::Plan), Error> {
        let revoke = self.grants.revoke(
            &mut self.world.site.node.memory,
            access,
            &self.agent.started.agent,
            at(seconds),
            &mut self.world.site.random,
        );
        ready(revoke).map_err(refused)
    }

    /// The grants on the active-access page of the human of `access` at `seconds`.
    fn list(&mut self, access: &Access, seconds: u64) -> Vec<Grant> {
        let listed = self.listed(access, seconds).into_iter();
        listed.filter_map(|listed| listed.grant).collect()
    }

    /// The agents on the first active-access page of the human of `access` at `seconds`.
    fn listed(&mut self, access: &Access, seconds: u64) -> Vec<Listed> {
        self.page(access, None, seconds).agents
    }

    /// The active-access page of the human of `access` after `after` at `seconds`.
    fn page(&mut self, access: &Access, after: Option<&transition::Key>, seconds: u64) -> Page {
        let list = self
            .grants
            .list(&mut self.world.site.node.memory, access, after, at(seconds));
        ready(list).map_err(refused).expect("a page")
    }
}

/// The refusal of a failure of the memory binding, which reads with no failure.
fn refused(failure: Failure<rsauthnz_conformance::memory::Error>) -> Error {
    match failure {
        Failure::Refused(error) => error,
        Failure::Store(error) => panic!("the read failed: {error:?}"),
    }
}

/// The grant keeps only the permissions that alice holds at the issue. Each use checks her authority again, so a
/// permission that she loses after the issue refuses at the next use, and a relevant policy change stops the grant.
#[test]
fn a_grant_keeps_only_what_its_owner_holds_and_each_use_checks_her_current_authority() {
    let mut grantor = Grantor::new();
    let (_, fresh) = grantor.world.session();
    let wanted = [permission("repo-x", "repo.read"), permission("repo-y", "repo.write")];
    let grant = grantor.issue(&fresh, &wanted, time(3600), 30);
    assert_eq!(grant.permissions, [permission("repo-x", "repo.read")]);

    let scope = grantor.check(API, "repo-x", "repo.read", 31).expect("a use");
    assert_eq!((scope.owner(), scope.revision()), (&alice(), grant.revision));
    // The credential of the check ends first: 15 minutes after its issue.
    assert_eq!(scope.deadline(), time(31 + 900));
    assert_eq!(
        grantor.check(API, "repo-y", "repo.write", 31).err(),
        Some(Error::Permission)
    );
    assert_eq!(
        grantor.check(API, "repo-x", "repo.write", 31).err(),
        Some(Error::Permission)
    );
    assert_eq!(
        grantor.check("other-api", "repo-x", "repo.read", 31).err(),
        Some(Error::Audience)
    );

    grantor.policy.held.clear();
    assert_eq!(
        grantor.check(API, "repo-x", "repo.read", 32).err(),
        Some(Error::Authority)
    );
    assert_eq!(
        grantor.propose(&fresh, &wanted, time(3600), 33).err(),
        Some(Error::Authority)
    );

    grantor.policy.held = vec![(resource("repo-x"), action("repo.read"))];
    let earlier = grantor.policy.version.clone();
    grantor.policy.version = grantor.world.site.node.policy(Some(&earlier), 2);
    assert_eq!(grantor.check(API, "repo-x", "repo.read", 34).err(), Some(Error::Policy));
}

/// A move of the store through an authority export keeps each grant with its deadline.
#[test]
fn a_moved_grant_keeps_its_deadline() {
    let mut grantor = Grantor::new();
    let (_, fresh) = grantor.world.session();
    let read = [permission("repo-x", "repo.read")];
    grantor.issue(&fresh, &read, time(100), 30);
    grantor.world.site.moved(40, 50, |_| Vec::new());
    grantor.check(API, "repo-x", "repo.read", 98).unwrap();
    assert_eq!(
        grantor.check(API, "repo-x", "repo.read", 99).err(),
        Some(Error::Expired)
    );
}

/// A grant needs a deadline after the reading, and each use refuses from the deadline on. A draft names at least one
/// audience and one permission, each once, within the limits.
#[test]
fn a_grant_needs_a_deadline_after_now_and_each_use_ends_at_it() {
    let mut grantor = Grantor::new();
    let (_, fresh) = grantor.world.session();
    let read = [permission("repo-x", "repo.read")];
    // The reading at 30 can be at 31.
    for deadline in [time(30), time(31)] {
        assert_eq!(
            grantor.propose(&fresh, &read, deadline, 30).err(),
            Some(Error::Deadline)
        );
    }
    grantor.issue(&fresh, &read, time(100), 30);
    grantor.check(API, "repo-x", "repo.read", 98).unwrap();
    assert_eq!(
        grantor.check(API, "repo-x", "repo.read", 99).err(),
        Some(Error::Expired)
    );

    let audiences: Vec<_> = (0..9).map(|n| audience(&format!("api-{n}"))).collect();
    let twice = [permission("repo-x", "repo.read"), permission("repo-x", "repo.read")];
    let drafts = [
        (&audiences[..0], &read[..], Error::Draft),
        (&audiences[..], &read[..], Error::Limit(Limit::Audiences)),
        (&audiences[..1], &[][..], Error::Draft),
        (&audiences[..1], &twice[..], Error::Draft),
    ];
    for (audiences, permissions, error) in drafts {
        let draft = Draft {
            audiences,
            permissions,
            deadline: time(3600),
            allowance: None,
        };
        assert_eq!(grantor.draft(&fresh, &draft, 40).err(), Some(error));
    }
}

/// Only the owner changes a grant, and only with a fresh verification: an extension whose verification ended before
/// its commit refuses. A change writes a new revision, and the next use names it.
#[test]
fn an_extension_needs_a_fresh_verification_of_its_owner() {
    let mut grantor = Grantor::new();
    let (_, fresh) = grantor.world.session();
    let read = [permission("repo-x", "repo.read")];
    let first = grantor.issue(&fresh, &read, time(3600), 30);

    let (_, bob) = grantor.world.bob();
    assert_eq!(
        grantor.propose(&bob, &read, time(7200), 43).err(),
        Some(Error::NotEnrolled)
    );

    let (proposal, plan, _) = grantor.propose(&fresh, &read, time(7200), 44).expect("a change");
    // The sign-in of the verification was at 11.
    grantor.world.site.node.memory.set_clock(at(12 + FRESH_MAX.as_secs()));
    assert!(matches!(
        grantor.world.commit((proposal, plan)),
        Outcome::Refused(transition::Error::Expired)
    ));
    grantor.world.site.node.memory.set_clock(at(45));
    let (access, _) = grantor.world.session();
    assert_eq!(grantor.list(&access, 45), core::slice::from_ref(&first));

    let (_, fresh) = grantor.world.session();
    let changed = grantor.issue(&fresh, &read, time(7200), 46);
    assert!(changed.revision > first.revision);
    let scope = grantor.check(API, "repo-x", "repo.read", 47).expect("a use");
    assert_eq!(scope.revision(), changed.revision);
    assert_eq!(grantor.list(&access, 47), [changed]);
}

/// A change and a revocation that read one revision commit at most once.
#[test]
fn a_change_racing_a_revocation_commits_at_most_one() {
    let mut grantor = Grantor::new();
    let (access, fresh) = grantor.world.session();
    let read = [permission("repo-x", "repo.read")];
    grantor.issue(&fresh, &read, time(3600), 30);
    let (change, plan, _) = grantor.propose(&fresh, &read, time(7200), 31).expect("a change");
    let revocation = grantor.revocation(&access, 31).expect("a revocation");

    assert!(matches!(grantor.world.commit((change, plan)), Outcome::Accepted(_)));
    assert!(matches!(grantor.world.commit(revocation), Outcome::Conflict));
}

/// A restore from a snapshot before a change gives no revision of the grant again: the journal ends the revision that
/// the change replaced, and the next issue takes a revision after each one that the store gave.
#[test]
fn a_restore_from_an_older_snapshot_releases_no_revision_twice() {
    let mut grantor = Grantor::new();
    let (_, fresh) = grantor.world.session();
    let read = [permission("repo-x", "repo.read")];
    grantor.issue(&fresh, &read, time(3600), 30);
    let snapshot = grantor.world.site.node.memory.snapshot();
    let changed = grantor.issue(&fresh, &read, time(7200), 31);

    grantor.world.site.node.memory.restore(&snapshot);
    grantor.world.site.node.driver.restore(at(0)).expect("a restore");
    grantor.world.site.node.run();
    assert_eq!(
        grantor.check(API, "repo-x", "repo.read", 32).err(),
        Some(Error::NoGrant)
    );

    let (_, fresh) = grantor.world.session();
    let again = grantor.issue(&fresh, &read, time(7200), 33);
    assert!(again.revision > changed.revision);
}

/// A key rotation of the agent keeps its grant: a credential of the new key serves, and a credential of the old key
/// refuses. A revocation of the agent ends the grant in the same commit, so the active-access page no longer lists it.
#[test]
fn a_rotation_keeps_the_grant_and_a_revocation_of_the_agent_ends_it() {
    let mut grantor = Grantor::new();
    let (access, fresh) = grantor.world.session();
    let grant = grantor.issue(&fresh, &[permission("repo-x", "repo.read")], time(3600), 30);
    let before = grantor.issued(2, API, None, 30).expect("a credential");
    let id = grantor.agent.started.agent.clone();
    let rotated = grantor.world.rotate(&rotation(&id, 2, 3, 1, [2, 3]), 31);
    assert!(matches!(rotated, Ok(Outcome::Accepted(_))));
    let old = grantor.shown(&before, API);
    assert_eq!(grantor.present(&old, "repo-x", "repo.read", 32).err(), Some(Error::Key));
    // The old key cannot get a credential either.
    assert!(matches!(grantor.issued(2, API, None, 32), Err(Error::Credential(_))));
    grantor.holder = 3;
    assert_eq!(
        grantor.check(API, "repo-x", "repo.read", 32).expect("a use").revision(),
        grant.revision
    );

    let agent = &grantor.agent;
    let revoked = grantor.world.revoke(&access, agent, 33);
    assert!(matches!(revoked, Ok(Outcome::Accepted(_))));
    assert_eq!(
        grantor.check(API, "repo-x", "repo.read", 34).err(),
        Some(Error::NotEnrolled)
    );
    assert!(grantor.listed(&access, 34).is_empty());
}

/// The active-access page of alice lists her grant, and the page of bob does not. Bob cannot revoke it. After her
/// revocation, the page lists nothing and each use refuses.
#[test]
fn the_active_access_page_lists_the_grants_of_its_owner_and_only_she_revokes_them() {
    let mut grantor = Grantor::new();
    let (access, fresh) = grantor.world.session();
    let grant = grantor.issue(&fresh, &[permission("repo-x", "repo.read")], time(3600), 30);
    assert_eq!(grantor.list(&access, 31), [grant]);

    let (bob, _) = grantor.world.bob();
    assert!(grantor.list(&bob, 43).is_empty());
    assert_eq!(grantor.revocation(&bob, 43).err(), Some(Error::NoGrant));

    let revocation = grantor.revocation(&access, 44).expect("a revocation");
    assert!(matches!(grantor.world.commit(revocation), Outcome::Accepted(_)));
    assert!(grantor.list(&access, 45).is_empty());
    assert_eq!(
        grantor.check(API, "repo-x", "repo.read", 45).err(),
        Some(Error::NoGrant)
    );
}

/// The scope of a request names the agent, its owner, and the revision of its grant. The store gives the owner and
/// the revision, and the credential must name both: a credential of another authority, another owner, or an earlier
/// revision refuses.
#[test]
fn a_request_refuses_a_credential_of_another_authority_another_owner_or_an_earlier_revision() {
    let mut grantor = Grantor::new();
    let (_, fresh) = grantor.world.session();
    let read = [permission("repo-x", "repo.read")];
    let first = grantor.issue(&fresh, &read, time(3600), 30);
    let scope = grantor.check(API, "repo-x", "repo.read", 31).expect("a use");
    assert_eq!(
        (scope.agent(), scope.owner(), scope.revision()),
        (&grantor.agent.started.agent, &alice(), first.revision)
    );

    let tenant = Forged {
        issuer: "other-agents",
        owner: alice(),
        revision: first.revision,
    };
    let tenant = grantor.forged(&tenant, API, 32);
    assert_eq!(
        grantor.present(&tenant, "repo-x", "repo.read", 32).err(),
        Some(Error::Issuer)
    );
    let substituted = Forged {
        issuer: AUTHORITY,
        owner: Id::new("acme", "bob").expect("an identifier"),
        revision: first.revision,
    };
    let substituted = grantor.forged(&substituted, API, 32);
    assert_eq!(
        grantor.present(&substituted, "repo-x", "repo.read", 32).err(),
        Some(Error::Owner)
    );

    let earlier = grantor.issued(2, API, None, 33).expect("a credential");
    let (_, fresh) = grantor.world.session();
    grantor.issue(&fresh, &read, time(7200), 34);
    let earlier = grantor.shown(&earlier, API);
    assert_eq!(
        grantor.present(&earlier, "repo-x", "repo.read", 35).err(),
        Some(Error::Revision)
    );
}

/// An operation of an agent takes its proposal from its scope, and the audit record names the agent and, as separate
/// fields, its owner and the permissions that it used. A proposal that names an agent as its actor outside a scope
/// refuses, so no audit of a request of an agent lacks its owner.
#[test]
fn the_audit_of_an_operation_of_an_agent_names_the_agent_and_its_owner() {
    let mut grantor = Grantor::new();
    let (_, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[permission("repo-x", "repo.read")], time(3600), 30);
    let scope = grantor.check(API, "repo-x", "repo.read", 31).expect("a use");
    let operation = OperationId::new(b"agent-read").expect("an operation identity");
    let proposal = scope.propose(operation, Value::Null, at(31)).expect("a proposal");
    assert!(matches!(
        grantor.world.commit((proposal, Plan::default())),
        Outcome::Accepted(_)
    ));

    let record = grantor.world.site.node.audit(b"agent-read").expect("the audit record");
    let value = cbor::decode(&record.data, Limits::default()).expect("an audit form");
    let Value::Array(items) = &value else {
        panic!("an audit form");
    };
    let agent = Principal::Agent(grantor.agent.started.agent.clone());
    let read = action("repo.read");
    assert_eq!(
        items[..4],
        [
            Value::Text("rsauthnz.store.audit.7"),
            agent.to_cbor(),
            alice().to_cbor(),
            read.to_cbor()
        ]
    );
    let repository = resource("repo-x");
    let used = Value::Array(vec![repository.to_cbor(), read.to_cbor()]);
    assert_eq!(items[10], Value::Array(vec![used]));

    let audit = Audit {
        actor: agent,
        action: read,
        time: at(32),
    };
    let operation = OperationId::new(b"agent-write").expect("an operation identity");
    assert_eq!(
        Proposal::new(operation, audit, &Value::Null, Limits::default()).err(),
        Some(transition::Error::Agent)
    );
}

/// Each use of a scope reads the identity and the grant again, so a revocation during a streamed response stops it at
/// its next chunk, and pending work that commits after the revocation refuses.
#[test]
fn a_revocation_during_a_streamed_response_stops_it_at_the_next_chunk() {
    let mut grantor = Grantor::new();
    let (access, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[permission("repo-x", "repo.read")], time(3600), 30);
    let scope = grantor.check(API, "repo-x", "repo.read", 31).expect("a use");
    let operation = OperationId::new(b"pending").expect("an operation identity");
    let pending = scope.propose(operation, Value::Null, at(31)).expect("a proposal");

    let (mut sent, mut stopped) = (Vec::new(), None);
    for chunk in 0..4 {
        if chunk == 2 {
            let revocation = grantor.revocation(&access, 40).expect("a revocation");
            assert!(matches!(grantor.world.commit(revocation), Outcome::Accepted(_)));
        }
        if let Err(error) = grantor.enforce(&scope, 40 + chunk) {
            stopped = Some(error);
            break;
        }
        sent.push(chunk);
    }
    assert_eq!((sent, stopped), (vec![0, 1], Some(Error::NoGrant)));
    assert!(matches!(
        grantor.world.commit((pending, Plan::default())),
        Outcome::Conflict
    ));
}

/// A scope keeps no copy of the state that its check read: a relevant policy change, a rotation of the key of the
/// agent, or a change of the grant stops it at its next use.
#[test]
fn a_policy_change_a_rotation_or_a_change_of_the_grant_stops_a_scope_at_its_next_use() {
    let mut grantor = Grantor::new();
    let (_, fresh) = grantor.world.session();
    let read = [permission("repo-x", "repo.read")];
    grantor.issue(&fresh, &read, time(3600), 30);
    let scope = grantor.check(API, "repo-x", "repo.read", 31).expect("a use");
    grantor.enforce(&scope, 32).expect("a use");
    let earlier = grantor.policy.version.clone();
    grantor.policy.version = grantor.world.site.node.policy(Some(&earlier), 2);
    assert_eq!(grantor.enforce(&scope, 33).err(), Some(Error::Policy));

    let (_, fresh) = grantor.world.session();
    grantor.issue(&fresh, &read, time(3600), 34);
    let scope = grantor.check(API, "repo-x", "repo.read", 35).expect("a use");
    let id = grantor.agent.started.agent.clone();
    let rotated = grantor.world.rotate(&rotation(&id, 2, 3, 1, [2, 3]), 36);
    assert!(matches!(rotated, Ok(Outcome::Accepted(_))));
    assert_eq!(grantor.enforce(&scope, 37).err(), Some(Error::Key));

    grantor.holder = 3;
    let scope = grantor.check(API, "repo-x", "repo.read", 38).expect("a use");
    let (_, fresh) = grantor.world.session();
    grantor.issue(&fresh, &read, time(7200), 39);
    assert_eq!(grantor.enforce(&scope, 40).err(), Some(Error::Revision));
}

/// A credential ends at the earlier of its lifetime and the grant deadline, so a refresh never extends the grant, and a
/// refresh at or after the deadline refuses. A lifetime past the most, or under one second, refuses.
#[test]
fn a_credential_ends_at_the_grant_deadline_and_a_refresh_past_it_refuses() {
    let mut grantor = Grantor::new();
    let (_, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[permission("repo-x", "repo.read")], time(600), 30);
    let profile = grantor
        .grants
        .profile(grantor.issuer.key(), &audience(API))
        .expect("a profile");
    let end = |credential: &Released| {
        let verified = profile.verify(credential.as_bytes(), at(31), &mut budget());
        verified.expect("a credential").claims().expires
    };
    // The default lifetime of 15 minutes ends after the deadline.
    let first = grantor.issued(2, API, None, 30).expect("a credential");
    assert_eq!(end(&first), time(600));
    // The answer to the agent: its credential, its end, and the time to renew it, half its lifetime after 30.
    let answer = format!(
        r#"{{"credential":"{}","expires":{},"renew_at":{}}}"#,
        base64url(first.as_bytes()),
        time(600).as_secs(),
        time(315).as_secs()
    );
    assert_eq!(first.json(), answer.as_bytes());
    let short = grantor
        .issued(2, API, Some(Duration::from_secs(60)), 40)
        .expect("a credential");
    assert_eq!(end(&short), time(100));

    // The connection keeps the evidence from time 41. The grant lives until 600, but the credential ends at 100.
    let verified = profile.verify(short.as_bytes(), at(41), &mut budget()).unwrap();
    let proof = prove(2, short.as_bytes(), &audience(API), &CHALLENGE, 41);
    let evidence = verified.possession(&proof, &CHALLENGE, at(41), &mut budget()).unwrap();
    for (seconds, expected) in [(98, None), (99, Some(Error::Expired))] {
        let checked = ready(authz::check_agent(
            &grantor.grants,
            &mut grantor.world.site.node.memory,
            &evidence,
            &[(&action("repo.read"), &resource("repo-x"))],
            &grantor.policy,
            at(seconds),
        ));
        assert_eq!(checked.map_err(refused).err(), expected);
    }

    for lifetime in [LIFETIME_MAX + Duration::from_secs(1), Duration::from_millis(999)] {
        assert_eq!(grantor.issued(2, API, Some(lifetime), 41).err(), Some(Error::Lifetime));
    }
    // The reading at 598 can be at 599, and the reading at 599 can be at the deadline.
    let last = grantor.issued(2, API, None, 598).expect("a credential");
    assert_eq!(last.expires(), time(600));
    assert_eq!(grantor.issued(2, API, None, 599).err(), Some(Error::Expired));
}

/// A credential that names a grant or an agent that a revocation ended refuses, also before its own end.
#[test]
fn a_credential_of_a_revoked_grant_or_agent_refuses() {
    let mut grantor = Grantor::new();
    let (access, fresh) = grantor.world.session();
    let read = [permission("repo-x", "repo.read")];
    grantor.issue(&fresh, &read, time(3600), 30);
    let before = grantor.issued(2, API, None, 30).expect("a credential");
    let revocation = grantor.revocation(&access, 31).expect("a revocation");
    assert!(matches!(grantor.world.commit(revocation), Outcome::Accepted(_)));
    let shown = grantor.shown(&before, API);
    assert_eq!(
        grantor.present(&shown, "repo-x", "repo.read", 32).err(),
        Some(Error::NoGrant)
    );

    let (_, fresh) = grantor.world.session();
    grantor.issue(&fresh, &read, time(3600), 33);
    let before = grantor.issued(2, API, None, 33).expect("a credential");
    let agent = &grantor.agent;
    let revoked = grantor.world.revoke(&access, agent, 34);
    assert!(matches!(revoked, Ok(Outcome::Accepted(_))));
    let shown = grantor.shown(&before, API);
    assert_eq!(
        grantor.present(&shown, "repo-x", "repo.read", 35).err(),
        Some(Error::NotEnrolled)
    );
}

/// An issue needs a proof by the current key of the agent over the exact request. A request that presents another key
/// refuses before the signature check, also with a valid proof of that key. A proof by another key than the presented
/// one, or over a request for another audience, refuses too. Thus no party issues a credential in the name of an agent.
#[test]
fn an_issue_needs_a_proof_of_the_current_key_over_the_exact_request() {
    let mut grantor = Grantor::new();
    let (_, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[permission("repo-x", "repo.read")], time(3600), 30);
    let (agent, api) = (grantor.agent.started.agent.clone(), audience(API));
    let nonce = [9; 32];
    let other = audience("other-api");
    // The presented key, the key that signs, the audience of the proof, and the refusal.
    let cases = [
        (3, 3, &api, credential::Error::Cose(cose::Error::KeyId)),
        (3, 2, &api, credential::Error::Cose(cose::Error::KeyId)),
        (2, 3, &api, credential::Error::Cose(cose::Error::Signature)),
        (2, 2, &other, credential::Error::Proof),
    ];
    for (presented, signer, proved, refusal) in cases {
        let statement = grant::statement(&authority(), &agent, proved, None);
        let request = grant::Request {
            agent: &agent,
            key: &key(presented),
            audience: &api,
            lifetime: None,
            nonce: &nonce,
            run: None,
            proof: &prove(signer, &statement, proved, &nonce, 31),
        };
        assert_eq!(
            grantor.request(request, 31).err(),
            Some(Error::Credential(refusal)),
            "the key of {presented} with a proof by {signer}"
        );
    }
}

/// Repeated checks in one window give at most one last use, and one commit records it: the page shows the start of
/// the window. A second host that notes the same use proposes nothing. A change of the grant drops the last use of
/// the earlier revision from the page. A full table notes no new revision until the next window.
#[test]
fn repeated_checks_within_one_granularity_give_at_most_one_last_use() {
    let mut grantor = Grantor::new();
    let (access, fresh) = grantor.world.session();
    let read = [permission("repo-x", "repo.read")];
    grantor.issue(&fresh, &read, time(3600), 30);
    let one = NonZeroUsize::MIN;
    let mut usage = Usage::new(Duration::from_secs(60), one).expect("a table");
    let last_use = |grantor: &mut Grantor, seconds| grantor.list(&access, seconds)[0].last_use;

    // START is a whole minute, so the checks from 31 to 59 are in the window that starts at START.
    let scope = grantor.check(API, "repo-x", "repo.read", 31).expect("a use");
    assert_eq!(grantor.note(&mut usage, &scope, 31), Some(true));
    assert_eq!(last_use(&mut grantor, 31), Some(time(0)));
    for seconds in [40, 59] {
        let scope = grantor.check(API, "repo-x", "repo.read", seconds).expect("a use");
        assert_eq!(grantor.note(&mut usage, &scope, seconds), None);
    }
    let mut other = Usage::default();
    assert_eq!(grantor.note(&mut other, &scope, 45), Some(false));

    let (_, fresh) = grantor.world.session();
    grantor.issue(&fresh, &read, time(3600), 50);
    assert_eq!(last_use(&mut grantor, 50), None);
    let scope = grantor.check(API, "repo-x", "repo.read", 55).expect("a use");
    assert_eq!(grantor.note(&mut usage, &scope, 55), None);
    let scope = grantor.check(API, "repo-x", "repo.read", 61).expect("a use");
    assert_eq!(grantor.note(&mut usage, &scope, 61), Some(true));
    assert_eq!(last_use(&mut grantor, 61), Some(time(60)));
}

/// A full active-access page that ends within the records of an agent leaves that agent to the next page, with its
/// grant and its last use. Thus each agent shows once with its last use, also at the end of a page.
#[test]
fn a_page_that_ends_within_the_records_of_an_agent_gives_it_on_the_next_page() {
    let mut grantor = Grantor::new();
    let read = [permission("repo-x", "repo.read")];
    // 31 more agents of alice, enrolled from 24 to 54. Each of the 32 agents has a grant at 60: 32 grants and 32 entries.
    let mut agents: Vec<_> = (3..34)
        .map(|seed| (grantor.world.enrolled_at(seed, u64::from(seed) + 21), seed))
        .collect();
    let (access, fresh) = grantor.world.session();
    grantor.issue(&fresh, &read, time(3600), 60);
    for (agent, _) in &mut agents {
        core::mem::swap(&mut grantor.agent, agent);
        grantor.issue(&fresh, &read, time(3600), 60);
        core::mem::swap(&mut grantor.agent, agent);
    }
    let names = |page: &Page| -> Vec<_> { page.agents.iter().map(|listed| listed.identity.agent.clone()).collect() };
    // The 64 records end with the entry of the 32nd agent, so that agent waits for the next page.
    let first = grantor.page(&access, None, 61);
    let second = grantor.page(&access, first.next.as_ref(), 61);
    let order = [names(&first), names(&second)].concat();
    assert_eq!((first.agents.len(), second.agents.len(), second.next), (31, 1, None));

    // With a last use, the 32nd agent has 3 records: its grant and its last use are the 63rd and the 64th.
    if grantor.agent.started.agent != order[31] {
        let at_index = agents.iter().position(|(held, _)| held.started.agent == order[31]);
        let (held, seed) = &mut agents[at_index.expect("an agent of the page")];
        core::mem::swap(&mut grantor.agent, held);
        grantor.holder = *seed;
    }
    let scope = grantor.check(API, "repo-x", "repo.read", 61).expect("a use");
    assert_eq!(grantor.note(&mut Usage::default(), &scope, 61), Some(true));

    let first = grantor.page(&access, None, 62);
    assert_eq!(names(&first), order[..31]);
    let second = grantor.page(&access, first.next.as_ref(), 62);
    let last = second.agents.first().and_then(|listed| listed.grant.as_ref());
    // The default window of 5 minutes that holds 61 starts at START.
    assert_eq!(
        (names(&second), last.and_then(|grant| grant.last_use)),
        (vec![order[31].clone()], Some(time(0)))
    );
    assert_eq!(second.next, None);
}

#[path = "approval.rs"]
mod approval;
#[path = "bridge.rs"]
mod bridge;
#[path = "budgets.rs"]
mod budgets;
#[path = "child.rs"]
mod child;
#[path = "holds.rs"]
mod holds;
#[path = "retire.rs"]
mod retire;
#[path = "signature.rs"]
mod signature;
#[path = "stop.rs"]
mod stop;
#[path = "stored.rs"]
mod stored;

/// Contract: a replay of the audit stream gives the live grants at each time, through an issue, a change, a
/// revocation, and the one stop of the owner, and a grant ends at its deadline. Before the start of the history, and after a gap of the stream, the
/// answer is unknown.
#[test]
fn a_replay_of_the_audit_stream_gives_the_live_grants_at_each_time() {
    let mut grantor = Grantor::new();
    let memory = &mut grantor.world.site.node.memory;
    let policy = store::policy_key(grantor.policy.version.owner());
    let base = ready(memory.read(&policy)).unwrap().expect("the policy record");
    let cursor = ready(memory.settle(None)).unwrap();
    let start = History::new(authority(), time(29), [(policy, base)]);
    let (access, fresh) = grantor.world.session();
    let read = [permission("repo-x", "repo.read")];
    for seconds in [30, 34] {
        let (proposal, plan, _) = grantor.propose(&fresh, &read, time(3600), seconds).expect("a grant");
        assert!(matches!(grantor.world.commit((proposal, plan)), Outcome::Accepted(_)));
    }
    let (proposal, plan) = grantor.revocation(&access, 40).expect("a revocation");
    assert!(matches!(grantor.world.commit((proposal, plan)), Outcome::Accepted(_)));
    let (proposal, plan, _) = grantor.propose(&fresh, &read, time(3600), 42).expect("a grant");
    assert!(matches!(grantor.world.commit((proposal, plan)), Outcome::Accepted(_)));
    let (proposal, plan) = grantor.stop(&access, 44).expect("a stop");
    assert!(matches!(grantor.world.commit((proposal, plan)), Outcome::Accepted(_)));
    let memory = &mut grantor.world.site.node.memory;
    let audits = ready(store::settled(memory, cursor.as_ref(), NonZeroUsize::MAX))
        .unwrap()
        .records;
    let revisions = |history: &History, seconds| {
        history
            .grants(time(seconds))
            .map(|grants| grants.iter().map(|grant| grant.revision).collect::<Vec<_>>())
    };

    let mut history = start.clone();
    for (_, audit) in &audits {
        history.apply(audit).expect("an audit record");
    }
    assert_eq!(revisions(&history, 28), None, "before the start");
    assert_eq!(revisions(&history, 29), Some(vec![]));
    let (Some(first), Some(changed)) = (revisions(&history, 31), revisions(&history, 35)) else {
        panic!("the grant at 31 and at 35");
    };
    assert!(
        first.len() == 1 && changed.len() == 1 && first != changed,
        "{first:?} {changed:?}"
    );
    assert_eq!(revisions(&history, 41), Some(vec![]), "after the revocation");
    assert_eq!(revisions(&history, 43).map(|again| again.len()), Some(1));
    assert_eq!(revisions(&history, 45), Some(vec![]), "after the one stop");

    // With no revocation in the stream, the grant ends at its deadline. After a gap, no time is known.
    let mut partial = start;
    for (_, audit) in &audits {
        let (at, _) = store::audit_state(audit, Limits::default()).expect("an audit record");
        if at < time(40) {
            partial.apply(audit).expect("an audit record");
        }
    }
    assert_eq!(revisions(&partial, 41), Some(changed.clone()));
    assert_eq!(revisions(&partial, 3600), Some(vec![]), "at the deadline");
    partial.gap();
    assert_eq!(revisions(&partial, 34), Some(changed));
    assert_eq!(revisions(&partial, 35), None, "after the gap");
}

/// Contract: the one commit of an enrollment finish writes the agent identity and the first grant that the approval of
/// its owner decided. The grant keeps only what the owner holds, so the agent works with no second approval, and a lost
/// response cannot leave an agent with no grant.
#[test]
fn the_finish_of_an_enrollment_writes_the_identity_and_its_first_grant_in_one_commit() {
    let mut grantor = Grantor::new();
    let first = FirstGrant {
        audiences: vec![audience(API)],
        permissions: vec![permission("repo-x", "repo.read"), permission("repo-x", "repo.write")],
        deadline: time(3600),
        reason: "Triage the open issues".into(),
    };
    let agent = grantor.world.asking(4, &first, 40);
    let (access, fresh) = grantor.world.session();
    let memory = &mut grantor.world.site.node.memory;
    let decided = ready(
        grantor
            .grants
            .decide(memory, fresh.account(), &first.draft(), &grantor.policy, at(41)),
    );
    let decided = decided.expect("a decision");
    assert_eq!(decided.draft().permissions, [permission("repo-x", "repo.read")]);
    assert!(matches!(
        grantor.world.approve_with(&agent, &fresh, &decided, 42),
        Outcome::Accepted(_)
    ));
    assert!(matches!(grantor.world.enroll(&agent, None, 43), Outcome::Accepted(_)));

    let page = ready(
        grantor
            .grants
            .list(&mut grantor.world.site.node.memory, &access, None, at(44)),
    );
    let page = page.expect("the agents of alice");
    let listed = page
        .agents
        .iter()
        .find(|listed| listed.identity.agent == agent.started.agent);
    let grant = listed
        .and_then(|listed| listed.grant.as_ref())
        .expect("the first grant");
    assert_eq!(grant.permissions, [permission("repo-x", "repo.read")]);
}
