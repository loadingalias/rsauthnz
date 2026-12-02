//! The approval request of an agent: a pending instance with its own identity and nonce, and the challenge that binds
//! the instance, the nonce, and the complete request.

use core::num::NonZeroUsize;

use rsauthnz::approval::{
    self, Approvals, Approved, DESCRIPTION_BYTES_MAX, Instance, InstanceId, LIFETIME_MAX, PENDING_MAX, Request,
};
use rsauthnz::crypto::Primitive;
use rsauthnz::grant::Window;
use rsauthnz::passkey::{self, Assertion};
use rsauthnz::retire::Retirement;
use rsauthnz::store::{self, Progress};
use rsauthnz::transition::{Recover as _, Recovery};
use rsauthnz_conformance::suite::Fault;

use super::super::authenticator::{BACKUP_ELIGIBLE, BACKUP_STATE, Get, Passkey, USER_PRESENT};
use super::super::session::BOB;
use super::super::{HANDLE, ORIGIN, RP_ID};
use super::*;

/// The description of a deploy, as the application writes it.
const DEPLOY: &[u8] = br#"{"deploy":"repo-x","ref":"v2.1.0","to":"production"}"#;

/// A pending instance lasts one minute in these tests.
const MINUTE: Duration = Duration::from_secs(60);

/// The permission of the deploy of `repo-x`, which needs the approval of the owner.
fn deploy() -> Permission {
    Permission {
        approval: Approval::Required,
        ..permission("repo-x", "repo.deploy")
    }
}

impl Grantor {
    /// The grantor whose alice holds the deploy of `repo-x` too, and has granted it, with the read, to her agent at 30.
    fn deployer() -> Self {
        let mut grantor = Self::new();
        grantor.policy.held.push((resource("repo-x"), action("repo.deploy")));
        let (_, fresh) = grantor.world.session();
        let permissions = [permission("repo-x", "repo.read"), deploy()];
        grantor.issue(&fresh, &permissions, time(3600), 30);
        grantor
    }

    /// The instance of the approval of `description` for `scope`, which ends after `lifetime`, at `seconds`. The agent
    /// states the cost that the scope charged.
    fn ask(
        &mut self,
        scope: &Granted,
        description: &[u8],
        lifetime: Duration,
        seconds: u64,
    ) -> Result<(Proposal, Plan, Instance), approval::Error> {
        let approvals = Approvals::new(self.grants.clone());
        let site = &mut self.world.site;
        let request = approvals.request(
            &mut site.node.memory,
            scope,
            description,
            scope.cost(),
            lifetime,
            at(seconds),
            &mut site.random,
        );
        ready(request).map_err(|failure| match failure {
            approval::Failure::Refused(error) => error,
            approval::Failure::Store(error) => panic!("the read failed: {error}"),
        })
    }

    /// Runs the expiry pass of the store at `seconds` to its end.
    pub(super) fn expire(&mut self, seconds: u64) {
        let node = &mut self.world.site.node;
        let instance = node.driver.instance().expect("the serving instance");
        let mut pass = || {
            ready(store::expire(
                &mut node.memory,
                at(seconds),
                NonZeroUsize::MIN,
                instance,
            ))
        };
        while pass().expect("an expiry pass") == Progress::More {}
    }

    /// The pending instance of the approval of [`DEPLOY`] for `scope`, committed at `seconds`.
    fn committed(&mut self, scope: &Granted, seconds: u64) -> Instance {
        let (proposal, plan, instance) = self.ask(scope, DEPLOY, MINUTE, seconds).expect("a request");
        assert!(matches!(self.world.commit((proposal, plan)), Outcome::Accepted(_)));
        instance
    }

    /// The assertion of `passkey` of the user handle `handle` over `challenge`, with the flags of the authenticator data
    /// `flags`, or the flags of a synchronized passkey that verified the user.
    fn assertion(&self, passkey: &Passkey, handle: [u8; 32], challenge: [u8; 32], flags: Option<u8>) -> Assertion {
        let mut get = Get::new(passkey, RP_ID, ORIGIN, challenge.to_vec(), handle);
        if let Some(flags) = flags {
            get.flags = flags;
        }
        Assertion::parse(&get.json()).expect("an assertion")
    }

    /// The assertion of the passkey of alice over `challenge`.
    fn alice(&self, challenge: [u8; 32]) -> Assertion {
        self.assertion(&self.world.passkey, HANDLE, challenge, None)
    }

    /// The proposal of the approval of the instance `id` with `assertion` at `seconds`.
    fn approve(
        &mut self,
        id: &InstanceId,
        assertion: &Assertion,
        seconds: u64,
    ) -> Result<(Proposal, Plan, Approved), approval::Error> {
        let approvals = Approvals::new(self.grants.clone());
        let node = &mut self.world.site.node;
        let approve = approvals.approve(
            &mut node.memory,
            &self.world.site.rp,
            id,
            assertion,
            &self.policy,
            at(seconds),
            &mut node.driver,
        );
        ready(approve).map_err(|failure| match failure {
            approval::Failure::Refused(error) => error,
            approval::Failure::Store(error) => panic!("the read failed: {error}"),
        })
    }

    /// Commits the approval of `instance` by alice at `seconds`, and gives its receipt.
    fn approved_by_alice(&mut self, instance: &Instance, seconds: u64) -> Approved {
        let assertion = self.alice(instance.challenge().expect("a challenge"));
        let (proposal, plan, approved) = self.approve(&instance.id, &assertion, seconds).expect("an approval");
        assert!(matches!(self.world.commit((proposal, plan)), Outcome::Accepted(_)));
        approved
    }

    /// The approval of the instance `id` at `seconds`, as its consumption checks it.
    fn approval(&mut self, id: &InstanceId, seconds: u64) -> Result<Approved, approval::Error> {
        let approvals = Approvals::new(self.grants.clone());
        let read = approvals.approved(&mut self.world.site.node.memory, id, at(seconds));
        ready(read).map_err(|failure| match failure {
            approval::Failure::Refused(error) => error,
            approval::Failure::Store(error) => panic!("the read failed: {error}"),
        })
    }

    /// The pending instance `id` at `seconds`.
    fn pending(&mut self, id: &InstanceId, seconds: u64) -> Result<Instance, approval::Error> {
        let approvals = Approvals::new(self.grants.clone());
        let read = approvals.instance(&mut self.world.site.node.memory, id, at(seconds));
        ready(read).map_err(|failure| match failure {
            approval::Failure::Refused(error) => error,
            approval::Failure::Store(error) => panic!("the read failed: {error}"),
        })
    }
}

/// Contract: two requests with identical descriptions get different instances and challenges, and each commit gives a
/// pending instance that the approval page reads with its challenge.
#[test]
fn two_requests_with_identical_descriptions_get_different_instances_and_challenges() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    assert_eq!(scope.approval(), Approval::Required);

    let (first_proposal, first_plan, first) = grantor.ask(&scope, DEPLOY, MINUTE, 31).expect("a request");
    let (second_proposal, second_plan, second) = grantor.ask(&scope, DEPLOY, MINUTE, 31).expect("a request");
    assert_eq!(first.request, second.request);
    assert_ne!(first.id, second.id);
    assert_ne!(first.nonce, second.nonce);
    assert_ne!(
        first.challenge().expect("a challenge"),
        second.challenge().expect("a challenge")
    );

    for (proposal, plan, instance) in [
        (first_proposal, first_plan, &first),
        (second_proposal, second_plan, &second),
    ] {
        assert!(matches!(grantor.world.commit((proposal, plan)), Outcome::Accepted(_)));
        let pending = grantor.pending(&instance.id, 32).expect("the pending instance");
        assert_eq!(pending, *instance);
        assert_eq!(
            pending.challenge().expect("a challenge"),
            instance.challenge().expect("a challenge")
        );
    }
    assert_eq!(
        grantor.pending(&first.id, 31 + 60).err(),
        Some(approval::Error::Expired),
        "an instance ends after its lifetime"
    );
}

/// Contract: the challenge is the SHA-256 digest of the canonical form `["rsauthnz.approval.challenge.1", id, nonce,
/// request]`, so an auditor with the description and the fields of the instance calculates it again. The request names
/// the grant, the audience, the action on the resource, the end, and the cost.
#[test]
fn the_challenge_recomputes_from_the_fields_of_the_instance_and_the_description() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let (_, _, instance) = grantor.ask(&scope, DEPLOY, MINUTE, 31).expect("a request");

    let request = Request {
        authority: authority(),
        agent: grantor.agent.started.agent.clone(),
        owner: alice(),
        revision: scope.revision(),
        audience: audience(API),
        action: action("repo.deploy"),
        resource: resource("repo-x"),
        expires: time(31 + 60),
        cost: None,
        description: DEPLOY.into(),
    };
    assert_eq!(instance.request, request);
    let form = Value::Array(vec![
        Value::Text("rsauthnz.approval.request.2"),
        request.authority.to_cbor(),
        request.agent.to_cbor(),
        request.owner.to_cbor(),
        Value::Unsigned(request.revision),
        request.audience.to_cbor(),
        request.action.to_cbor(),
        request.resource.to_cbor(),
        Value::Unsigned(START.as_secs() + 91),
        Value::Null,
        Value::Bytes(DEPLOY),
    ]);
    let form = cbor::encode(&form, Limits::default()).expect("a request form");
    assert_eq!(request.form(), Ok(form.clone()));
    assert_eq!(Request::parse(&form), Ok(request));
    let signed = Value::Array(vec![
        Value::Text("rsauthnz.approval.challenge.1"),
        Value::Bytes(instance.id.as_bytes()),
        Value::Bytes(&instance.nonce),
        Value::Bytes(&form),
    ]);
    let signed = cbor::encode(&signed, Limits::default()).expect("a challenge form");
    let expected: [u8; 32] = rscrypto::Sha256::digest(&signed);
    assert_eq!(instance.challenge().expect("a challenge"), expected);
    assert_eq!(approval::challenge(&instance.id, &instance.nonce, &form), Ok(expected));
}

/// Contract: a form longer than any request form, and a request with a description over its bound, refuse with a typed
/// error, never a panic. So an auditor can calculate the challenge of bytes that nobody checked.
#[test]
fn a_form_or_a_description_over_its_bound_refuses_with_a_typed_error() {
    let id = InstanceId::from_bytes([0; 16]);
    assert_eq!(
        approval::challenge(&id, &[0; 32], &vec![0; 20_000]),
        Err(approval::Error::Form)
    );

    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let (_, _, instance) = grantor.ask(&scope, DEPLOY, MINUTE, 31).expect("a request");
    let long = Request {
        description: vec![b'x'; DESCRIPTION_BYTES_MAX + 1].into(),
        ..instance.request
    };
    assert_eq!(long.form(), Err(approval::Error::Description));
}

/// Contract: a description over its bound, an empty one, and a lifetime past [`LIFETIME_MAX`] refuse before any digest
/// or commit, and a permission with no approval mark makes no instance. An instance never outlives its scope.
#[test]
fn a_description_over_its_bound_refuses_and_an_instance_ends_with_its_scope() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let over = vec![b'x'; DESCRIPTION_BYTES_MAX + 1];
    for (description, lifetime, refusal) in [
        (&over[..], MINUTE, approval::Error::Description),
        (&[][..], MINUTE, approval::Error::Description),
        (DEPLOY, LIFETIME_MAX + Duration::from_secs(1), approval::Error::Lifetime),
        (DEPLOY, Duration::ZERO, approval::Error::Lifetime),
    ] {
        assert_eq!(grantor.ask(&scope, description, lifetime, 31).err(), Some(refusal));
    }
    let largest = vec![b'x'; DESCRIPTION_BYTES_MAX];
    let (proposal, plan, _) = grantor.ask(&scope, &largest, LIFETIME_MAX, 31).expect("a request");
    assert!(matches!(grantor.world.commit((proposal, plan)), Outcome::Accepted(_)));

    let read = grantor.check(API, "repo-x", "repo.read", 32).expect("a use");
    assert_eq!(
        grantor.ask(&read, DEPLOY, MINUTE, 32).err(),
        Some(approval::Error::NotRequired)
    );

    // The scope ends at the grant deadline, 3,600 seconds past the start.
    let late = grantor.check(API, "repo-x", "repo.deploy", 3_590).expect("a use");
    let (_, _, instance) = grantor.ask(&late, DEPLOY, LIFETIME_MAX, 3_590).expect("a request");
    assert_eq!(instance.request.expires, time(3_600));
}

/// Contract: an assertion for one instance cannot approve another instance with an identical description, and the
/// approval of its own instance commits once. Its receipt binds the identity, the nonce, and the digest that the
/// assertion signed, and a second approval of the instance refuses.
#[test]
fn an_assertion_for_one_instance_cannot_approve_another_with_an_identical_description() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let first = grantor.committed(&scope, 31);
    let second = grantor.committed(&scope, 31);
    let signed = grantor.alice(first.challenge().expect("a challenge"));

    assert_eq!(
        grantor.approve(&second.id, &signed, 33).err(),
        Some(approval::Error::Passkey(passkey::Error::Challenge))
    );
    let (proposal, plan, approved) = grantor.approve(&first.id, &signed, 33).expect("an approval");
    assert_eq!(
        (&approved.instance, approved.digest),
        (&first, first.challenge().expect("a challenge"))
    );
    assert_eq!(approved.approved, time(33));
    assert!(matches!(grantor.world.commit((proposal, plan)), Outcome::Accepted(_)));
    assert_eq!(grantor.approval(&first.id, 34), Ok(approved));
    assert_eq!(grantor.approval(&second.id, 34).err(), Some(approval::Error::Approval));

    let again = grantor.alice(first.challenge().expect("a challenge"));
    assert_eq!(
        grantor.approve(&first.id, &again, 34).err(),
        Some(approval::Error::Instance)
    );
    assert_eq!(grantor.pending(&first.id, 34).err(), Some(approval::Error::Instance));
}

/// Contract: an approval whose passkey counter did not advance records the possible-clone signal in its receipt and in
/// the action of its audit, as a sign-in does. It still approves: the application decides the response.
#[test]
fn an_approval_with_a_counter_that_did_not_advance_records_the_possible_clone_signal() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let mut signals = Vec::new();
    for seconds in [31, 34] {
        let instance = grantor.committed(&scope, seconds);
        let challenge = instance.challenge().expect("a challenge").to_vec();
        let mut get = Get::new(&grantor.world.passkey, RP_ID, ORIGIN, challenge, HANDLE);
        get.sign_count = 5;
        let assertion = Assertion::parse(&get.json()).expect("an assertion");
        let (proposal, plan, approved) = grantor
            .approve(&instance.id, &assertion, seconds + 1)
            .expect("an approval");
        let action = proposal.audit().action.value().to_owned();
        assert!(matches!(grantor.world.commit((proposal, plan)), Outcome::Accepted(_)));
        assert_eq!(grantor.approval(&instance.id, seconds + 2), Ok(approved.clone()));
        signals.push((approved.possible_clone, action));
    }
    assert_eq!(
        signals,
        [
            (false, "approval.approve".to_owned()),
            (true, "approval.approve.possible-clone".to_owned())
        ]
    );
}

/// Contract: an approval needs user verification, a passkey of the owner of the instance, and an instance that did not
/// end.
#[test]
fn an_approval_needs_user_verification_a_passkey_of_its_owner_and_an_open_instance() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let instance = grantor.committed(&scope, 31);
    let challenge = instance.challenge().expect("a challenge");

    let present = USER_PRESENT | BACKUP_ELIGIBLE | BACKUP_STATE;
    let unverified = grantor.assertion(&grantor.world.passkey, HANDLE, challenge, Some(present));
    assert_eq!(
        grantor.approve(&instance.id, &unverified, 33).err(),
        Some(approval::Error::Passkey(passkey::Error::UserVerification))
    );
    let bob = grantor.world.site.register_bob();
    let of_bob = grantor.assertion(&bob, BOB, challenge, None);
    assert_eq!(
        grantor.approve(&instance.id, &of_bob, 33).err(),
        Some(approval::Error::Owner)
    );
    let signed = grantor.alice(challenge);
    assert_eq!(
        grantor.approve(&instance.id, &signed, 31 + 60).err(),
        Some(approval::Error::Expired)
    );
    grantor.approve(&instance.id, &signed, 33).expect("an approval");
}

/// Contract: a revocation of the grant refuses the approval of its pending instance, and a restore ends each pending
/// instance and each approval, so neither serves after it.
#[test]
fn a_revoked_grant_or_a_restore_refuses_a_pending_instance() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let restored = grantor.committed(&scope, 31);
    let approved = grantor.committed(&scope, 31);
    grantor.approved_by_alice(&approved, 32);

    let (access, _) = grantor.world.session();
    let revocation = grantor.revocation(&access, 33).expect("a revocation");
    assert!(matches!(grantor.world.commit(revocation), Outcome::Accepted(_)));
    let signed = grantor.alice(restored.challenge().expect("a challenge"));
    assert_eq!(
        grantor.approve(&restored.id, &signed, 34).err(),
        Some(approval::Error::Grant(Error::NoGrant))
    );

    let node = &mut grantor.world.site.node;
    let snapshot = node.memory.snapshot();
    node.memory.restore(&snapshot);
    node.driver.restore(at(35)).expect("a restore");
    node.run();
    assert_eq!(
        grantor.approve(&restored.id, &signed, 36).err(),
        Some(approval::Error::Instance)
    );
    assert_eq!(
        grantor.approval(&approved.id, 36).err(),
        Some(approval::Error::Approval)
    );
}

/// Contract: an approval checks the policy of its grant at the approval: after a new version of the policy, the pending
/// instance of the grant cannot be approved.
#[test]
fn a_new_policy_version_refuses_the_approval_of_a_pending_instance() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let instance = grantor.committed(&scope, 31);
    let signed = grantor.alice(instance.challenge().expect("a challenge"));

    let earlier = grantor.policy.version.clone();
    grantor.policy.version = grantor.world.site.node.policy(Some(&earlier), 2);
    assert_eq!(
        grantor.approve(&instance.id, &signed, 32).err(),
        Some(approval::Error::Grant(Error::Policy))
    );
}

/// Contract: an approval whose passkey has a retired algorithm refuses at its next check, and an approval from before
/// the time of compromise of the retirement keeps its validity.
#[test]
fn an_approval_of_a_retired_algorithm_refuses_unless_it_is_from_before_the_compromise() {
    for (compromise, kept) in [(None, false), (Some(time(35)), true)] {
        let mut grantor = Grantor::deployer();
        let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
        let instance = grantor.committed(&scope, 31);
        let approved = grantor.approved_by_alice(&instance, 33);
        let (access, _) = grantor.world.session();
        let retirement = Retirement {
            primitive: Primitive::Ed25519,
            compromise,
        };
        let retired = grantor.retire(&authority(), &access, retirement, 40);
        assert!(matches!(retired, Ok(Outcome::Accepted(_))));
        let expected = if kept {
            Ok(approved)
        } else {
            Err(approval::Error::Retired(Primitive::Ed25519))
        };
        assert_eq!(grantor.approval(&instance.id, 41), expected, "{compromise:?}");
    }
}

impl Grantor {
    /// Consumes the approval of the instance `id` with the operation of `scope`, whose description is `description`,
    /// at `seconds`.
    fn consume(
        &mut self,
        scope: &mut Granted,
        id: &InstanceId,
        description: &[u8],
        seconds: u64,
    ) -> Result<(), approval::Error> {
        let approvals = Approvals::new(self.grants.clone());
        let consume = approvals.consume(&mut self.world.site.node.memory, scope, id, description, at(seconds));
        ready(consume).map_err(|failure| match failure {
            approval::Failure::Refused(error) => error,
            approval::Failure::Store(error) => panic!("the read failed: {error}"),
        })
    }

    /// The deploy of [`DEPLOY`] by `scope` under the operation identity `operation` at `seconds`, with its approval.
    fn deploy(&mut self, scope: &Granted, operation: &str, seconds: u64) -> Outcome {
        let operation = OperationId::new(operation.as_bytes()).expect("an operation identity");
        let proposal = scope
            .propose(operation, Value::Bytes(DEPLOY), at(seconds))
            .expect("a proposal");
        self.world.commit((proposal, Plan::default()))
    }

    /// Whether the operation `operation` committed: the store holds its audit record.
    fn deployed(&mut self, operation: &str) -> bool {
        let key = Kind::Audit.key(operation.as_bytes()).expect("a key");
        self.world.site.node.read(&key).is_some()
    }
}

/// Contract: a scope of a permission with the approval mark proposes no operation without the consumption of an
/// approval. The operation consumes the approval of its exact description in its own commit, once: a changed
/// description and a replay refuse.
#[test]
fn an_operation_consumes_its_approval_in_its_own_commit_once() {
    let mut grantor = Grantor::deployer();
    let mut scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let instance = grantor.committed(&scope, 31);
    grantor.approved_by_alice(&instance, 32);

    let operation = OperationId::new(b"deploy-1").expect("an operation identity");
    assert_eq!(
        scope.propose(operation, Value::Null, at(33)).err(),
        Some(transition::Error::Approval)
    );
    let changed = br#"{"deploy":"repo-x","ref":"v2.1.1","to":"production"}"#;
    assert_eq!(
        grantor.consume(&mut scope, &instance.id, changed, 33),
        Err(approval::Error::Operation)
    );
    grantor
        .consume(&mut scope, &instance.id, DEPLOY, 33)
        .expect("a consumption");
    assert!(matches!(grantor.deploy(&scope, "deploy-1", 33), Outcome::Accepted(_)));
    assert!(grantor.deployed("deploy-1"));
    assert_eq!(
        grantor.approval(&instance.id, 34).err(),
        Some(approval::Error::Approval)
    );

    let mut replay = grantor.check(API, "repo-x", "repo.deploy", 34).expect("a use");
    assert_eq!(
        grantor.consume(&mut replay, &instance.id, DEPLOY, 34),
        Err(approval::Error::Approval)
    );
}

/// Contract: the approval and the operation commit together or not at all. A crash before the commit leaves the
/// approval and no operation, and the next attempt consumes it with the operation.
#[test]
fn the_approval_and_the_operation_commit_together_or_not_at_all() {
    let mut grantor = Grantor::deployer();
    let mut scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let instance = grantor.committed(&scope, 31);
    let approved = grantor.approved_by_alice(&instance, 32);

    grantor
        .consume(&mut scope, &instance.id, DEPLOY, 33)
        .expect("a consumption");
    grantor
        .world
        .site
        .node
        .memory
        .inject_application(Fault::CrashBeforeCommit);
    assert!(matches!(grantor.deploy(&scope, "deploy-1", 33), Outcome::Unknown(_)));
    grantor.world.site.node.start();
    assert!(!grantor.deployed("deploy-1"));
    assert_eq!(grantor.approval(&instance.id, 34), Ok(approved));

    let mut scope = grantor.check(API, "repo-x", "repo.deploy", 34).expect("a use");
    grantor
        .consume(&mut scope, &instance.id, DEPLOY, 34)
        .expect("a consumption");
    assert!(matches!(grantor.deploy(&scope, "deploy-2", 34), Outcome::Accepted(_)));
    assert!(grantor.deployed("deploy-2"));
    assert_eq!(
        grantor.approval(&instance.id, 35).err(),
        Some(approval::Error::Approval)
    );
}

/// Contract: the approval of one agent does not serve another agent, an approval past its end refuses, and so does an
/// approval from before a restore.
#[test]
fn another_agent_an_ended_approval_or_a_restore_refuses_the_consumption() {
    let mut grantor = Grantor::deployer();
    let mut scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let instance = grantor.committed(&scope, 31);
    grantor.approved_by_alice(&instance, 32);
    assert_eq!(
        grantor.consume(&mut scope, &instance.id, DEPLOY, 31 + 60),
        Err(approval::Error::Expired)
    );

    let first = core::mem::replace(&mut grantor.agent, grantor.world.enrolled_at(4, 40));
    grantor.holder = 4;
    let (_, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[deploy()], time(3600), 45);
    let mut other = grantor.check(API, "repo-x", "repo.deploy", 46).expect("a use");
    assert_eq!(
        grantor.consume(&mut other, &instance.id, DEPLOY, 46),
        Err(approval::Error::Operation)
    );
    assert_ne!(other.agent(), &first.started.agent);

    let restored = grantor.committed(&other, 47);
    grantor.approved_by_alice(&restored, 48);
    let node = &mut grantor.world.site.node;
    let snapshot = node.memory.snapshot();
    node.memory.restore(&snapshot);
    node.driver.restore(at(49)).expect("a restore");
    node.run();
    assert_eq!(
        grantor.consume(&mut other, &restored.id, DEPLOY, 50),
        Err(approval::Error::Approval)
    );
}

/// Contract: a revocation of the grant, or a change of the grant that removes the approval mark, between the
/// consumption and the commit makes the commit conflict, and the approval stays.
#[test]
fn a_revocation_or_a_change_of_the_mark_before_the_commit_conflicts() {
    let mut grantor = Grantor::deployer();
    let mut scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let instance = grantor.committed(&scope, 31);
    grantor.approved_by_alice(&instance, 32);
    grantor
        .consume(&mut scope, &instance.id, DEPLOY, 33)
        .expect("a consumption");

    let (access, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[permission("repo-x", "repo.deploy")], time(3600), 34);
    assert!(matches!(grantor.deploy(&scope, "deploy-1", 35), Outcome::Conflict));
    let revocation = grantor.revocation(&access, 36).expect("a revocation");
    assert!(matches!(grantor.world.commit(revocation), Outcome::Accepted(_)));
    assert!(matches!(grantor.deploy(&scope, "deploy-2", 37), Outcome::Conflict));
    assert!(!grantor.deployed("deploy-1") && !grantor.deployed("deploy-2"));
    grantor.approval(&instance.id, 38).unwrap();
}

/// Contract: an agent holds at most [`PENDING_MAX`] pending instances. The next request refuses with a typed error and
/// recovery `Restart`, and a request of another agent of the owner commits.
#[test]
fn a_request_over_the_pending_limit_of_an_agent_refuses_and_another_agent_asks() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    for _ in 0..PENDING_MAX {
        grantor.committed(&scope, 31);
    }
    let refused = grantor.ask(&scope, DEPLOY, MINUTE, 32).err();
    assert_eq!(refused, Some(approval::Error::Pending));
    assert_eq!(refused.map(|error| error.recovery()), Some(Recovery::Restart));

    grantor.agent = grantor.world.enrolled_at(4, 40);
    grantor.holder = 4;
    let (_, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[deploy()], time(3600), 45);
    let other = grantor.check(API, "repo-x", "repo.deploy", 46).expect("a use");
    grantor.committed(&other, 46);
}

/// Contract: the consumption of an approval frees the slot of its instance, and the expiry pass frees the slot of each
/// instance that ended. After each, the next request of the agent commits.
#[test]
fn a_consumption_or_the_end_of_an_instance_frees_its_slot() {
    let mut grantor = Grantor::deployer();
    let mut scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let first = grantor.committed(&scope, 31);
    for _ in 1..PENDING_MAX {
        grantor.committed(&scope, 31);
    }
    grantor.approved_by_alice(&first, 32);
    grantor
        .consume(&mut scope, &first.id, DEPLOY, 33)
        .expect("a consumption");
    assert!(matches!(grantor.deploy(&scope, "deploy-1", 33), Outcome::Accepted(_)));
    let scope = grantor.check(API, "repo-x", "repo.deploy", 34).expect("a use");
    grantor.committed(&scope, 34);
    assert_eq!(
        grantor.ask(&scope, DEPLOY, MINUTE, 34).err(),
        Some(approval::Error::Pending)
    );

    // The instances end at 91 and 94.
    grantor.expire(95);
    let scope = grantor.check(API, "repo-x", "repo.deploy", 95).expect("a use");
    grantor.committed(&scope, 95);
}

/// Contract: concurrent requests of one agent commit at most [`PENDING_MAX`] instances. Of two requests that read the
/// one free slot, one commits, and the other conflicts.
#[test]
fn concurrent_requests_at_the_limit_commit_at_most_the_limit() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    for _ in 1..PENDING_MAX {
        grantor.committed(&scope, 31);
    }
    let (first, first_plan, _) = grantor.ask(&scope, DEPLOY, MINUTE, 32).expect("a request");
    let (second, second_plan, _) = grantor.ask(&scope, DEPLOY, MINUTE, 32).expect("a request");
    assert!(matches!(
        grantor.world.commit((first, first_plan)),
        Outcome::Accepted(_)
    ));
    assert!(matches!(grantor.world.commit((second, second_plan)), Outcome::Conflict));
    assert_eq!(
        grantor.ask(&scope, DEPLOY, MINUTE, 33).err(),
        Some(approval::Error::Pending)
    );
}

/// Contract: a restore ends each pending instance with its slot, so the agent asks again.
#[test]
fn after_a_restore_the_agent_asks_again() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    for _ in 0..PENDING_MAX {
        grantor.committed(&scope, 31);
    }
    let node = &mut grantor.world.site.node;
    let snapshot = node.memory.snapshot();
    node.memory.restore(&snapshot);
    node.driver.restore(at(35)).expect("a restore");
    node.run();
    grantor.committed(&scope, 36);
}

/// Contract: with a threshold, an operation whose cost is over it needs an approval of the owner, and the approval binds
/// the cost: an approval of one cost does not serve an operation of another cost. An operation at the threshold or
/// under it needs no approval.
#[test]
fn an_operation_over_the_threshold_needs_an_approval_that_binds_its_cost() {
    let above = Permission {
        approval: Approval::Above(50),
        ..super::budgets::pay(1_000, Window::Grant)
    };
    let mut grantor = Grantor::payer(above, time(3600));
    let small = grantor.charged(50, 31).expect("a charge");
    assert!(!small.needs_approval());
    assert_eq!(
        grantor.ask(&small, DEPLOY, MINUTE, 31).err(),
        Some(approval::Error::NotRequired)
    );
    assert!(matches!(grantor.paid(&small, "pay-1", 31), Outcome::Accepted(_)));

    let mut large = grantor.charged(60, 32).expect("a charge");
    assert!(large.needs_approval());
    let operation = OperationId::new(b"pay-2").expect("an operation identity");
    assert_eq!(
        large.propose(operation, Value::Null, at(32)).err(),
        Some(transition::Error::Approval)
    );
    let instance = grantor.committed(&large, 32);
    grantor.approved_by_alice(&instance, 33);
    let mut other = grantor.charged(70, 34).expect("a charge");
    assert_eq!(
        grantor.consume(&mut other, &instance.id, DEPLOY, 34),
        Err(approval::Error::Operation)
    );
    grantor
        .consume(&mut large, &instance.id, DEPLOY, 34)
        .expect("a consumption");
    assert!(matches!(grantor.paid(&large, "pay-2", 34), Outcome::Accepted(_)));
}
