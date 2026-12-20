//! A policy that decides from records of the store (A722): alice holds the read of `repo-x` while the store holds its
//! tuple record. A710 gives each tuple a kind of its own. These tests keep a tuple in the policy record of an owner of
//! its own, which no check reads as a policy version.

use rsauthnz::authz::{Refusal, STEP_KEYS_MAX, STEPS_MAX, Undecided};
use rsauthnz::store::{self, Failure as StoreFailure};
use rsauthnz::transition::{Change, Dependency};

use super::super::recovery::Counting;
use super::*;

/// The key of the tuple record that gives `human` the action `action` on `resource`.
pub(super) fn tuple(human: &Id<Human>, resource: &Id<Resource>, action: &Id<Action>) -> transition::Key {
    let value = format!("{}/{}/{}", human.value(), resource.value(), action.value());
    store::policy_key(&Id::<Authority>::new("acme.tuple", &value).expect("an identifier"))
}

/// The refusal of a failure of the memory binding, which reads with no failure.
fn refusal<R, E: core::fmt::Debug>(failure: StoreFailure<R, E>) -> R {
    match failure {
        StoreFailure::Refused(refusal) => refusal,
        StoreFailure::Store(error) => panic!("the read failed: {error:?}"),
    }
}

/// A policy that names `width` new keys at each step and never decides.
struct Endless {
    version: AuthorityVersion,
    width: usize,
}

impl Policy for Endless {
    fn version(&self) -> &AuthorityVersion {
        &self.version
    }

    fn step(&self, _: &Request<'_>, records: Records<'_>) -> Step {
        let key = |n: usize| tuple(&alice(), &resource(&format!("link-{n}")), &action("repo.read"));
        let named = (0..).take_while(|&n| records.get(&key(n)).is_some()).count();
        Step::Read((named..named + self.width).map(key).collect())
    }
}

impl Grantor {
    /// The world of [`Grantor::new`] with the stored policy, and the tuple record of the read of `repo-x` by alice.
    fn stored() -> Self {
        let mut grantor = Self::new();
        grantor.policy.stored = true;
        grantor.tuple(&alice(), "repo-x", "repo.read", Some(1));
        grantor
    }

    /// Commits the tuple record of `human` for the action `name` on `on` at the version `version`, or its end.
    fn tuple(&mut self, human: &Id<Human>, on: &str, name: &str, version: Option<u8>) {
        let key = tuple(human, &resource(on), &action(name));
        let current = self.world.site.node.read(&key);
        self.count += 1;
        let audit = Audit {
            actor: Principal::Human(Id::new("acme", "admin").expect("an identifier")),
            action: action("tuple.change"),
            time: at(0),
        };
        let operation = OperationId::new(format!("tuple-{}", self.count).as_bytes()).expect("an operation identity");
        let mut proposal = Proposal::new(operation, audit, &Value::Null, Limits::default()).expect("a proposal");
        let read = match &current {
            Some(record) => Dependency::Version(key.clone(), record.version.clone()),
            None => Dependency::Absent(key.clone()),
        };
        proposal.read(read).expect("a read");
        let change = match version {
            Some(version) => Change::Write {
                key,
                version: AuthorityVersion::new(authority(), &[version]).expect("a version"),
                end: None,
                data: Box::from(*b"tuple"),
            },
            None => Change::End(key),
        };
        proposal.change(change).expect("a change");
        assert!(matches!(
            self.world.commit((proposal, Plan::default())),
            Outcome::Accepted(_)
        ));
    }

    /// The check of the read of `repo-x` by the subject of `evidence` at `seconds`, which reads the store.
    fn person(&mut self, evidence: &Evidence, seconds: u64) -> Result<authz::Checked, Refusal> {
        let (read, x) = (action("repo.read"), resource("repo-x"));
        let memory = &mut self.world.site.node.memory;
        ready(authz::check_stored(
            memory,
            evidence,
            &read,
            &x,
            &self.policy,
            at(seconds),
        ))
        .map_err(refusal)
    }

    /// The use of `scope` for the read of `repo-x` at `seconds`, which reads the store.
    fn use_person(&mut self, scope: &authz::Checked, seconds: u64) -> Result<(), Refusal> {
        let (read, x) = (action("repo.read"), resource("repo-x"));
        let memory = &mut self.world.site.node.memory;
        ready(scope.enforce_stored(memory, &read, &x, &self.policy, at(seconds))).map_err(refusal)
    }
}

/// A tuple record decides the check of a person, and a check or a use with no store refuses it. After the removal of
/// the tuple, the next use of the scope and the next check refuse.
#[test]
fn a_tuple_record_decides_the_check_of_a_person_and_its_removal_refuses_the_next_check_and_use() {
    let mut grantor = Grantor::stored();
    let (access, _) = grantor.world.session();
    let evidence = access.session().evidence();
    let scope = grantor.person(evidence, 30).expect("a scope");
    assert_eq!(grantor.use_person(&scope, 31), Ok(()));
    let (read, x) = (action("repo.read"), resource("repo-x"));
    let unread = Refusal::Undecided(Undecided::Store);
    assert_eq!(
        authz::check(evidence, &read, &x, &grantor.policy, at(31)).err(),
        Some(unread)
    );
    assert_eq!(scope.enforce(&read, &x, &grantor.policy, at(31)), Err(unread));

    grantor.tuple(&alice(), "repo-x", "repo.read", None);
    assert_eq!(grantor.use_person(&scope, 32), Err(Refusal::Stale));
    assert_eq!(grantor.person(evidence, 32).err(), Some(Refusal::Denied));
}

/// A grant keeps the read of `repo-x` while its tuple exists. After the removal of the tuple, the next use of a scope of
/// the agent of alice and its next check refuse.
#[test]
fn a_removed_tuple_stops_the_scope_of_an_agent_of_its_person_at_the_next_use() {
    let mut grantor = Grantor::stored();
    let (_, fresh) = grantor.world.session();
    let wanted = [permission("repo-x", "repo.read"), permission("repo-x", "repo.write")];
    let grant = grantor.issue(&fresh, &wanted, time(3600), 30);
    assert_eq!(grant.permissions, [permission("repo-x", "repo.read")]);
    let scope = grantor.check(API, "repo-x", "repo.read", 31).expect("a use");
    grantor.enforce(&scope, 32).expect("a use");

    grantor.tuple(&alice(), "repo-x", "repo.read", None);
    assert_eq!(grantor.enforce(&scope, 33).err(), Some(Error::Policy));
    assert_eq!(
        grantor.check(API, "repo-x", "repo.read", 34).err(),
        Some(Error::Authority)
    );
}

/// The stale-tuple case: a commit of the scope of an agent, of a person, or of a grant issue refuses when a tuple that
/// its check read changed after the check.
#[test]
fn a_commit_refuses_when_a_tuple_that_its_check_read_changed_after_the_check() {
    let mut grantor = Grantor::stored();
    let (access, fresh) = grantor.world.session();
    let read = [permission("repo-x", "repo.read")];
    grantor.issue(&fresh, &read, time(3600), 30);
    let scope = grantor.check(API, "repo-x", "repo.read", 31).expect("a use");
    let operation = OperationId::new(b"agent-read").expect("an operation identity");
    let agent = scope.propose(operation, Value::Null, at(32)).expect("a proposal");
    let checked = grantor.person(access.session().evidence(), 32).expect("a scope");
    let audit = Audit {
        actor: Principal::Human(alice()),
        action: action("repo.read"),
        time: at(32),
    };
    let operation = OperationId::new(b"person-read").expect("an operation identity");
    let mut person = Proposal::new(operation, audit, &Value::Null, Limits::default()).expect("a proposal");
    checked.gate(&mut person).expect("the reads of the scope");
    let (issue, plan, _) = grantor.propose(&fresh, &read, time(7200), 33).expect("a change");

    grantor.tuple(&alice(), "repo-x", "repo.read", Some(2));
    for proposal in [agent, person] {
        assert!(matches!(
            grantor.world.commit((proposal, Plan::default())),
            Outcome::Conflict
        ));
    }
    assert!(matches!(grantor.world.commit((issue, plan)), Outcome::Conflict));
}

/// A tuple change writes no policy record, so it raises no policy version. The grant of alice and her earlier scope
/// serve after a change of a tuple of another person and of another tuple of hers.
#[test]
fn a_tuple_change_raises_no_policy_version_and_a_grant_of_the_owner_serves_after_it() {
    let mut grantor = Grantor::stored();
    let (_, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[permission("repo-x", "repo.read")], time(3600), 30);
    let scope = grantor.check(API, "repo-x", "repo.read", 31).expect("a use");

    let bob = Id::new("acme", "bob").expect("an identifier");
    grantor.tuple(&bob, "repo-x", "repo.read", Some(1));
    grantor.tuple(&alice(), "repo-y", "repo.write", Some(1));
    let policy = grantor
        .world
        .site
        .node
        .read(&store::policy_key(grantor.policy.version.owner()));
    assert_eq!(
        policy.map(|record| record.version),
        Some(grantor.policy.version.clone())
    );
    assert_eq!(grantor.enforce(&scope, 32), Ok(()));
    grantor.check(API, "repo-x", "repo.read", 33).expect("a use");
}

/// The first step of a decision joins the read of the agent check, so a decision from one tuple takes the one call of
/// the binding that a compiled policy takes.
#[test]
fn a_decision_from_one_tuple_adds_no_call_of_the_binding_to_the_agent_check() {
    let mut grantor = Grantor::stored();
    let (_, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[permission("repo-x", "repo.read")], time(3600), 30);
    let released = grantor.issued(grantor.holder, API, None, 31).expect("a credential");
    let evidence = grantor.evidence(&grantor.shown(&released, API), 31);
    let (read, x) = (action("repo.read"), resource("repo-x"));
    let calls = |grantor: &mut Grantor| {
        let mut counting = Counting::new(&mut grantor.world.site.node.memory);
        let check = authz::check_agent(
            &grantor.grants,
            &mut counting,
            &evidence,
            &read,
            &x,
            &grantor.policy,
            at(31),
        );
        ready(check).expect("a use");
        (counting.pairs, counting.reads)
    };
    // One read of four keys, and one read of the four keys and the tuple, which the core pads to eight keys.
    grantor.policy.stored = false;
    assert_eq!(calls(&mut grantor), (1, 4));
    grantor.policy.stored = true;
    assert_eq!(calls(&mut grantor), (1, 8));
}

/// A decision that needs more steps than the bound refuses before the next read, and so does a step with more keys
/// than the bound.
#[test]
fn a_decision_over_the_step_bound_refuses_before_the_next_read() {
    let mut grantor = Grantor::new();
    let (access, _) = grantor.world.session();
    let (read, x) = (action("repo.read"), resource("repo-x"));
    let version = grantor.policy.version.clone();
    for (width, reads) in [(1, STEPS_MAX), (STEP_KEYS_MAX + 1, 0)] {
        let policy = Endless {
            version: version.clone(),
            width,
        };
        let mut counting = Counting::new(&mut grantor.world.site.node.memory);
        let check = authz::check_stored(&mut counting, access.session().evidence(), &read, &x, &policy, at(30));
        assert_eq!(
            ready(check).map_err(refusal).err(),
            Some(Refusal::Undecided(Undecided::Bound))
        );
        assert_eq!(counting.pairs, reads);
    }
}

/// Contract: the first grant of an enrollment reads each record that its decision read, as an issue does. A tuple
/// change between the approval and the finish makes the finish conflict, so the grant is within the authority of the
/// owner at its commit.
#[test]
fn a_tuple_change_between_the_approval_and_the_finish_stops_the_first_grant() {
    let mut grantor = Grantor::stored();
    let first = rsauthnz::agent::FirstGrant {
        audiences: vec![audience(API)],
        permissions: vec![permission("repo-x", "repo.read")],
        deadline: time(3600),
        reason: "Read the repository".into(),
    };
    let agent = grantor.world.asking(4, &first, 40);
    let (_, fresh) = grantor.world.session();
    let memory = &mut grantor.world.site.node.memory;
    let decided = ready(
        grantor
            .grants
            .decide(memory, fresh.account(), &first.draft(), &grantor.policy, at(41)),
    );
    let decided = decided.expect("a decision");
    assert!(matches!(
        grantor.world.approve_with(&agent, &fresh, &decided, 42),
        Outcome::Accepted(_)
    ));
    grantor.tuple(&alice(), "repo-x", "repo.read", Some(2));
    assert!(matches!(grantor.world.enroll(&agent, None, 43), Outcome::Conflict));
}
