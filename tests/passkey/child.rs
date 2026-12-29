//! Child agents: a parent agent with an allowance in its grant enrolls a child with a narrower grant and no prompt of
//! the owner. Each check of a child reads the grant of each ancestor, and a charge of a child counts in the budget of
//! each ancestor.

use rsauthnz::agent::{self, Agents, Child, ChildEnd, child_statement, end_statement};
use rsauthnz::approval;
use rsauthnz::cose;
use rsauthnz::credential;
use rsauthnz::grant::hold::{self, Settle};
use rsauthnz::grant::{Ack, Allowance, Window};
use rsauthnz::id;
use rsauthnz::store::driver::Plan;
use rsauthnz::trust::{self, Freshness, OfflineError, Profile, Refresh, Trust};

use super::budgets::pay;
use super::*;

/// An allowance of `children` live children and `depth` levels, with no approval mark of its own.
pub(super) const fn allowance(children: u8, depth: u8) -> Allowance {
    Allowance {
        children,
        depth,
        approval: Approval::NotRequired,
    }
}

/// The read of `repo-x`.
fn read() -> Permission {
    permission("repo-x", "repo.read")
}

/// The failure of an agent operation as its error.
fn agent_refused(failure: agent::Failure<rsauthnz_conformance::memory::Error>) -> agent::Error {
    match failure {
        agent::Failure::Refused(error) => error,
        agent::Failure::Store(error) => panic!("the read failed: {error}"),
    }
}

impl Grantor {
    /// Commits the grant of `permissions` with `allowance` to the current agent by the human of `fresh` at `seconds`,
    /// until an hour after [`START`].
    pub(super) fn delegate(&mut self, fresh: &Fresh, permissions: &[Permission], allowance: Allowance, seconds: u64) {
        let draft = Draft {
            audiences: &[audience(API)],
            permissions,
            deadline: time(3600),
            allowance: Some(allowance),
        };
        let (proposal, plan, _) = self.draft(fresh, &draft, seconds).expect("a grant");
        assert!(matches!(self.world.commit((proposal, plan)), Outcome::Accepted(_)));
    }

    /// Commits the enrollment of a child with the key of `holder`, `permissions`, and `allowance` by `parent`, whose
    /// key is of `seed`, with the nonce byte `nonce` at `seconds`, and gives the child.
    #[expect(
        clippy::too_many_arguments,
        reason = "the parent, both keys, the grant, the allowance, the nonce, and the time are each one input of one enrollment"
    )]
    pub(super) fn child(
        &mut self,
        parent: &Id<id::Agent>,
        seed: u8,
        holder: u8,
        permissions: &[Permission],
        allowance: Option<Allowance>,
        nonce: u8,
        seconds: u64,
    ) -> Result<Id<id::Agent>, agent::Error> {
        let (parent_key, key, nonce) = (key(seed), key(holder), [nonce; 32]);
        let draft = Draft {
            audiences: &[audience(API)],
            permissions,
            deadline: time(3600),
            allowance,
        };
        let statement = child_statement(&authority(), parent, &key, "worker", &draft);
        let proof = prove(seed, &statement, &audience(AUTHORITY), &nonce, seconds);
        let child = Child {
            parent,
            parent_key: &parent_key,
            key: &key,
            name: "worker",
            draft,
            nonce: &nonce,
            proof: &proof,
        };
        let (agents, node) = (Agents::new(authority(), Limits::default()), &mut self.world.site.node);
        let enrolled = ready(agents.child(&mut node.memory, &child, at(seconds), &mut node.driver));
        let (proposal, plan, identity, _) = enrolled.map_err(agent_refused)?;
        assert!(matches!(self.world.commit((proposal, plan)), Outcome::Accepted(_)));
        Ok(identity.agent)
    }

    /// Commits the end of `child` by `parent`, whose key is of `seed`, with the nonce byte `nonce` at `seconds`.
    fn end_child(&mut self, parent: &Id<id::Agent>, seed: u8, child: &Id<id::Agent>, nonce: u8, seconds: u64) {
        let nonce = [nonce; 32];
        let statement = end_statement(&authority(), parent, child);
        let proof = prove(seed, &statement, &audience(AUTHORITY), &nonce, seconds);
        let end = ChildEnd {
            parent,
            parent_key: &key(seed),
            child,
            nonce: &nonce,
            proof: &proof,
        };
        let (agents, node) = (Agents::new(authority(), Limits::default()), &mut self.world.site.node);
        let (proposal, plan) = ready(agents.end_child(&mut node.memory, &end, at(seconds))).expect("an end");
        assert!(matches!(self.world.commit((proposal, plan)), Outcome::Accepted(_)));
    }

    /// Acts as `agent`, with the key of `holder`.
    pub(super) fn act(&mut self, agent: &Id<id::Agent>, holder: u8) {
        self.agent.started.agent = agent.clone();
        self.holder = holder;
    }
}

/// Contract: a parent enrolls a child with its own key, and the child acts within its grant with no prompt of the owner.
/// The holder of another key enrolls no child for the parent. A parent with no allowance enrolls no child. A child with a permission that the parent lacks, or an allowance with as
/// many levels as the allowance of the parent, refuses, and so does a child past the most live children. The end of a
/// child by its parent frees its place, and the child refuses from then on.
#[test]
fn a_child_acts_within_its_parent_and_a_child_beyond_it_refuses() {
    let mut grantor = Grantor::new();
    grantor.policy.held.push((resource("repo-y"), action("repo.read")));
    let parent = grantor.agent.started.agent.clone();
    let (_, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[read(), permission("repo-y", "repo.read")], time(3600), 30);
    assert_eq!(
        grantor.child(&parent, 2, 5, &[read()], None, 1, 31),
        Err(agent::Error::Wider)
    );

    grantor.delegate(&fresh, &[read()], allowance(1, 1), 32);
    let foreign = agent::Error::Credential(credential::Error::Cose(cose::Error::KeyId));
    assert_eq!(grantor.child(&parent, 3, 5, &[read()], None, 2, 33), Err(foreign));
    let other = permission("repo-y", "repo.read");
    for (permissions, deeper) in [(&[other][..], None), (&[read()], Some(allowance(1, 1)))] {
        assert_eq!(
            grantor.child(&parent, 2, 5, permissions, deeper, 2, 33),
            Err(agent::Error::Wider)
        );
    }
    let child = grantor.child(&parent, 2, 5, &[read()], None, 3, 33).expect("a child");
    assert_eq!(
        grantor.child(&parent, 2, 6, &[read()], None, 4, 34),
        Err(agent::Error::Children)
    );
    grantor.act(&child, 5);
    grantor
        .check(API, "repo-x", "repo.read", 35)
        .expect("a use of the child");
    assert_eq!(
        grantor.check(API, "repo-y", "repo.read", 35).err(),
        Some(Error::Permission)
    );

    grantor.act(&parent, 2);
    grantor.end_child(&parent, 2, &child, 5, 36);
    grantor.act(&child, 5);
    assert_eq!(
        grantor.check(API, "repo-x", "repo.read", 37).err(),
        Some(Error::NotEnrolled)
    );
    grantor.act(&parent, 2);
    grantor
        .child(&parent, 2, 6, &[read()], None, 6, 38)
        .expect("a child in the freed place");
}

/// Contract: each check of a child reads the grant of each ancestor, so a change of the grant of the owner ends each
/// level below it, also a great-grandchild whose parent and grandparent did not change. A chain stops at its depth:
/// the last level has no allowance, and enrolls no child.
#[test]
fn a_chain_at_its_depth_ends_when_the_grant_of_its_root_changes() {
    let mut grantor = Grantor::new();
    let root = grantor.agent.started.agent.clone();
    let (_, fresh) = grantor.world.session();
    grantor.delegate(&fresh, &[read()], allowance(1, 3), 30);
    let child = grantor
        .child(&root, 2, 5, &[read()], Some(allowance(1, 2)), 1, 31)
        .expect("a child");
    let grandchild = grantor
        .child(&child, 5, 6, &[read()], Some(allowance(1, 1)), 2, 32)
        .expect("a grandchild");
    let last = grantor
        .child(&grandchild, 6, 7, &[read()], None, 3, 33)
        .expect("a great-grandchild");
    assert_eq!(
        grantor.child(&last, 7, 8, &[read()], None, 4, 34),
        Err(agent::Error::Wider)
    );
    grantor.act(&last, 7);
    grantor
        .check(API, "repo-x", "repo.read", 35)
        .expect("a use at the depth of the chain");

    grantor.act(&root, 2);
    grantor.delegate(&fresh, &[read()], allowance(1, 3), 36);
    for (agent, holder) in [(&child, 5), (&grandchild, 6), (&last, 7)] {
        grantor.act(agent, holder);
        assert_eq!(
            grantor.check(API, "repo-x", "repo.read", 37).err(),
            Some(Error::Revision)
        );
    }
}

/// Contract: a charge of a child counts in its own budget and in the budget of its parent in one commit, so a charge
/// that passes the budget of the parent refuses before any effect, also within the budget of the child. The charges of
/// the child count against the parent too.
#[test]
fn a_charge_of_a_child_counts_in_the_budget_of_its_parent() {
    let mut grantor = Grantor::bank();
    let parent = grantor.agent.started.agent.clone();
    let (_, fresh) = grantor.world.session();
    grantor.delegate(&fresh, &[pay(100, Window::Grant)], allowance(1, 1), 30);
    let child = grantor
        .child(&parent, 2, 5, &[pay(80, Window::Grant)], None, 1, 31)
        .expect("a child");
    let scope = grantor.charged(50, 32).expect("a charge of the parent");
    assert!(matches!(grantor.paid(&scope, "pay-1", 32), Outcome::Accepted(_)));

    grantor.act(&child, 5);
    assert_eq!(grantor.charged(60, 33).err(), Some(Error::Spent));
    let scope = grantor.charged(40, 34).expect("a charge within both budgets");
    assert!(matches!(grantor.paid(&scope, "pay-2", 34), Outcome::Accepted(_)));
    grantor.act(&parent, 2);
    assert_eq!(grantor.charged(20, 35).err(), Some(Error::Spent));
}

/// Contract: a hold of a child counts in the budget of its parent, and the acknowledgement of the revocation of the
/// grant of the parent waits for it until its capture.
#[test]
fn a_hold_of_a_child_counts_in_its_parent_and_the_revocation_of_the_parent_waits_for_it() {
    let mut grantor = Grantor::bank();
    let parent = grantor.agent.started.agent.clone();
    let (access, fresh) = grantor.world.session();
    grantor.delegate(&fresh, &[pay(100, Window::Grant)], allowance(1, 1), 30);
    let child = grantor
        .child(&parent, 2, 5, &[pay(80, Window::Grant)], None, 1, 31)
        .expect("a child");
    grantor.act(&child, 5);
    let scope = grantor.charged(70, 32).expect("a charge");
    let operation = OperationId::new(b"release-1").expect("an operation identity");
    let (proposal, held) = scope
        .hold(operation.clone(), Value::Null, Duration::from_secs(60), at(32))
        .expect("a hold");
    assert!(matches!(
        grantor.world.commit((proposal, Plan::default())),
        Outcome::Accepted(_)
    ));

    grantor.act(&parent, 2);
    assert_eq!(grantor.charged(40, 33).err(), Some(Error::Spent));
    let (proposal, plan) = grantor.revocation(&access, 34).expect("a revocation");
    assert!(matches!(grantor.world.commit((proposal, plan)), Outcome::Accepted(_)));
    // The holds that the acknowledgement names. It can also wait for holds that a restore can have lost.
    let pending = |grantor: &mut Grantor, seconds| {
        let store = &mut grantor.world.site.node.memory;
        match ready(grantor.grants.ack(store, &alice(), Some(&parent), at(seconds))).expect("an acknowledgement") {
            Ack::Done => Vec::new(),
            Ack::Pending { holds, .. } => holds,
        }
    };
    assert_eq!(pending(&mut grantor, 35), [held]);
    let site = &mut grantor.world.site;
    let settled = hold::settle(
        &mut site.node.memory,
        &operation,
        Settle::Capture,
        Principal::Human(alice()),
        at(36),
        &mut site.random,
        Limits::default(),
    );
    let (_, proposal) = ready(settled).map_err(refused).expect("a capture");
    let proposal = proposal.expect("the capture of an open hold");
    assert!(matches!(
        grantor.world.commit((proposal, Plan::default())),
        Outcome::Accepted(_)
    ));
    assert_eq!(pending(&mut grantor, 37), []);
}

/// Contract: the grant of a child never changes, so each record of the child ends with it. A new grant of the owner for
/// the child refuses, and so does a grant request of the child. From the deadline, the list of the owner names only the
/// parent, and expiry leaves no identity of the child, also after a rotation of its key.
#[test]
fn the_records_of_a_child_end_with_its_grant_which_never_changes() {
    let mut grantor = Grantor::new();
    let parent = grantor.agent.started.agent.clone();
    let (access, fresh) = grantor.world.session();
    grantor.delegate(&fresh, &[read()], allowance(1, 1), 30);
    let child = grantor.child(&parent, 2, 5, &[read()], None, 1, 31).expect("a child");
    let rotated = grantor.world.rotate(&rotation(&child, 5, 6, 1, [5, 6]), 32);
    assert!(matches!(rotated, Ok(Outcome::Accepted(_))));

    grantor.act(&child, 6);
    let longer = grantor.propose(&fresh, &[read()], time(7200), 33);
    assert_eq!(longer.err(), Some(Error::Child));
    let asked = grantor.ask_grant(2, 33);
    assert_eq!(asked.err(), Some(approval::Error::Grant(Error::Child)));

    let mut listed = |seconds| -> Vec<_> {
        let agents = grantor.listed(&access, seconds).into_iter();
        agents.map(|listed| listed.identity.agent).collect()
    };
    assert!(listed(3_500).contains(&child));
    assert_eq!(listed(3_700), [parent]);
    grantor.expire(3_700);
    let (agents, store) = (
        Agents::new(authority(), Limits::default()),
        &mut grantor.world.site.node.memory,
    );
    let identity = ready(agents.identity(store, &child)).map_err(agent_refused);
    assert_eq!(identity.err(), Some(agent::Error::NotEnrolled));
}

/// Contract: a restore to a snapshot from before the enrollment of a child loses the child whole: its identity, its
/// grant, and its place among the children of its parent.
#[test]
fn a_restore_before_the_enrollment_of_a_child_loses_the_child_whole() {
    let mut grantor = Grantor::new();
    let parent = grantor.agent.started.agent.clone();
    let (_, fresh) = grantor.world.session();
    grantor.delegate(&fresh, &[read()], allowance(1, 1), 30);
    let snapshot = grantor.world.site.node.memory.snapshot();
    let child = grantor.child(&parent, 2, 5, &[read()], None, 1, 31).expect("a child");

    let node = &mut grantor.world.site.node;
    node.memory.restore(&snapshot);
    node.driver.restore(at(40)).expect("a restore");
    node.run();
    grantor.act(&child, 5);
    assert_eq!(
        grantor.check(API, "repo-x", "repo.read", 50).err(),
        Some(Error::NotEnrolled)
    );
    grantor.act(&parent, 2);
    grantor
        .child(&parent, 2, 6, &[read()], None, 2, 51)
        .expect("a child in the place that the restore freed");
}

/// Contract: the trust snapshot of a child signs no grant, so an offline verifier gives a child no access: it cannot read
/// the grant of each ancestor, which the chain stays in.
#[test]
fn a_child_has_no_offline_grant() {
    let mut grantor = Grantor::new();
    let parent = grantor.agent.started.agent.clone();
    let (_, fresh) = grantor.world.session();
    grantor.delegate(&fresh, &[read()], allowance(1, 1), 30);
    let child = grantor.child(&parent, 2, 5, &[read()], None, 1, 31).expect("a child");
    let root = grantor.issuer.handle();
    let store = &mut grantor.world.site.node.memory;
    let draft = ready(trust::Draft::agent(
        store,
        &grantor.grants,
        &alice(),
        &child,
        &root,
        at(32),
    ))
    .expect("a draft");
    let signature = grantor.issuer.sign(&draft.to_be_signed());
    let snapshot = draft.finish(&signature, &mut budget()).expect("a snapshot");
    let freshness = Freshness::within(Duration::from_secs(14), Duration::from_secs(2));
    let profile = Profile::new(authority(), root, freshness, Limits::default()).expect("a profile");
    let mut trust = Trust::new(profile.for_agent(alice(), child.clone()));
    let Refresh::Fetch(ticket) = trust.refresh(at(32)).expect("a refresh") else {
        panic!("a first fetch is due");
    };
    trust.install(ticket, &snapshot, at(32)).expect("the snapshot");

    grantor.act(&child, 5);
    let released = grantor.issued(5, API, None, 33).expect("a credential of the child");
    let evidence = grantor.evidence(&grantor.shown(&released, API), 33);
    let offline = trust.check_agent(
        &evidence,
        &audience(API),
        &action("repo.read"),
        &resource("repo-x"),
        &grantor.policy,
        at(33),
    );
    assert_eq!(offline.err(), Some(OfflineError::Grant(Error::NoGrant)));
}
