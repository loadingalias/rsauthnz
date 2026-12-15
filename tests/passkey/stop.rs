//! The one stop of an owner (A447): one commit ends each agent and each grant of the owner, and the restore journal
//! keeps it.

use rsauthnz::agent::{Error as AgentError, Status};
use rsauthnz::session::Access;
use rsauthnz::store::driver::Plan;
use rsauthnz::transition::{OperationId, Outcome, Proposal};
use rsauthnz_conformance::suite::Subject as _;

use super::super::agent::{Agent, refused as agent_refused};
use super::super::{at, ready};
use super::{API, Error, Grantor, permission, time};

impl Grantor {
    /// The proposal of the one stop of the owner of `access` at `seconds`.
    pub(super) fn stop(&mut self, access: &Access, seconds: u64) -> Result<(Proposal, Plan), AgentError> {
        let world = &mut self.world;
        let stop = world
            .agents
            .stop(&mut world.site.node.memory, access, at(seconds), &mut world.site.random);
        ready(stop).map_err(agent_refused)
    }

    /// Whether the identity of `agent` serves: its owner did not stop its agents since its enrollment.
    fn serves(&mut self, agent: &Agent) -> bool {
        let world = &mut self.world;
        let identity = world.agents.identity(&mut world.site.node.memory, &agent.started.agent);
        ready(identity).is_ok()
    }
}

/// Contract: one commit of the owner ends each of its agents and grants, for any number of agents. An agent of another
/// owner keeps its access, and the owner enrolls and grants again after the stop.
#[test]
fn the_one_stop_ends_each_agent_of_its_owner_in_one_bounded_commit() {
    let mut grantor = Grantor::new();
    let (access, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[permission("repo-x", "repo.read")], time(3600), 30);
    grantor.check(API, "repo-x", "repo.read", 31).expect("a use");
    let (one, _) = grantor.stop(&access, 32).expect("a stop");

    let (_, bob) = grantor.world.bob();
    let bobs = grantor.world.request(7, "bob-agent", None, 43);
    assert!(matches!(grantor.world.approve(&bobs, &bob, 44), Outcome::Accepted(_)));
    assert!(matches!(grantor.world.enroll(&bobs, None, 45), Outcome::Accepted(_)));
    let more = [grantor.world.enrolled_at(4, 50), grantor.world.enrolled_at(5, 55)];
    let three = grantor.stop(&access, 60).expect("a stop");
    assert_eq!(three.0.changes(), one.changes(), "one end for one agent and for three");
    assert!(matches!(grantor.world.commit(three), Outcome::Accepted(_)));

    assert_eq!(
        grantor.check(API, "repo-x", "repo.read", 61).err(),
        Some(Error::NotEnrolled)
    );
    for agent in &more {
        assert!(!grantor.serves(agent));
    }
    assert!(grantor.serves(&bobs), "the agent of another owner");
    assert_eq!(grantor.stop(&access, 62).err(), Some(AgentError::NotEnrolled));

    let again = grantor.world.enrolled_at(6, 70);
    assert!(grantor.serves(&again));
}

/// Contract: a stop that commits first makes an enrollment and an operation of the owner that read the anchor before it
/// conflict, so neither survives the stop.
#[test]
fn a_stop_that_commits_first_makes_an_enrollment_and_an_operation_conflict() {
    let mut grantor = Grantor::new();
    let (access, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[permission("repo-x", "repo.read")], time(3600), 30);
    let scope = grantor.check(API, "repo-x", "repo.read", 31).expect("a use");
    let operation = OperationId::new(b"read-1").expect("an operation identity");
    let read = scope
        .propose(operation, rsauthnz::cbor::Value::Null, at(32))
        .expect("a proposal");

    let late = grantor.world.request(4, "late-agent", None, 40);
    let (_, fresh) = grantor.world.session();
    assert!(matches!(grantor.world.approve(&late, &fresh, 42), Outcome::Accepted(_)));
    let Ok(Status::Approved(enrollment, plan)) = grantor.world.finish(&late, None, 43) else {
        panic!("an approved request");
    };
    let stop = grantor.stop(&access, 44).expect("a stop");
    assert!(matches!(grantor.world.commit(stop), Outcome::Accepted(_)));
    assert!(matches!(grantor.world.commit((enrollment, plan)), Outcome::Conflict));
    assert!(matches!(
        grantor.world.commit((read, Plan::default())),
        Outcome::Conflict
    ));
}

/// Contract: the restore journal keeps the stop, so a restore from a snapshot from before it revives no agent.
#[test]
fn a_restore_from_before_the_stop_revives_no_agent() {
    let mut grantor = Grantor::new();
    let (access, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[permission("repo-x", "repo.read")], time(3600), 30);
    grantor.check(API, "repo-x", "repo.read", 31).expect("a use");
    let snapshot = grantor.world.site.node.memory.snapshot();
    let stop = grantor.stop(&access, 32).expect("a stop");
    assert!(matches!(grantor.world.commit(stop), Outcome::Accepted(_)));

    let node = &mut grantor.world.site.node;
    node.memory.restore(&snapshot);
    node.driver.restore(at(35)).expect("a restore");
    node.run();
    assert_eq!(
        grantor.check(API, "repo-x", "repo.read", 40).err(),
        Some(Error::NotEnrolled)
    );
}
