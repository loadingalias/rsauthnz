//! The approval request of an agent: a pending instance with its own identity and nonce, and the challenge that binds
//! the instance, the nonce, and the complete request.

use rsauthnz::approval::{self, Approvals, DESCRIPTION_BYTES_MAX, Instance, InstanceId, LIFETIME_MAX, Request};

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

    /// The instance of the approval of `description` for `scope`, which ends after `lifetime`, at `seconds`.
    fn ask(
        &mut self,
        scope: &Granted,
        description: &[u8],
        lifetime: Duration,
        seconds: u64,
    ) -> Result<(Proposal, Plan, Instance), approval::Error> {
        let approvals = Approvals::new(authority());
        approvals.request(scope, description, lifetime, at(seconds), &mut self.world.site.random)
    }

    /// The pending instance `id` at `seconds`.
    fn pending(&mut self, id: &InstanceId, seconds: u64) -> Result<Instance, approval::Error> {
        let approvals = Approvals::new(authority());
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
    assert_ne!(first.challenge(), second.challenge());

    for (proposal, plan, instance) in [
        (first_proposal, first_plan, &first),
        (second_proposal, second_plan, &second),
    ] {
        assert!(matches!(grantor.world.commit((proposal, plan)), Outcome::Accepted(_)));
        let pending = grantor.pending(&instance.id, 32).expect("the pending instance");
        assert_eq!(pending, *instance);
        assert_eq!(pending.challenge(), instance.challenge());
    }
    assert_eq!(
        grantor.pending(&first.id, 31 + 60).err(),
        Some(approval::Error::Expired),
        "an instance ends after its lifetime"
    );
}

/// Contract: the challenge is the SHA-256 digest of the canonical form `["rsauthnz.approval.challenge.1", id, nonce,
/// request]`, so an auditor with the description and the fields of the instance calculates it again. The request names
/// the grant, the audience, the action on the resource, and the end.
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
        description: DEPLOY.into(),
    };
    assert_eq!(instance.request, request);
    let form = Value::Array(vec![
        Value::Text("rsauthnz.approval.request.1"),
        request.authority.to_cbor(),
        request.agent.to_cbor(),
        request.owner.to_cbor(),
        Value::Unsigned(request.revision),
        request.audience.to_cbor(),
        request.action.to_cbor(),
        request.resource.to_cbor(),
        Value::Unsigned(START.as_secs() + 91),
        Value::Bytes(DEPLOY),
    ]);
    let form = cbor::encode(&form, Limits::default()).expect("a request form");
    assert_eq!(request.form(), form);
    assert_eq!(Request::parse(&form), Ok(request));
    let signed = Value::Array(vec![
        Value::Text("rsauthnz.approval.challenge.1"),
        Value::Bytes(instance.id.as_bytes()),
        Value::Bytes(&instance.nonce),
        Value::Bytes(&form),
    ]);
    let signed = cbor::encode(&signed, Limits::default()).expect("a challenge form");
    let expected: [u8; 32] = rscrypto::Sha256::digest(&signed);
    assert_eq!(instance.challenge(), expected);
    assert_eq!(approval::challenge(&instance.id, &instance.nonce, &form), expected);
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
