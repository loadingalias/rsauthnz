//! The approval request of an agent: a typed operation, a pending instance with its own identity and nonce, and the
//! challenge that binds the instance, the nonce, and the complete request.

use core::num::NonZeroUsize;

use rsauthnz::approval::{
    self, Approvals, Approved, Ask, Asked, Declaration, FIELDS_MAX, Field, FieldKind, FieldValue, Instance, InstanceId,
    LIFETIME_MAX, OWNER_PENDING_MAX, Operation, PENDING_MAX, Request, Type,
};
use rsauthnz::crypto::Primitive;
use rsauthnz::grant::Window;
use rsauthnz::id::{OperationType, Unit};
use rsauthnz::passkey::{self, Assertion};
use rsauthnz::retire::Retirement;
use rsauthnz::store::{self, Progress};
use rsauthnz::transition::{Recover as _, Recovery};
use rsauthnz_conformance::suite::Fault;

use super::super::authenticator::{BACKUP_ELIGIBLE, BACKUP_STATE, Get, Passkey, USER_PRESENT};
use super::super::session::BOB;
use super::super::{HANDLE, ORIGIN, RP_ID};
use super::*;

/// The type `acme:deploy` at `version` that the application declares, whose environment field has the label
/// `environment`: the repository, the reference, and the environment.
fn deploy_type(version: u64, environment: &str) -> Type {
    let id = Id::<OperationType>::new("acme", "deploy").expect("a type identifier");
    let fields = vec![
        Field::new("repository", "Repository", FieldKind::Resource),
        Field::new("reference", "Reference", FieldKind::Text { max: 64 }),
        Field::new(
            "environment",
            environment,
            FieldKind::Choice(["Staging".into(), "Production".into()].into()),
        ),
    ];
    Type::new(id, version, "Deploy", fields, None).expect("a type")
}

/// The deploy of `repo-x` at `reference` to the environment of the index `environment`, of the type `declared`.
fn deploy_of(declared: &Type, reference: &str, environment: u64) -> Operation {
    let values = vec![
        FieldValue::Text("acme:repo-x".into()),
        FieldValue::Text(reference.into()),
        FieldValue::Number(environment),
    ];
    Operation::new(declared, values).expect("an operation")
}

/// The deploy of `repo-x` at `v2.1.0` to production, of version 1 of the type.
fn production() -> Operation {
    deploy_of(&deploy_type(1, "Environment"), "v2.1.0", 1)
}

/// The payment of `cents` cents of EUR, of a type whose amount is its cost field.
fn payment(cents: u64) -> Operation {
    let id = Id::<OperationType>::new("acme", "payment").expect("a type identifier");
    let euro: Id<Unit> = Id::new("iso4217", "EUR").expect("a unit");
    let amount = Field::new(
        "amount",
        "Amount",
        FieldKind::Amount {
            unit: euro,
            decimals: 2,
        },
    );
    let declared = Type::new(id, 1, "Payment", vec![amount], Some("amount")).expect("a type");
    Operation::new(&declared, vec![FieldValue::Number(cents)]).expect("an operation")
}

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

    /// The instance of the approval of `operation` for `scope`, which ends after `lifetime`, at `seconds`.
    fn ask(
        &mut self,
        scope: &Granted,
        operation: &Operation,
        lifetime: Duration,
        seconds: u64,
    ) -> Result<(Proposal, Plan, Instance), approval::Error> {
        let approvals = Approvals::new(self.grants.clone());
        let site = &mut self.world.site;
        let request = approvals.request(
            &mut site.node.memory,
            scope,
            operation,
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

    /// The pending instance of the approval of [`production`] for `scope`, committed at `seconds`.
    fn committed(&mut self, scope: &Granted, seconds: u64) -> Instance {
        self.committed_of(scope, &production(), seconds)
    }

    /// The pending instance of the approval of `operation` for `scope`, committed at `seconds`.
    fn committed_of(&mut self, scope: &Granted, operation: &Operation, seconds: u64) -> Instance {
        let (proposal, plan, instance) = self.ask(scope, operation, MINUTE, seconds).expect("a request");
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

    /// The proposal of the denial of the instance `id` by `owner` at `seconds`.
    fn deny(&mut self, owner: &Id<Human>, id: &InstanceId, seconds: u64) -> Result<(Proposal, Plan), approval::Error> {
        let approvals = Approvals::new(self.grants.clone());
        let deny = approvals.deny(&mut self.world.site.node.memory, owner, id, at(seconds));
        ready(deny).map_err(|failure| match failure {
            approval::Failure::Refused(error) => error,
            approval::Failure::Store(error) => panic!("the read failed: {error}"),
        })
    }

    /// Commits the denial of the instance `id` by alice at `seconds`.
    fn denied_by_alice(&mut self, id: &InstanceId, seconds: u64) {
        let denial = self.deny(&super::alice(), id, seconds).expect("a denial");
        assert!(matches!(self.world.commit(denial), Outcome::Accepted(_)));
    }

    /// The grant request of the agent for the read of `repo-x` until an hour after the start, with a nonce of the
    /// byte `nonce`, proved by its current key at `seconds`.
    fn ask_grant(&mut self, nonce: u8, seconds: u64) -> Result<(Proposal, Plan, Asked), approval::Error> {
        let agent = self.agent.started.agent.clone();
        let (audiences, permissions) = ([audience(API)], [permission("repo-x", "repo.read")]);
        let draft = Draft {
            audiences: &audiences,
            permissions: &permissions,
            deadline: time(3600),
        };
        let reason = "Triage the open issues";
        let statement = approval::ask_statement(&authority(), &agent, &draft, reason);
        // The proof is for the audience with the text of the authority.
        let nonce = [nonce; 32];
        let proof = prove(self.holder, &statement, &audience(AUTHORITY), &nonce, seconds);
        let ask = Ask {
            agent: &agent,
            draft,
            reason,
            nonce: &nonce,
            proof: &proof,
        };
        let (approvals, site) = (Approvals::new(self.grants.clone()), &mut self.world.site);
        ready(approvals.ask(&mut site.node.memory, ask, at(seconds), &mut site.random)).map_err(|failure| match failure
        {
            approval::Failure::Refused(error) => error,
            approval::Failure::Store(error) => panic!("the read failed: {error}"),
        })
    }

    /// The scope of a new agent of alice, enrolled with the key of `holder` at `seconds`, whose grant holds the deploy.
    fn deploying_agent(&mut self, holder: u8, seconds: u64) -> Granted {
        self.agent = self.world.enrolled_at(holder, seconds);
        self.holder = holder;
        let (_, fresh) = self.world.session();
        self.issue(&fresh, &[deploy()], time(3600), seconds + 1);
        self.check(API, "repo-x", "repo.deploy", seconds + 2).expect("a use")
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

/// Contract: two requests for identical operations get different instances and challenges, and each commit gives a
/// pending instance that the approval page reads with its challenge.
#[test]
fn two_requests_for_identical_operations_get_different_instances_and_challenges() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    assert_eq!(scope.approval(), Approval::Required);

    let (first_proposal, first_plan, first) = grantor.ask(&scope, &production(), MINUTE, 31).expect("a request");
    let (second_proposal, second_plan, second) = grantor.ask(&scope, &production(), MINUTE, 31).expect("a request");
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
/// request]`. The request names the grant, the audience, the action on the resource, the end, and the canonical form
/// of the operation `["rsauthnz.operation.1", type, version, descriptor digest, values]`, whose descriptor digest is
/// the SHA-256 of the documented descriptor. So an auditor with the receipt and the descriptor calculates the
/// challenge again, and the receipt gives the same canonical form.
#[test]
fn the_receipt_and_the_descriptor_give_the_challenge_and_the_canonical_form_again() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let instance = grantor.committed(&scope, 31);
    let approved = grantor.approved_by_alice(&instance, 32);
    let request = &approved.instance.request;
    let declared = request.operation.operation_type();

    let choices = Value::Array(vec![Value::Text("Staging"), Value::Text("Production")]);
    let field = |name, label, kind| Value::Array(vec![Value::Text(name), Value::Text(label), Value::Array(kind)]);
    let descriptor = Value::Array(vec![
        Value::Text("rsauthnz.descriptor.1"),
        Value::Text("Deploy"),
        Value::Array(vec![
            field("repository", "Repository", vec![Value::Text("resource")]),
            field("reference", "Reference", vec![Value::Text("text"), Value::Unsigned(64)]),
            field("environment", "Environment", vec![Value::Text("choice"), choices]),
        ]),
        Value::Null,
    ]);
    let descriptor = cbor::encode(&descriptor, Limits::default()).expect("a descriptor");
    assert_eq!(declared.descriptor(), &descriptor[..]);
    let digest: [u8; 32] = rscrypto::Sha256::digest(&descriptor);
    let kind = Id::<OperationType>::new("acme", "deploy").expect("a type identifier");
    let operation = Value::Array(vec![
        Value::Text("rsauthnz.operation.1"),
        kind.to_cbor(),
        Value::Unsigned(1),
        Value::Bytes(&digest),
        Value::Array(vec![
            Value::Text("acme:repo-x"),
            Value::Text("v2.1.0"),
            Value::Unsigned(1),
        ]),
    ]);
    let operation = cbor::encode(&operation, Limits::default()).expect("an operation form");
    assert_eq!(request.operation.form(), &operation[..]);

    let (authority, owner, audience, action, resource) = (
        authority(),
        alice(),
        audience(API),
        action("repo.deploy"),
        resource("repo-x"),
    );
    let form = Value::Array(vec![
        Value::Text("rsauthnz.approval.request.3"),
        authority.to_cbor(),
        grantor.agent.started.agent.to_cbor(),
        owner.to_cbor(),
        scope.revision().to_cbor(),
        audience.to_cbor(),
        action.to_cbor(),
        resource.to_cbor(),
        Value::Unsigned(START.as_secs() + 91),
        Value::Bytes(&operation),
    ]);
    let form = cbor::encode(&form, Limits::default()).expect("a request form");
    assert_eq!(request.form(), Ok(form.clone()));
    assert_eq!(Request::parse(&form, &descriptor).as_ref(), Ok(request));
    let signed = Value::Array(vec![
        Value::Text("rsauthnz.approval.challenge.1"),
        Value::Bytes(approved.instance.id.as_bytes()),
        Value::Bytes(&approved.instance.nonce),
        Value::Bytes(&form),
    ]);
    let signed = cbor::encode(&signed, Limits::default()).expect("a challenge form");
    let expected: [u8; 32] = rscrypto::Sha256::digest(&signed);
    assert_eq!(approved.digest, expected);
    assert_eq!(approval::challenge(&instance.id, &instance.nonce, &form), Ok(expected));
}

/// Contract: a form longer than any request form refuses with a typed error, never a panic, so an auditor can calculate
/// the challenge of bytes that nobody checked. An operation longer than [`OPERATION_BYTES_MAX`] refuses at its build.
#[test]
fn a_form_or_an_operation_over_its_bound_refuses_with_a_typed_error() {
    let id = InstanceId::from_bytes([0; 16]);
    assert_eq!(
        approval::challenge(&id, &[0; 32], &vec![0; 20_000]),
        Err(approval::Error::Form)
    );
    let links: Vec<Field> = (0..FIELDS_MAX)
        .map(|at| Field::new(&format!("link_{at}"), "Link", FieldKind::Https))
        .collect();
    let id = Id::<OperationType>::new("acme", "links").expect("a type identifier");
    let declared = Type::new(id, 1, "Links", links, None).expect("a type");
    let long = format!("https://app.example/{}", "x".repeat(1_000));
    let values = vec![FieldValue::Text(long.into()); FIELDS_MAX];
    assert_eq!(Operation::new(&declared, values).err(), Some(approval::Error::Form));
}

/// Contract: the default limits hold each form of an approval with the largest descriptor and the largest operation:
/// five amounts whose units have long identifiers, and eleven HTTPS URLs. The request, the approval, and the
/// consumption commit.
#[test]
fn the_default_limits_hold_an_approval_of_the_largest_forms() {
    let mut fields: Vec<Field> = (0..5)
        .map(|at| {
            let unit = Id::new("acme", &format!("{at}{}", "u".repeat(1_999))).expect("a unit");
            Field::new(
                &format!("amount_{at}"),
                "Amount",
                FieldKind::Amount { unit, decimals: 2 },
            )
        })
        .collect();
    fields.extend((0..11).map(|at| Field::new(&format!("link_{at}"), "Link", FieldKind::Https)));
    let id = Id::<OperationType>::new("acme", "deploy").expect("a type identifier");
    let declared = Type::new(id, 1, "Deploy", fields, None).expect("a type");
    assert!(declared.descriptor().len() > 10_000);
    let link = FieldValue::Text(format!("https://app.example/{}", "x".repeat(700)).into());
    let mut values = vec![FieldValue::Number(u64::MAX); 5];
    values.extend(core::iter::repeat_n(link, 11));
    let largest = Operation::new(&declared, values).expect("an operation");
    assert!(largest.form().len() > 7_800);

    let mut grantor = Grantor::deployer();
    let mut scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let instance = grantor.committed_of(&scope, &largest, 31);
    assert_eq!(grantor.pending(&instance.id, 31), Ok(instance.clone()));
    grantor.approved_by_alice(&instance, 32);
    grantor
        .consume(&mut scope, &instance.id, &largest, 33)
        .expect("a consumption");
}

/// Contract: a value outside the kind of its field refuses before any commit, with the index of the field: an IBAN with
/// a wrong check digit, an `http` URL or one with user information, a text with a bidirectional control or not in
/// NFC, and a choice past its labels. A type of 17 fields and a label that fails the text check refuse at the
/// declaration.
#[test]
fn a_value_outside_its_kind_or_a_type_out_of_its_bounds_refuses() {
    let id = Id::<OperationType>::new("acme", "transfer").expect("a type identifier");
    let fields = vec![
        Field::new("payee", "Payee", FieldKind::Iban),
        Field::new("invoice", "Invoice", FieldKind::Https),
        Field::new("note", "Note", FieldKind::Text { max: 32 }),
        Field::new(
            "speed",
            "Speed",
            FieldKind::Choice(["Standard".into(), "Instant".into()].into()),
        ),
    ];
    let declared = Type::new(id.clone(), 1, "Transfer", fields, None).expect("a type");
    let values = |payee: &str, invoice: &str, note: &str, speed: u64| {
        let text = |text: &str| FieldValue::Text(text.into());
        vec![text(payee), text(invoice), text(note), FieldValue::Number(speed)]
    };
    let (iban, link) = (
        "GB82WEST12345698765432",
        "https://billing.example:8443/invoices/7?copy=1",
    );
    Operation::new(&declared, values(iban, link, "März rent", 1)).expect("an operation");
    for (values, at) in [
        (values("GB82WEST12345698765433", link, "rent", 0), 0),
        (values("gb82west12345698765432", link, "rent", 0), 0),
        (values(iban, "http://billing.example/invoices/7", "rent", 0), 1),
        (values(iban, "https://billing.example@evil.example/", "rent", 0), 1),
        (values(iban, link, "rent\u{202E}tnemyap", 0), 2),
        (values(iban, link, "Ma\u{0308}rz rent", 0), 2),
        (values(iban, link, "rent", 2), 3),
        (values(iban, link, "rent", 0)[..3].to_vec(), 3),
    ] {
        assert_eq!(
            Operation::new(&declared, values).err(),
            Some(approval::Error::Value(at))
        );
    }

    let many: Vec<Field> = (0..=FIELDS_MAX)
        .map(|at| Field::new(&format!("field_{at}"), "Field", FieldKind::Time))
        .collect();
    assert_eq!(
        Type::new(id.clone(), 1, "Many", many, None).err(),
        Some(Declaration::Fields)
    );
    let relabeled = vec![Field::new("payee", "Payee\u{202E}eyap", FieldKind::Iban)];
    assert_eq!(
        Type::new(id.clone(), 1, "Transfer", relabeled, None).err(),
        Some(Declaration::Label)
    );
    let payee = vec![Field::new("payee", "Payee", FieldKind::Iban)];
    assert_eq!(
        Type::new(id, 1, "Transfer", payee, Some("payee")).err(),
        Some(Declaration::Cost)
    );
}

/// Contract: a lifetime past [`LIFETIME_MAX`] or of zero refuses before any digest or commit, and a permission with no
/// approval mark makes no instance. An instance never outlives its scope.
#[test]
fn a_lifetime_out_of_its_bounds_refuses_and_an_instance_ends_with_its_scope() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    for lifetime in [LIFETIME_MAX + Duration::from_secs(1), Duration::ZERO] {
        assert_eq!(
            grantor.ask(&scope, &production(), lifetime, 31).err(),
            Some(approval::Error::Lifetime)
        );
    }
    let read = grantor.check(API, "repo-x", "repo.read", 32).expect("a use");
    assert_eq!(
        grantor.ask(&read, &production(), MINUTE, 32).err(),
        Some(approval::Error::NotRequired)
    );

    // The scope ends at the grant deadline, 3,600 seconds past the start.
    let late = grantor.check(API, "repo-x", "repo.deploy", 3_590).expect("a use");
    let (_, _, instance) = grantor
        .ask(&late, &production(), LIFETIME_MAX, 3_590)
        .expect("a request");
    assert_eq!(instance.request.expires, time(3_600));
}

/// Contract: an assertion for one instance cannot approve another instance with an identical operation, and the
/// approval of its own instance commits once. Its receipt binds the identity, the nonce, and the digest that the
/// assertion signed, and a second approval of the instance refuses.
#[test]
fn an_assertion_for_one_instance_cannot_approve_another_with_an_identical_operation() {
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
    /// Consumes the approval of the instance `id` with the operation of `scope`, whose typed operation is `operation`,
    /// at `seconds`.
    fn consume(
        &mut self,
        scope: &mut Granted,
        id: &InstanceId,
        operation: &Operation,
        seconds: u64,
    ) -> Result<(), approval::Error> {
        let approvals = Approvals::new(self.grants.clone());
        let consume = approvals.consume(&mut self.world.site.node.memory, scope, id, operation, at(seconds));
        ready(consume).map_err(|failure| match failure {
            approval::Failure::Refused(error) => error,
            approval::Failure::Store(error) => panic!("the read failed: {error}"),
        })
    }

    /// The deploy of [`production`] by `scope` under the operation identity `operation` at `seconds`, with its
    /// approval.
    fn deploy(&mut self, scope: &Granted, operation: &str, seconds: u64) -> Outcome {
        let operation = OperationId::new(operation.as_bytes()).expect("an operation identity");
        let deployed = production();
        let proposal = scope
            .propose(operation, Value::Bytes(deployed.form()), at(seconds))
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
/// approval. The operation consumes the approval of its exact operation in its own commit, once: a changed value, type,
/// version, or label of a field, and a replay, refuse.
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
    let other = Type::new(
        Id::new("acme", "release").expect("a type identifier"),
        1,
        "Deploy",
        deploy_type(1, "Environment").fields().to_vec(),
        None,
    )
    .expect("a type");
    for changed in [
        deploy_of(&deploy_type(1, "Environment"), "v2.1.1", 1),
        deploy_of(&deploy_type(1, "Environment"), "v2.1.0", 0),
        deploy_of(&other, "v2.1.0", 1),
        deploy_of(&deploy_type(2, "Environment"), "v2.1.0", 1),
        deploy_of(&deploy_type(1, "Target"), "v2.1.0", 1),
    ] {
        assert_eq!(
            grantor.consume(&mut scope, &instance.id, &changed, 33),
            Err(approval::Error::Operation),
            "{changed:?}"
        );
    }
    grantor
        .consume(&mut scope, &instance.id, &production(), 33)
        .expect("a consumption");
    assert!(matches!(grantor.deploy(&scope, "deploy-1", 33), Outcome::Accepted(_)));
    assert!(grantor.deployed("deploy-1"));
    assert_eq!(
        grantor.approval(&instance.id, 34).err(),
        Some(approval::Error::Approval)
    );

    let mut replay = grantor.check(API, "repo-x", "repo.deploy", 34).expect("a use");
    assert_eq!(
        grantor.consume(&mut replay, &instance.id, &production(), 34),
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
        .consume(&mut scope, &instance.id, &production(), 33)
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
        .consume(&mut scope, &instance.id, &production(), 34)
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
        grantor.consume(&mut scope, &instance.id, &production(), 31 + 60),
        Err(approval::Error::Expired)
    );

    let first = core::mem::replace(&mut grantor.agent, grantor.world.enrolled_at(4, 40));
    grantor.holder = 4;
    let (_, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[deploy()], time(3600), 45);
    let mut other = grantor.check(API, "repo-x", "repo.deploy", 46).expect("a use");
    assert_eq!(
        grantor.consume(&mut other, &instance.id, &production(), 46),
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
        grantor.consume(&mut other, &restored.id, &production(), 50),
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
        .consume(&mut scope, &instance.id, &production(), 33)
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
    let refused = grantor.ask(&scope, &production(), MINUTE, 32).err();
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
        .consume(&mut scope, &first.id, &production(), 33)
        .expect("a consumption");
    assert!(matches!(grantor.deploy(&scope, "deploy-1", 33), Outcome::Accepted(_)));
    let scope = grantor.check(API, "repo-x", "repo.deploy", 34).expect("a use");
    grantor.committed(&scope, 34);
    assert_eq!(
        grantor.ask(&scope, &production(), MINUTE, 34).err(),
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
    let (first, first_plan, _) = grantor.ask(&scope, &production(), MINUTE, 32).expect("a request");
    let (second, second_plan, _) = grantor.ask(&scope, &production(), MINUTE, 32).expect("a request");
    assert!(matches!(
        grantor.world.commit((first, first_plan)),
        Outcome::Accepted(_)
    ));
    assert!(matches!(grantor.world.commit((second, second_plan)), Outcome::Conflict));
    assert_eq!(
        grantor.ask(&scope, &production(), MINUTE, 33).err(),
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

/// Contract: with a threshold, an operation whose cost is over it needs an approval of the owner, and the cost is the
/// value of the cost field of its type. The approval binds the cost: an approval of one cost does not serve an
/// operation of another cost, and the charge of the operation is the cost field of the approved operation. An operation
/// at the threshold or under it needs no approval.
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
        grantor.ask(&small, &payment(50), MINUTE, 31).err(),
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
    assert_eq!(
        grantor.ask(&large, &production(), MINUTE, 32).err(),
        Some(approval::Error::Cost),
        "a type with no cost field pays no budget"
    );
    let instance = grantor.committed_of(&large, &payment(60), 32);
    grantor.approved_by_alice(&instance, 33);
    let mut other = grantor.charged(70, 34).expect("a charge");
    assert_eq!(
        grantor.consume(&mut other, &instance.id, &payment(70), 34),
        Err(approval::Error::Operation)
    );
    assert_eq!(
        grantor.consume(&mut other, &instance.id, &payment(60), 34),
        Err(approval::Error::Cost),
        "the charge is the cost field of the operation"
    );
    grantor
        .consume(&mut large, &instance.id, &payment(60), 34)
        .expect("a consumption");
    assert!(matches!(grantor.paid(&large, "pay-2", 34), Outcome::Accepted(_)));
}

/// Contract: an approval and a denial of one instance commit at most once together, and a denied instance cannot be
/// approved, read, or consumed: each gives [`approval::Error::Denied`]. Only the owner denies, and only a pending
/// instance.
#[test]
fn a_denied_instance_cannot_be_approved_and_one_of_an_approval_and_a_denial_commits() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let (first, second) = (grantor.committed(&scope, 31), grantor.committed(&scope, 31));
    let mallory = Id::new("acme", "mallory").expect("an identifier");
    assert_eq!(
        grantor.deny(&mallory, &first.id, 32).err(),
        Some(approval::Error::Owner)
    );

    // The denial commits first, so the approval that read the same instance conflicts.
    let assertion = grantor.alice(first.challenge().expect("a challenge"));
    let (approval, plan, _) = grantor.approve(&first.id, &assertion, 32).expect("an approval");
    grantor.denied_by_alice(&first.id, 32);
    assert!(matches!(grantor.world.commit((approval, plan)), Outcome::Conflict));
    assert_eq!(
        grantor.approve(&first.id, &assertion, 33).err(),
        Some(approval::Error::Denied)
    );
    assert_eq!(grantor.approval(&first.id, 33).err(), Some(approval::Error::Denied));
    assert_eq!(grantor.pending(&first.id, 33).err(), Some(approval::Error::Denied));
    assert_eq!(
        grantor.deny(&super::alice(), &first.id, 33).err(),
        Some(approval::Error::Denied)
    );
    assert_eq!(approval::Error::Denied.recovery(), Recovery::Refuse);

    // The approval commits first, so a denial finds no pending instance.
    let denial = grantor.deny(&super::alice(), &second.id, 33).expect("a denial");
    grantor.approved_by_alice(&second, 33);
    assert!(matches!(grantor.world.commit(denial), Outcome::Conflict));
    assert_eq!(
        grantor.deny(&super::alice(), &second.id, 34).err(),
        Some(approval::Error::Instance)
    );
}

/// Contract: after a denial, each new request of the agent refuses with the end of the cool-down until that end, and
/// the first request after it commits. A denial that commits during a request makes the request conflict.
#[test]
fn a_denial_starts_the_cool_down_of_its_agent() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let (first, second) = (grantor.committed(&scope, 31), grantor.committed(&scope, 31));
    let (request, plan, _) = grantor.ask(&scope, &production(), MINUTE, 32).expect("a request");
    grantor.denied_by_alice(&first.id, 32);
    assert!(matches!(grantor.world.commit((request, plan)), Outcome::Conflict));
    let until = START + Duration::from_secs(32) + approval::COOL_DOWN;
    let refused = grantor.ask(&scope, &production(), MINUTE, 33).err();
    assert_eq!(refused, Some(approval::Error::CoolDown(until)));
    assert_eq!(refused.map(|error| error.recovery()), Some(Recovery::Restart));
    // A second denial in the cool-down starts it again.
    grantor.denied_by_alice(&second.id, 34);
    let until = START + Duration::from_secs(34) + approval::COOL_DOWN;
    assert_eq!(
        grantor.ask(&scope, &production(), MINUTE, 300).err(),
        Some(approval::Error::CoolDown(until))
    );
    grantor.committed(&scope, 334);
}

/// Contract: the pending instances of one owner stop at [`OWNER_PENDING_MAX`] across its agents. Of two agents that
/// read the one free slot of their owner, one commits and the other conflicts. A denial frees the slot of its owner, so
/// another agent of the owner asks again.
#[test]
fn the_pending_instances_of_one_owner_stop_at_their_limit_and_a_denial_frees_one() {
    let mut grantor = Grantor::deployer();
    let first = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let denied = grantor.committed(&first, 31);
    for _ in 1..PENDING_MAX {
        grantor.committed(&first, 31);
    }
    let second = grantor.deploying_agent(4, 32);
    for _ in PENDING_MAX + 1..OWNER_PENDING_MAX {
        grantor.committed(&second, 34);
    }
    let third = grantor.deploying_agent(5, 35);
    let fourth = grantor.deploying_agent(6, 38);
    let (one, one_plan, _) = grantor.ask(&third, &production(), MINUTE, 41).expect("a request");
    let (other, other_plan, _) = grantor.ask(&fourth, &production(), MINUTE, 41).expect("a request");
    assert!(matches!(grantor.world.commit((one, one_plan)), Outcome::Accepted(_)));
    assert!(matches!(grantor.world.commit((other, other_plan)), Outcome::Conflict));
    let refused = grantor.ask(&fourth, &production(), MINUTE, 42).err();
    assert_eq!(refused, Some(approval::Error::OwnerPending));
    assert_eq!(refused.map(|error| error.recovery()), Some(Recovery::Restart));

    grantor.denied_by_alice(&denied.id, 43);
    grantor.committed(&fourth, 44);
}

/// Contract: a grant request and the approval instances of one agent share its [`PENDING_MAX`] slots, and the denial
/// of a grant request starts the cool-down of both kinds. So an agent cannot double its share of the attention of its
/// owner with a second kind of request.
#[test]
fn a_grant_request_shares_the_slots_and_the_cool_down_of_approval_instances() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let (proposal, plan, asked) = grantor.ask_grant(1, 31).expect("a grant request");
    assert!(matches!(grantor.world.commit((proposal, plan)), Outcome::Accepted(_)));
    for _ in 1..PENDING_MAX {
        grantor.committed(&scope, 31);
    }
    assert_eq!(
        grantor.ask(&scope, &production(), MINUTE, 32).err(),
        Some(approval::Error::Pending)
    );
    assert_eq!(grantor.ask_grant(2, 32).err(), Some(approval::Error::Pending));

    grantor.denied_by_alice(&asked.id, 33);
    let until = START + Duration::from_secs(33) + approval::COOL_DOWN;
    assert_eq!(
        grantor.ask(&scope, &production(), MINUTE, 34).err(),
        Some(approval::Error::CoolDown(until))
    );
    assert_eq!(grantor.ask_grant(3, 34).err(), Some(approval::Error::CoolDown(until)));
}
