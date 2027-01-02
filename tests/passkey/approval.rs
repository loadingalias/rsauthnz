//! The approval request of an agent: a typed operation, a pending instance with the identity of its request and its own
//! nonce, and the challenge that binds the instance, the nonce, the end, and the complete request.

use core::num::NonZeroUsize;
use core::ops::Range;

use rsauthnz::approval::{
    self, Approvals, Approved, Ask, Asked, Declaration, FIELDS_MAX, Field, FieldKind, FieldValue, Instance, InstanceId,
    Operation, PENDING_MAX, Request, Set, Status, Type, WAIT_MAX,
};
use rsauthnz::crypto::Primitive;
use rsauthnz::grant::Window;
use rsauthnz::id::{OperationType, Unit};
use rsauthnz::passkey::{self, Assertion};
use rsauthnz::retire::Retirement;
use rsauthnz::store::{self, Progress};
use rsauthnz::transition::{Cause, Recover as _, Recovery};
use rsauthnz_conformance::suite::Fault;
use rscodec::base64::Profile::Url;

use super::super::authenticator::{BACKUP_ELIGIBLE, BACKUP_STATE, Get, Passkey, USER_PRESENT};
use super::super::session::BOB;
use super::super::{HANDLE, ORIGIN, RP_ID};
use super::child::allowance;
use super::*;

/// The type `acme:deploy` at `version` that the application declares, whose environment field has the label
/// `environment`: the repository, the reference, and the environment. Its request waits for one minute.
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
    let declared = Type::new(id, version, "Deploy", fields, None).expect("a type");
    declared.with_wait(Duration::from_mins(1)).expect("a wait")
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

/// The deploy of `repo-x` at the release `at` to production.
fn release(at: usize) -> Operation {
    deploy_of(&deploy_type(1, "Environment"), &format!("v{at}"), 1)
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

/// The set of `instance` alone: the approval of one operation.
fn one(instance: &Instance) -> Set {
    Set::new(core::slice::from_ref(instance)).expect("a set of one")
}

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

    /// The instance of the approval of `operation` for `scope` at `seconds`, and its change when it is new.
    fn ask(
        &mut self,
        scope: &Granted,
        operation: &Operation,
        seconds: u64,
    ) -> Result<(Option<(Proposal, Plan)>, Instance), approval::Error> {
        let approvals = Approvals::new(self.grants.clone());
        let site = &mut self.world.site;
        let request = approvals.request(&mut site.node.memory, scope, operation, at(seconds), &mut site.random);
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
        let (change, instance) = self.ask(scope, operation, seconds).expect("a request");
        let change = change.expect("a new instance");
        assert!(matches!(self.world.commit(change), Outcome::Accepted(_)));
        instance
    }

    /// The pending instance of the approval of each release of `releases` for `scope`, committed at `seconds`.
    fn waiting(&mut self, scope: &Granted, releases: Range<usize>, seconds: u64) -> Vec<Instance> {
        releases
            .map(|at| self.committed_of(scope, &release(at), seconds))
            .collect()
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

    /// The proposal of the approval of the set `set` with `assertion` at `seconds`.
    fn approve(
        &mut self,
        set: &Set,
        assertion: &Assertion,
        seconds: u64,
    ) -> Result<(Proposal, Plan, Vec<Approved>), approval::Error> {
        let approvals = Approvals::new(self.grants.clone());
        let site = &mut self.world.site;
        let approve = approvals.approve(
            &mut site.node.memory,
            &site.rp,
            set,
            assertion,
            &self.policy,
            at(seconds),
            &mut site.random,
            &mut site.node.driver,
        );
        ready(approve).map_err(|failure| match failure {
            approval::Failure::Refused(error) => error,
            approval::Failure::Store(error) => panic!("the read failed: {error}"),
        })
    }

    /// Commits the approval of `instance` by alice at `seconds`, and gives its receipt.
    fn approved_by_alice(&mut self, instance: &Instance, seconds: u64) -> Approved {
        let [approved] = <[Approved; 1]>::try_from(self.set_approved_by_alice(&one(instance), seconds)).expect("one");
        approved
    }

    /// Commits the approval of the set `set` by alice at `seconds`, and gives the receipt of each approved instance.
    fn set_approved_by_alice(&mut self, set: &Set, seconds: u64) -> Vec<Approved> {
        let assertion = self.alice(set.challenge());
        let (proposal, plan, approved) = self.approve(set, &assertion, seconds).expect("an approval");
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

    /// The proposal of the denial of the instances `ids` by `owner` with the reason `reason` at `seconds`.
    fn deny(
        &mut self,
        owner: &Id<Human>,
        ids: &[InstanceId],
        reason: Option<&str>,
        seconds: u64,
    ) -> Result<(Proposal, Plan), approval::Error> {
        let approvals = Approvals::new(self.grants.clone());
        let site = &mut self.world.site;
        let deny = approvals.deny(&mut site.node.memory, owner, ids, reason, at(seconds), &mut site.random);
        ready(deny).map_err(|failure| match failure {
            approval::Failure::Refused(error) => error,
            approval::Failure::Store(error) => panic!("the read failed: {error}"),
        })
    }

    /// Commits the denial of the instance `id` by alice at `seconds`.
    fn denied_by_alice(&mut self, id: &InstanceId, seconds: u64) {
        let denial = self.deny(&super::alice(), &[*id], None, seconds).expect("a denial");
        assert!(matches!(self.world.commit(denial), Outcome::Accepted(_)));
    }

    /// The grant request of the agent for the read of `repo-x` until an hour after the start, with a nonce of the
    /// byte `nonce`, proved by its current key at `seconds`.
    pub(super) fn ask_grant(&mut self, nonce: u8, seconds: u64) -> Result<(Proposal, Plan, Asked), approval::Error> {
        let agent = self.agent.started.agent.clone();
        let (audiences, permissions) = ([audience(API)], [permission("repo-x", "repo.read")]);
        let draft = Draft {
            audiences: &audiences,
            permissions: &permissions,
            deadline: time(3600),
            allowance: None,
        };
        let reason = "Triage the open issues";
        let statement = approval::ask_statement(&authority(), &agent, &draft, reason);
        // The proof is for the audience with the text of the authority.
        let nonce = [nonce; 32];
        let proof = prove(self.holder, &statement, &audience(AUTHORITY), &nonce, seconds);
        let ask = Ask {
            agent: &agent,
            key: &key(self.holder),
            draft,
            reason,
            nonce: &nonce,
            proof: &proof,
        };
        let (approvals, site) = (Approvals::new(self.grants.clone()), &mut self.world.site);
        ready(approvals.ask(&mut site.node.memory, ask, at(seconds))).map_err(|failure| match failure {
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

    /// The review of the instances `ids` at `seconds`: each pending one, and their set.
    fn review(&mut self, ids: &[InstanceId], seconds: u64) -> Result<(Vec<Instance>, Set), approval::Error> {
        let approvals = Approvals::new(self.grants.clone());
        let read = approvals.review(&mut self.world.site.node.memory, ids, at(seconds));
        ready(read).map_err(|failure| match failure {
            approval::Failure::Refused(error) => error,
            approval::Failure::Store(error) => panic!("the read failed: {error}"),
        })
    }

    /// Restores the store from a snapshot of itself at `seconds`: each pending instance and each approval ends.
    fn restore(&mut self, seconds: u64) {
        let node = &mut self.world.site.node;
        let snapshot = node.memory.snapshot();
        node.memory.restore(&snapshot);
        node.driver.restore(at(seconds)).expect("a restore");
        node.run();
    }

    /// What the agent learns of the request `id` at `seconds`.
    fn status(&mut self, id: &InstanceId, seconds: u64) -> Result<Status, approval::Error> {
        let approvals = Approvals::new(self.grants.clone());
        let read = approvals.status(&mut self.world.site.node.memory, id, at(seconds));
        ready(read).map_err(|failure| match failure {
            approval::Failure::Refused(error) => error,
            approval::Failure::Store(error) => panic!("the read failed: {error}"),
        })
    }
}

/// Contract: an agent has one instance of one operation. A second request for it gives the instance that waits and
/// changes nothing, also after its approval, so its owner sees it one time. After the end of the approval the next request
/// replaces it, with another nonce and another challenge, and the list of the owner has it one time.
#[test]
fn an_operation_has_one_instance_and_after_its_end_the_next_one_has_another_challenge() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    assert!(scope.needs_approval());
    let first = grantor.committed(&scope, 31);
    assert_eq!(grantor.review(&[first.id], 32), Ok((vec![first.clone()], one(&first))));
    let waits = |grantor: &mut Grantor, seconds| {
        let (change, instance) = grantor.ask(&scope, &production(), seconds).expect("a request");
        assert!(change.is_none(), "a request at {seconds} asks the owner again");
        instance
    };
    assert_eq!(waits(&mut grantor, 32), first);
    grantor.approved_by_alice(&first, 33);
    assert_eq!(waits(&mut grantor, 331), first);

    assert_eq!(grantor.approval(&first.id, 333).err(), Some(approval::Error::Expired));
    let second = grantor.committed(&scope, 333);
    assert_eq!((second.id, &second.request), (first.id, &first.request));
    assert_ne!(second.nonce, first.nonce);
    assert_ne!(one(&second).challenge(), one(&first).challenge());
    let approvals = Approvals::new(grantor.grants.clone());
    let listed = ready(approvals.list(&mut grantor.world.site.node.memory, &super::alice(), at(334)));
    assert_eq!(listed.expect("a list").0, [second]);
}

/// Contract: the digest of an instance is the SHA-256 digest of the canonical form `["rsauthnz.approval.instance.2",
/// id, nonce, expires, request]`, and the challenge of a set is the SHA-256 digest of
/// `["rsauthnz.approval.challenge.2", [digest, …]]` with the digests in ascending byte order, whatever the order of the
/// card. The identity is the first 16 bytes of the SHA-256 digest of the request. The request names the grant, the
/// audience, each action on a resource, and the canonical form of the operation `["rsauthnz.operation.1", type, version,
/// descriptor digest, values]`, whose descriptor digest is the SHA-256 of the documented descriptor. So an auditor with
/// one receipt and the descriptor calculates the challenge again, and the receipt gives the same canonical form.
#[test]
fn the_receipt_and_the_descriptor_give_the_challenge_and_the_canonical_form_again() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let instance = grantor.committed(&scope, 31);
    let other = grantor.committed_of(&scope, &release(3), 31);
    let set = Set::new(&[other.clone(), instance.clone()]).expect("a set");
    let receipts = grantor.set_approved_by_alice(&set, 32);
    let approved = receipts
        .iter()
        .find(|receipt| receipt.instance.id == instance.id)
        .expect("the receipt of the instance");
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
    let form_of = |operation: &[u8]| {
        let form = Value::Array(vec![
            Value::Text("rsauthnz.approval.request.4"),
            authority.to_cbor(),
            grantor.agent.started.agent.to_cbor(),
            owner.to_cbor(),
            scope.revision().to_cbor(),
            audience.to_cbor(),
            Value::Array(vec![Value::Array(vec![resource.to_cbor(), action.to_cbor()])]),
            Value::Bytes(operation),
        ]);
        cbor::encode(&form, Limits::default()).expect("a request form")
    };
    let form = form_of(&operation);
    assert_eq!(request.form(), Ok(form.clone()));
    assert_eq!(Request::parse(&form, &descriptor).as_ref(), Ok(request));
    let expires = START + Duration::from_secs(91);
    let [digest, other] = [(&instance, &form), (&other, &form_of(other.request.operation.form()))].map(|(of, form)| {
        let identity: [u8; 32] = rscrypto::Sha256::digest(form);
        assert_eq!(of.id.as_bytes(), &identity[..16]);
        let digest = Value::Array(vec![
            Value::Text("rsauthnz.approval.instance.2"),
            Value::Bytes(&identity[..16]),
            Value::Bytes(&of.nonce),
            Value::Unsigned(expires.as_secs()),
            Value::Bytes(form),
        ]);
        let digest = cbor::encode(&digest, Limits::default()).expect("a digest form");
        rscrypto::Sha256::digest(&digest)
    });
    assert_eq!(approved.digest, digest);
    assert_eq!(
        approval::digest(&instance.id, &instance.nonce, expires, &form),
        Ok(digest)
    );
    let ascending = if digest < other {
        [digest, other]
    } else {
        [other, digest]
    };
    assert_eq!(*approved.set, ascending);
    let signed = Value::Array(vec![
        Value::Text("rsauthnz.approval.challenge.2"),
        Value::Array(ascending.iter().map(|digest| Value::Bytes(digest)).collect()),
    ]);
    let signed = cbor::encode(&signed, Limits::default()).expect("a challenge form");
    let challenge: [u8; 32] = rscrypto::Sha256::digest(&signed);
    assert_eq!(approval::challenge(&approved.set), Ok(challenge));
    assert_eq!(set.challenge(), challenge);
}

/// Contract: a form longer than any request form, and a challenge of no digest or of more than [`PENDING_MAX`] digests,
/// refuse with a typed error, never a panic, so an auditor can calculate the digest and the challenge of bytes that
/// nobody checked. An operation longer than [`OPERATION_BYTES_MAX`] refuses at its build.
#[test]
fn a_form_or_an_operation_over_its_bound_refuses_with_a_typed_error() {
    let id = InstanceId::from_bytes([0; 16]);
    assert_eq!(
        approval::digest(&id, &[0; 32], Duration::ZERO, &vec![0; 20_000]),
        Err(approval::Error::Form)
    );
    for digests in [&[][..], &[[0; 32]; PENDING_MAX + 1]] {
        assert_eq!(approval::challenge(digests), Err(approval::Error::Set));
    }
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
/// five amounts whose units have long identifiers, a text of several lines, and ten optional HTTPS URLs, one of them absent.
/// The request, the approval, and the consumption commit.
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
    fields.push(Field::new("message", "Message", FieldKind::Lines { max: 4096 }));
    fields.extend((0..10).map(|at| Field::new(&format!("link_{at}"), "Link", FieldKind::Https).optional()));
    let id = Id::<OperationType>::new("acme", "deploy").expect("a type identifier");
    let declared = Type::new(id, 1, "Deploy", fields, None).expect("a type");
    assert!(declared.descriptor().len() > 10_000);
    let link = FieldValue::Text(format!("https://app.example/{}", "x".repeat(400)).into());
    let mut values = vec![FieldValue::Number(u64::MAX); 5];
    values.push(FieldValue::Text(("A line\tof a message.\n".repeat(195) + ".").into()));
    values.extend(core::iter::repeat_n(link, 9));
    values.push(FieldValue::Absent);
    let largest = Operation::new(&declared, values).expect("an operation");
    assert!(largest.form().len() > 7_800);

    let mut grantor = Grantor::deployer();
    let mut scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let instance = grantor.committed_of(&scope, &largest, 31);
    assert_eq!(
        grantor.review(&[instance.id], 31),
        Ok((vec![instance.clone()], one(&instance)))
    );
    grantor.approved_by_alice(&instance, 32);
    grantor.consume(&mut scope, &largest, 33).expect("a consumption");
}

/// Contract: a value outside the kind of its field refuses before any commit, with the index of the field: an IBAN with
/// a wrong check digit, an `http` URL or one with user information, a text with a bidirectional control or not in
/// NFC, a choice past its labels, several lines with such a control, with a carriage return, or with an empty area, a
/// content with a second form of its digest or its size, and no value for a field that is not optional. A type of 17 fields,
/// a label that fails the text check, a maximum over its bound, and an optional cost refuse at the declaration.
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
        Field::new("message", "Message", FieldKind::Lines { max: 200 }),
        Field::new("file", "File", FieldKind::Content),
        Field::new("settles", "Settles", FieldKind::Time).optional(),
    ];
    let declared = Type::new(id.clone(), 1, "Transfer", fields, None).expect("a type");
    let text = |text: &str| FieldValue::Text(text.into());
    // The digest of `abc` in FIPS 180-4.
    let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let file = FieldValue::content(&rscrypto::Sha256::digest(b"abc"), 3);
    assert_eq!(file, text(&format!("{abc}:3")));
    let message = text("Dear Ana,\n\n\n\tthe rent of March.\n");
    let values = |payee: &str, invoice: &str, note: &str, speed: u64| {
        let speed = FieldValue::Number(speed);
        vec![
            text(payee),
            text(invoice),
            text(note),
            speed,
            message.clone(),
            file.clone(),
            FieldValue::Absent,
        ]
    };
    let set = |at: usize, value: FieldValue| {
        let mut values = values("GB82WEST12345698765432", "https://billing.example/", "rent", 0);
        values[at] = value;
        values
    };
    let with = |at: usize, value: &str| set(at, text(value));
    let wide = "\u{A0}".repeat(81);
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
        (with(4, "rent\n\u{202E}tnemyap"), 4),
        (with(4, "rent\r\nof March"), 4),
        (with(4, "rent\n\n \n\t\nand the deposit"), 4),
        (with(4, &format!("rent{wide}and the deposit")), 4),
        (with(4, &"rent ".repeat(41)), 4),
        (with(5, &format!("{}:3", abc.to_uppercase())), 5),
        (with(5, &format!("{abc}:03")), 5),
        (with(5, abc), 5),
        (set(4, FieldValue::Absent), 4),
        (with(6, "1796221805"), 6),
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
    let long = vec![Field::new("message", "Message", FieldKind::Lines { max: 4097 })];
    assert_eq!(
        Type::new(id.clone(), 1, "Transfer", long, None).err(),
        Some(Declaration::Kind)
    );
    let unit = Id::new("iso4217", "EUR").expect("a unit");
    let price = Field::new("price", "Price", FieldKind::Amount { unit, decimals: 2 });
    for cost in [Field::new("price", "Payee", FieldKind::Iban), price.optional()] {
        assert_eq!(
            Type::new(id.clone(), 1, "Transfer", vec![cost], Some("price")).err(),
            Some(Declaration::Cost)
        );
    }
}

/// Contract: a type cannot declare a wait under one second or past [`WAIT_MAX`], and a permission with no approval mark
/// makes no instance. No request waits past the end of its grant.
#[test]
fn a_wait_out_of_its_bounds_refuses_and_a_request_ends_with_its_grant() {
    let second = Duration::from_secs(1);
    for wait in [Duration::ZERO, Duration::from_millis(999), WAIT_MAX + second] {
        let declared = deploy_type(1, "Environment").with_wait(wait);
        assert_eq!(declared.err(), Some(Declaration::Wait));
    }
    let mut grantor = Grantor::deployer();
    let read = grantor.check(API, "repo-x", "repo.read", 32).expect("a use");
    assert_eq!(
        grantor.ask(&read, &production(), 32).err(),
        Some(approval::Error::NotRequired)
    );

    // The grant ends 3,600 seconds past the start.
    let late = grantor.check(API, "repo-x", "repo.deploy", 3_590).expect("a use");
    let (_, instance) = grantor.ask(&late, &production(), 3_590).expect("a request");
    assert_eq!(instance.expires, time(3_600));
}

/// Contract: a request waits for the time that its type declares, also after the end of the credential of its agent. An
/// approval in the last second of a request serves after the end of that request. An approval after 23 hours runs its
/// operation one time, and it refuses 6 minutes after it, when the request would still wait.
#[test]
fn a_request_waits_as_its_type_says_and_its_approval_serves_for_five_minutes() {
    const HOUR: u64 = 3_600;
    let mut grantor = Grantor::deployer();
    let (_, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[deploy()], time(48 * HOUR), 31);
    let mut scope = grantor.check(API, "repo-x", "repo.deploy", 32).expect("a use");
    let short = grantor.committed(&scope, 32);
    grantor.approved_by_alice(&short, 32 + 58);
    grantor
        .consume(&mut scope, &production(), 32 + 300)
        .expect("a consumption after the end of the request");

    let patient = deploy_type(1, "Environment").with_wait(WAIT_MAX).expect("a wait");
    let patient = deploy_of(&patient, "v3", 1);
    let instance = grantor.committed_of(&scope, &patient, 33);
    assert_eq!(instance.expires, time(33 + 24 * HOUR));
    let approved = 23 * HOUR;
    assert!(scope.deadline() < time(approved), "the credential ends before");
    grantor.approved_by_alice(&instance, approved);
    let mut late = grantor
        .check(API, "repo-x", "repo.deploy", approved + 360)
        .expect("a use");
    assert_eq!(
        grantor.consume(&mut late, &patient, approved + 360),
        Err(approval::Error::Expired)
    );
    let used = approved + 298;
    let mut scope = grantor.check(API, "repo-x", "repo.deploy", used).expect("a use");
    grantor.consume(&mut scope, &patient, used).expect("a consumption");
    assert!(matches!(grantor.deploy(&scope, "deploy-1", used), Outcome::Accepted(_)));
    assert_eq!(
        grantor.consume(&mut scope, &patient, used),
        Err(approval::Error::Approval)
    );
}

/// Contract: an assertion for one instance cannot approve the next instance of the identical operation, and the approval
/// of its own instance commits once. Its receipt binds the identity, the nonce, and the digest that the assertion
/// signed, and a second approval of the instance refuses.
#[test]
fn an_assertion_for_one_instance_cannot_approve_the_next_one_of_an_identical_operation() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let ended = grantor.committed(&scope, 31);
    let old = grantor.alice(one(&ended).challenge());
    let first = grantor.committed(&scope, 92);
    assert_eq!(first.id, ended.id);
    assert_eq!(
        grantor.approve(&one(&ended), &old, 93).err(),
        Some(approval::Error::Set)
    );
    assert_eq!(
        grantor.approve(&one(&first), &old, 93).err(),
        Some(approval::Error::Passkey(passkey::Error::Challenge))
    );

    let signed = grantor.alice(one(&first).challenge());
    let (proposal, plan, approved) = grantor.approve(&one(&first), &signed, 94).expect("an approval");
    let [approved] = <[Approved; 1]>::try_from(approved).expect("one receipt");
    assert_eq!(
        (&approved.instance, approved.digest),
        (&first, first.digest().expect("a digest"))
    );
    assert_eq!(approved.approved, time(94));
    assert!(matches!(grantor.world.commit((proposal, plan)), Outcome::Accepted(_)));
    assert_eq!(grantor.approval(&first.id, 95), Ok(approved));

    let again = grantor.alice(one(&first).challenge());
    assert_eq!(
        grantor.approve(&one(&first), &again, 95).err(),
        Some(approval::Error::Instance)
    );
    assert_eq!(grantor.review(&[first.id], 95).err(), Some(approval::Error::Instance));
}

/// Contract: an approval whose passkey counter did not advance records the possible-clone signal in its receipt and in
/// the action of its audit, as a sign-in does. It still approves: the application decides the response.
#[test]
fn an_approval_with_a_counter_that_did_not_advance_records_the_possible_clone_signal() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let mut signals = Vec::new();
    for (at, seconds) in [(1, 31), (2, 34)] {
        let instance = grantor.committed_of(&scope, &release(at), seconds);
        let challenge = one(&instance).challenge().to_vec();
        let mut get = Get::new(&grantor.world.passkey, RP_ID, ORIGIN, challenge, HANDLE);
        get.sign_count = 5;
        let assertion = Assertion::parse(&get.json()).expect("an assertion");
        let (proposal, plan, approved) = grantor
            .approve(&one(&instance), &assertion, seconds + 1)
            .expect("an approval");
        let [approved] = <[Approved; 1]>::try_from(approved).expect("one receipt");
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
    let challenge = one(&instance).challenge();

    let present = USER_PRESENT | BACKUP_ELIGIBLE | BACKUP_STATE;
    let unverified = grantor.assertion(&grantor.world.passkey, HANDLE, challenge, Some(present));
    assert_eq!(
        grantor.approve(&one(&instance), &unverified, 33).err(),
        Some(approval::Error::Passkey(passkey::Error::UserVerification))
    );
    let bob = grantor.world.site.register_bob();
    let of_bob = grantor.assertion(&bob, BOB, challenge, None);
    assert_eq!(
        grantor.approve(&one(&instance), &of_bob, 33).err(),
        Some(approval::Error::Owner)
    );
    let signed = grantor.alice(challenge);
    assert_eq!(
        grantor.approve(&one(&instance), &signed, 31 + 60).err(),
        Some(approval::Error::Expired)
    );
    grantor.approve(&one(&instance), &signed, 33).expect("an approval");
}

/// Contract: a revocation of the grant refuses the approval of its pending instance, and a restore ends each pending
/// instance and each approval, so neither serves after it.
#[test]
fn a_revoked_grant_or_a_restore_refuses_a_pending_instance() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let restored = grantor.committed(&scope, 31);
    let approved = grantor.committed_of(&scope, &release(3), 31);
    grantor.approved_by_alice(&approved, 32);

    let (access, _) = grantor.world.session();
    let revocation = grantor.revocation(&access, 33).expect("a revocation");
    assert!(matches!(grantor.world.commit(revocation), Outcome::Accepted(_)));
    let signed = grantor.alice(one(&restored).challenge());
    assert_eq!(
        grantor.approve(&one(&restored), &signed, 34).err(),
        Some(approval::Error::Grant(Error::NoGrant))
    );

    grantor.restore(35);
    assert_eq!(
        grantor.approve(&one(&restored), &signed, 36).err(),
        Some(approval::Error::Instance)
    );
    assert_eq!(
        grantor.approval(&approved.id, 36).err(),
        Some(approval::Error::Approval)
    );
}

/// Contract: an owner cannot approve an operation of a child that can no longer execute it. A change of the grant of the
/// parent refuses the approval of the pending instance of the child, also between the check of the approval and its
/// commit, and so does the end of that grant.
#[test]
fn a_change_or_the_end_of_the_grant_of_a_parent_refuses_an_approval_for_its_child() {
    let mut grantor = Grantor::deployer();
    let parent = grantor.agent.started.agent.clone();
    let (access, fresh) = grantor.world.session();
    grantor.delegate(&fresh, &[deploy()], allowance(1, 1), 31);
    let child = grantor.child(&parent, 2, 5, &[deploy()], None, 1, 32).expect("a child");
    grantor.act(&child, 5);
    let scope = grantor.check(API, "repo-x", "repo.deploy", 33).expect("a use");
    let instance = grantor.committed(&scope, 33);
    let signed = grantor.alice(one(&instance).challenge());
    let (approval, plan, _) = grantor.approve(&one(&instance), &signed, 34).expect("an approval");

    grantor.act(&parent, 2);
    grantor.delegate(&fresh, &[deploy()], allowance(1, 1), 35);
    assert!(matches!(grantor.world.commit((approval, plan)), Outcome::Conflict));
    let refused = |grantor: &mut Grantor, seconds| grantor.approve(&one(&instance), &signed, seconds).err();
    assert_eq!(refused(&mut grantor, 36), Some(approval::Error::Grant(Error::Revision)));
    let revocation = grantor.revocation(&access, 37).expect("a revocation");
    assert!(matches!(grantor.world.commit(revocation), Outcome::Accepted(_)));
    assert_eq!(refused(&mut grantor, 38), Some(approval::Error::Grant(Error::NoGrant)));
}

/// Contract: an approval checks the policy of its grant at the approval: after a new version of the policy, the pending
/// instance of the grant cannot be approved.
#[test]
fn a_new_policy_version_refuses_the_approval_of_a_pending_instance() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let instance = grantor.committed(&scope, 31);
    let signed = grantor.alice(one(&instance).challenge());

    let earlier = grantor.policy.version.clone();
    grantor.policy.version = grantor.world.site.node.policy(Some(&earlier), 2);
    assert_eq!(
        grantor.approve(&one(&instance), &signed, 32).err(),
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
    /// Consumes the approval of the typed operation `operation` of `scope` at `seconds`.
    fn consume(&mut self, scope: &mut Granted, operation: &Operation, seconds: u64) -> Result<(), approval::Error> {
        let approvals = Approvals::new(self.grants.clone());
        let consume = approvals.consume(&mut self.world.site.node.memory, scope, operation, at(seconds));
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
        self.world.site.node.audit(operation.as_bytes()).is_some()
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
            grantor.consume(&mut scope, &changed, 33),
            Err(approval::Error::Approval),
            "{changed:?}"
        );
    }
    grantor.consume(&mut scope, &production(), 33).expect("a consumption");
    assert!(matches!(grantor.deploy(&scope, "deploy-1", 33), Outcome::Accepted(_)));
    assert!(grantor.deployed("deploy-1"));
    assert_eq!(
        grantor.approval(&instance.id, 34).err(),
        Some(approval::Error::Approval)
    );

    let mut replay = grantor.check(API, "repo-x", "repo.deploy", 34).expect("a use");
    assert_eq!(
        grantor.consume(&mut replay, &production(), 34),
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

    grantor.consume(&mut scope, &production(), 33).expect("a consumption");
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
    grantor.consume(&mut scope, &production(), 34).expect("a consumption");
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
        grantor.consume(&mut scope, &production(), 32 + 300),
        Err(approval::Error::Expired)
    );

    let first = core::mem::replace(&mut grantor.agent, grantor.world.enrolled_at(4, 40));
    grantor.holder = 4;
    let (_, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[deploy()], time(3600), 45);
    let mut other = grantor.check(API, "repo-x", "repo.deploy", 46).expect("a use");
    assert_eq!(
        grantor.consume(&mut other, &production(), 46),
        Err(approval::Error::Approval)
    );
    assert_ne!(other.agent(), &first.started.agent);

    let restored = grantor.committed(&other, 47);
    grantor.approved_by_alice(&restored, 48);
    grantor.restore(49);
    assert_eq!(
        grantor.consume(&mut other, &production(), 50),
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
    grantor.consume(&mut scope, &production(), 33).expect("a consumption");

    let (access, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[permission("repo-x", "repo.deploy")], time(3600), 34);
    assert!(matches!(grantor.deploy(&scope, "deploy-1", 35), Outcome::Conflict));
    let revocation = grantor.revocation(&access, 36).expect("a revocation");
    assert!(matches!(grantor.world.commit(revocation), Outcome::Accepted(_)));
    assert!(matches!(grantor.deploy(&scope, "deploy-2", 37), Outcome::Conflict));
    assert!(!grantor.deployed("deploy-1") && !grantor.deployed("deploy-2"));
    grantor.approval(&instance.id, 38).unwrap();
}

/// Contract: at most [`PENDING_MAX`] requests of an agent wait. The next one refuses with a typed error, the recovery
/// `Restart`, and its cause, and a request of another agent of the owner commits.
#[test]
fn a_request_over_the_pending_limit_of_an_agent_refuses_and_another_agent_asks() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    grantor.waiting(&scope, 0..PENDING_MAX, 31);
    let refused = grantor.ask(&scope, &production(), 32).err();
    assert_eq!(refused, Some(approval::Error::Pending));
    let answer = refused.map(|error| (error.recovery(), error.cause()));
    assert_eq!(answer, Some((Recovery::Restart, Some(Cause::ApprovalsFull))));

    grantor.agent = grantor.world.enrolled_at(4, 40);
    grantor.holder = 4;
    let (_, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[deploy()], time(3600), 45);
    let other = grantor.check(API, "repo-x", "repo.deploy", 46).expect("a use");
    grantor.committed(&other, 46);
}

/// Contract: the approval of an instance frees its slot, and the expiry pass frees the slot of each instance that ended.
/// After each, the next request of the agent commits.
#[test]
fn an_approval_or_the_end_of_an_instance_frees_its_slot() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let first = grantor.committed(&scope, 31);
    grantor.waiting(&scope, 1..PENDING_MAX, 31);
    grantor.approved_by_alice(&first, 32);
    grantor.committed_of(&scope, &release(PENDING_MAX), 33);
    assert_eq!(
        grantor.ask(&scope, &release(PENDING_MAX + 1), 33).err(),
        Some(approval::Error::Pending)
    );

    // The instances end at 91 and 93.
    grantor.expire(95);
    let scope = grantor.check(API, "repo-x", "repo.deploy", 95).expect("a use");
    grantor.committed_of(&scope, &release(PENDING_MAX + 1), 95);
}

/// Contract: concurrent requests of one agent commit at most [`PENDING_MAX`] instances. Of two requests that read the
/// one free slot, one commits, and the other conflicts.
#[test]
fn concurrent_requests_at_the_limit_commit_at_most_the_limit() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    grantor.waiting(&scope, 1..PENDING_MAX, 31);
    let [first, second] = [PENDING_MAX, PENDING_MAX + 1].map(|at| {
        let (change, _) = grantor.ask(&scope, &release(at), 32).expect("a request");
        change.expect("a new instance")
    });
    assert!(matches!(grantor.world.commit(first), Outcome::Accepted(_)));
    assert!(matches!(grantor.world.commit(second), Outcome::Conflict));
    assert_eq!(
        grantor.ask(&scope, &production(), 33).err(),
        Some(approval::Error::Pending)
    );
}

/// Contract: a restore ends each pending instance with its slot, so the agent asks again.
#[test]
fn after_a_restore_the_agent_asks_again() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    grantor.waiting(&scope, 0..PENDING_MAX, 31);
    grantor.restore(35);
    grantor.waiting(&scope, 0..1, 36);
}

/// Contract: with a threshold, an operation whose cost is over it needs an approval of the owner, and the cost is the
/// value of the cost field of its type. The approval binds the cost: an approval of one cost does not serve an
/// operation of another cost, and the charge of the operation is the cost field of the approved operation. An operation
/// at the threshold or under it needs no approval. A use of the scope with no commit, such as a streamed response, also
/// refuses until the scope holds the charge and the approval that its owner asks for.
#[test]
fn an_operation_over_the_threshold_needs_an_approval_that_binds_its_cost() {
    let above = Permission {
        approval: Approval::Above(50),
        ..super::budgets::pay(1_000, Window::Grant)
    };
    let mut grantor = Grantor::payer(above, time(3600));
    let unpaid = grantor.check("api", "acct-1", "pay", 31).expect("a scope");
    assert_eq!(grantor.enforce(&unpaid, 31), Err(grant::Error::Limited));
    let small = grantor.charged(50, 31).expect("a charge");
    assert!(!small.needs_approval());
    assert_eq!(grantor.enforce(&small, 31), Ok(()));
    assert_eq!(
        grantor.ask(&small, &payment(50), 31).err(),
        Some(approval::Error::NotRequired)
    );
    assert!(matches!(grantor.paid(&small, "pay-1", 31), Outcome::Accepted(_)));

    let mut large = grantor.charged(60, 32).expect("a charge");
    assert!(large.needs_approval());
    assert_eq!(grantor.enforce(&large, 32), Err(grant::Error::Limited));
    let operation = OperationId::new(b"pay-2").expect("an operation identity");
    assert_eq!(
        large.propose(operation, Value::Null, at(32)).err(),
        Some(transition::Error::Approval)
    );
    assert_eq!(
        grantor.ask(&large, &production(), 32).err(),
        Some(approval::Error::Cost),
        "a type with no cost field pays no budget"
    );
    let instance = grantor.committed_of(&large, &payment(60), 32);
    grantor.approved_by_alice(&instance, 33);
    let mut other = grantor.charged(70, 34).expect("a charge");
    assert_eq!(
        grantor.consume(&mut other, &payment(70), 34),
        Err(approval::Error::Approval)
    );
    assert_eq!(
        grantor.consume(&mut other, &payment(60), 34),
        Err(approval::Error::Cost),
        "the charge is the cost field of the operation"
    );
    grantor.consume(&mut large, &payment(60), 34).expect("a consumption");
    assert_eq!(grantor.enforce(&large, 34), Ok(()));
    assert!(matches!(grantor.paid(&large, "pay-2", 34), Outcome::Accepted(_)));
}

/// Contract: an approval and a denial of one instance commit at most once together, and a denied instance cannot be
/// approved, read, or consumed: each gives [`approval::Error::Denied`]. Only the owner denies, and only a pending
/// instance.
#[test]
fn a_denied_instance_cannot_be_approved_and_one_of_an_approval_and_a_denial_commits() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let [first, second] = [1, 2].map(|at| grantor.committed_of(&scope, &release(at), 31));
    let mallory = Id::new("acme", "mallory").expect("an identifier");
    assert_eq!(
        grantor.deny(&mallory, &[first.id], None, 32).err(),
        Some(approval::Error::Owner)
    );

    // The denial commits first, so the approval that read the same instance conflicts.
    let assertion = grantor.alice(one(&first).challenge());
    let (approval, plan, _) = grantor.approve(&one(&first), &assertion, 32).expect("an approval");
    grantor.denied_by_alice(&first.id, 32);
    assert!(matches!(grantor.world.commit((approval, plan)), Outcome::Conflict));
    assert_eq!(
        grantor.approve(&one(&first), &assertion, 33).err(),
        Some(approval::Error::Denied(None))
    );
    assert_eq!(
        grantor.approval(&first.id, 33).err(),
        Some(approval::Error::Denied(None))
    );
    assert_eq!(
        grantor.review(&[first.id], 33).err(),
        Some(approval::Error::Denied(None))
    );
    assert_eq!(
        grantor.deny(&super::alice(), &[first.id], None, 33).err(),
        Some(approval::Error::Denied(None))
    );
    assert_eq!(approval::Error::Denied(None).recovery(), Recovery::Refuse);

    // The approval commits first, so a denial finds no pending instance.
    let denial = grantor.deny(&super::alice(), &[second.id], None, 33).expect("a denial");
    grantor.approved_by_alice(&second, 33);
    assert!(matches!(grantor.world.commit(denial), Outcome::Conflict));
    assert_eq!(
        grantor.deny(&super::alice(), &[second.id], None, 34).err(),
        Some(approval::Error::Instance)
    );
}

/// Contract: after a denial, each new request of the agent refuses with the end of the cool-down until that end, and
/// the first request after it commits. A denial that commits during a request makes the request conflict. Each later
/// denial of a pending instance of the agent commits and starts the cool-down again.
#[test]
fn a_denial_starts_the_cool_down_of_its_agent() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let [first, second] = [1, 2].map(|at| grantor.committed_of(&scope, &release(at), 31));
    let others = grantor.waiting(&scope, 3..7, 31);
    let (request, _) = grantor.ask(&scope, &production(), 32).expect("a request");
    grantor.denied_by_alice(&first.id, 32);
    let request = request.expect("a new instance");
    assert!(matches!(grantor.world.commit(request), Outcome::Conflict));
    let until = START + Duration::from_secs(32) + approval::COOL_DOWN;
    let refused = grantor.ask(&scope, &production(), 33).err();
    assert_eq!(refused, Some(approval::Error::CoolDown(until)));
    assert_eq!(refused.map(|error| error.recovery()), Some(Recovery::Restart));
    // Each later denial in the cool-down starts it again, whatever the order of the digests of the records.
    grantor.denied_by_alice(&second.id, 34);
    for other in &others {
        grantor.denied_by_alice(&other.id, 34);
    }
    let until = START + Duration::from_secs(34) + approval::COOL_DOWN;
    assert_eq!(
        grantor.ask(&scope, &production(), 300).err(),
        Some(approval::Error::CoolDown(until))
    );
    grantor.committed(&scope, 334);
}

/// Contract: the agent reads the reason of a denial in the status of its request and in the refusal of the same operation,
/// and no text of the error names it. A reason that is empty, too long, or fails the text check refuses, and the request
/// still waits. After the cool-down, the agent can ask for the same operation again.
#[test]
fn a_denial_gives_its_reason_to_the_agent_until_it_can_ask_again() {
    let mut grantor = Grantor::deployer();
    let mut scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let instance = grantor.committed(&scope, 31);
    let long = "a".repeat(approval::TEXT_BYTES_MAX + 1);
    for reason in ["", "Approve\u{202E}", "one\ntwo", &long] {
        let refused = grantor.deny(&super::alice(), &[instance.id], Some(reason), 32).err();
        assert_eq!(refused, Some(approval::Error::Reason), "{reason:?}");
    }
    assert_eq!(grantor.status(&instance.id, 32), Ok(Status::Pending));

    let reason = "Wait for the tests of v2.1.0";
    let denial = grantor.deny(&super::alice(), &[instance.id], Some(reason), 33);
    assert!(matches!(
        grantor.world.commit(denial.expect("a denial")),
        Outcome::Accepted(_)
    ));
    let denied = approval::Error::Denied(Some(reason.into()));
    assert_eq!(
        (denied.reason(), denied.to_string().contains("tests")),
        (Some(reason), false)
    );
    // The request would end at 91, and the cool-down ends at 333.
    for seconds in [34, 331] {
        let status = grantor.status(&instance.id, seconds);
        assert_eq!(status, Ok(Status::Denied(Some(reason.into()))));
        let consumed = grantor.consume(&mut scope, &production(), seconds);
        assert_eq!(consumed.err(), Some(denied.clone()));
        assert_eq!(grantor.ask(&scope, &production(), seconds).err(), Some(denied.clone()));
    }

    let patient = deploy_type(1, "Environment").with_wait(WAIT_MAX).expect("a wait");
    let later = deploy_of(&patient, "v3", 1);
    let waits = grantor.committed_of(&scope, &later, 334);
    let denial = grantor.deny(&super::alice(), &[waits.id], None, 335);
    assert!(matches!(
        grantor.world.commit(denial.expect("a denial")),
        Outcome::Accepted(_)
    ));
    assert_eq!(grantor.status(&waits.id, 640), Ok(Status::Denied(None)));
    let again = grantor.committed_of(&scope, &later, 640);
    assert_eq!(again.id, waits.id);
    assert_eq!(grantor.status(&again.id, 641), Ok(Status::Pending));
}

/// Contract: at most 16 requests wait for one owner across its agents, and an agent takes a slot only while it holds fewer
/// than its owner has free. So four agents that ask without a pause leave a slot for a fifth one. Of two agents that read
/// the slots at one time, one commits and the other conflicts. A denial frees the slot of its owner, so another agent of
/// the owner asks again.
#[test]
fn four_agents_that_ask_without_a_pause_leave_a_slot_for_a_fifth_one() {
    let mut grantor = Grantor::deployer();
    let first = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let denied = grantor.committed(&first, 31);
    grantor.waiting(&first, 1..PENDING_MAX, 31);
    for (holder, seconds, share) in [(4, 32, 4), (5, 35, 2), (6, 38, 1)] {
        let scope = grantor.deploying_agent(holder, seconds);
        grantor.waiting(&scope, 0..share, seconds + 2);
        let refused = grantor.ask(&scope, &production(), seconds + 2).err();
        assert_eq!(refused, Some(approval::Error::Pending), "the agent {holder}");
    }
    let fifth = grantor.deploying_agent(7, 41);
    let sixth = grantor.deploying_agent(8, 44);
    let [one, other] = [&fifth, &sixth].map(|scope| {
        let (change, _) = grantor.ask(scope, &production(), 47).expect("a request");
        change.expect("a new instance")
    });
    assert!(matches!(grantor.world.commit(one), Outcome::Accepted(_)));
    assert!(matches!(grantor.world.commit(other), Outcome::Conflict));
    let refused = grantor.ask(&sixth, &production(), 48).err();
    assert_eq!(refused, Some(approval::Error::OwnerPending));
    let answer = refused.map(|error| (error.recovery(), error.cause()));
    assert_eq!(answer, Some((Recovery::Restart, Some(Cause::ApprovalsFull))));

    grantor.denied_by_alice(&denied.id, 49);
    grantor.committed(&sixth, 50);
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
    grantor.waiting(&scope, 1..PENDING_MAX, 31);
    assert_eq!(
        grantor.ask(&scope, &production(), 32).err(),
        Some(approval::Error::Pending)
    );
    assert_eq!(grantor.ask_grant(2, 32).err(), Some(approval::Error::Pending));

    grantor.denied_by_alice(&asked.id, 33);
    let until = START + Duration::from_secs(33) + approval::COOL_DOWN;
    assert_eq!(
        grantor.ask(&scope, &production(), 34).err(),
        Some(approval::Error::CoolDown(until))
    );
    assert_eq!(grantor.ask_grant(3, 34).err(), Some(approval::Error::CoolDown(until)));
}

/// The deploys of `repo-x` at the references `references`, to production.
fn deploys<const N: usize>(references: [&str; N]) -> [Operation; N] {
    references.map(|reference| deploy_of(&deploy_type(1, "Environment"), reference, 1))
}

/// Contract: one assertion approves each instance of a set of three in one commit, and each operation consumes its own
/// approval in its own commit, once. An instance outside the set has no approval. A restore between the approval and the
/// last operation ends the approvals that remain.
#[test]
fn one_assertion_approves_a_set_of_three_and_each_operation_commits_once() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let operations = deploys(["v1", "v2", "v3", "v4"]);
    let instances = operations
        .each_ref()
        .map(|operation| grantor.committed_of(&scope, operation, 31));
    let (set, outside) = instances.split_at(3);
    let receipts = grantor.set_approved_by_alice(&Set::new(set).expect("a set"), 32);
    let approved: Vec<InstanceId> = receipts.iter().map(|receipt| receipt.instance.id).collect();
    assert_eq!(approved, set.iter().map(|instance| instance.id).collect::<Vec<_>>());

    assert_eq!(
        grantor.approval(&outside[0].id, 33).err(),
        Some(approval::Error::Approval)
    );
    for (at, operation) in operations.iter().take(3).enumerate() {
        let mut scope = grantor.check(API, "repo-x", "repo.deploy", 34).expect("a use");
        grantor.consume(&mut scope, operation, 34).expect("a consumption");
        let name = format!("deploy-{at}");
        assert!(matches!(grantor.deploy(&scope, &name, 34), Outcome::Accepted(_)));
        assert!(grantor.deployed(&name));
        let mut again = grantor.check(API, "repo-x", "repo.deploy", 35).expect("a use");
        assert_eq!(
            grantor.consume(&mut again, operation, 35),
            Err(approval::Error::Approval)
        );
    }

    let operations = deploys(["v5", "v6"]);
    let instances = operations
        .each_ref()
        .map(|operation| grantor.committed_of(&scope, operation, 36));
    grantor.set_approved_by_alice(&Set::new(&instances).expect("a set"), 37);
    let mut first = grantor.check(API, "repo-x", "repo.deploy", 38).expect("a use");
    grantor.consume(&mut first, &operations[0], 38).expect("a consumption");
    assert!(matches!(grantor.deploy(&first, "deploy-5", 38), Outcome::Accepted(_)));
    grantor.restore(39);
    let mut last = grantor.check(API, "repo-x", "repo.deploy", 40).expect("a use");
    assert_eq!(
        grantor.consume(&mut last, &operations[1], 40),
        Err(approval::Error::Approval)
    );
}

/// Contract: the challenge binds each instance of a set, so an assertion for one set cannot approve a set with one more
/// instance.
#[test]
fn an_assertion_for_one_set_cannot_approve_a_set_with_one_more_instance() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let instances = grantor.waiting(&scope, 0..3, 31);
    let signed = grantor.alice(Set::new(&instances[..2]).expect("a set").challenge());
    assert_eq!(
        grantor
            .approve(&Set::new(&instances).expect("a set"), &signed, 32)
            .err(),
        Some(approval::Error::Passkey(passkey::Error::Challenge))
    );
}

/// Contract: an instance of a set that its owner denied before the approval refuses its own operation and no other: the
/// approval approves each instance that is still pending. The denial of a set ends each of its instances in one commit.
#[test]
fn an_instance_that_ended_before_the_approval_refuses_its_own_operation_and_no_other() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let operations = deploys(["v1", "v2", "v3", "v4", "v5"]);
    let instances = operations
        .each_ref()
        .map(|operation| grantor.committed_of(&scope, operation, 31));
    let ids = instances.each_ref().map(|instance| instance.id);
    let (reviewed, set) = grantor.review(&ids[..3], 32).expect("a review");
    assert_eq!(reviewed, instances[..3]);

    grantor.denied_by_alice(&ids[1], 33);
    let receipts = grantor.set_approved_by_alice(&set, 33);
    let approved: Vec<InstanceId> = receipts.iter().map(|receipt| receipt.instance.id).collect();
    assert_eq!(approved, [ids[0], ids[2]]);
    assert_eq!(grantor.approval(&ids[1], 34).err(), Some(approval::Error::Denied(None)));
    let mut scope = grantor.check(API, "repo-x", "repo.deploy", 34).expect("a use");
    grantor.consume(&mut scope, &operations[2], 34).expect("a consumption");

    let denial = grantor.deny(&super::alice(), &ids[3..], None, 35).expect("a denial");
    assert!(matches!(grantor.world.commit(denial), Outcome::Accepted(_)));
    for id in &ids[3..] {
        assert_eq!(grantor.status(id, 36), Ok(Status::Denied(None)));
    }
}

/// Contract: a page link of more than [`PENDING_MAX`] instances, or of one instance twice, refuses before any read, so
/// before the ceremony, and so does a set text of more than [`PENDING_MAX`] items. A set of instances of two agents
/// refuses, and so does a set whose digest is not the digest of its pending instance: the assertion over that digest
/// approves no other instance.
#[test]
fn a_set_over_its_bound_or_of_two_agents_or_with_another_digest_refuses() {
    let mut grantor = Grantor::deployer();
    let scope = grantor.check(API, "repo-x", "repo.deploy", 31).expect("a use");
    let [first, second] = deploys(["v1", "v2"])
        .each_ref()
        .map(|operation| grantor.committed_of(&scope, operation, 31));
    // No commit wrote these instances, so only the bound refuses before the read of each.
    let unknown: Vec<InstanceId> = (0..=PENDING_MAX)
        .map(|at| InstanceId::from_bytes([u8::try_from(at).expect("a byte"); 16]))
        .collect();
    assert_eq!(grantor.review(&unknown, 32).err(), Some(approval::Error::Set));
    assert_eq!(
        grantor.review(&[first.id, first.id], 32).err(),
        Some(approval::Error::Set)
    );
    let text = one(&first).text();
    for text in [text.repeat(2), text.repeat(PENDING_MAX + 1), format!("{text}A")] {
        assert_eq!(Set::parse(&text).err(), Some(approval::Error::Set));
    }

    // The identity of the first with the digest of the second, which the owner signed alone.
    let mut forged = first.id.as_bytes().to_vec();
    forged.extend_from_slice(&second.digest().expect("a digest"));
    let mut text = [0; 64];
    let forged = Set::parse(core::str::from_utf8(Url.encode(&forged, &mut text).expect("text")).expect("ASCII"));
    let forged = forged.expect("a set text");
    let signed = grantor.alice(one(&second).challenge());
    assert_eq!(grantor.approve(&forged, &signed, 32).err(), Some(approval::Error::Set));

    let other = grantor.deploying_agent(4, 40);
    let other = grantor.committed(&other, 43);
    assert_eq!(
        Set::new(&[first.clone(), other.clone()]).err(),
        Some(approval::Error::Set)
    );
    assert_eq!(
        grantor.review(&[first.id, other.id], 43).err(),
        Some(approval::Error::Set)
    );
}
