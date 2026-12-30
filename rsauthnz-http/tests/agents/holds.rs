//! The holds of a budget through `Auth`, for an application whose effect commits in its own store: the hold, the
//! capture or the void of the application, and the lookup after a lost reply.

use rsauthnz::authz::Granted;
use rsauthnz::grant::{Ack, DEADLINE_DEFAULT, DEADLINE_MAX, Hold, Refusal, Settlement};
use rsauthnz::id::{Agent, Principal, Unit};
use rsauthnz::store;
use rsauthnz::store::driver::Plan;
use rsauthnz::transition::{self, Audit, Proposal};

use super::approvals::{published, publishing};
use super::*;

/// The permission of the agent: a budget of 100 EUR for the read of `test:doc-1`.
const BUDGET: &str =
    r#"{"resource":"test:doc-1","action":"test:doc.read","budget":{"unit":"iso4217:EUR","limit":100}}"#;

/// A site whose agent has the budget [`BUDGET`], and the application behind its route, which commits each effect in its
/// own store.
pub(super) struct Shop {
    pub(super) site: Site,
    alice: Browser,
    key: AgentKey,
    pub(super) agent: Id<Agent>,
    pub(super) credential: Vec<u8>,
}

impl Shop {
    pub(super) fn new(site: Site) -> Self {
        let (mut alice, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
        let key = AgentKey::new(9);
        let (agent, credential) = site.granted(&mut alice, &key, BUDGET);
        // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
        site.advance(60);
        Self {
            site,
            alice,
            key,
            agent: id(&agent),
            credential,
        }
    }

    pub(super) fn auth(&self) -> &Auth<Memory> {
        self.site.routes.auth()
    }

    /// A new signed request of the agent with a nonce of the byte `nonce`.
    pub(super) fn request(&self, nonce: u8) -> Request<Vec<u8>> {
        let request = Request::post("https://app.example/docs/doc-1/publish?release=1")
            .body(b"release 1".to_vec())
            .expect("a request");
        self.site.signed(&self.key, &self.credential, request, nonce)
    }

    /// The scope of the request [`Self::request`].
    fn scope(&self, nonce: u8) -> Granted {
        let (action, resource) = (id("test:doc.read"), id("test:doc-1"));
        let request = self.request(nonce);
        ready(self.site.routes.agent_limited(&request, &[(&action, &resource)])).expect("a scope")
    }

    /// The hold of the publication of `release` for `cost` cents, under the identity `name`, for a new signed request.
    fn hold_for(&self, nonce: u8, name: &str, release: &str, cost: u64) -> Result<Hold, auth::Error<memory::Error>> {
        let (id, typed) = (operation(name), published(release, cost));
        ready(self.auth().hold(&mut self.scope(nonce), &id, &typed, DEADLINE_DEFAULT))
    }

    fn hold(&self, nonce: u8, name: &str, cost: u64) -> Result<Hold, auth::Error<memory::Error>> {
        self.hold_for(nonce, name, "1", cost)
    }
}

pub(super) fn operation(name: &str) -> OperationId {
    OperationId::new(name.as_bytes()).expect("an operation identity")
}

pub(super) fn refusal(reference: &str) -> Refusal {
    Refusal::new(reference.as_bytes()).expect("a refusal")
}

/// Contract: through `Auth`, a repeated hold, capture, or void of one operation gives the first outcome, and the
/// lookup gives the hold and its settlement, as the receipt of the application needs after a lost reply. A repeated
/// hold also gives it when the budget has no room for its cost, and the identity gives nothing to another request. A
/// void after a capture refuses, and the capture keeps the charge.
#[test]
fn a_repeated_hold_capture_or_void_through_auth_gives_the_first_outcome() {
    let shop = Shop::new(publishing("holds"));
    let (auth, release) = (shop.auth(), operation("release-1"));
    let held = shop.hold(1, "release-1", 40).expect("a hold");
    let cost = Some((id::<Unit>("iso4217:EUR"), 40));
    assert_eq!(
        (&held.cost, held.settlement, held.approver.is_none()),
        (&cost, Settlement::Open, true)
    );
    for nonce in [2, 5] {
        // A second hold of the identity, from a new request, gives the first hold, and counts nothing more.
        assert_eq!(shop.hold(nonce, "release-1", 40), Ok(held.clone()));
        assert_eq!(
            shop.hold_for(nonce + 1, "release-1", "2", 40),
            Err(auth::Error::Transition(transition::Error::Reuse))
        );
        // This hold takes the last 60 units, so each charge of the second pass refuses.
        shop.hold(nonce + 2, "release-2", 60)
            .expect("the hold of the last units");
    }

    let captured = ready(auth.capture(&release)).expect("a capture");
    assert_eq!(captured.settlement, Settlement::Captured);
    assert_eq!(ready(auth.capture(&release)), Ok(captured.clone()));
    assert_eq!(
        ready(auth.void(&release, refusal("refusal:release-1"))),
        Err(auth::Error::Grant(grant::Error::Settled))
    );
    assert_eq!(ready(auth.hold_outcome(&release)), Ok(Some(captured.clone())));
    assert_eq!(shop.hold(8, "release-1", 40), Ok(captured));
    // The capture kept the charge.
    let spent = Err(auth::Error::Grant(grant::Error::Spent));
    assert_eq!(shop.hold(9, "release-3", 1), spent);
}

/// Contract: two calls of one operation at the same time, on two servers, give one hold: the hold that the store
/// keeps, with its amount and its deadline. A caller with a later deadline could commit its effect after the
/// application settled the operation as late.
#[test]
fn two_holds_of_one_operation_at_the_same_time_give_the_hold_of_the_store() {
    let shop = Shop::new(publishing("hold-race"));
    let (auth, peer) = (shop.auth(), shop.site.peer(2, |build| build));
    let (mut scopes, typed) = ([1, 2].map(|nonce| shop.scope(nonce)), published("1", 10));
    let [first, second] = &mut scopes;
    // The first call waits for the driver of its server, and the call on the other server commits.
    let slot = ready(auth.slot()).expect("the driver");
    let release = operation("release-1");
    let mut waiting = pin!(auth.hold(first, &release, &typed, DEADLINE_MAX));
    let polled = waiting.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    assert!(polled.is_pending());
    let held = peer.routes.auth().hold(second, &release, &typed, DEADLINE_DEFAULT);
    let held = ready(held).expect("a hold");
    drop(slot);
    assert_eq!(ready(waiting), Ok(held));
}

/// Contract: the application voids an operation that it refused before it knows the hold, such as after a lost reply.
/// The void gives no hold. A later hold of the operation gives `Voided`, so the application commits no effect, and the
/// budget counts nothing.
#[test]
fn a_hold_after_the_void_of_its_operation_is_voided_and_counts_nothing() {
    let shop = Shop::new(publishing("hold-voided"));
    let auth = shop.auth();
    for _ in 0..2 {
        assert_eq!(
            ready(auth.void(&operation("release-1"), refusal("refusal:late"))),
            Ok(None)
        );
    }
    let late = shop.hold(1, "release-1", 100).expect("the outcome of the operation");
    assert_eq!(late.settlement, Settlement::Voided);
    assert_eq!(ready(auth.hold_outcome(&operation("release-1"))), Ok(None));
    assert_eq!(
        shop.hold(2, "release-2", 100).map(|hold| hold.settlement),
        Ok(Settlement::Open)
    );
}

/// Contract (`Ack_bad` and `Pause_bad` of a publication model): the revocation of a grant with an open hold replies
/// `Pending` with that hold and its deadline, so the human does not see the revocation as complete while the
/// application can still commit the effect. Time settles no hold: a transaction that checked the deadline can commit
/// long after it, so the lookup still names the hold, and it replies `Done` only after the settlement. A new memory
/// store loses its records at each start, so its acknowledgements wait 300 s after the replay floor of the start.
#[test]
fn a_revocation_waits_for_each_open_hold_of_the_grant() {
    let shop = Shop::new(publishing("hold-acks"));
    let (auth, agent) = (shop.auth(), &shop.agent);
    let access = access(&shop.site, &shop.alice);
    // The floor of the start: no hold, and a covered effect can still commit for 300 s.
    assert!(matches!(ready(auth.pending(&access, Some(agent))), Ok(Ack::Pending { holds, .. }) if holds.is_empty()));
    shop.site.advance(DEADLINE_MAX.as_secs());
    assert_eq!(ready(auth.pending(&access, Some(agent))), Ok(Ack::Done));

    let hold = |nonce, name| shop.hold(nonce, name, 10).expect("a hold");
    let (captured, open) = (hold(1, "release-1"), hold(2, "release-2"));
    ready(auth.capture(&captured.operation)).expect("a capture");

    let pending = Ok(Ack::Pending {
        holds: vec![open.clone()],
        until: open.deadline,
    });
    assert_eq!(ready(auth.revoke_grant(&access, agent)), pending);
    shop.site.advance(2 * DEADLINE_MAX.as_secs());
    assert_eq!(ready(auth.pending(&access, Some(agent))), pending);
    // The late capture of the application settles the hold, and the revocation is complete.
    ready(auth.capture(&open.operation)).expect("a capture");
    assert_eq!(ready(auth.pending(&access, Some(agent))), Ok(Ack::Done));
}

/// Contract: the answer of an erasure names each open hold of the agents of the account, with its deadline. The person
/// has no session for a later lookup, so an answer without them says that no effect can commit any more.
#[test]
fn an_erasure_names_each_open_hold_of_the_agents_of_the_account() {
    let site = publishing("hold-erase");
    // The floor of the start: past it, only open holds keep an acknowledgement pending.
    site.advance(DEADLINE_MAX.as_secs());
    let mut shop = Shop::new(site);
    let open = shop.hold(1, "release-1", 10).expect("a hold");
    let body = br#"{"name":"alice"}"#;
    let (status, answer) = shop.site.send(&mut shop.alice, "POST", "/account/erase", body);
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let (operation, agent, deadline) = (base64url(b"release-1"), &shop.agent, open.deadline.as_secs());
    let hold = format!(r#"{{"operation":"{operation}","agent":"{agent}","deadline":{deadline}}}"#);
    let members = format!(r#","until":{deadline},"holds":[{hold}]}}"#);
    assert!(
        answer.starts_with(r#"{"rpId":"app.example","userId":""#) && answer.ends_with(&members),
        "{answer}"
    );
}

/// Contract (`Policy_bad` of a publication model): after a policy change, the acknowledgement names each
/// open hold that checked the earlier version, so the administrator does not see the change as complete while the
/// application can still commit such an effect. The holds of the current version do not hold it up. On a busy site, they
/// fill a page of the read, and the acknowledgement still finds the earlier hold behind them. The change is a commit of
/// the next version and a server that has it, where the owner grants the agent again.
#[test]
fn a_policy_change_waits_for_each_open_hold_of_the_earlier_version() {
    let site = publishing("policy-acks");
    // The floor of the start: past it, only open holds keep an acknowledgement pending.
    site.advance(DEADLINE_MAX.as_secs());
    let shop = Shop::new(site);
    // The digest of this operation sorts its entry after the entries of the later holds.
    let open = shop.hold(90, "release-78", 10).expect("a hold");

    let [earlier, version] = [1, 2].map(|n| AuthorityVersion::new(auth::authority(), &[n]).expect("a version"));
    let now = shop.site.now();
    let audit = Audit {
        actor: Principal::Workload(id("test:console")),
        action: id("test:policy.change"),
        time: now,
    };
    let change = Proposal::new(operation("policy-2"), audit, &Value::Null, Limits::default());
    let (mut change, policy) = (change.expect("a proposal"), store::policy_key(&auth::authority()));
    let write = change.write(
        policy,
        Some(&earlier),
        version.clone(),
        None,
        Box::from(*b"rsauthnz.policy.1"),
    );
    write.expect("the write of the version");
    let mut slot = ready(shop.auth().slot()).expect("a slot");
    ready(slot.commit(change, Plan::default(), now)).expect("the policy change");
    drop(slot);
    let site = shop.site.peer(2, |build| build.authorization(Docs { version }));
    let mut shop = Shop { site, ..shop };
    let agent = shop.agent.to_string();
    shop.credential = shop.site.grant(&mut shop.alice, &shop.key, &agent, BUDGET, 6);
    for nonce in 1..=64 {
        shop.hold(nonce, &format!("release-{nonce}"), 1).expect("a hold");
    }

    let auth = shop.auth();
    let pending = Ok(Ack::Pending {
        holds: vec![open.clone()],
        until: open.deadline,
    });
    assert_eq!(ready(auth.policy_pending()), pending);
    ready(auth.capture(&open.operation)).expect("a capture");
    assert_eq!(ready(auth.policy_pending()), Ok(Ack::Done));
}

/// Contract: a void or a capture settles its hold also when a crash of the store stops its first commit. Otherwise the
/// budget keeps the amount, and each revocation waits for the hold.
#[test]
fn a_settlement_whose_first_commit_a_crash_stops_settles_the_hold() {
    let shop = Shop::new(publishing("hold-crash"));
    let auth = shop.auth();
    let [voided, captured] = [1, 2].map(|nonce| {
        let hold = shop.hold(nonce, &format!("release-{nonce}"), 10).expect("a hold");
        hold.operation
    });
    auth.store().inject_application(Fault::CrashBeforeCommit);
    let hold = ready(auth.void(&voided, refusal("refusal:crash"))).expect("a void");
    assert_eq!(hold.map(|hold| hold.settlement), Some(Settlement::Voided));
    auth.store().inject_application(Fault::CrashBeforeCommit);
    let hold = ready(auth.capture(&captured)).expect("a capture");
    assert_eq!(hold.settlement, Settlement::Captured);
}
