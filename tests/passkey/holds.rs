//! The holds of a budget for an operation whose effect commits in a store of the application, such as a release of a
//! package registry: the histories of a publication model on the memory binding. A hold counts against
//! the budget, the application checks its deadline and commits the effect or a refusal, and then it captures or voids
//! the hold.

use rsauthnz::grant::hold::{self, Settle};
use rsauthnz::grant::{DEADLINE_DEFAULT, DEADLINE_MAX, Hold, PERIOD_MIN, Refusal, Settlement, Window};
use rsauthnz::store::Retention;

use super::budgets::pay;
use super::*;

const HOUR: Duration = Duration::from_secs(3600);

fn operation(name: &str) -> OperationId {
    OperationId::new(name.as_bytes()).expect("an operation identity")
}

/// The application, which settles each hold.
fn application() -> Principal {
    Principal::Workload(Id::new("acme", "registry").expect("an identifier"))
}

impl Grantor {
    /// The commit of the hold of the payment `name` of `scope` at `seconds`, until `deadline` after it, and the hold.
    fn held(&mut self, scope: &Granted, name: &str, deadline: Duration, seconds: u64) -> (Outcome, Hold) {
        let (proposal, hold) = scope
            .hold(operation(name), Value::Null, deadline, at(seconds))
            .expect("a hold");
        (self.world.commit((proposal, Plan::default())), hold)
    }

    /// The hold after the settlement `settle` of the hold of `name` at `seconds`, or none after a void of no hold, and its
    /// proposal, or none after an earlier one.
    fn settlement(
        &mut self,
        name: &str,
        settle: Settle,
        seconds: u64,
    ) -> Result<(Option<Hold>, Option<Proposal>), Error> {
        let (site, operation) = (&mut self.world.site, operation(name));
        let (store, random, now) = (&mut site.node.memory, &mut site.random, at(seconds));
        let settled = hold::settle(store, &operation, settle, application(), now, random, Limits::default());
        ready(settled).map_err(refused)
    }

    /// The settlement `settle` of the hold of `name` at `seconds`, committed, and the hold after it.
    fn settled(&mut self, name: &str, settle: Settle, seconds: u64) -> Result<Hold, Error> {
        let (hold, proposal) = self.settlement(name, settle, seconds)?;
        if let Some(proposal) = proposal {
            let outcome = self.world.commit((proposal, Plan::default()));
            assert!(
                matches!(outcome, Outcome::Accepted(_)),
                "the settlement did not commit: {outcome:?}"
            );
        }
        Ok(hold.expect("the hold of the settlement"))
    }

    /// The hold of `name` in the store.
    fn hold_of(&mut self, name: &str) -> Option<Hold> {
        let operation = operation(name);
        let read = hold::read(&mut self.world.site.node.memory, &operation, Limits::default());
        ready(read).map_err(refused).expect("a read")
    }
}

fn refusal(reference: &str) -> Settle {
    Settle::Void(Refusal::new(reference.as_bytes()).expect("a refusal"))
}

/// Contract (history `Allowance_bad`): an open hold counts against the budget, as a charge does. Of two holds that each
/// need the last units of the window, one commits and one conflicts. A hold that no one settles stays counted.
#[test]
fn an_open_hold_counts_and_of_two_holds_of_the_last_units_one_commits() {
    let mut grantor = Grantor::payer(pay(100, Window::Period(HOUR)), time(7200));
    let (access, _) = grantor.world.session();
    let scope = grantor.charged(60, 40).expect("a charge");
    let (outcome, hold) = grantor.held(&scope, "release-1", DEADLINE_DEFAULT, 40);
    assert!(matches!(outcome, Outcome::Accepted(_)), "{outcome:?}");
    assert_eq!(
        (&hold.cost, hold.settlement, hold.revision),
        (
            &Some((Id::new("iso4217", "EUR").expect("a unit"), 60)),
            Settlement::Open,
            scope.revision()
        )
    );
    assert_eq!(grantor.spent(&access, 41).0.sum, 60);

    let first = grantor.charged(40, 42).expect("a charge");
    let second = grantor.charged(40, 42).expect("a charge");
    assert!(matches!(
        grantor.held(&first, "release-2", DEADLINE_DEFAULT, 42).0,
        Outcome::Accepted(_)
    ));
    assert!(matches!(
        grantor.held(&second, "release-3", DEADLINE_DEFAULT, 42).0,
        Outcome::Conflict
    ));
    // No one settles the holds, and they stay counted past their deadlines.
    grantor.world.site.node.memory.set_clock(at(1000));
    assert_eq!(grantor.charged(1, 1000).err(), Some(Error::Spent));
    assert_eq!(grantor.spent(&access, 1000).0.sum, 100);
}

/// Contract (history `Void_bad`): a void returns the amount only with the refusal of the application as its evidence,
/// and only once. A void with no evidence refuses and keeps the amount counted. A capture after the void refuses.
#[test]
fn a_void_needs_the_refusal_of_the_application_and_returns_the_amount_once() {
    let mut grantor = Grantor::payer(pay(100, Window::Period(HOUR)), time(7200));
    let (access, _) = grantor.world.session();
    let scope = grantor.charged(100, 40).expect("a charge");
    assert!(matches!(
        grantor.held(&scope, "release-1", DEADLINE_DEFAULT, 40).0,
        Outcome::Accepted(_)
    ));

    assert_eq!(Refusal::new(b"").err(), Some(Error::Refusal));
    assert_eq!(grantor.spent(&access, 41).0.sum, 100);

    let voided = grantor
        .settled("release-1", refusal("refusal:release-1"), 42)
        .expect("a void");
    assert_eq!(voided.settlement, Settlement::Voided);
    assert_eq!(grantor.spent(&access, 43).0.sum, 0);
    let again = grantor
        .settled("release-1", refusal("refusal:release-1"), 44)
        .expect("the first void");
    assert_eq!(again, voided);
    assert_eq!(grantor.spent(&access, 45).0.sum, 0);
    assert_eq!(
        grantor.settled("release-1", Settle::Capture, 46).err(),
        Some(Error::Settled)
    );

    // The amount that the void returned serves the next operation.
    let scope = grantor.charged(100, 47).expect("a charge");
    assert!(matches!(
        grantor.held(&scope, "release-2", DEADLINE_DEFAULT, 47).0,
        Outcome::Accepted(_)
    ));
}

/// Contract (history `Capture_bad`): a capture and a void of one hold settle it once. Of the two proposals from the open
/// hold, the first that commits settles it, and the other conflicts. A capture keeps the amount as a charge.
#[test]
fn a_capture_and_a_void_of_one_hold_settle_it_once() {
    let mut grantor = Grantor::payer(pay(100, Window::Period(HOUR)), time(7200));
    let (access, _) = grantor.world.session();
    let scope = grantor.charged(70, 40).expect("a charge");
    assert!(matches!(
        grantor.held(&scope, "release-1", DEADLINE_DEFAULT, 40).0,
        Outcome::Accepted(_)
    ));

    let (_, capture) = grantor.settlement("release-1", Settle::Capture, 41).expect("a capture");
    let (_, void) = grantor
        .settlement("release-1", refusal("refusal:1"), 41)
        .expect("a void");
    let (capture, void) = (capture.expect("an open hold"), void.expect("an open hold"));
    assert!(matches!(
        grantor.world.commit((capture, Plan::default())),
        Outcome::Accepted(_)
    ));
    assert!(matches!(
        grantor.world.commit((void, Plan::default())),
        Outcome::Conflict
    ));
    let captured = grantor.hold_of("release-1").expect("the hold");
    assert_eq!(captured.settlement, Settlement::Captured);
    assert_eq!(
        grantor.settled("release-1", refusal("refusal:1"), 42).err(),
        Some(Error::Settled)
    );
    assert_eq!(grantor.settled("release-1", Settle::Capture, 43), Ok(captured));
    assert_eq!(grantor.spent(&access, 44).0.sum, 70);
}

/// Contract: the application can refuse an operation before its hold arrives, such as after a lost reply. The void
/// closes the operation identity, so the late hold refuses and counts nothing. A repeated void commits nothing, and a
/// capture refuses. With no void, a hold that arrives after its deadline refuses too.
#[test]
fn a_hold_that_arrives_after_its_void_or_its_deadline_counts_nothing() {
    let mut grantor = Grantor::payer(pay(100, Window::Period(HOUR)), time(7200));
    let (access, _) = grantor.world.session();
    let scope = grantor.charged(60, 40).expect("a charge");
    let hold = |name| {
        scope
            .hold(operation(name), Value::Null, DEADLINE_DEFAULT, at(40))
            .expect("a hold")
            .0
    };
    let (late, expired) = (hold("release-1"), hold("release-2"));

    let (held, void) = grantor
        .settlement("release-1", refusal("refusal:1"), 41)
        .expect("a void");
    assert_eq!(held, None);
    let void = (void.expect("the closure of the operation"), Plan::default());
    assert!(matches!(grantor.world.commit(void), Outcome::Accepted(_)));
    assert!(matches!(
        grantor.world.commit((late, Plan::default())),
        Outcome::Refused(transition::Error::Voided)
    ));
    assert!(matches!(
        grantor.settlement("release-1", refusal("refusal:1"), 42),
        Ok((None, None))
    ));
    assert_eq!(
        grantor.settlement("release-1", Settle::Capture, 42).err(),
        Some(Error::NoHold)
    );

    // The deadline of the hold is 99, and the scope lasts longer.
    grantor.world.site.node.memory.set_clock(at(100));
    assert!(matches!(
        grantor.world.commit((expired, Plan::default())),
        Outcome::Refused(transition::Error::Expired)
    ));
    assert_eq!(grantor.spent(&access, 100).0.sum, 0);
}

/// Contract: a void that found no hold conflicts when the hold commits first, and the repeated void returns its amount.
#[test]
fn a_void_that_races_its_hold_conflicts_and_then_returns_the_amount() {
    let mut grantor = Grantor::payer(pay(100, Window::Period(HOUR)), time(7200));
    let (access, _) = grantor.world.session();
    let scope = grantor.charged(60, 40).expect("a charge");
    let (_, void) = grantor
        .settlement("release-1", refusal("refusal:1"), 41)
        .expect("a void");
    assert!(matches!(
        grantor.held(&scope, "release-1", DEADLINE_DEFAULT, 41).0,
        Outcome::Accepted(_)
    ));
    let void = (void.expect("the closure of the operation"), Plan::default());
    assert!(matches!(grantor.world.commit(void), Outcome::Conflict));
    let voided = grantor.settled("release-1", refusal("refusal:1"), 42).expect("a void");
    assert_eq!(voided.settlement, Settlement::Voided);
    assert_eq!(grantor.spent(&access, 43).0.sum, 0);
}

/// Contract: time settles no hold. A hold stays open after its deadline, after the window of its budget, and after an
/// expiry pass, so the application still settles it after a crash and a long stop. A settled hold ends after the outcome
/// retention of the store, so the store does not grow with each operation.
#[test]
fn a_hold_stays_open_until_its_settlement_and_then_ends_after_the_retention() {
    let mut grantor = Grantor::payer(pay(100, Window::Period(PERIOD_MIN)), time(7200));
    let retention = Retention {
        audit: Duration::MAX,
        outcome: HOUR,
    };
    grantor.world.site.node.memory = grantor.world.site.node.memory.clone().with_retention(retention);
    let settles = [("release-1", Settle::Capture), ("release-2", refusal("refusal:2"))];
    let open = [("release-1", 30), ("release-2", 30)].map(|(name, cost)| {
        let scope = grantor.charged(cost, 40).expect("a charge");
        let (outcome, hold) = grantor.held(&scope, name, DEADLINE_DEFAULT, 40);
        assert!(matches!(outcome, Outcome::Accepted(_)), "{outcome:?}");
        hold
    });

    // The window of the budget ends at 89.
    grantor.world.site.node.memory.set_clock(at(600));
    grantor.expire(600);
    for ((name, settle), open) in settles.into_iter().zip(open) {
        assert_eq!(grantor.hold_of(name), Some(open));
        grantor.settled(name, settle, 600).expect("a settlement");
    }
    grantor.expire(600 + 3600);
    assert!(grantor.hold_of("release-1").is_some() && grantor.hold_of("release-2").is_some());
    grantor.expire(603 + 3600);
    assert_eq!(
        (grantor.hold_of("release-1"), grantor.hold_of("release-2")),
        (None, None)
    );
}

/// Contract: a restore can show a settled hold as open, because the journal has no entry of a hold. The application then
/// settles it again.
#[test]
fn a_hold_that_a_restore_shows_as_open_settles_again() {
    let mut grantor = Grantor::payer(pay(100, Window::Period(HOUR)), time(7200));
    let scope = grantor.charged(60, 40).expect("a charge");
    assert!(matches!(
        grantor.held(&scope, "release-1", DEADLINE_DEFAULT, 40).0,
        Outcome::Accepted(_)
    ));
    let snapshot = grantor.world.site.node.memory.snapshot();
    let captured = grantor.settled("release-1", Settle::Capture, 41).expect("a capture");

    grantor.world.site.node.memory.restore(&snapshot);
    grantor.world.site.node.driver.restore(at(50)).expect("a restore");
    grantor.world.site.node.run();
    let open = grantor.hold_of("release-1").expect("the hold");
    assert_eq!(open.settlement, Settlement::Open);
    assert_eq!(grantor.settled("release-1", Settle::Capture, 53), Ok(captured));
}

/// Contract: the deadline of a hold is at most five minutes away, and never past the end of its window or of the scope,
/// so each effect starts in its window. A deadline over the most refuses, and so does a hold whose window leaves no time.
#[test]
fn the_deadline_of_a_hold_is_at_most_five_minutes_away_and_never_past_its_window() {
    let mut grantor = Grantor::payer(pay(100, Window::Period(PERIOD_MIN)), time(7200));
    let scope = grantor.charged(10, 40).expect("a charge");
    let over = scope.hold(
        operation("release-1"),
        Value::Null,
        DEADLINE_MAX + Duration::from_secs(1),
        at(40),
    );
    assert_eq!(over.err(), Some(Error::HoldDeadline));
    // The windows are [29, 89) and [89, 149): the hold ends with its window.
    let (proposal, hold) = scope
        .hold(operation("release-1"), Value::Null, DEADLINE_MAX, at(40))
        .expect("a hold");
    assert_eq!(hold.deadline, time(89));
    assert!(matches!(
        grantor.world.commit((proposal, Plan::default())),
        Outcome::Accepted(_)
    ));

    // At 88, the latest time of the reading is 89: the window leaves no time.
    let scope = grantor.charged(10, 88).expect("a charge");
    let late = scope.hold(operation("release-2"), Value::Null, DEADLINE_DEFAULT, at(88));
    assert_eq!(late.err(), Some(Error::HoldDeadline));
}

/// Contract: one operation identity holds once. A repeated hold of the identity gives the outcome of the first, counts
/// nothing more, and the store keeps the first hold.
#[test]
fn a_repeated_hold_of_one_operation_gives_the_first_outcome_and_counts_once() {
    let mut grantor = Grantor::payer(pay(100, Window::Period(HOUR)), time(7200));
    let (access, _) = grantor.world.session();
    let scope = grantor.charged(30, 40).expect("a charge");
    let (first_outcome, first) = grantor.held(&scope, "release-1", DEADLINE_DEFAULT, 40);
    let scope = grantor.charged(30, 41).expect("a charge");
    let (outcome, _) = grantor.held(&scope, "release-1", DEADLINE_DEFAULT, 41);
    let (Outcome::Accepted(first_receipt), Outcome::Accepted(receipt)) = (first_outcome, outcome) else {
        panic!("a hold and its repeat were not both accepted");
    };
    assert_eq!(receipt.operation(), first_receipt.operation());
    assert_eq!(grantor.hold_of("release-1"), Some(first));
    assert_eq!(grantor.spent(&access, 42).0.sum, 30);
}
