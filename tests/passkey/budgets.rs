//! The budget of a permission of a grant: the owner sets a limit for each window once, the route of each operation
//! states its cost, and the commit of the operation charges the window. In each window, the committed charges never
//! pass the limit, also with concurrent operations and after a restore.

use core::num::NonZeroU64;
use std::collections::{BTreeMap, BTreeSet};

use rsauthnz::grant::{Alone, Budget, Spent, Window, alone};
use rsauthnz::id::Unit;
use rsauthnz::store::driver::{Answer, Lookup};
use rsauthnz::transition::{Recover as _, Recovery};
use rsauthnz_conformance::suite::Fault;

use super::child::allowance;
use super::*;

const HOUR: Duration = Duration::from_secs(3600);
const TEN_MINUTES: Window = Window::Period(Duration::from_secs(600));

fn eur() -> Id<Unit> {
    Id::new("iso4217", "EUR").expect("an identifier")
}

/// The payments from `acct-1` with a budget of `limit` cents of `unit` in each `window`, and the approval `approval`.
fn pay_in(unit: Id<Unit>, limit: u64, window: Window, approval: Approval) -> Permission {
    let budget = Budget::new(unit, NonZeroU64::new(limit).expect("a limit"), window);
    Permission {
        approval,
        budget: Some(budget),
        ..permission("acct-1", "pay")
    }
}

/// The payments from `acct-1` with a budget of `limit` cents of EUR in each `window`, and no approval mark.
pub(super) fn pay(limit: u64, window: Window) -> Permission {
    pay_in(eur(), limit, window, Approval::NotRequired)
}

impl Grantor {
    /// The grantor whose alice also holds the payments from `acct-1`.
    pub(super) fn bank() -> Self {
        let mut grantor = Self::new();
        grantor.policy.held.push((resource("acct-1"), action("pay")));
        grantor
    }

    /// The grantor of [`Self::bank`] whose alice granted `granted` to her agent at 30, until `deadline`. The windows of
    /// its budget start at 29, the earliest time of the reading of the issue.
    pub(super) fn payer(granted: Permission, deadline: Duration) -> Self {
        let mut grantor = Self::bank();
        let (_, fresh) = grantor.world.session();
        grantor.issue(&fresh, &[granted], deadline, 30);
        grantor
    }

    /// The scope of a payment of the agent at `seconds`, with the charge of `cost` cents of `unit`.
    fn charged_in(&mut self, unit: &Id<Unit>, cost: u64, seconds: u64) -> Result<Granted, Error> {
        let mut scope = self.check(API, "acct-1", "pay", seconds)?;
        let charge = scope.charge(&mut self.world.site.node.memory, unit, cost, at(seconds));
        ready(charge).map_err(refused)?;
        Ok(scope)
    }

    /// The scope of a payment of the agent at `seconds`, with the charge of `cost` cents of EUR.
    pub(super) fn charged(&mut self, cost: u64, seconds: u64) -> Result<Granted, Error> {
        self.charged_in(&eur(), cost, seconds)
    }

    /// The commit of the payment `name` of `scope` at `seconds`: the charge alone, as before an effect outside the
    /// store.
    pub(super) fn paid(&mut self, scope: &Granted, name: &str, seconds: u64) -> Outcome {
        let operation = OperationId::new(name.as_bytes()).expect("an operation identity");
        let proposal = scope.propose(operation, Value::Null, at(seconds)).expect("a proposal");
        self.world.commit((proposal, Plan::default()))
    }

    /// The current window of the budget of the payments, and the budget, on the active-access page of the human of
    /// `access` at `seconds`.
    pub(super) fn spent(&mut self, access: &Access, seconds: u64) -> (Spent, Budget) {
        let grant = self.list(access, seconds).pop().expect("the grant");
        let budget = grant.permissions[0].budget.clone().expect("a budget");
        (grant.spent.into_iter().next().expect("the window"), budget)
    }
}

/// The window of the payments from `start` to `end`, which spent `sum`.
fn window(start: Duration, end: Duration, sum: u64) -> Spent {
    Spent {
        resource: resource("acct-1"),
        action: action("pay"),
        start,
        end,
        sum,
    }
}

/// Contract: of two operations that each need the last units of a window, one commits and one conflicts, because each
/// commit reads the window record at the version that its check read. The active-access page gives the limit, the
/// window, and the spent sum.
#[test]
fn of_two_operations_that_each_need_the_last_units_one_commits_and_one_conflicts() {
    let mut grantor = Grantor::payer(pay(100, Window::Period(HOUR)), time(7200));
    let (access, _) = grantor.world.session();
    let scope = grantor.charged(60, 40).expect("a charge");
    assert!(matches!(grantor.paid(&scope, "pay-1", 40), Outcome::Accepted(_)));

    let first = grantor.charged(40, 41).expect("a charge");
    let second = grantor.charged(40, 41).expect("a charge");
    assert!(matches!(grantor.paid(&first, "pay-2", 41), Outcome::Accepted(_)));
    assert!(matches!(grantor.paid(&second, "pay-3", 41), Outcome::Conflict));

    let (spent, budget) = grantor.spent(&access, 42);
    assert_eq!(spent, window(time(29), time(29) + HOUR, 100));
    assert_eq!((budget.limit.get(), budget.window), (100, Window::Period(HOUR)));
}

/// Contract: an operation of a permission with a budget states its cost. The check refuses a cost over the rest of the
/// window, or in another unit, before any effect, and charges nothing.
#[test]
fn an_operation_states_its_cost_and_a_cost_over_the_rest_refuses_before_any_effect() {
    let mut grantor = Grantor::payer(pay(100, Window::Period(HOUR)), time(7200));
    let (access, _) = grantor.world.session();
    let scope = grantor.check(API, "acct-1", "pay", 40).expect("a use");
    let operation = OperationId::new(b"pay-1").expect("an operation identity");
    assert_eq!(
        scope.propose(operation, Value::Null, at(40)).err(),
        Some(transition::Error::Cost)
    );
    assert_eq!(grantor.charged(101, 40).err(), Some(Error::Spent));
    let usd = Id::new("iso4217", "USD").expect("an identifier");
    assert_eq!(grantor.charged_in(&usd, 1, 40).err(), Some(Error::Unit));
    assert_eq!(grantor.spent(&access, 41).0.sum, 0);

    let scope = grantor.charged(100, 42).expect("a charge");
    assert!(matches!(grantor.paid(&scope, "pay-2", 42), Outcome::Accepted(_)));
    assert_eq!(grantor.spent(&access, 43).0.sum, 100);
}

/// Contract: the commit of a charge ends at the end of its window, by the clock of the binding, so no commit charges a
/// window that ended. The next window has the full limit.
#[test]
fn a_commit_after_the_end_of_its_window_refuses_by_the_clock_of_the_binding() {
    let mut grantor = Grantor::payer(pay(100, Window::Period(PERIOD_MIN)), time(7200));
    let (access, _) = grantor.world.session();
    // The windows are [29, 89) and [89, 149). The earliest time of the reading at 85 is in the first.
    let scope = grantor.charged(100, 85).expect("a charge");
    grantor.world.site.node.memory.set_clock(at(89));
    assert!(matches!(
        grantor.paid(&scope, "pay-1", 85),
        Outcome::Refused(transition::Error::Expired)
    ));

    grantor.world.site.node.memory.set_clock(at(95));
    let scope = grantor.charged(100, 95).expect("a charge");
    assert!(matches!(grantor.paid(&scope, "pay-2", 95), Outcome::Accepted(_)));
    assert_eq!(grantor.spent(&access, 96).0, window(time(89), time(149), 100));
}

/// Contract: a change of the limit keeps the windows and what each one spent. A new unit starts a new budget, and so
/// does a new grant after a revocation.
#[test]
fn a_change_of_the_limit_keeps_the_spent_sum_and_a_new_unit_or_grant_starts_a_new_budget() {
    let mut grantor = Grantor::payer(pay(100, Window::Period(HOUR)), time(7200));
    let scope = grantor.charged(60, 40).expect("a charge");
    assert!(matches!(grantor.paid(&scope, "pay-1", 40), Outcome::Accepted(_)));

    let (access, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[pay(200, Window::Period(HOUR))], time(7200), 50);
    let (spent, budget) = grantor.spent(&access, 51);
    assert_eq!((spent.sum, budget.limit.get(), budget.since()), (60, 200, time(29)));
    assert_eq!(grantor.charged(141, 52).err(), Some(Error::Spent));

    let usd = Id::new("iso4217", "USD").expect("an identifier");
    let dollars = pay_in(usd, 200, Window::Period(HOUR), Approval::NotRequired);
    grantor.issue(&fresh, &[dollars], time(7200), 60);
    assert_eq!(grantor.spent(&access, 61).0, window(time(59), time(59) + HOUR, 0));

    let (proposal, plan) = grantor.revocation(&access, 70).expect("a revocation");
    assert!(matches!(grantor.world.commit((proposal, plan)), Outcome::Accepted(_)));
    assert_eq!(grantor.charged(1, 71).err(), Some(Error::NoGrant));
    grantor.issue(&fresh, &[pay(200, Window::Period(HOUR))], time(7200), 80);
    assert_eq!(grantor.spent(&access, 81).0, window(time(79), time(79) + HOUR, 0));
}

/// Contract: a change of the deadline keeps what the current window spent, until the end of the window under the new
/// deadline. So expiry keeps the record of a window that the change makes the last one, and of one that was the last.
#[test]
fn a_change_of_the_deadline_keeps_what_the_current_window_spent_until_its_new_end() {
    // The first window starts at 29. Its end moves from 629 to 680, and from 300 to 629.
    for (before, after, end) in [(7_200, 680, 680), (300, 7_200, 629)] {
        let mut grantor = Grantor::payer(pay(100, TEN_MINUTES), time(before));
        let (access, fresh) = grantor.world.session();
        let scope = grantor.charged(100, 40).expect("a charge");
        assert!(matches!(grantor.paid(&scope, "pay-1", 40), Outcome::Accepted(_)));

        grantor.issue(&fresh, &[pay(100, TEN_MINUTES)], time(after), 50);
        grantor.expire(end - 10);
        assert_eq!(grantor.spent(&access, end - 10).0, window(time(29), time(end), 100));
        assert_eq!(grantor.charged(1, end - 10).err(), Some(Error::Spent));
    }
}

/// Contract: an agent that takes all that it can with no approval, from any time to the deadline, gets exactly the
/// amount of [`alone`] at that time. A rest of less than a minute before the deadline is a part of the last window.
#[test]
fn an_agent_that_takes_all_that_it_can_gets_exactly_the_stated_amount() {
    // The windows start at 29, and the first one spent 60. Five windows and 59 s are five windows, and with 60 s there
    // are six.
    for (rest, from, most) in [(59, 40, 440), (60, 700, 500)] {
        let deadline = 29 + 5 * 600 + rest;
        let mut grantor = Grantor::payer(pay(100, TEN_MINUTES), time(deadline));
        let (access, _) = grantor.world.session();
        let scope = grantor.charged(60, 35).expect("a charge");
        assert!(matches!(grantor.paid(&scope, "pay-1", 35), Outcome::Accepted(_)));

        let stated = grantor.listed(&access, from).pop().expect("the agent").alone;
        let most = BTreeMap::from([(eur(), most)]);
        assert_eq!(stated.expect("a grant of the owner").most, most);
        let mut taken = 0;
        for seconds in (from..deadline - 2).step_by(150).chain([deadline - 2]) {
            grantor.world.site.node.memory.set_clock(at(seconds));
            for cost in [100, 40, 1] {
                let Ok(scope) = grantor.charged(cost, seconds) else {
                    continue;
                };
                let paid = grantor.paid(&scope, &format!("pay-{seconds}-{cost}"), seconds);
                assert!(matches!(paid, Outcome::Accepted(_)));
                taken += u128::from(cost);
            }
        }
        assert_eq!(BTreeMap::from([(eur(), taken)]), most);
    }
}

/// Contract: the amount of all agents of an owner has each budget one time, also with a threshold, because many small
/// operations reach its limit. It names a permission with no limit, and not one whose operations each need an approval.
/// A child charges the budget of its parent, so it adds nothing and has no amount of its own.
#[test]
fn the_amount_of_all_agents_has_each_budget_one_time_and_names_each_permission_with_no_limit() {
    let mut grantor = Grantor::bank();
    grantor.policy.held.push((resource("repo-x"), action("repo.tag")));
    let parent = grantor.agent.started.agent.clone();
    let (access, fresh) = grantor.world.session();
    let pays = |limit| pay_in(eur(), limit, Window::Grant, Approval::Above(20));
    let asks = Permission {
        approval: Approval::Required,
        ..permission("repo-x", "repo.tag")
    };
    let granted = [pays(100), permission("repo-x", "repo.read"), asks];
    grantor.delegate(&fresh, &granted, allowance(1, 1), 30);
    let child = grantor.child(&parent, 2, 5, &[pays(80)], None, 1, 31).expect("a child");

    let listed = grantor.listed(&access, 40);
    let grants = listed.iter().filter_map(|listed| listed.grant.as_ref());
    let all = Alone {
        most: BTreeMap::from([(eur(), 100)]),
        unlimited: BTreeSet::from([(action("repo.read"), resource("repo-x"))]),
    };
    assert_eq!(alone(grants, time(40)), all);
    let own = |agent: &Id<_>| {
        &listed
            .iter()
            .find(|listed| listed.identity.agent == *agent)
            .expect("it")
            .alone
    };
    assert_eq!((own(&parent), own(&child)), (&Some(all), &None));
}

/// Contract: a budget of the whole grant spends once over each extension of the grant. The change moves the end of its
/// window record, so expiry at the previous deadline keeps what it spent.
#[test]
fn an_extension_keeps_what_a_budget_of_the_whole_grant_spent() {
    let mut grantor = Grantor::payer(pay(100, Window::Grant), time(600));
    let (access, _) = grantor.world.session();
    let scope = grantor.charged(60, 40).expect("a charge");
    assert!(matches!(grantor.paid(&scope, "pay-1", 40), Outcome::Accepted(_)));

    let (_, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[pay(100, Window::Grant)], time(7200), 100);
    grantor.expire(700);
    assert_eq!(grantor.spent(&access, 700).0, window(time(29), time(7200), 60));
    assert_eq!(grantor.charged(41, 701).err(), Some(Error::Spent));
}

/// Contract: a restore from an older snapshot can lose charges whose effects stay in the world. So each window that
/// started before the replay floor of the restore refuses each charge until it ends, and the next window has the full
/// limit.
#[test]
fn after_a_restore_the_open_window_refuses_each_charge_and_the_next_window_has_its_full_limit() {
    let mut grantor = Grantor::payer(pay(100, Window::Period(HOUR)), time(7200));
    let (access, _) = grantor.world.session();
    let snapshot = grantor.world.site.node.memory.snapshot();
    let scope = grantor.charged(100, 40).expect("a charge");
    assert!(matches!(grantor.paid(&scope, "pay-1", 40), Outcome::Accepted(_)));

    grantor.world.site.node.memory.restore(&snapshot);
    grantor.world.site.node.driver.restore(at(50)).expect("a restore");
    grantor.world.site.node.run();
    assert_eq!(grantor.spent(&access, 53).0.sum, 0);
    assert_eq!(grantor.charged(1, 53).err(), Some(Error::Restored));

    let scope = grantor.charged(100, 3_640).expect("a charge");
    assert!(matches!(grantor.paid(&scope, "pay-2", 3_640), Outcome::Accepted(_)));
}

/// Contract: a new budget starts after the replay floor of the last restore, so no window of it refuses each charge for
/// its whole length. An issue before the floor passes proposes again.
#[test]
fn a_new_budget_starts_after_the_replay_floor_of_a_restore() {
    let mut grantor = Grantor::bank();
    let (_, fresh) = grantor.world.session();
    let snapshot = grantor.world.site.node.memory.snapshot();
    grantor.world.site.node.memory.restore(&snapshot);
    grantor.world.site.node.driver.restore(at(100)).expect("a restore");
    grantor.world.site.node.run();

    // The floor is at 102: the estimate of the restore and twice its bound.
    let early = grantor.propose(&fresh, &[pay(100, Window::Grant)], time(7200), 103);
    assert_eq!(early.as_ref().err(), Some(&Error::Floor));
    assert_eq!(Error::Floor.recovery(), Recovery::Wait);
    // The restore ended the session, so its human signs in again.
    let site = &mut grantor.world.site;
    let opened = site.signed_in_with(&grantor.world.passkey, 105);
    let fresh = site.fresh_of(&opened, 106);
    grantor.issue(&fresh, &[pay(100, Window::Grant)], time(7200), 107);
    let scope = grantor.charged(100, 108).expect("a charge");
    assert!(matches!(grantor.paid(&scope, "pay-1", 108), Outcome::Accepted(_)));
}

/// Contract: a lost reply of a charge is an unknown outcome. The lookup of its operation identity finds its one charge,
/// and nothing charges it again.
#[test]
fn a_lost_reply_finds_its_one_charge_through_the_operation_identity() {
    let mut grantor = Grantor::payer(pay(100, Window::Period(HOUR)), time(7200));
    let (access, _) = grantor.world.session();
    let scope = grantor.charged(60, 40).expect("a charge");
    let operation = OperationId::new(b"pay-1").expect("an operation identity");
    let proposal = scope.propose(operation, Value::Null, at(40)).expect("a proposal");
    let operation = proposal.operation().clone();
    let node = &mut grantor.world.site.node;
    node.memory.inject_application(Fault::LostResponse);
    assert!(matches!(node.commit(proposal, Plan::default()), Outcome::Unknown(_)));
    node.start();
    let ticket = node.driver.lookup(operation).expect("a lookup");
    node.run();
    assert!(matches!(
        node.driver.take(ticket),
        Some(Answer::Lookup(Lookup::Committed(_)))
    ));
    assert_eq!(grantor.spent(&access, 41).0.sum, 60);
    assert_eq!(grantor.charged(41, 42).err(), Some(Error::Spent));
}

/// Contract: a route whose effect is outside the store commits the charge alone, with its audit, before the effect, so a
/// failed effect keeps its charge. The audit keeps the unit and the cost.
#[test]
fn a_charge_alone_commits_before_the_effect_and_its_audit_keeps_the_cost() {
    let mut grantor = Grantor::payer(pay(100, Window::Period(HOUR)), time(7200));
    let (access, _) = grantor.world.session();
    let scope = grantor.charged(40, 40).expect("a charge");
    assert!(matches!(grantor.paid(&scope, "pay-1", 40), Outcome::Accepted(_)));
    // The effect runs now, and fails: nothing undoes the charge.
    assert_eq!(grantor.spent(&access, 41).0.sum, 40);

    let record = grantor.world.site.node.audit(b"pay-1").expect("the audit record");
    let value = cbor::decode(&record.data, Limits::default()).expect("an audit form");
    let Value::Array(items) = &value else {
        panic!("an audit form");
    };
    let unit = eur();
    assert_eq!(
        items.get(6),
        Some(&Value::Array(vec![unit.to_cbor(), Value::Unsigned(40)]))
    );
}
