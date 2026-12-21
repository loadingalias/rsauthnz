//! The decision of a stored policy beside a compiled policy, as `Auth::evaluate` gives it on the memory binding.
//!
//! `compiled` is the policy of the web example: each person may invite on the site. `tuple` decides from one tuple of
//! the stored policy, in one read. `link` decides from one link and one tuple, in two reads.

#[expect(
    dead_code,
    reason = "this benchmark uses the custody and the clock of the shared site"
)]
mod tenant;

use core::hint::black_box;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::sync::Arc;

use criterion::Criterion;
use rsauthnz::auth::{self, Auth};
use rsauthnz::authz::{Permit, Policy, Request, Requirements, Stated};
use rsauthnz::id::{Action, AuthorityVersion, Id, Principal, Resource};
use rsauthnz::transition::OperationId;
use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_policy::{By, Change, Policies, Relation, Rule, Rules, Stored, Tuple};
use tenant::{Vault, clock};

/// The output of a future of the memory binding, which is ready at its first poll.
fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
    .expect("the memory binding does no I/O")
}

/// The requirements of each decision: none, because the enforcement point states no authentication.
const NONE: Requirements = Requirements {
    user_verified: false,
    phishing_resistant: false,
    max_age: Duration::MAX,
};

/// The policy of the web example: each person may invite on the site.
struct Invitations(AuthorityVersion);

impl Policy for Invitations {
    fn version(&self) -> &AuthorityVersion {
        &self.0
    }

    fn resolve(&self, request: &Request<'_>) -> Option<Permit> {
        (*request.action == auth::invite_action() && *request.resource == auth::invite_resource()).then(|| Permit {
            principal: request.principal.clone(),
            action: request.action.clone(),
            resource: request.resource.clone(),
            version: self.0.clone(),
            requires: NONE,
            expires: Duration::MAX,
        })
    }
}

/// Commits `change` by the benchmark.
fn changed(auth: &Auth<Memory>, change: Change<'_>) {
    let host = Principal::Workload(Id::new("example", "bench").expect("an identifier"));
    let mut slot = ready(auth.slot()).expect("a slot");
    let (store, driver, random) = slot.parts();
    let operation = OperationId::random(random);
    let policies = Policies::new(auth.authority().clone(), auth.limits());
    let proposed = ready(policies.change(store, By::Host(&host), change, operation, clock(), driver));
    let (proposal, plan) = proposed.expect("a proposal");
    ready(slot.commit(proposal, plan, clock())).expect("a commit");
}

fn main() {
    let mut criterion = Criterion::default().configure_from_args();
    let mut group = criterion.benchmark_group("decision");
    let alice = Principal::Human(Id::new("example", "alice").expect("an identifier"));
    let decide = |auth: &Auth<Memory>, action: &Id<Action>, resource: &Id<Resource>| {
        ready(auth.evaluate(&alice, action, resource, Stated::default())).expect("a permit");
    };

    let vault: Arc<Vault> = Arc::default();
    let version = AuthorityVersion::new(auth::authority(), &[1]).expect("a version");
    let site = Auth::builder("https://app.example", "Example").authorization(Invitations(version));
    let compiled = ready(site.build(Memory::new(Schedule::None), &vault, clock)).expect("an auth");
    let (invite, on) = (auth::invite_action(), auth::invite_resource());
    group.bench_function("compiled", |bench| {
        bench.iter(|| {
            let _: () = decide(&compiled, &invite, &on);
            black_box(())
        })
    });

    let vault: Arc<Vault> = Arc::default();
    let site = Auth::builder("https://app.example", "Example").stored(Stored::load);
    let stored = ready(site.build(Memory::new(Schedule::None), &vault, clock)).expect("an auth");
    let relation = |name| Relation::new(name).expect("a relation");
    let (viewer, parent) = (relation("viewer"), relation("parent"));
    let read: Id<Action> = Id::new("example", "doc.read").expect("an identifier");
    let rule = |path: &[&Relation]| Rule {
        action: read.clone(),
        path: path.iter().copied().cloned().collect(),
        requires: NONE,
    };
    let rules = Rules::new(vec![rule(&[&viewer]), rule(&[&parent, &viewer])]).expect("the rules");
    changed(&stored, Change::Rules(&rules));
    let resource = |name| Id::<Resource>::new("example", name).expect("an identifier");
    let (near, far, folder) = (resource("doc-1"), resource("doc-2"), resource("folder-1"));
    for resource in [&near, &folder] {
        let tuple = Tuple {
            resource,
            relation: &viewer,
            principal: &alice,
        };
        changed(&stored, Change::Tuple(tuple, None));
    }
    let link = Change::Link {
        from: &far,
        relation: &parent,
        to: core::slice::from_ref(&folder),
    };
    changed(&stored, link);
    group.bench_function("tuple", |bench| {
        bench.iter(|| {
            let _: () = decide(&stored, &read, &near);
            black_box(())
        })
    });
    group.bench_function("link", |bench| {
        bench.iter(|| {
            let _: () = decide(&stored, &read, &far);
            black_box(())
        })
    });
    group.finish();
    criterion.final_summary();
}
