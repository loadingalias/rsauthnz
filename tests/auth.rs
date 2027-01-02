//! The short path: the pool of commit drivers of an `Auth`, its generators, its clock, and its site secret.

#[path = "passkey/authenticator.rs"]
#[expect(dead_code, reason = "the short path uses a part of the test authenticator")]
mod authenticator;
#[path = "support/budget.rs"]
mod budget;
#[path = "support/clock.rs"]
mod clock;
#[path = "support/credential.rs"]
#[expect(dead_code, reason = "the short path uses the keys of the credential helpers")]
mod credential;
#[path = "support/erasure.rs"]
mod erasure;
#[path = "support/held.rs"]
mod held;
#[path = "support/lost.rs"]
mod lost;
#[path = "support/person.rs"]
mod person;
#[path = "support/revocation.rs"]
mod revocation;
#[path = "../bench/tenant.rs"]
#[expect(dead_code, reason = "the budget has a clock of its own")]
mod tenant;
#[path = "support/vault.rs"]
mod vault;

use core::num::NonZeroUsize;
use core::pin::{Pin, pin};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::sync::Arc;

use rsauthnz::account::Name;
use rsauthnz::agent::{Enrollment, Loopback};
use rsauthnz::auth::{Admission, Auth, Error};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::Custody;
use rsauthnz::passkey::{Assertion, Response};
use rsauthnz::recovery::Code;
use rsauthnz::session::{IDENTIFIER_CHARS, Identifier, Opened};
use rsauthnz::store::driver::TURN_PATIENCE;
use rsauthnz::store::{Journal, Kind, Store};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::Recovery;
use rsauthnz_conformance::memory::{self, Memory, Schedule};
use rsauthnz_conformance::suite::{Fault, Subject as _};
use rscrypto::ChaCha20Rng;

use authenticator::{Get, Passkey, Registration};
use clock::{Clock, START};
use held::Held;
use vault::Vault;

const ORIGIN: &str = "https://app.example";
const RP_ID: &str = "app.example";

/// The output of a future that is ready at its first poll.
fn ready<T>(future: impl Future<Output = T>) -> T {
    let Poll::Ready(output) = pin!(future).poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("the future waits");
    };
    output
}

/// One poll of `future`: its output, or `None` while it waits.
fn poll<T>(future: &mut Pin<Box<dyn Future<Output = T> + '_>>) -> Option<T> {
    match future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

/// The `Auth` of the site on `store` with `drivers` drivers, `admission`, the secret of `custody`, and the root seed
/// `seed`.
fn build<S: Store + Journal + Clone>(
    store: S,
    custody: &dyn Custody,
    clock: &Clock,
    drivers: usize,
    admission: Admission,
    seed: u8,
) -> Result<Auth<S>, Error<<S as Store>::Error>> {
    let builder = Auth::builder(ORIGIN, "Example")
        .drivers(NonZeroUsize::new(drivers).expect("a driver"))
        .admission(admission)
        .random(ChaCha20Rng::from_seed([seed; 32]));
    ready(builder.build(store, custody, clock.reading()))
}

/// The memory binding that reads the clock of the test at each commit with a deadline.
fn memory(clock: &Clock) -> Memory {
    Memory::new(Schedule::None).with_clock(Arc::new(clock.reading()))
}

/// The sign-up options of `name`.
fn sign_up<'a, S: Store + Journal + Clone>(auth: &'a Auth<S>, name: &str) -> Pin<Box<dyn Future<Output = bool> + 'a>> {
    let name = Name::new(name).expect("a name");
    Box::pin(async move { auth.sign_up_options(&name).await.is_ok() })
}

/// Contract: a pool of two drivers commits two requests at one time, and a read runs while both commits wait on the
/// store.
#[test]
fn two_concurrent_commits_on_a_pool_of_two_both_commit_while_a_read_runs() {
    let clock = Clock::new();
    let store = Held::new(memory(&clock));
    let auth = build(
        store.clone(),
        &Vault::default(),
        &clock,
        2,
        rsauthnz::auth::ADMISSION,
        1,
    )
    .expect("an auth");
    store.pass(0);
    let (mut alice, mut bob) = (sign_up(&auth, "alice"), sign_up(&auth, "bob"));
    assert_eq!(poll(&mut alice), None);
    assert_eq!(poll(&mut bob), None);
    assert_eq!(store.arrived(), 2, "each commit reached the store");

    let stranger = Identifier::parse(&[b'A'; IDENTIFIER_CHARS]).expect("an identifier");
    assert_eq!(ready(auth.session(&stranger)).err(), Some(Error::SignedOut));

    store.open();
    assert_eq!(poll(&mut alice), Some(true));
    assert_eq!(poll(&mut bob), Some(true));
}

/// Contract: a request that finds no free driver and no place in the queue refuses with overload, and commits
/// nothing. Each waiting request commits when the store answers.
#[test]
fn a_request_after_the_last_waiting_place_refuses_with_overload() {
    let clock = Clock::new();
    let store = Held::new(memory(&clock));
    let admission = Admission {
        waiting_max: 2,
        ..rsauthnz::auth::ADMISSION
    };
    let auth = build(store.clone(), &Vault::default(), &clock, 1, admission, 1).expect("an auth");
    store.pass(0);
    let mut waiting = vec![
        sign_up(&auth, "first"),
        sign_up(&auth, "second"),
        sign_up(&auth, "third"),
    ];
    for request in &mut waiting {
        assert_eq!(poll(request), None);
    }
    let name = Name::new("late").expect("a name");
    assert_eq!(ready(auth.sign_up_options(&name)).err(), Some(Error::Overload));

    store.open();
    for mut request in waiting {
        assert_eq!(poll(&mut request), Some(true));
    }
    assert!(ready(auth.sign_up_options(&name)).is_ok(), "the refused name is free");
}

/// Contract: a page that loads after a renewal sends its requests with the new cookie at one time, and the site serves
/// each one, also when the store fails a commit. A late use of an earlier cookie ends the session, also when the store
/// fails that commit.
#[test]
fn each_request_with_a_new_cookie_serves_at_one_time_and_after_a_failed_commit() {
    let clock = Clock::new();
    let store = Held::new(memory(&clock));
    let auth = build(
        store.clone(),
        &Vault::default(),
        &clock,
        2,
        rsauthnz::auth::ADMISSION,
        1,
    )
    .expect("an auth");
    clock.advance(10);
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 0xa1);
    ready(erasure::sign_up(&auth, &Name::new("alice").expect("a name"), &passkey));
    let first = sign_in(&auth, &passkey, "alice").session;
    let renewed = |identifier: &Identifier| {
        clock.advance(30 * 60);
        let (access, _) = ready(auth.session(identifier)).expect("the session");
        ready(auth.renew(&access)).expect("a new cookie")
    };

    let second = renewed(first.identifier());
    store.pass(0);
    let mut requests: [Pin<Box<dyn Future<Output = _>>>; 2] = [
        Box::pin(auth.session(second.identifier())),
        Box::pin(auth.session(second.identifier())),
    ];
    assert!(requests.iter_mut().all(|request| poll(request).is_none()));
    assert_eq!(store.arrived(), 2, "each request commits the first use");
    store.open();
    for request in &mut requests {
        assert!(poll(request).is_some_and(|served| served.is_ok()));
    }

    let third = renewed(second.identifier());
    store.inner.inject_application(Fault::CrashBeforeCommit);
    ready(auth.session(third.identifier())).unwrap();
    clock.advance(60);
    store.inner.inject_application(Fault::CrashBeforeCommit);
    for ended in [&second, &third] {
        assert_eq!(ready(auth.session(ended.identifier())).err(), Some(Error::SignedOut));
    }
}

/// Contract: two pages of a person that open the link of a program at one time, as after a double click, each show its
/// request.
#[test]
fn two_pages_with_one_user_code_at_one_time_each_show_the_request() {
    let clock = Clock::new();
    let store = Held::new(memory(&clock));
    let auth = build(
        store.clone(),
        &Vault::default(),
        &clock,
        2,
        rsauthnz::auth::ADMISSION,
        1,
    )
    .expect("an auth");
    clock.advance(10);
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 0xa1);
    ready(erasure::sign_up(&auth, &Name::new("alice").expect("a name"), &passkey));
    let session = sign_in(&auth, &passkey, "alice").session;
    let (access, _) = ready(auth.session(session.identifier())).expect("the session");
    let enrollment = Enrollment {
        key: Box::new(credential::keypair(1).0),
        name: "ward".into(),
        loopback: Some(Loopback::parse("http://127.0.0.1:4000/").expect("an address")),
        bootstrap: None,
    };
    let (started, _) = ready(auth.agent_enroll(&enrollment, None)).expect("a request");

    store.pass(0);
    let mut pages: [Pin<Box<dyn Future<Output = _>>>; 2] = [
        Box::pin(auth.agent_request(&access, &started.code)),
        Box::pin(auth.agent_request(&access, &started.code)),
    ];
    assert!(pages.iter_mut().all(|page| poll(page).is_none()));
    assert_eq!(store.arrived(), 2, "each page commits its check");
    store.open();
    for page in &mut pages {
        assert_eq!(
            poll(page).map(|shown| shown.map(|request| request.name)),
            Some(Ok("ward".into()))
        );
    }
}

/// Contract: a request that stops while the store works on its commit, as when its client disconnects, leaves the
/// outcome of that commit unknown. The store never gets that commit again, and the next request on the same driver
/// commits.
#[test]
fn a_commit_whose_request_stops_never_reaches_the_store_again() {
    let clock = Clock::new();
    let store = Held::new(memory(&clock));
    let auth = build(
        store.clone(),
        &Vault::default(),
        &clock,
        1,
        rsauthnz::auth::ADMISSION,
        1,
    )
    .expect("an auth");
    store.pass(0);
    let mut stopped = sign_up(&auth, "alice");
    assert_eq!(poll(&mut stopped), None);
    assert_eq!(store.arrived(), 1, "the commit reached the store");
    drop(stopped);

    store.open();
    assert!(ready(sign_up(&auth, "bob")), "the next request on the driver commits");
    let sent = store.sent();
    let mut once = sent.clone();
    once.sort();
    once.dedup();
    assert_eq!(once.len(), sent.len(), "a commit reached the store twice");
}

/// Contract: the build refuses a clock whose reading has no bound, before it does any work.
#[test]
fn a_clock_with_no_bound_refuses_at_build() {
    let vault = Vault::default();
    let unbounded = || Reading::new(Duration::from_secs(START), None, ReadingSource::SystemClock);
    let build = Auth::builder(ORIGIN, "Example").build(Memory::new(Schedule::None), &vault, unbounded);
    assert_eq!(ready(build).err(), Some(Error::Clock));
    assert!(vault.0.lock().expect("the vault").is_empty(), "no secret");
}

/// Contract: the drivers of a pool and the requests draw distinct streams from one root.
#[test]
fn the_drivers_and_the_requests_of_one_root_draw_distinct_streams() {
    let clock = Clock::new();
    let auth = build(
        memory(&clock),
        &Vault::default(),
        &clock,
        2,
        rsauthnz::auth::ADMISSION,
        1,
    )
    .expect("an auth");
    let mut first = ready(auth.slot()).expect("a driver");
    let mut second = ready(auth.slot()).expect("the second driver");
    assert_ne!(first.parts().2.next_u64(), second.parts().2.next_u64());
    let (mut one, mut two) = (auth.random().expect("a generator"), auth.random().expect("a generator"));
    assert_ne!(one.next_u64(), two.next_u64());
}

/// Contract: in a copy of the process that a fork made, each draw of an `Auth` refuses, so the child never repeats a
/// value of its parent. The parent still draws.
#[cfg(unix)]
#[test]
fn a_draw_after_a_fork_refuses() {
    #[expect(
        unsafe_code,
        reason = "the system ABI of a fork, its wait, and the exit of its child"
    )]
    unsafe extern "C" {
        fn fork() -> i32;
        fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        safe fn _exit(status: i32) -> !;
    }
    let clock = Clock::new();
    let auth = build(
        memory(&clock),
        &Vault::default(),
        &clock,
        1,
        rsauthnz::auth::ADMISSION,
        1,
    )
    .expect("an auth");
    // SAFETY: the child makes no allocation and takes no lock that another thread can hold: it reads atomics,
    // compares, and exits.
    #[expect(unsafe_code, reason = "a fork of the test process")]
    let child = unsafe { fork() };
    assert!(child >= 0, "a fork");
    if child == 0 {
        let refused = matches!(auth.random(), Err(Error::Fork)) && matches!(ready(auth.slot()), Err(Error::Fork));
        _exit(if refused { 0 } else { 1 });
    }
    let mut status = 0;
    // SAFETY: `child` is the process of the fork, and `status` is a valid place.
    #[expect(unsafe_code, reason = "the wait for the child of the fork")]
    let waited = unsafe { waitpid(child, &raw mut status, 0) };
    assert_eq!(waited, child);
    assert_eq!(status, 0, "the child refused each draw");
    assert!(auth.random().is_ok(), "the parent draws");
}

/// Contract: two servers with one custody on one store derive one challenge key, so a sign-in that starts on one
/// server finishes on the other. A server with another site secret refuses at build.
#[test]
fn two_servers_with_one_custody_finish_each_others_challenges_and_another_secret_refuses() {
    let clock = Clock::new();
    let store = memory(&clock);
    let vault = Vault::default();
    let first = build(store.clone(), &vault, &clock, 1, rsauthnz::auth::ADMISSION, 1).expect("the first server");
    let second = build(store.clone(), &vault, &clock, 1, rsauthnz::auth::ADMISSION, 2).expect("the second server");
    clock.advance(10);

    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let options = ready(first.sign_up_options(&Name::new("alice").expect("a name"))).expect("options");
    let json = Registration::new(&passkey, RP_ID, ORIGIN, authenticator::challenge(&options)).json();
    ready(second.sign_up(&Response::parse(&json).expect("a response"))).expect("the sign-up on the second server");

    let options = second.sign_in_options().expect("sign-in options");
    let json = Get::new(
        &passkey,
        RP_ID,
        ORIGIN,
        authenticator::challenge(&options),
        user_id_of(&first, "alice"),
    )
    .json();
    let opened = ready(first.sign_in(Assertion::parse(&json).expect("an assertion"), None)).expect("a sign-in");
    ready(second.session(opened.session.identifier())).unwrap();

    let other = build(store, &Vault::default(), &clock, 1, rsauthnz::auth::ADMISSION, 3);
    assert_eq!(other.err(), Some(Error::Secret));
}

/// Contract: a sign-in on one server that advances the signature counter of a passkey that another server wrote last
/// commits at once, and writes a version above the one that it replaces. Its server started first, so each of its
/// earlier stamps is below the stamps of the other server.
#[test]
fn a_sign_in_on_one_server_advances_a_passkey_that_the_other_server_wrote_last() {
    let clock = Clock::new();
    let store = memory(&clock);
    let vault = Vault::default();
    let first = build(store.clone(), &vault, &clock, 1, rsauthnz::auth::ADMISSION, 1).expect("the first server");
    let second = build(store, &vault, &clock, 1, rsauthnz::auth::ADMISSION, 2).expect("the second server");
    clock.advance(10);
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let name = Name::new("alice").expect("a name");
    ready(erasure::sign_up(&second, &name, &passkey));
    let version = || {
        let rp = first.relying_party();
        let account = ready(rp.find(&mut first.store(), &name))
            .expect("a read")
            .expect("the account");
        let passkeys = ready(rp.passkeys(&mut first.store(), &account.handle())).expect("the passkeys");
        let record = ready(Store::read(&mut first.store(), passkeys[0].key()))
            .expect("a read")
            .expect("the passkey");
        record.version
    };
    let written = version();

    let options = first.sign_in_options().expect("sign-in options");
    let mut get = Get::new(
        &passkey,
        RP_ID,
        ORIGIN,
        authenticator::challenge(&options),
        user_id_of(&first, "alice"),
    );
    get.sign_count = 1;
    ready(first.sign_in(Assertion::parse(&get.json()).expect("an assertion"), None)).expect("a sign-in at once");
    assert_eq!(version().compare(&written), Ok(core::cmp::Ordering::Greater));
}

/// Contract: the memory binding keeps the promises of an erasure.
#[test]
fn an_erasure_deletes_the_person_from_the_store_also_after_a_restore() {
    ready(erasure::journey(Memory::new(Schedule::None)));
}

/// Contract: the memory binding keeps the promises of the replacement of lost site keys.
#[test]
fn a_site_starts_again_after_the_loss_of_its_keys_also_after_a_restore() {
    ready(lost::journey(Memory::new(Schedule::None)));
}

/// Contract: a replacement of a lost site secret that stops at any commit continues at the next call, also after a call with
/// another custody. After each stop, a start refuses, or each person signs in and has one name record. That also holds for
/// a server with the lost secret.
#[test]
fn a_replacement_of_a_lost_site_secret_continues_after_a_stop_at_any_commit() {
    let names = Kind::Name.key(&[]).expect("a prefix");
    for commits in 0.. {
        let clock = Clock::new();
        let mut store = Held::new(memory(&clock));
        let [lost, first, second] = [(); 3].map(|()| Vault::default());
        let server = |store: &Held<Memory>, custody: &Vault, seed| {
            build(store.clone(), custody, &clock, 1, rsauthnz::auth::ADMISSION, seed)
        };
        let auth = server(&store, &lost, 1).expect("the site");
        clock.advance(10);
        ready(lost::sign_up_each(&auth));
        let mut stops = 0;
        for (seed, custody, commits) in [(2, &first, commits), (3, &second, commits), (4, &first, usize::MAX)] {
            store.pass(commits);
            let builder = Auth::builder(ORIGIN, "Example").random(ChaCha20Rng::from_seed([seed; 32]));
            let run = builder.replace_lost_keys(store.clone(), custody, clock.reading());
            let mut run: Pin<Box<dyn Future<Output = _>>> = Box::pin(run);
            let done = poll(&mut run).map(|auth| drop(auth.expect("the replacement")));
            drop(run);
            store.open();
            clock.advance(TURN_PATIENCE.as_secs() + 10);
            let serves = [(custody, seed + 10), (&lost, seed + 20)].map(|(custody, seed)| {
                let auth = match server(&store, custody, seed) {
                    Ok(auth) => auth,
                    Err(refused) => {
                        assert_eq!(refused, Error::Secret, "after {commits} commits");
                        return false;
                    }
                };
                clock.advance(10);
                ready(lost::keeps_each(&auth));
                let page = NonZeroUsize::new(100).expect("a page");
                let names = ready(store.range(&names, None, page)).expect("the names");
                assert_eq!(names.len(), lost::PERSONS, "after {commits} commits");
                true
            });
            assert!(done.is_none() || serves == [true, false], "after {commits} commits");
            stops += usize::from(done.is_none());
        }
        if stops == 0 {
            break;
        }
    }
}

/// Contract: the memory binding keeps the promise of the revocation of an agent that asks.
#[test]
fn an_agent_that_asks_cannot_delay_its_own_end() {
    ready(revocation::journey(Memory::new(Schedule::None)));
}

/// Contract: the memory binding keeps the promise of the parallel operations of one budget.
#[test]
fn each_parallel_operation_of_one_budget_commits_while_the_budget_has_room() {
    ready(budget::journey(Memory::new(Schedule::None)));
}

/// Contract: while each driver is busy, a burst of one agent takes at most half of the waiting places, and its next
/// operation refuses with overload. Another request that comes after the burst has a place, and it waits for one operation
/// of the burst, not for each one. Each waiting operation commits.
#[test]
fn a_burst_of_one_agent_leaves_places_and_delays_another_request_by_one_operation() {
    let site = ready(budget::Payers::new(Memory::new(Schedule::None)));
    let (auth, typed) = (&site.servers[0], budget::operation());
    let mut drivers: Vec<_> = (0..budget::DRIVERS)
        .map(|_| ready(auth.slot()).expect("a driver"))
        .collect();
    let mut scopes: Vec<_> = (0..33).map(|_| ready(site.scope(0, "open"))).collect();
    let mut burst: Vec<Pin<Box<dyn Future<Output = _>>>> = Vec::new();
    for (at, scope) in scopes.iter_mut().enumerate() {
        let (id, typed) = (budget::identity(&format!("burst-{at}")), &typed);
        burst.push(Box::pin(async move { auth.execute(scope, &id, typed).await.map(drop) }));
    }
    let mut late = burst.pop().expect("the last operation");
    assert!(burst.iter_mut().all(|operation| poll(operation).is_none()));
    assert_eq!(poll(&mut late), Some(Err(Error::Overload)));
    let mut other: Pin<Box<dyn Future<Output = _>>> = Box::pin(auth.slot());
    assert!(poll(&mut other).is_none(), "the other request has a place");

    drivers.pop();
    assert_eq!(poll(&mut burst[0]), Some(Ok(())));
    let other = poll(&mut other).expect("the other request is the next one");
    drop((other, drivers));
    for operation in &mut burst[1..] {
        assert_eq!(poll(operation), Some(Ok(())));
    }
}

/// Contract: a site that does not start because its store fails gives the error of the store, so its operator reads the
/// cause.
#[test]
fn a_start_on_a_store_that_fails_gives_the_error_of_the_store() {
    let (clock, vault) = (Clock::new(), Vault::default());
    let store = memory(&clock);
    store.inject(Fault::CrashBeforeCommit);
    let refused = build(store, &vault, &clock, 1, rsauthnz::auth::ADMISSION, 1);
    let cause = memory::Error::Crash(Fault::CrashBeforeCommit);
    assert_eq!(refused.err(), Some(Error::Store(cause)));
}

/// Contract: an operation whose reply the store loses, and then the start that looks it up, keeps its unknown outcome and
/// gives the error of the store. The site sends it one time and charges it one time. The same request of the agent then
/// gets the first receipt.
#[test]
fn an_operation_with_a_lost_reply_stays_unknown_and_charges_one_time() {
    let site = ready(budget::Payers::new(Memory::new(Schedule::None)));
    let (id, typed) = (budget::identity("lost"), budget::operation());
    let mut scope = ready(site.scope(0, "wide"));
    // Whether the receipt is the first one.
    let mut execute = async || {
        let receipt = site.servers[0].execute(&mut scope, &id, &typed).await?;
        Ok(receipt.is_first())
    };
    site.held.pass(1);
    site.held.inner.inject_application(Fault::LostResponse);
    let mut lost: Pin<Box<dyn Future<Output = _>>> = Box::pin(execute());
    assert_eq!(poll(&mut lost), None, "the driver starts again");
    site.held.inner.inject(Fault::CrashBeforeCommit);
    site.held.open();
    let cause = memory::Error::Crash(Fault::LostResponse);
    assert_eq!(poll(&mut lost), Some(Err(Error::Lost(Recovery::Lookup, cause))));
    drop(lost);
    assert_eq!(site.held.sent().iter().filter(|sent| **sent == id).count(), 1);
    assert_eq!(ready(site.sums()), [1, 0]);
    assert_eq!(ready(execute()), Ok(false), "the first receipt");
    assert_eq!(ready(site.sums()), [1, 0]);
}

/// Contract: an erasure whose server stops at any commit leaves the account complete or erased. When it is
/// erased, the next request of another server deletes the rest of its records.
#[test]
fn another_server_completes_an_erasure_that_stopped_after_any_commit() {
    let mut completed = 0;
    for commits in 0.. {
        let (clock, vault) = (Clock::new(), Vault::default());
        let store = Held::new(memory(&clock));
        let auth = build(store.clone(), &vault, &clock, 1, rsauthnz::auth::ADMISSION, 1).expect("a server");
        let other = build(store.inner.clone(), &vault, &clock, 1, rsauthnz::auth::ADMISSION, 2).expect("a server");
        clock.advance(10);
        let passkey = Passkey::new(Algorithm::Ed25519, -8, 0xa1);
        ready(erasure::sign_up(&auth, &Name::new("alice").expect("a name"), &passkey));
        let opened = sign_in(&auth, &passkey, "alice");
        let (access, account) = ready(auth.session(opened.session.identifier())).expect("the session");
        let person = [
            ("credential ID", &passkey.id[..]),
            ("public key", erasure::public(&passkey)),
        ];

        store.pass(commits);
        let mut erase: Pin<Box<dyn Future<Output = _>>> = Box::pin(auth.erase_account(&access, &account));
        let answered = poll(&mut erase).is_some();
        drop(erase);
        clock.advance(60);
        let left = ready(person::held(&store.inner, &person));
        if ready(other.session(opened.session.identifier())).is_ok() {
            assert_eq!(
                left.len(),
                person.len(),
                "the account is complete after {commits} commits"
            );
        } else {
            assert!(ready(sign_up(&other, "bob")));
            assert_eq!(ready(person::held(&store.inner, &person)), [""; 0]);
            completed += usize::from(!left.is_empty());
        }
        if answered {
            break;
        }
    }
    assert_ne!(completed, 0, "a stop between the end of the account and the deletion");
}

/// Contract: a recovery ends each earlier passkey, and the next request of the site deletes its record.
#[test]
fn a_recovery_deletes_the_passkeys_that_it_ends() {
    let clock = Clock::new();
    let store = memory(&clock);
    let auth = build(
        store.clone(),
        &Vault::default(),
        &clock,
        1,
        rsauthnz::auth::ADMISSION,
        1,
    )
    .expect("a server");
    clock.advance(10);
    let (lost, new) = (
        Passkey::new(Algorithm::Ed25519, -8, 0xa1),
        Passkey::new(Algorithm::Ed25519, -8, 0xa2),
    );
    ready(erasure::sign_up(&auth, &Name::new("alice").expect("a name"), &lost));
    let opened = sign_in(&auth, &lost, "alice");
    let (access, account) = ready(auth.session(opened.session.identifier())).expect("the session");
    let code = ready(auth.recovery_code(&access, &account)).expect("a code");
    let code = Code::parse(code.as_str().as_bytes()).expect("a code");
    let options = ready(auth.recovery_options(account.name(), &code)).expect("the options");
    let json = Registration::new(&new, RP_ID, ORIGIN, authenticator::challenge(&options)).json();
    ready(auth.recover(&Response::parse(&json).expect("a response"))).expect("the recovery");
    clock.advance(60);
    assert!(ready(sign_up(&auth, "bob")));
    let ids = [("the lost passkey", &lost.id[..]), ("the new passkey", &new.id)];
    assert_eq!(ready(person::held(&store, &ids)), ["the new passkey"]);
}

/// The sign-in of the account `name` of `auth` with `passkey`.
fn sign_in<S: Store + Journal + Clone>(auth: &Auth<S>, passkey: &Passkey, name: &str) -> Opened {
    let options = auth.sign_in_options().expect("sign-in options");
    let challenge = authenticator::challenge(&options);
    let json = Get::new(passkey, RP_ID, ORIGIN, challenge, user_id_of(auth, name)).json();
    ready(auth.sign_in(Assertion::parse(&json).expect("an assertion"), None)).expect("a sign-in")
}

/// The user handle of the account `name` of `auth`.
fn user_id_of<S: Store + Journal + Clone>(auth: &Auth<S>, name: &str) -> [u8; 32] {
    let name = Name::new(name).expect("a name");
    let account = ready(auth.relying_party().find(&mut auth.store(), &name))
        .expect("a read")
        .expect("the account");
    account.handle().to_bytes()
}
