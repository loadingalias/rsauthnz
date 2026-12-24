//! The short path: the pool of commit drivers of an `Auth`, its generators, its clock, and its site secret.

#[path = "passkey/authenticator.rs"]
#[expect(dead_code, reason = "the short path uses a part of the test authenticator")]
mod authenticator;
#[path = "support/erasure.rs"]
mod erasure;
#[path = "support/person.rs"]
mod person;
#[path = "support/vault.rs"]
mod vault;

use core::future::poll_fn;
use core::num::NonZeroUsize;
use core::pin::{Pin, pin};
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::sync::{Arc, Mutex};

use rsauthnz::account::Name;
use rsauthnz::auth::{Admission, Auth, Error};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::Custody;
use rsauthnz::id::AuthorityVersion;
use rsauthnz::passkey::{self, Assertion, Response};
use rsauthnz::recovery::Code;
use rsauthnz::session::{IDENTIFIER_CHARS, Identifier, Opened};
use rsauthnz::store::journal::Append;
use rsauthnz::store::{
    Commit, Declaration, Entry, Expiry, Import, Insert, Inserted, Installed, Instance, Journal, JournalWrite, Kind,
    Raise, Record, Sequence, Store,
};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::{Key, OperationId, Proposal};
use rsauthnz_conformance::memory::{self, Memory, Schedule};
use rscrypto::ChaCha20Rng;

use authenticator::{Get, Passkey, Registration};
use vault::Vault;

const ORIGIN: &str = "https://app.example";
const RP_ID: &str = "app.example";
const START: u64 = 1_800_000_000;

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

/// The memory binding, whose commits wait at a gate. Each other call answers at once.
#[derive(Clone)]
struct Held {
    memory: Memory,
    gate: Arc<Mutex<Gate>>,
}

#[derive(Default)]
struct Gate {
    /// The commits that pass before each later one waits, or `None` while the gate is open.
    passes: Option<usize>,
    /// The commits that reached the gate since [`Held::pass`].
    arrived: usize,
    /// The operation of each commit that reached the gate.
    sent: Vec<OperationId>,
    waiting: Vec<Waker>,
}

impl Held {
    fn new(memory: Memory) -> Self {
        Self {
            memory,
            gate: Arc::default(),
        }
    }

    /// Closes the gate after the next `commits` commits, and counts the commits from zero.
    fn pass(&self, commits: usize) {
        let mut gate = self.gate.lock().expect("the gate");
        gate.passes = Some(commits);
        gate.arrived = 0;
    }

    fn open(&self) {
        let waiting = {
            let mut gate = self.gate.lock().expect("the gate");
            gate.passes = None;
            core::mem::take(&mut gate.waiting)
        };
        waiting.into_iter().for_each(Waker::wake);
    }

    fn arrived(&self) -> usize {
        self.gate.lock().expect("the gate").arrived
    }

    fn sent(&self) -> Vec<OperationId> {
        self.gate.lock().expect("the gate").sent.clone()
    }
}

impl Store for Held {
    type Error = memory::Error;

    fn declaration(&self) -> Declaration {
        self.memory.declaration()
    }

    async fn start(&mut self, after: Instance) -> Result<Instance, memory::Error> {
        self.memory.start(after).await
    }

    async fn instance(&mut self) -> Result<Instance, memory::Error> {
        self.memory.instance().await
    }

    async fn read(&mut self, key: &Key) -> Result<Option<Record>, memory::Error> {
        Store::read(&mut self.memory, key).await
    }

    async fn read_keys<const N: usize>(&mut self, keys: [&Key; N]) -> Result<[Option<Record>; N], memory::Error> {
        self.memory.read_keys(keys).await
    }

    async fn commit(&mut self, proposal: &Proposal, instance: Instance) -> Result<Commit, memory::Error> {
        let mut number = None;
        poll_fn(|context| {
            let mut gate = self.gate.lock().expect("the gate");
            let number = *number.get_or_insert_with(|| {
                gate.arrived += 1;
                gate.sent.push(proposal.operation().id.clone());
                gate.arrived
            });
            if gate.passes.is_some_and(|passes| number > passes) {
                gate.waiting.push(context.waker().clone());
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
        self.memory.commit(proposal, instance).await
    }

    async fn insert_replay(&mut self, insert: &Insert) -> Result<Inserted, memory::Error> {
        self.memory.insert_replay(insert).await
    }

    async fn candidates(
        &mut self,
        kind: Kind,
        before: Duration,
        limit: NonZeroUsize,
    ) -> Result<Vec<Key>, memory::Error> {
        self.memory.candidates(kind, before, limit).await
    }

    async fn remove(&mut self, keys: &[Key], before: Duration, instance: Instance) -> Result<Expiry, memory::Error> {
        self.memory.remove(keys, before, instance).await
    }

    async fn settle(&mut self, after: Option<&Key>) -> Result<Option<Key>, memory::Error> {
        self.memory.settle(after).await
    }

    async fn raise_clock(&mut self, latest: Duration) -> Result<Raise, memory::Error> {
        self.memory.raise_clock(latest).await
    }

    async fn range(
        &mut self,
        prefix: &Key,
        after: Option<&Key>,
        limit: NonZeroUsize,
    ) -> Result<Vec<(Key, Record)>, memory::Error> {
        self.memory.range(prefix, after, limit).await
    }
}

impl Journal for Held {
    type Error = memory::Error;

    async fn append(&mut self, append: &Append, instance: Instance) -> Result<JournalWrite, memory::Error> {
        self.memory.append(append, instance).await
    }

    async fn sync(&mut self, instance: Instance) -> Result<JournalWrite, memory::Error> {
        self.memory.sync(instance).await
    }

    async fn read(&mut self, after: Sequence, limit: NonZeroUsize) -> Result<Vec<Entry>, memory::Error> {
        Journal::read(&mut self.memory, after, limit).await
    }
}

/// The clock of a test: whole seconds that the test moves, with a bound of one second.
#[derive(Clone)]
struct Clock(Arc<AtomicU64>);

impl Clock {
    fn new() -> Self {
        Self(Arc::new(AtomicU64::new(START)))
    }

    fn advance(&self, seconds: u64) {
        self.0.fetch_add(seconds, Ordering::SeqCst);
    }

    fn reading(&self) -> impl Fn() -> Reading + Send + Sync + 'static {
        let seconds = Arc::clone(&self.0);
        move || {
            Reading::new(
                Duration::from_secs(seconds.load(Ordering::SeqCst)),
                Some(Duration::from_secs(1)),
                ReadingSource::Caller,
            )
        }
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

/// The account records that `text` holds, one in each row: the key, the version, and the data in hexadecimal.
fn rows(text: &str) -> Vec<(Key, Record)> {
    let hex = |text: &str| -> Vec<u8> {
        let digits = text.as_bytes().chunks(2);
        digits
            .map(|pair| u8::from_str_radix(str::from_utf8(pair).expect("ASCII"), 16).expect("hexadecimal"))
            .collect()
    };
    let rows = text.lines().filter(|row| !row.starts_with('#'));
    rows.map(|row| {
        let parts: [&str; 3] = row.split(' ').collect::<Vec<_>>().try_into().expect("three parts");
        let [key, version, data] = parts.map(hex);
        let record = Record {
            version: AuthorityVersion::new(rsauthnz::auth::authority(), &version).expect("a version"),
            end: None,
            data: data.into(),
        };
        (Key::new(&key).expect("a key"), record)
    })
    .collect()
}

/// Contract (A735): a server finds an account whose name record has the untagged digest of the earlier releases in its
/// key. Nobody else takes its name, and its passkey signs in. A rename frees the name.
#[test]
fn an_account_from_before_the_key_of_the_names_keeps_its_name() {
    let clock = Clock::new();
    let mut store = memory(&clock);
    let records = rows(include_str!("passkey/unkeyed.txt"));
    assert_eq!(ready(store.install(&records)), Ok(Installed::Accepted));
    // The seed 1 made the user handle of the records.
    let auth = build(store, &Vault::default(), &clock, 1, rsauthnz::auth::ADMISSION, 2).expect("a server");
    clock.advance(10);
    let taken = ready(auth.sign_up_options(&Name::new("alice").expect("a name")));
    assert_eq!(taken.err(), Some(Error::Passkey(passkey::Error::Taken)));

    let opened = sign_in(&auth, &Passkey::new(Algorithm::Ed25519, -8, 1), "alice");
    let (access, account) = ready(auth.session(opened.session.identifier())).expect("the session");
    let name = Name::new("alice@example.com").expect("a name");
    ready(auth.rename_account(&access, &account, &name, "Alice")).expect("a rename");
    assert!(ready(sign_up(&auth, "alice")), "the earlier name is free");
    assert_eq!(user_id_of(&auth, "alice@example.com"), account.handle().to_bytes());
}

/// Contract (A735): the memory binding keeps the promises of an erasure.
#[test]
fn an_erasure_deletes_the_person_from_the_store_also_after_a_restore() {
    ready(erasure::journey(Memory::new(Schedule::None)));
}

/// Contract (A735): an erasure whose server stops at any commit leaves the account complete or erased. When it is
/// erased, the next request of another server deletes the rest of its records.
#[test]
fn another_server_completes_an_erasure_that_stopped_after_any_commit() {
    let mut completed = 0;
    for commits in 0.. {
        let (clock, vault) = (Clock::new(), Vault::default());
        let store = Held::new(memory(&clock));
        let auth = build(store.clone(), &vault, &clock, 1, rsauthnz::auth::ADMISSION, 1).expect("a server");
        let other = build(store.memory.clone(), &vault, &clock, 1, rsauthnz::auth::ADMISSION, 2).expect("a server");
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
        let left = ready(person::held(&store.memory, &person));
        if ready(other.session(opened.session.identifier())).is_ok() {
            assert_eq!(
                left.len(),
                person.len(),
                "the account is complete after {commits} commits"
            );
        } else {
            assert!(ready(sign_up(&other, "bob")));
            assert_eq!(ready(person::held(&store.memory, &person)), [""; 0]);
            completed += usize::from(!left.is_empty());
        }
        if answered {
            break;
        }
    }
    assert_ne!(completed, 0, "a stop between the end of the account and the deletion");
}

/// Contract (A735): a recovery ends each earlier passkey, and the next request of the site deletes its record.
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
