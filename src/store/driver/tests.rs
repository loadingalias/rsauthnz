use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;
use core::assert_matches;
use core::time::Duration;

use rscrypto::ChaCha20Rng;

use super::{
    Answer, Driver, Effect, Error, JOURNAL_ENTRIES_MAX, Lookup, Output, Plan, Stamp, Status, Ticket, commit_bytes_min,
    commit_items_min, record_bytes_min,
};
use crate::cbor::{self, Value};
use crate::id::{AuthorityVersion, Human, Id, Principal};
use crate::limits::{Limit, Limits};
use crate::store::journal::{self, Anchor, Body, Mark, Role};
use crate::store::{
    self, Capacity, Clock, Commit, CrashInjection, CrashLoss, Declaration, Expiry, Instance, Isolation, JournalWrite,
    Kind, Profile, Record, Restore, Retention, Sequence, intent_records, outcome_of, outcome_record,
};
use crate::time::{Reading, ReadingSource};
use crate::transition::{
    self, Audit, Change, Dependency, Key, Operation, OperationId, Outcome, Proposal, Recover as _, Recovery,
};

fn now() -> Reading {
    Reading::new(
        Duration::from_secs(1_000),
        Some(Duration::from_secs(1)),
        ReadingSource::Caller,
    )
}

fn op(name: &str) -> OperationId {
    OperationId::new(name.as_bytes()).unwrap()
}

fn key(kind: Kind, id: &str) -> Key {
    kind.key(id.as_bytes()).unwrap()
}

fn version(n: u8) -> AuthorityVersion {
    AuthorityVersion::new(Id::new("acme", "auth").unwrap(), &[n]).unwrap()
}

fn record(n: u8) -> Record {
    Record {
        version: version(n),
        end: None,
        data: Box::new(*b"record"),
    }
}

fn account(name: &str) -> Id<Human> {
    Id::new("acme", name).unwrap()
}

fn sign_in(name: &str) -> Role {
    Role::SignIn(account(name))
}

/// The anchor that a write of [`proposal`] gives.
fn anchor(key: &Key, role: Role) -> Anchor {
    Anchor {
        key: key.clone(),
        role,
        version: version(1),
        end: None,
        data: Box::new(*b"record"),
    }
}

fn declaration(journal: bool) -> Declaration {
    Declaration {
        isolation: Isolation::Serializable,
        crash_loss: CrashLoss::Unsynced,
        retention: Retention {
            audit: Duration::from_secs(86_400),
            outcome: Duration::from_secs(86_400),
        },
        crash_injection: CrashInjection::Supported,
        restore: if journal {
            Restore::Journal {
                location: "memory".into(),
                failure_domain: "the test".into(),
            }
        } else {
            Restore::Unsupported
        },
        key_bytes_max: Key::BYTES_MAX,
        clock: Clock::Step,
        signatures: Capacity {
            records_max: 1,
            share_max: 1,
            shards: core::num::NonZeroUsize::MIN,
        },
        record_bytes_max: usize::MAX,
        commit_items_max: usize::MAX,
        commit_bytes_max: usize::MAX,
    }
}

/// The proposal of the operation `name` for the request `request`: it reads each record of `ends` at version 1 and
/// ends it, and it writes each new record of `writes` at version 1.
fn request(name: &str, request: &str, ends: &[&Key], writes: &[&Key]) -> Proposal {
    request_at(now(), name, request, ends, writes)
}

/// The proposal of [`request`] with the audit time `time`.
fn request_at(time: Reading, name: &str, request: &str, ends: &[&Key], writes: &[&Key]) -> Proposal {
    let audit = Audit {
        actor: Principal::Human(account("u-1")),
        action: Id::new("acme.auth", "test").unwrap(),
        time,
    };
    let mut proposal = Proposal::new(op(name), audit, &Value::Text(request), Limits::default()).unwrap();
    for record in ends {
        proposal.end((*record).clone(), version(1)).unwrap();
    }
    for record in writes {
        let data = Box::new(*b"record");
        proposal.write((*record).clone(), None, version(1), None, data).unwrap();
    }
    proposal
}

/// The proposal of the operation `name` for the request `name`.
fn proposal(name: &str, ends: &[&Key], writes: &[&Key]) -> Proposal {
    request(name, name, ends, writes)
}

/// The plan of a change of the anchors `held` of their owners, which creates each anchor of `anchors`.
fn plan(held: &[Anchor], anchors: &[(Key, Role)]) -> Plan {
    Plan {
        held: held.to_vec(),
        replaced: Vec::new(),
        anchors: anchors.to_vec(),
    }
}

/// The passkeys of `a1` that the store of [`Double::new`] holds.
fn passkeys() -> Vec<Anchor> {
    ["a1p", "a1q", "a1r"]
        .map(|id| anchor(&key(Kind::Credential, id), sign_in("a1")))
        .to_vec()
}

/// The enrollment `e-1`: it consumes the registration ceremony `reg-1` and creates the passkey `a1s`.
fn enrollment() -> (Proposal, Plan) {
    let a1s = key(Kind::Credential, "a1s");
    let proposal = proposal("e-1", &[&key(Kind::Registration, "reg-1")], &[&a1s]);
    (proposal, plan(&[], &[(a1s, sign_in("a1"))]))
}

/// The issue `i-1` of a recovery value `a1d`: an anchor commit that consumes no value.
fn issue() -> (Proposal, Plan) {
    let a1d = key(Kind::Recovery, "a1d");
    let proposal = proposal("i-1", &[], &[&a1d]);
    (proposal, plan(&[], &[(a1d, Role::Recovery(account("a1")))]))
}

/// What a scripted fault does to one effect: the binding crashes, and the effect happens or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// The effect does not happen.
    Fail,
    /// The effect happens, and its response is lost.
    Lost,
}

/// The kind of a journal entry, read from its stored form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Written {
    End,
    Creation,
    Void,
    Floor,
}

/// One effect of a run, an injected crash, or an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Event {
    Start,
    Instance,
    Read(Key),
    ReadKeys(Vec<Key>),
    Commit(OperationId, Instance),
    Candidates(Kind),
    Remove,
    RaiseClock(Duration),
    Range,
    Append(Written, OperationId),
    Sync,
    ReadJournal,
    Crash,
    Answer(Ticket),
}

impl Event {
    fn of(effect: &Effect<'_>) -> Self {
        match effect {
            Effect::Start(_) => Self::Start,
            Effect::Instance => Self::Instance,
            Effect::Read(key) => Self::Read((*key).clone()),
            Effect::ReadKeys(keys) => Self::ReadKeys(keys.to_vec()),
            Effect::Commit(proposal, instance) => Self::Commit(proposal.operation().id.clone(), *instance),
            Effect::Candidates(kind, ..) => Self::Candidates(*kind),
            Effect::Remove(..) => Self::Remove,
            Effect::RaiseClock(latest) => Self::RaiseClock(*latest),
            Effect::Range(..) => Self::Range,
            Effect::Append(append, _) => {
                // The stored form is `[form, sequence, link, operation, [tag, ...]]`.
                let Value::Array(items) = cbor::decode(&append.entry().data, Limits::default()).unwrap() else {
                    panic!("an entry is an array");
                };
                let (Value::Bytes(id), Value::Array(body)) = (&items[3], &items[4]) else {
                    panic!("an entry has an operation and a body");
                };
                let written = match body[0] {
                    Value::Unsigned(0) => Written::End,
                    Value::Unsigned(1) => Written::Creation,
                    Value::Unsigned(2) => Written::Void,
                    _ => Written::Floor,
                };
                Self::Append(written, OperationId::new(id).unwrap())
            }
            Effect::Sync(_) => Self::Sync,
            Effect::ReadJournal(..) => Self::ReadJournal,
        }
    }
}

fn appended(written: Written, name: &str) -> Event {
    Event::Append(written, op(name))
}

/// A store and a journal in memory, which execute the effects of the driver. A crash loses each append after the last
/// sync.
#[derive(Clone, Debug, Default)]
struct Double {
    records: BTreeMap<Key, Record>,
    journal: Vec<store::Entry>,
    synced: usize,
    instance: u64,
    /// The seconds since the Unix epoch of each reading of the clock, with no uncertainty.
    clock: u64,
    /// The raises of the clock record that conflict next.
    conflicts: u32,
}

impl Double {
    /// The store of account `a1`: the passkeys `a1p`, `a1q`, and `a1r`, the registration ceremony `reg-1`, the
    /// recovery value `a1c`, and the bootstrap value `b-1`, each at version 1.
    fn new() -> Self {
        let mut double = Self::default();
        for (kind, id) in [
            (Kind::Credential, "a1p"),
            (Kind::Credential, "a1q"),
            (Kind::Credential, "a1r"),
            (Kind::Registration, "reg-1"),
            (Kind::Recovery, "a1c"),
            (Kind::Bootstrap, "b-1"),
        ] {
            double.records.insert(key(kind, id), record(1));
        }
        double
    }

    /// Appends and syncs `bodies` from the first sequence, as an earlier driver did.
    fn write(&mut self, bodies: &[(OperationId, Body)]) {
        let mut head = Mark::EMPTY;
        for (operation, body) in bodies {
            let append = head.next(operation, body, Limits::default()).unwrap();
            head = append.head();
            self.journal.push(append.entry().clone());
        }
        self.synced = self.journal.len();
    }

    fn execute(&mut self, effect: Effect<'_>, fault: Option<Fault>) -> Output {
        if fault == Some(Fault::Fail) {
            self.journal.truncate(self.synced);
            return Output::Failed;
        }
        let output = match effect {
            Effect::Start(after) => {
                self.instance = self.instance.max(after.0) + 1;
                Output::Started(Instance(self.instance))
            }
            Effect::Instance => Output::Instance(Instance(self.instance)),
            Effect::Read(key) => Output::Read(self.records.get(key).cloned()),
            Effect::ReadKeys(keys) => Output::Records(keys.iter().map(|key| self.records.get(key).cloned()).collect()),
            Effect::Commit(proposal, instance) => Output::Committed(self.commit(proposal, instance)),
            Effect::Candidates(kind, before, limit) => Output::Candidates(
                self.records
                    .iter()
                    .filter(|(key, record)| Kind::of(key) == Some(kind) && record.end.is_some_and(|end| end < before))
                    .map(|(key, _)| key.clone())
                    .take(limit.get())
                    .collect(),
            ),
            Effect::RaiseClock(_) => Output::Raised(if self.conflicts > 0 {
                self.conflicts -= 1;
                store::Raise::Conflict
            } else {
                store::Raise::Done
            }),
            Effect::Remove(keys, before, instance) => {
                if instance.0 != self.instance {
                    return Output::Removed(Expiry::Superseded);
                }
                let mut removed = 0;
                for key in keys {
                    if self
                        .records
                        .get(key)
                        .is_some_and(|record| record.end.is_some_and(|end| end < before))
                    {
                        self.records.remove(key);
                        removed += 1;
                    }
                }
                Output::Removed(Expiry::Removed(removed))
            }
            Effect::Range(prefix, after, limit) => Output::Range(
                self.records
                    .iter()
                    .filter(|(key, _)| {
                        key.as_bytes().starts_with(prefix.as_bytes()) && after.is_none_or(|after| *key > after)
                    })
                    .take(limit.get())
                    .map(|(key, record)| (key.clone(), record.clone()))
                    .collect(),
            ),
            Effect::Append(append, instance) => {
                let head = self
                    .journal
                    .last()
                    .map_or(Mark::EMPTY, |entry| Mark::of(entry.sequence, &entry.data));
                if instance.0 != self.instance || head != append.after() {
                    return Output::Appended(JournalWrite::Conflict);
                }
                self.journal.push(append.entry().clone());
                Output::Appended(JournalWrite::Accepted)
            }
            Effect::Sync(instance) => {
                if instance.0 != self.instance {
                    return Output::Synced(JournalWrite::Conflict);
                }
                self.synced = self.journal.len();
                Output::Synced(JournalWrite::Accepted)
            }
            Effect::ReadJournal(after, limit) => Output::Journal(
                self.journal[..self.synced]
                    .iter()
                    .filter(|entry| entry.sequence > after)
                    .take(limit.get())
                    .cloned()
                    .collect(),
            ),
        };
        if fault == Some(Fault::Lost) {
            self.journal.truncate(self.synced);
            return Output::Failed;
        }
        output
    }

    fn commit(&mut self, proposal: &Proposal, instance: Instance) -> Commit {
        if instance.0 != self.instance {
            return Commit::Superseded;
        }
        let (outcome, stored) = outcome_record(proposal);
        if let Some(earlier) = self.records.get(&outcome) {
            return outcome_of(&proposal.operation().id, earlier).map_or(Commit::Conflict, Commit::Recorded);
        }
        let mut reads = BTreeSet::new();
        for dependency in proposal.dependencies() {
            if let Dependency::Version(key, _) | Dependency::Absent(key) = dependency {
                assert!(
                    reads.insert(key),
                    "a binding such as DynamoDB refuses a second check of a record"
                );
            }
        }
        let holds = proposal.dependencies().iter().all(|dependency| match dependency {
            Dependency::Version(key, version) => self.records.get(key).is_some_and(|record| record.version == *version),
            Dependency::Absent(key) => !self.records.contains_key(key),
            Dependency::Policy(_) => true,
        });
        if !holds {
            return Commit::Conflict;
        }
        let now = Reading::new(
            Duration::from_secs(self.clock),
            Some(Duration::ZERO),
            ReadingSource::Caller,
        );
        if store::expired(proposal.deadline(), now) {
            return Commit::Expired;
        }
        for change in proposal.changes() {
            match change {
                Change::Write {
                    key,
                    version,
                    end,
                    data,
                } => {
                    let record = Record {
                        version: version.clone(),
                        end: *end,
                        data: data.clone(),
                    };
                    self.records.insert(key.clone(), record);
                }
                Change::End(key) => {
                    self.records.remove(key);
                }
            }
        }
        self.records.insert(outcome, stored);
        self.records.extend(intent_records(proposal).unwrap());
        Commit::Accepted
    }
}

/// A driver, its double, the events of its runs, and the answers.
struct Harness {
    driver: Driver,
    double: Double,
    events: Vec<Event>,
    tickets: Vec<Ticket>,
    answers: BTreeMap<Ticket, Answer>,
}

impl Harness {
    fn new(declaration: Declaration, double: Double) -> Self {
        Self {
            driver: Driver::new(
                Profile::new(declaration).unwrap(),
                Limits::default(),
                &mut ChaCha20Rng::from_seed([1; 32]),
            )
            .unwrap(),
            double,
            events: Vec::new(),
            tickets: Vec::new(),
            answers: BTreeMap::new(),
        }
    }

    /// A harness whose driver started on the store of [`Double::new`] and serves.
    fn serving(journal: bool) -> Self {
        let mut harness = Self::new(declaration(journal), Double::new());
        harness.driver.start(now());
        harness.run(|_| None);
        assert_eq!(harness.driver.status(), Status::Serving);
        harness.events.clear();
        harness
    }

    fn submit(&mut self, proposal: Proposal, plan: Plan) -> Ticket {
        let ticket = self.driver.submit(proposal, plan).unwrap();
        self.tickets.push(ticket);
        ticket
    }

    /// A lookup of the operation `name` for the request `name`.
    fn lookup(&mut self, name: &str) -> Ticket {
        let operation: Operation = proposal(name, &[], &[]).operation().clone();
        let ticket = self.driver.lookup(operation).unwrap();
        self.tickets.push(ticket);
        ticket
    }

    /// Runs the driver until it has no effect, or until `stop` holds for its next effect. `fault` chooses the fault
    /// of each effect.
    fn run_until(&mut self, mut stop: impl FnMut(&Event) -> bool, mut fault: impl FnMut(&Event) -> Option<Fault>) {
        while let Some(effect) = self.driver.effect() {
            let event = Event::of(&effect);
            if stop(&event) {
                return;
            }
            let chosen = fault(&event);
            let output = self.double.execute(effect, chosen);
            self.events.push(event);
            if chosen.is_some() {
                self.events.push(Event::Crash);
            }
            self.driver.give(output).unwrap();
            self.answers();
        }
        self.answers();
    }

    /// Takes each answer that is ready.
    fn answers(&mut self) {
        for ticket in &self.tickets {
            if let Some(answer) = self.driver.take(*ticket) {
                self.events.push(Event::Answer(*ticket));
                self.answers.insert(*ticket, answer);
            }
        }
    }

    fn run(&mut self, fault: impl FnMut(&Event) -> Option<Fault>) {
        self.run_until(|_| false, fault);
    }

    /// The position of the first event equal to `event`.
    fn at(&self, event: &Event) -> usize {
        self.events
            .iter()
            .position(|candidate| candidate == event)
            .unwrap_or_else(|| panic!("no event {event:?} in {:?}", self.events))
    }

    fn has(&self, event: &Event) -> bool {
        self.events.contains(event)
    }

    fn holds(&self, key: &Key) -> bool {
        self.double.records.contains_key(key)
    }
}

/// A fault at the first event that `at` matches.
fn once(mut at: impl FnMut(&Event) -> bool, fault: Fault) -> impl FnMut(&Event) -> Option<Fault> {
    let mut done = false;
    move |event| {
        let hit = !done && at(event);
        done |= hit;
        hit.then_some(fault)
    }
}

fn committed(name: &str) -> impl Fn(&Event) -> bool {
    let id = op(name);
    move |event| matches!(event, Event::Commit(operation, _) if *operation == id)
}

/// The effect of a crash point.
#[derive(Clone, Copy, Debug)]
enum Point {
    /// The append of the end entry.
    End,
    /// The commit of the operation.
    Commit,
    /// The first commit after the creation entry: the end of the journal intent.
    AfterCreation,
}

/// For each crash point of the model, the effects of the next start give the model's outcome: a change that did not
/// commit gets its void, also before its end entry, because a peer is not fenced and a delayed append could still land.
/// A commit with no creation entry gets it, and a lookup reports a commit only after its creation entry. The same holds for
/// an operation that went on after the upgrade of a peer, and then crashed.
#[test]
fn each_crash_point_gives_the_model_outcome_after_the_next_start() {
    let reg = key(Kind::Registration, "reg-1");
    let a1s = key(Kind::Credential, "a1s");
    // (crash point, operation, effect, fault, a void at the start, a creation entry at the start, commit)
    let rows = [
        ("cChecked", "e-1", Point::End, Fault::Fail, true, false, false),
        ("cJournaled", "e-1", Point::Commit, Fault::Fail, true, false, false),
        ("cJournaled", "r-1", Point::Commit, Fault::Fail, true, false, false),
        ("cCommitted", "e-1", Point::Commit, Fault::Lost, false, true, true),
        ("cCreated", "i-1", Point::AfterCreation, Fault::Fail, false, false, true),
    ];
    for ((point, name, effect, fault, void, creation, commits), upgraded) in
        rows.into_iter().flat_map(|row| [(row, false), (row, true)])
    {
        let point = format!("{point} of {name}, upgraded: {upgraded}");
        let mut harness = Harness::new(declaration(true), earlier_store());
        harness.driver.start(now());
        harness.run(|_| None);
        let (proposal, plan) = match name {
            "e-1" => enrollment(),
            "i-1" => issue(),
            _ => (proposal(name, &[&key(Kind::Invitation, "inv-1")], &[]), Plan::default()),
        };
        let ticket = harness.submit(proposal, plan);
        if upgraded {
            let mut second = peer(2);
            second.upgrade(now());
            drive(&mut second, &mut harness.double);
        }
        let mut created = false;
        let at = |event: &Event| match effect {
            Point::End => *event == appended(Written::End, name),
            Point::Commit => committed(name)(event),
            Point::AfterCreation => {
                created |= *event == appended(Written::Creation, name);
                created && matches!(event, Event::Commit(..))
            }
        };
        harness.run(once(at, fault));
        assert_eq!(harness.driver.status(), Status::Down, "{point}");
        // The client of a crash before the creation entry gets an unknown outcome.
        let answer = harness.answers.remove(&ticket);
        if matches!(effect, Point::AfterCreation) {
            assert_matches!(answer, Some(Answer::Outcome(Outcome::Accepted(_))), "{point}");
        } else {
            assert_matches!(answer, Some(Answer::Outcome(Outcome::Unknown(_))), "{point}");
        }

        harness.events.clear();
        harness.driver.start(now());
        let lookup = harness.lookup(name);
        harness.run(|_| None);
        assert_eq!(harness.has(&appended(Written::Void, name)), void, "{point}");
        assert_eq!(harness.has(&appended(Written::Creation, name)), creation, "{point}");
        let found = harness.answers.remove(&lookup);
        match name {
            _ if commits => assert_matches!(found, Some(Answer::Lookup(Lookup::Committed(_))), "{point}"),
            // No owner turn holds this change, so the start closes its operation.
            "r-1" => assert_matches!(
                found,
                Some(Answer::Lookup(Lookup::Refused(transition::Error::Closed))),
                "{point}"
            ),
            _ => assert_matches!(found, Some(Answer::Lookup(Lookup::Unknown)), "{point}"),
        }
        if name == "e-1" {
            assert_eq!(harness.holds(&a1s), commits, "{point}");
            assert_eq!(harness.holds(&reg), !commits, "{point}");
        }
        let intents = harness
            .double
            .records
            .keys()
            .filter(|key| Kind::of(key) == Some(Kind::Intent));
        assert_eq!(intents.count(), 0, "{point}: the start ends each journal intent");
    }
}

/// A refusal writes the void of its end entry before its answer, so a refusal that the client received stays true
/// after a restore: for a conflict. An operation identity that another request used refuses at the reservation of the
/// owner turn, before any journal entry.
#[test]
fn a_refusal_voids_its_end_entry_before_its_answer() {
    let a1p = key(Kind::Credential, "a1p");
    for refusal in ["conflict", "reuse"] {
        let mut harness = Harness::serving(true);
        if refusal == "conflict" {
            harness.double.records.insert(a1p.clone(), record(2));
        } else {
            let (outcome, stored) = outcome_record(&request("u-1", "another request", &[], &[]));
            harness.double.records.insert(outcome, stored);
        }
        let ticket = harness.submit(proposal("u-1", &[&a1p], &[]), plan(&passkeys(), &[]));
        harness.run(|_| None);
        let answer = harness.answers.remove(&ticket);
        if refusal == "conflict" {
            let void = harness.at(&appended(Written::Void, "u-1"));
            assert_eq!(harness.events[void + 1], Event::Sync, "{refusal}");
            assert!(void < harness.at(&Event::Answer(ticket)), "{refusal}");
            assert_matches!(answer, Some(Answer::Outcome(Outcome::Conflict)));
        } else {
            assert!(!harness.has(&appended(Written::End, "u-1")));
            assert_matches!(
                answer,
                Some(Answer::Outcome(Outcome::Refused(crate::transition::Error::Reuse)))
            );
        }
    }
}

/// A proposal with a deadline commits only when the clock of the binding, in the step of the commit, is before it. A
/// reading that can be at the deadline refuses with no write, and the void of the end entry comes before the answer,
/// so a restore does not apply the end.
#[test]
fn a_commit_at_or_after_the_deadline_of_its_proposal_refuses_with_no_write() {
    let a1p = key(Kind::Credential, "a1p");
    for (clock, commits) in [(1_059, true), (1_060, false)] {
        let mut harness = Harness::serving(true);
        harness.double.clock = clock;
        let mut proposal = proposal("u-1", &[&a1p], &[]);
        proposal.until(Duration::from_secs(1_060));
        let ticket = harness.submit(proposal, plan(&passkeys(), &[]));
        harness.run(|_| None);
        let committed = harness.at(&Event::Commit(op("u-1"), Instance(1)));
        assert!(harness.at(&appended(Written::End, "u-1")) < committed, "{clock}");
        let answer = harness.answers.remove(&ticket);
        if commits {
            assert_matches!(answer, Some(Answer::Outcome(Outcome::Accepted(_))));
            assert!(!harness.holds(&a1p));
        } else {
            let void = harness.at(&appended(Written::Void, "u-1"));
            assert!(committed < void && void < harness.at(&Event::Answer(ticket)), "{clock}");
            assert_matches!(
                answer,
                Some(Answer::Outcome(Outcome::Refused(crate::transition::Error::Expired)))
            );
            assert!(harness.holds(&a1p));
        }
    }
}

/// A second driver on the store of `harness`, with its own identity.
fn peer(seed: u8) -> Driver {
    Driver::new(
        Profile::new(declaration(true)).unwrap(),
        Limits::default(),
        &mut ChaCha20Rng::from_seed([seed; 32]),
    )
    .unwrap()
}

/// Runs `driver` on `double` until it has no effect, and gives its events.
fn drive(driver: &mut Driver, double: &mut Double) -> Vec<Event> {
    let mut events = Vec::new();
    while let Some(effect) = driver.effect() {
        events.push(Event::of(&effect));
        let output = double.execute(effect, None);
        driver.give(output).unwrap();
    }
    events
}

/// A reading `seconds` after [`now`].
fn after(seconds: u64) -> Reading {
    Reading::new(
        Duration::from_secs(1_000 + seconds),
        Some(Duration::from_secs(1)),
        ReadingSource::Caller,
    )
}

/// A second server joins the open instance with no write of an instance, so the first server keeps committing. Each
/// driver gives stamps of its own identity, which the journal reserved, so no stamp repeats across the servers.
#[test]
fn a_second_driver_joins_with_no_fence_and_its_values_are_disjoint() {
    let mut harness = Harness::serving(true);
    let mut second = peer(2);
    second.start(now());
    let events = drive(&mut second, &mut harness.double);
    assert!(!events.contains(&Event::Start), "a join installs no instance");
    assert_eq!(second.status(), Status::Serving);

    let ours: BTreeSet<Stamp> = (0..64).map(|_| harness.driver.allocate().unwrap()).collect();
    let theirs: BTreeSet<Stamp> = (0..64).map(|_| second.allocate().unwrap()).collect();
    assert_eq!(ours.len() + theirs.len(), 128);
    assert!(ours.is_disjoint(&theirs));

    let first = harness.submit(proposal("s-1", &[], &[&key(Kind::Session, "s-1")]), Plan::default());
    harness.run(|_| None);
    let ticket = second
        .submit(proposal("s-2", &[], &[&key(Kind::Session, "s-2")]), Plan::default())
        .unwrap();
    drive(&mut second, &mut harness.double);
    assert_matches!(
        harness.answers.remove(&first),
        Some(Answer::Outcome(Outcome::Accepted(_)))
    );
    assert_matches!(second.take(ticket), Some(Answer::Outcome(Outcome::Accepted(_))));
}

/// Two servers change the anchors of one owner. The second one waits for the turn of the first one until the
/// patience of the turn ends, then retires it and voids its change, so the change of the first one never commits.
#[test]
fn a_peer_retires_a_stalled_turn_after_its_patience_and_the_stalled_change_refuses() {
    let mut harness = Harness::serving(true);
    let mut second = peer(2);
    second.start(now());
    drive(&mut second, &mut harness.double);
    let a1p = key(Kind::Credential, "a1p");
    let a1q = key(Kind::Credential, "a1q");

    // The first server holds the turn of `a1` and stops before its end entry.
    let stalled = harness.submit(proposal("u-1", &[&a1p], &[]), plan(&passkeys(), &[]));
    harness.run_until(|event| matches!(event, Event::Append(..)), |_| None);

    let early = second
        .submit(proposal("u-2", &[&a1q], &[]), plan(&passkeys(), &[]))
        .unwrap();
    drive(&mut second, &mut harness.double);
    assert_matches!(second.take(early), Some(Answer::Outcome(Outcome::Conflict)));

    let patience = super::TURN_PATIENCE.as_secs() + 5;
    let late = request_at(after(patience), "u-3", "u-3", &[&a1q], &[]);
    let ticket = second.submit(late, plan(&passkeys(), &[])).unwrap();
    drive(&mut second, &mut harness.double);
    assert_matches!(second.take(ticket), Some(Answer::Outcome(Outcome::Accepted(_))));
    assert!(!harness.holds(&a1q));

    // The first server continues: its end entry conflicts at the journal, and the void of the helper closed it.
    harness.run(|_| None);
    let mut history = journal::History::new(Mark::EMPTY);
    history.extend(&harness.double.journal, Limits::default()).unwrap();
    let entries = || history.entries().iter().filter(|entry| entry.operation == op("u-1"));
    assert!(!entries().any(|entry| matches!(entry.body, Body::End(_))));
    assert!(entries().any(|entry| matches!(entry.body, Body::Void(_))));
    assert_matches!(
        harness.answers.remove(&stalled),
        Some(Answer::Outcome(Outcome::Refused(transition::Error::Closed)))
    );
    assert!(harness.holds(&a1p));
}

/// A snapshot can hold the turn of a change that commits after it. The journal decides that change, so a restore ends the
/// turn with no void. A later restore from an earlier snapshot then still applies the change.
#[test]
fn a_restore_ends_each_turn_of_its_snapshot_and_keeps_the_change_that_held_it() {
    let mut harness = Harness::serving(true);
    let a1p = key(Kind::Credential, "a1p");
    let earlier = harness.double.records.clone();
    harness.submit(proposal("u-1", &[&a1p], &[]), plan(&passkeys(), &[]));
    harness.run_until(|event| matches!(event, Event::Append(..)), |_| None);
    let held = harness.double.records.clone();
    harness.run(|_| None);
    assert!(!harness.holds(&a1p), "the unlink committed");

    let long = after(super::TURN_PATIENCE.as_secs() + 5);
    for (name, records) in [("the snapshot with the turn", held), ("the earlier snapshot", earlier)] {
        harness.double.records = records;
        harness.driver.restore(long).unwrap();
        harness.run(|_| None);
        assert_eq!(harness.driver.status(), Status::Serving, "{name}");
        assert!(!harness.holds(&a1p), "{name}: an unlinked passkey serves again");
    }
}

/// After a restore, a missing outcome record is unknown. So a driver that lost the reply of a revocation writes no void
/// for it at a start in a later instance, and a later restore from the same snapshot still ends the grant.
#[test]
fn a_restore_after_a_lost_reply_keeps_the_revocation() {
    let g1 = key(Kind::Grant, "g-1");
    for restorer in ["the same driver", "a peer"] {
        let mut harness = Harness::serving(true);
        let made = harness.driver.allocate().unwrap();
        harness.submit(grant("g-1", made), Plan::default());
        harness.run(|_| None);
        let snapshot = harness.double.records.clone();
        assert!(harness.holds(&g1));
        harness.submit(revocation("r-1", made), Plan::default());
        harness.run(once(committed("r-1"), Fault::Lost));
        assert!(!harness.holds(&g1), "the revocation committed");

        harness.double.records.clone_from(&snapshot);
        if restorer == "a peer" {
            let mut peer = peer(2);
            peer.restore(after(10)).unwrap();
            drive(&mut peer, &mut harness.double);
            assert_eq!(peer.status(), Status::Serving);
            harness.driver.start(after(20));
        } else {
            harness.driver.restore(after(20)).unwrap();
        }
        harness.run(|_| None);
        assert_eq!(harness.driver.status(), Status::Serving, "{restorer}");
        assert!(!harness.holds(&g1), "{restorer}: the first restore");

        harness.double.records = snapshot;
        harness.driver.restore(after(30)).unwrap();
        harness.run(|_| None);
        assert!(!harness.holds(&g1), "{restorer}: a revoked grant serves again");
    }
}

/// Recovery after a lost reply closes an operation that did not commit, in the same commit check as the original. The
/// original then refuses at its commit, and recovery answers that a fresh attempt is safe.
#[test]
fn recovery_closes_a_missing_operation_and_the_original_never_commits() {
    let mut harness = Harness::serving(true);
    let session = key(Kind::Session, "s-1");
    let original = proposal("s-1", &[], &[&session]);
    let handle = harness.driver.handle(&original).unwrap();
    let ticket = harness.driver.recover(handle, now()).unwrap();
    harness.tickets.push(ticket);
    harness.run(|_| None);
    assert_matches!(
        harness.answers.remove(&ticket),
        Some(Answer::Recovered(super::Recovered::Fresh))
    );

    let late = harness.submit(original, Plan::default());
    harness.run(|_| None);
    assert_matches!(
        harness.answers.remove(&late),
        Some(Answer::Outcome(Outcome::Refused(transition::Error::Closed)))
    );
    assert!(!harness.holds(&session));

    // A handle of an earlier instance proves nothing after a restore.
    harness.driver.restore(now()).unwrap();
    harness.run(|_| None);
    let missing = proposal("s-2", &[], &[&key(Kind::Session, "s-2")]);
    let stale = super::Handle {
        instance: Instance(1),
        ..harness.driver.handle(&missing).unwrap()
    };
    let ticket = harness.driver.recover(stale, now()).unwrap();
    harness.tickets.push(ticket);
    harness.run(|_| None);
    assert_matches!(
        harness.answers.remove(&ticket),
        Some(Answer::Recovered(super::Recovered::Unknown))
    );
}

/// The proposal `name` that creates the grant `g-1` at the counter value `value`.
fn grant(name: &str, value: Stamp) -> Proposal {
    let version = value.version(Id::new("acme", "auth").unwrap());
    let mut proposal = proposal(name, &[], &[]);
    let data = Box::new(*b"record");
    proposal
        .write(key(Kind::Grant, "g-1"), None, version, None, data)
        .unwrap();
    proposal
}

/// The end of the grant `g-1` at the counter value `value`.
fn revocation(name: &str, value: Stamp) -> Proposal {
    let version = value.version(Id::new("acme", "auth").unwrap());
    let mut proposal = proposal(name, &[], &[]);
    proposal.end(key(Kind::Grant, "g-1"), version).unwrap();
    proposal
}

/// A key that can name a record again needs a version above its dead version, which the end of a peer writes. A
/// lower version conflicts, and the next allocation of the driver is above the dead version.
#[test]
fn a_new_record_of_a_repeated_key_takes_a_version_above_its_dead_version() {
    let mut harness = Harness::serving(true);
    let mut second = peer(2);
    second.start(now());
    drive(&mut second, &mut harness.double);
    // A peer writes the grant at a stamp of its later identity, and ends it.
    let dead = second.allocate().unwrap();
    for proposal in [grant("p-1", dead), revocation("p-2", dead)] {
        let ticket = second.submit(proposal, Plan::default()).unwrap();
        drive(&mut second, &mut harness.double);
        assert_matches!(second.take(ticket), Some(Answer::Outcome(Outcome::Accepted(_))));
    }

    let low = harness.driver.allocate().unwrap();
    assert!(low < dead);
    let ticket = harness.submit(grant("g-1", low), Plan::default());
    harness.run(|_| None);
    assert_matches!(
        harness.answers.remove(&ticket),
        Some(Answer::Outcome(Outcome::Conflict))
    );
    assert!(!harness.holds(&key(Kind::Grant, "g-1")));

    let high = harness.driver.allocate().unwrap();
    assert!(high > dead);
    let ticket = harness.submit(grant("g-2", high), Plan::default());
    harness.run(|_| None);
    assert_matches!(
        harness.answers.remove(&ticket),
        Some(Answer::Outcome(Outcome::Accepted(_)))
    );
}

/// The race of the model `RepeatedKey`: a create checks the dead version, and a peer creates and ends the key before
/// that create commits. The commit compares the dead-version record, so it conflicts, and no record of the key stays
/// below a dead version that journal replay ends.
#[test]
fn an_end_of_a_peer_between_the_check_and_the_commit_of_a_create_makes_the_create_conflict() {
    let mut harness = Harness::serving(true);
    let mut second = peer(2);
    second.start(now());
    drive(&mut second, &mut harness.double);
    let low = harness.driver.allocate().unwrap();
    let ticket = harness.submit(grant("g-1", low), Plan::default());
    harness.run_until(
        |event| matches!(event, Event::Commit(operation, _) if *operation == op("g-1")),
        |_| None,
    );

    let dead = second.allocate().unwrap();
    for proposal in [grant("p-1", dead), revocation("p-2", dead)] {
        let peer = second.submit(proposal, Plan::default()).unwrap();
        drive(&mut second, &mut harness.double);
        assert_matches!(second.take(peer), Some(Answer::Outcome(Outcome::Accepted(_))));
    }
    harness.run(|_| None);
    assert_matches!(
        harness.answers.remove(&ticket),
        Some(Answer::Outcome(Outcome::Conflict))
    );
    assert!(!harness.holds(&key(Kind::Grant, "g-1")));
}

/// After a crash between a commit and its creation entry, the next start writes the creation entry before it serves.
/// So no lookup of the commit, and no anchor change of the same owner, is answered before it.
#[test]
fn no_answer_comes_before_the_creation_entry_of_an_anchor_commit_of_the_owner() {
    let mut harness = Harness::serving(true);
    let (proposal_e, plan_e) = enrollment();
    harness.submit(proposal_e, plan_e);
    harness.run(once(committed("e-1"), Fault::Lost));

    harness.events.clear();
    harness.driver.start(now());
    let lookup = harness.lookup("e-1");
    let mut held = passkeys();
    held.push(anchor(&key(Kind::Credential, "a1s"), sign_in("a1")));
    let unlink = harness.submit(proposal("u-1", &[&key(Kind::Credential, "a1p")], &[]), plan(&held, &[]));
    harness.run(|_| None);
    let creation = harness.at(&appended(Written::Creation, "e-1"));
    assert!(creation < harness.at(&Event::Answer(lookup)));
    assert!(creation < harness.at(&Event::Answer(unlink)));
    assert_matches!(
        harness.answers.remove(&lookup),
        Some(Answer::Lookup(Lookup::Committed(_)))
    );
}

/// A binding whose record bound is below the longest record that the driver writes for itself gets no driver: it
/// refuses with the least bound. At that bound, the driver serves.
#[test]
fn a_record_bound_below_the_records_of_the_driver_refuses_at_the_construction() {
    let least = record_bytes_min(Limits::default());
    let driver = |bytes| {
        let declaration = Declaration {
            record_bytes_max: bytes,
            ..declaration(true)
        };
        Driver::new(
            Profile::new(declaration).unwrap(),
            Limits::default(),
            &mut ChaCha20Rng::from_seed([1; 32]),
        )
    };
    assert_matches!(driver(least - 1), Err(Error::RecordBound(bytes)) if bytes == least);
    assert_matches!(driver(least), Ok(_));
}

/// A binding whose atomic commit holds one record or one byte less than the largest commit that the limits admit gets no
/// driver, so no commit splits or fails at its size later. At those bounds, the driver serves.
#[test]
fn a_commit_bound_below_the_largest_commit_refuses_at_the_construction() {
    let limits = Limits::default();
    for journal in [true, false] {
        let bounded = Declaration {
            record_bytes_max: record_bytes_min(limits),
            ..declaration(journal)
        };
        let (items, bytes) = (commit_items_min(limits, &bounded), commit_bytes_min(limits, &bounded));
        let driver = |commit_items_max, commit_bytes_max| {
            let declaration = Declaration {
                commit_items_max,
                commit_bytes_max,
                ..bounded.clone()
            };
            Driver::new(
                Profile::new(declaration).unwrap(),
                limits,
                &mut ChaCha20Rng::from_seed([1; 32]),
            )
        };
        assert_matches!(driver(items - 1, bytes), Err(Error::CommitItems(least)) if least == items);
        assert_matches!(driver(items, bytes - 1), Err(Error::CommitBytes(least)) if least == bytes);
        assert_matches!(driver(items, bytes), Ok(_));
    }
}

/// A binding with a clock record reads no clock in its commit, so the driver raises the record at its start and at each
/// call of `raise_clock`, to the latest time of the reading plus the lease. A proposal with a deadline whose audit time
/// can be at or after the latest raise refuses before the binding gets it: every driver may have stopped its raises. A
/// raise that conflicts at a copy of the record does not count. The proposal is admitted after the next raise.
#[test]
fn a_driver_refuses_a_deadline_at_its_latest_raise_of_the_clock_record() {
    let record = Declaration {
        clock: Clock::Record,
        ..declaration(true)
    };
    let mut harness = Harness::new(record, Double::new());
    harness.driver.start(now());
    harness.run(|_| None);
    let lease = now().latest().unwrap() + store::CLOCK_LEASE;
    assert!(harness.events.contains(&Event::RaiseClock(lease)));
    let late = Reading::new(lease, Some(Duration::ZERO), ReadingSource::Caller);
    let decided = || {
        let mut proposal = request_at(late, "d-1", "d-1", &[], &[&key(Kind::Session, "d-1")]);
        proposal.until(lease + Duration::from_secs(60));
        proposal
    };
    assert_eq!(harness.driver.submit(decided(), Plan::default()), Err(Error::Clock));
    // A raise that conflicts can leave a copy of the record below it, so the driver keeps its earlier raise.
    harness.double.conflicts = 1;
    harness.driver.raise_clock(late);
    harness.run(|_| None);
    assert!(harness.events.contains(&Event::RaiseClock(lease + store::CLOCK_LEASE)));
    assert_eq!(harness.driver.status(), Status::Serving);
    assert_eq!(harness.driver.submit(decided(), Plan::default()), Err(Error::Clock));
    harness.driver.raise_clock(late);
    harness.run(|_| None);
    assert_matches!(harness.driver.submit(decided(), Plan::default()), Ok(_));
}

/// A binding that reads a clock in its step has no clock record, so a raise gives it no effect.
#[test]
fn a_raise_gives_no_effect_to_a_binding_with_a_clock_in_its_step() {
    let mut harness = Harness::new(declaration(true), Double::new());
    harness.driver.start(now());
    harness.driver.raise_clock(now());
    harness.run(|_| None);
    assert_eq!(harness.driver.status(), Status::Serving);
    assert!(!harness.events.iter().any(|event| matches!(event, Event::RaiseClock(_))));
}

/// The commit bounds of the binding hold the commits within the limits of the driver. A proposal with larger limits of its
/// own, and more dependencies or intents than the driver admits, refuses at its submission, so the binding never gets a
/// commit past its bound.
#[test]
fn a_proposal_past_the_limits_of_the_driver_refuses_before_the_binding_gets_it() {
    let mut harness = Harness::new(declaration(true), Double::new());
    harness.driver.start(now());
    harness.run(|_| None);
    let driver = Limits::default();
    let wide = Limits {
        dependencies: driver.dependencies + 1,
        intents: driver.intents + 1,
        ..driver
    };
    let audit = || Audit {
        actor: Principal::Human(account("u-1")),
        action: Id::new("acme.auth", "test").unwrap(),
        time: now(),
    };
    let mut reads = Proposal::new(op("w-1"), audit(), &Value::Null, wide).unwrap();
    for index in 0..wide.dependencies {
        let id = format!("c-{index}");
        reads.read(Dependency::Absent(key(Kind::Session, &id))).unwrap();
    }
    let mut intents = Proposal::new(op("w-2"), audit(), &Value::Null, wide).unwrap();
    for _ in 0..wide.intents {
        intents
            .intend(transition::Intent::new(
                transition::Effect::Notification,
                (*b"notify").into(),
            ))
            .unwrap();
    }
    assert_eq!(
        harness.driver.submit(reads, Plan::default()),
        Err(Error::Transition(transition::Error::Limit(Limit::Dependencies)))
    );
    assert_eq!(
        harness.driver.submit(intents, Plan::default()),
        Err(Error::Transition(transition::Error::Limit(Limit::Intents)))
    );
    harness.run(|_| None);
    let refused = [op("w-1"), op("w-2")];
    assert!(
        !harness
            .events
            .iter()
            .any(|event| matches!(event, Event::Commit(id, _) if refused.contains(id)))
    );
}

/// A proposal with a record longer than the record bound of the binding refuses at its submission, so the binding
/// never gets its commit.
#[test]
fn a_proposal_over_the_record_bound_refuses_before_the_binding_gets_it() {
    let least = record_bytes_min(Limits::default());
    let bounded = Declaration {
        record_bytes_max: least,
        ..declaration(true)
    };
    let mut harness = Harness::new(bounded, Double::new());
    harness.driver.start(now());
    harness.run(|_| None);
    let mut long = proposal("w-1", &[], &[]);
    let data = vec![0; least + 1].into();
    long.write(key(Kind::Credential, "c-9"), None, version(1), None, data)
        .unwrap();
    assert_eq!(harness.driver.submit(long, Plan::default()), Err(Error::RecordBytes));
    harness.run(|_| None);
    assert!(
        !harness
            .events
            .iter()
            .any(|event| matches!(event, Event::Commit(id, _) if *id == op("w-1")))
    );
}

/// A start after a crash joins the open instance, so a peer of the same instance keeps serving. A restore activates a
/// new instance, and each later commit carries it, so the binding refuses each commit of the earlier instance.
#[test]
fn a_start_joins_the_open_instance_and_a_restore_activates_a_new_one() {
    let mut harness = Harness::serving(true);
    harness.submit(
        proposal("u-1", &[&key(Kind::Credential, "a1p")], &[]),
        plan(&passkeys(), &[]),
    );
    harness.run(once(committed("u-1"), Fault::Fail));
    harness.events.clear();
    harness.driver.start(now());
    harness.run(|_| None);
    assert!(!harness.has(&Event::Start), "a join installs no instance");
    harness.submit(
        proposal("u-2", &[&key(Kind::Credential, "a1q")], &[]),
        plan(&passkeys(), &[]),
    );
    harness.run(|_| None);
    assert!(harness.has(&Event::Commit(op("u-2"), Instance(1))));
    harness.driver.restore(now()).unwrap();
    harness.run(|_| None);
    harness.submit(
        proposal("u-3", &[&key(Kind::Credential, "a1r")], &[]),
        plan(&passkeys(), &[]),
    );
    harness.run(|_| None);
    assert!(harness.has(&Event::Commit(op("u-3"), Instance(2))));
}

/// A journal with two in-doubt consumptions: the recovery `r-1` of `a2c`, then the bootstrap `b-1`.
fn in_doubt() -> Double {
    let mut double = Double::default();
    let a2c = key(Kind::Recovery, "a2c");
    let boot = key(Kind::Bootstrap, "b-1");
    double.records.insert(a2c.clone(), record(1));
    double.records.insert(boot.clone(), record(1));
    let a2n = key(Kind::Credential, "a2n");
    let recovered = journal::entries(&proposal("r-1", &[&a2c], &[&a2n]), &[], &[(a2n, sign_in("a2"))]).unwrap();
    let adm1 = key(Kind::Administrator, "adm1");
    let administrator = Role::Administrator(Id::new("acme", "auth").unwrap());
    let booted = journal::entries(&proposal("b-1", &[&boot], &[&adm1]), &[], &[(adm1, administrator)]).unwrap();
    double.write(&[
        (op("r-1"), Body::End(recovered.end.unwrap())),
        (op("b-1"), Body::End(booted.end.unwrap())),
    ]);
    double
}

/// The in-doubt consumptions that a restore owes stay in the mark record: after a crash during the completions, the
/// next start completes the rest before it serves. A second restore decision would find the bootstrap value ended.
#[test]
fn a_crash_during_the_completions_completes_the_rest_at_the_next_start() {
    let mut harness = Harness::new(declaration(true), in_doubt());
    harness.driver.restore(now()).unwrap();
    harness.run(once(committed("b-1"), Fault::Fail));
    assert_eq!(harness.driver.status(), Status::Down);
    assert!(harness.holds(&key(Kind::Credential, "a2n")));
    assert!(!harness.holds(&key(Kind::Administrator, "adm1")));

    harness.events.clear();
    harness.driver.start(now());
    let user = harness.submit(proposal("x-1", &[], &[&key(Kind::Credential, "x")]), Plan::default());
    harness.run(|_| None);
    assert!(harness.holds(&key(Kind::Administrator, "adm1")));
    let completion = harness.at(&Event::Commit(op("b-1"), Instance(2)));
    assert!(completion < harness.at(&Event::Commit(op("x-1"), Instance(2))));
    assert!(!harness.has(&Event::Commit(op("r-1"), Instance(2))));
    assert_matches!(
        harness.answers.remove(&user),
        Some(Answer::Outcome(Outcome::Accepted(_)))
    );
}

/// A cancelled commit with an end entry still ends in its commit: its entry gets no void, its caller gets no answer,
/// and it keeps the turn of its owner until the commit result.
#[test]
fn a_cancelled_commit_with_an_entry_ends_in_its_commit() {
    let mut harness = Harness::serving(true);
    let a1p = key(Kind::Credential, "a1p");
    let first = harness.submit(proposal("u-1", &[&a1p], &[]), plan(&passkeys(), &[]));
    harness.run_until(committed("u-1"), |_| None);
    // The anchor change of the same owner waits when the cancel comes, so a released turn would run it first.
    let a1q = key(Kind::Credential, "a1q");
    harness.submit(proposal("u-2", &[&a1q], &[]), plan(&passkeys()[1..], &[]));
    harness.driver.cancel(first);
    harness.run(|_| None);
    assert!(!harness.has(&appended(Written::Void, "u-1")));
    assert!(!harness.holds(&a1p));
    assert!(!harness.has(&Event::Answer(first)));
    assert!(harness.at(&Event::Commit(op("u-1"), Instance(1))) < harness.at(&appended(Written::End, "u-2")));
}

/// A restore applies each entry after the mark of its snapshot: it ends the passkey that an unlink ended, writes the
/// passkey that an enrollment created, ends each pending sign-in challenge, and sets the replay floor. A lookup that
/// finds no outcome record is then unknown.
#[test]
fn a_restore_applies_the_journal_after_the_mark_of_its_snapshot() {
    let mut double = Double::new();
    let a1p = key(Kind::Credential, "a1p");
    let a1s = key(Kind::Credential, "a1s");
    let challenge = key(Kind::SignIn, "ch-1");
    let pending = Record {
        end: Some(Duration::from_secs(1_100)),
        ..record(1)
    };
    double.records.insert(challenge.clone(), pending);
    let removal = journal::entries(&proposal("u-1", &[&a1p], &[]), &[], &[]).unwrap();
    double.write(&[
        (op("u-1"), Body::End(removal.end.unwrap())),
        (op("e-1"), Body::Creation(vec![anchor(&a1s, sign_in("a1"))])),
    ]);
    let mut harness = Harness::new(declaration(true), double);
    harness.driver.restore(now()).unwrap();
    let lookup = harness.lookup("u-1");
    harness.run(|_| None);
    assert_eq!(harness.driver.status(), Status::Serving);
    assert!(!harness.holds(&a1p));
    assert!(harness.holds(&a1s));
    assert!(!harness.holds(&challenge));
    assert!(harness.holds(&key(Kind::ReplayFloor, "")));
    assert_matches!(harness.answers.remove(&lookup), Some(Answer::Lookup(Lookup::Unknown)));
}

/// A snapshot can be older than the last moves of the mark, so a restore applies more entries than a serving driver keeps.
/// The driver then moves the mark, and it takes a commit with an entry again.
#[test]
fn a_restore_applies_more_entries_than_a_serving_driver_keeps() {
    let mut double = Double::new();
    let [a1p, a1q] = ["a1p", "a1q"].map(|id| key(Kind::Credential, id));
    let ends = |key: Key| {
        let fact = journal::Fact {
            key,
            version: version(1),
        };
        Body::End(journal::End {
            facts: vec![fact],
            consumption: None,
        })
    };
    let mut entries: Vec<_> = (0..JOURNAL_ENTRIES_MAX)
        .map(|number| (op("r-1"), ends(Kind::Grant.key(&number.to_be_bytes()).unwrap())))
        .collect();
    entries.push((op("u-1"), ends(a1p.clone())));
    double.write(&entries);
    let mut harness = Harness::new(declaration(true), double);
    harness.driver.restore(now()).unwrap();
    harness.run(|_| None);
    assert_eq!(harness.driver.status(), Status::Serving);
    assert!(!harness.holds(&a1p));
    let held: Vec<Anchor> = passkeys().into_iter().filter(|anchor| anchor.key != a1p).collect();
    let ticket = harness.submit(proposal("u-2", &[&a1q], &[]), plan(&held, &[]));
    harness.run(|_| None);
    assert_matches!(
        harness.answers.remove(&ticket),
        Some(Answer::Outcome(Outcome::Accepted(_)))
    );
}

/// A binding with no journal gets the commit path with no journal effect, and its restore refuses.
#[test]
fn a_binding_without_a_journal_gets_no_journal_effect() {
    let mut harness = Harness::serving(false);
    let (proposal_e, plan_e) = enrollment();
    let enrolled = harness.submit(proposal_e, plan_e);
    harness.submit(
        proposal("u-1", &[&key(Kind::Credential, "a1p")], &[]),
        plan(&passkeys(), &[]),
    );
    harness.run(|_| None);
    let journal = |event: &Event| matches!(event, Event::Append(..) | Event::Sync | Event::ReadJournal);
    assert!(!harness.events.iter().any(journal));
    assert_matches!(
        harness.answers.remove(&enrolled),
        Some(Answer::Outcome(Outcome::Accepted(_)))
    );
    assert_eq!(harness.driver.restore(now()), Err(Error::Unsupported));
}

/// The last-anchor check refuses an unlink of the last sign-in method under the turn of the owner, before any journal
/// entry, and the refusal releases the turn.
#[test]
fn the_last_sign_in_method_cannot_be_unlinked() {
    let mut harness = Harness::serving(true);
    let a1p = key(Kind::Credential, "a1p");
    let ticket = harness.submit(proposal("u-1", &[&a1p], &[]), plan(&[anchor(&a1p, sign_in("a1"))], &[]));
    harness.run(|_| None);
    assert!(!harness.events.iter().any(|event| matches!(event, Event::Append(..))));
    assert!(
        !harness
            .double
            .records
            .keys()
            .any(|key| Kind::of(key) == Some(Kind::Turn))
    );
    assert_matches!(
        harness.answers.remove(&ticket),
        Some(Answer::Outcome(Outcome::Refused(crate::transition::Error::LastAnchor)))
    );
}

/// The driver moves the mark past each reflected entry, so a later start reads only the entries after it. The newest
/// floor of a counter holds the mark, so the driver writes the floor again first, and the counter keeps its floor.
#[test]
fn an_advance_moves_the_mark_past_the_reflected_entries() {
    let mut harness = Harness::serving(true);
    let a1p = key(Kind::Credential, "a1p");
    let first = harness.driver.allocate().unwrap();
    harness.submit(proposal("s-1", &[], &[&key(Kind::Session, "s-1")]), Plan::default());
    harness.submit(proposal("u-1", &[&a1p], &[]), plan(&passkeys(), &[]));
    harness.driver.advance(now());
    harness.run(|_| None);
    // The move reads the key of the entry.
    let reads = |event: &Event| matches!(event, Event::ReadKeys(keys) if keys.contains(&a1p));
    assert!(harness.events.iter().any(reads));

    harness.events.clear();
    harness.driver.start(now());
    harness.run(|_| None);
    assert!(!harness.events.iter().any(reads));
    // Each start reserves an identity above each earlier reservation.
    assert!(harness.driver.allocate().unwrap().identity > first.identity);
}

/// Contract: a server starts at each moment of the work of its peers, as a rolling restart does. An enrollment, the
/// removal of the new passkey, or a move of the mark between two reads of the start shows no restore.
#[test]
fn a_start_during_the_work_of_a_peer_serves() {
    let base = Harness::serving(true).double;
    let a1s = key(Kind::Credential, "a1s");
    let mut held = passkeys();
    held.push(anchor(&a1s, sign_in("a1")));
    each_effect(|done, begun| {
        let mut store = base.clone();
        let [mut server, mut starting] = [2, 3].map(peer);
        server.start(now());
        step(&mut server, &mut store, usize::MAX);
        let (enrollment, creates) = enrollment();
        let removal = proposal("u-1", &[&a1s], &[]);
        for (proposal, plan) in [(enrollment, creates), (removal, plan(&held, &[]))] {
            server.submit(proposal, plan).unwrap();
        }
        server.advance(now());
        let works = step(&mut server, &mut store, done);
        starting.start(now());
        let starts = step(&mut starting, &mut store, begun);
        step(&mut server, &mut store, usize::MAX);
        step(&mut starting, &mut store, usize::MAX);
        let at = format!("effect {done} of the server, effect {begun} of the start");
        assert_eq!([server.status(), starting.status()], [Status::Serving; 2], "{at}");
        (works, starts)
    });
}

/// How a test changes the store between two starts.
#[derive(Clone, Copy, Debug)]
enum Between {
    /// An unlink and a start, then a rollback of the store to its state before them.
    StartThenRollback,
    /// An enrollment, then a rollback of the store to its state before it.
    CreationThenRollback,
    /// A start that crashes before its write of the mark record.
    CrashBeforeMark,
    /// A start that crashes after its write of the mark record, before the floor entry of the write.
    CrashAfterMark,
}

/// A start refuses a store state that a restore made, because the journal shows a commit that the store lost: a
/// later write of the mark record, or the creation entry of an anchor that the store lacks. A start that crashed
/// lost no commit, so the next start serves.
#[test]
fn a_start_on_a_rolled_back_store_refuses_and_a_crashed_start_does_not() {
    let a1p = key(Kind::Credential, "a1p");
    let rows = [
        (Between::StartThenRollback, Status::Refused(Error::Restored)),
        (Between::CreationThenRollback, Status::Refused(Error::Restored)),
        (Between::CrashBeforeMark, Status::Serving),
        (Between::CrashAfterMark, Status::Serving),
    ];
    for (between, status) in rows {
        let mut harness = Harness::serving(true);
        let snapshot = harness.double.records.clone();
        match between {
            Between::StartThenRollback => {
                let unlink = harness.submit(proposal("u-1", &[&a1p], &[]), plan(&passkeys(), &[]));
                harness.run(|_| None);
                assert_matches!(
                    harness.answers.remove(&unlink),
                    Some(Answer::Outcome(Outcome::Accepted(_)))
                );
                harness.driver.start(now());
                harness.run(|_| None);
                harness.double.records = snapshot;
            }
            Between::CreationThenRollback => {
                let (proposal_e, plan_e) = enrollment();
                harness.submit(proposal_e, plan_e);
                harness.run(|_| None);
                harness.double.records = snapshot;
            }
            Between::CrashBeforeMark | Between::CrashAfterMark => {
                harness.driver.start(now());
                let mut commits = 0;
                let after = matches!(between, Between::CrashAfterMark);
                // The mark commit precedes its journal entry. The replay floor opens after that entry is durable.
                harness.run(once(
                    |event| {
                        commits += usize::from(matches!(event, Event::Commit(..)));
                        !after && commits == 1 && matches!(event, Event::Commit(..))
                            || after && commits >= 1 && matches!(event, Event::Append(..))
                    },
                    Fault::Fail,
                ));
                assert_eq!(harness.driver.status(), Status::Down, "{between:?}");
            }
        }
        harness.events.clear();
        harness.driver.start(now());
        harness.run(|_| None);
        assert_eq!(harness.driver.status(), status, "{between:?}");
        assert!(!harness.has(&appended(Written::Void, "u-1")), "{between:?}");
    }

    // The restore of the same store state serves, and applies the unlink.
    let mut harness = Harness::serving(true);
    let snapshot = harness.double.records.clone();
    let unlink = harness.submit(proposal("u-1", &[&a1p], &[]), plan(&passkeys(), &[]));
    harness.run(|_| None);
    assert_matches!(
        harness.answers.remove(&unlink),
        Some(Answer::Outcome(Outcome::Accepted(_)))
    );
    harness.driver.start(now());
    harness.run(|_| None);
    harness.double.records = snapshot;
    harness.driver.restore(now()).unwrap();
    harness.run(|_| None);
    assert_eq!(harness.driver.status(), Status::Serving);
    assert!(!harness.holds(&a1p));
}

/// Contract: a start refuses a store of a release that it cannot read, whose mark record has another form, and changes
/// nothing. So a server of that release still serves the store.
#[test]
fn a_start_refuses_a_store_of_another_release_and_changes_nothing() {
    let mut double = Harness::serving(true).double;
    let mark = double.records.get_mut(&key(Kind::Mark, "")).unwrap();
    assert!(mark.data[2..].starts_with(b"rsauthnz.store.mark.9"));
    mark.data[22] = b'3';
    let mut harness = Harness::new(declaration(true), double.clone());
    harness.driver.start(now());
    harness.run(|_| None);
    assert_eq!(harness.driver.status(), Status::Refused(Error::Release));
    let left = harness.double;
    assert_eq!((left.records, left.journal), (double.records, double.journal));
    assert_eq!(left.instance, double.instance);
}

/// The binding of the CLI `c-1` of `a1` in the form of this release, and in the form of the release before it, which holds
/// the time of its issue in the claims of its credential.
fn cli_forms() -> [Box<[u8]>; 2] {
    let [first, owner, origin, kid, expires, holder] = [1, 2, 3, 4, 5, 6].map(Value::Unsigned);
    let (form, issued) = (Value::Text("rsauthnz.local.cli.5"), Value::Unsigned(900));
    let fields = [&first, &owner, &origin, &kid, &issued, &expires, &holder].map(Clone::clone);
    let current = cbor::form([form].into_iter().chain(fields).collect::<Vec<_>>());
    let form = Value::Text("rsauthnz.local.cli.4");
    let claims = Value::Bytes(&[0xa1, 6, 0x19, 0x03, 0x84]);
    let fields = [
        owner,
        origin,
        Value::Null,
        kid,
        expires,
        holder,
        first,
        Value::Null,
        claims,
    ];
    [
        current,
        cbor::form([form].into_iter().chain(fields).collect::<Vec<_>>()),
    ]
}

/// The binding of the CLI `c-1`, whose decision read the replay floor of `store`, as an agent request does.
fn cli(store: &Double) -> (Proposal, Plan) {
    let c1 = key(Kind::Credential, "c-1");
    let [current, earlier] = cli_forms();
    let mut proposal = proposal("c-1", &[], &[]);
    let floor = store.records[&store::floor_key()].version.clone();
    proposal.read(Dependency::Version(store::floor_key(), floor)).unwrap();
    proposal.write(c1.clone(), None, version(1), None, current).unwrap();
    proposal.earlier(earlier);
    (proposal, plan(&[], &[(c1, Role::Cli(account("a1")))]))
}

/// Runs at most `count` effects of `driver` on `double`, and gives whether it has another one.
fn step(driver: &mut Driver, double: &mut Double, count: usize) -> bool {
    for _ in 0..count {
        let Some(effect) = driver.effect() else {
            return false;
        };
        let output = double.execute(effect, None);
        driver.give(output).unwrap();
    }
    driver.effect().is_some()
}

/// Runs one effect of each driver in turn, until no driver has one.
fn alternate(drivers: &mut [&mut Driver], double: &mut Double) {
    while drivers
        .iter_mut()
        .fold(false, |any, driver| step(driver, double, 1) | any)
    {}
}

/// Runs `check` with each number of effects of a first operation and of a second one, from none to all of each. `check`
/// gives whether the first one, and the second one, have another effect.
fn each_effect(mut check: impl FnMut(usize, usize) -> (bool, bool)) {
    for first in 0.. {
        let mut more = false;
        for second in 0.. {
            let next = check(first, second);
            more = next.0;
            if !next.1 {
                break;
            }
        }
        if !more {
            break;
        }
    }
}

/// A store with the forms of the release before this one, as its mark record says, with the invitation `inv-1` and the
/// CLIs `c-2` and `c-3`.
fn earlier_store() -> Double {
    let mut double = Double::new();
    let mut first = peer(5);
    first.start(now());
    drive(&mut first, &mut double);
    double.records.insert(key(Kind::Invitation, "inv-1"), record(1));
    let [_, data] = cli_forms();
    for id in ["c-2", "c-3"] {
        let cli = Record {
            data: data.clone(),
            ..record(1)
        };
        double.records.insert(key(Kind::Credential, id), cli);
    }
    let mark = double.records.get_mut(&key(Kind::Mark, "")).unwrap();
    let Value::Array(mut items) = cbor::decode(&mark.data, Limits::default()).unwrap() else {
        panic!("the mark record is an array");
    };
    items[0] = Value::Text("rsauthnz.store.mark.8");
    items.pop();
    mark.data = cbor::form(items);
    double
}

/// The records of `store` with a form of the release before this one.
fn earlier_records(store: &Double) -> usize {
    let [_, earlier] = cli_forms();
    store.records.values().filter(|record| record.data == earlier).count()
}

/// Contract: an upgrade stops no operation of a peer and leaves none in doubt. The upgrade of a second server stops the
/// first one at each effect of its operation, and the operation then runs at each effect of the upgrade. A commit is
/// accepted, the store holds it in the form of this release, and a restore of the snapshot before it keeps it. A start
/// serves, and a recovery decides its operation.
#[test]
fn each_operation_in_progress_goes_on_across_an_upgrade() {
    let base = earlier_store();
    let [a1p, c2] = ["a1p", "c-2"].map(|id| key(Kind::Credential, id));
    let inv = key(Kind::Invitation, "inv-1");
    // (the operation, the record that it creates, the record that it ends)
    type Begins<'a> = &'a dyn Fn(&Double) -> Option<(Proposal, Plan)>;
    let rows: [(Begins<'_>, Option<Key>, Option<Key>); 9] = [
        (
            &|_| Some((proposal("s-1", &[], &[&key(Kind::Session, "s-1")]), Plan::default())),
            Some(key(Kind::Session, "s-1")),
            None,
        ),
        (
            &|_| Some((proposal("u-1", &[&a1p], &[]), plan(&passkeys(), &[]))),
            None,
            Some(a1p.clone()),
        ),
        (
            &|_| Some((proposal("r-1", &[&inv], &[]), Plan::default())),
            None,
            Some(inv.clone()),
        ),
        (
            &|_| Some(enrollment()),
            Some(key(Kind::Credential, "a1s")),
            Some(key(Kind::Registration, "reg-1")),
        ),
        (&|_| Some(issue()), Some(key(Kind::Recovery, "a1d")), None),
        (&|store| Some(cli(store)), Some(key(Kind::Credential, "c-1")), None),
        (
            &|_| Some((proposal("d-1", &[&c2], &[]), Plan::default())),
            None,
            Some(c2.clone()),
        ),
        // A start, and a recovery.
        (&|_| None, None, None),
        (&|_| None, None, None),
    ];
    for (row, (begins, created, ended)) in rows.iter().enumerate() {
        each_effect(|done, begun| {
            let at = format!("row {row}, effect {done} of the operation, effect {begun} of the upgrade");
            let mut store = base.clone();
            let [mut first, mut second] = [2, 3].map(peer);
            first.start(now());
            step(&mut first, &mut store, usize::MAX);
            let snapshot = store.records.clone();
            let ticket = match begins(&store) {
                Some((proposal, plan)) => Some(first.submit(proposal, plan).unwrap()),
                None if row == 7 => {
                    first.start(now());
                    None
                }
                None => {
                    let handle = first.handle(&proposal("s-2", &[], &[])).unwrap();
                    Some(first.recover(handle, now()).unwrap())
                }
            };
            let runs = step(&mut first, &mut store, done);
            second.upgrade(now());
            let upgrades = step(&mut second, &mut store, begun);
            step(&mut first, &mut store, usize::MAX);
            step(&mut second, &mut store, usize::MAX);
            assert_matches!(
                ticket.map(|ticket| first.take(ticket)),
                None | Some(Some(
                    Answer::Outcome(Outcome::Accepted(_)) | Answer::Recovered(super::Recovered::Fresh)
                )),
                "{at}"
            );
            assert_eq!([first.status(), second.status()], [Status::Serving; 2], "{at}");
            let changed = |store: &Double| {
                created.as_ref().is_none_or(|key| store.records.contains_key(key))
                    && ended.as_ref().is_none_or(|key| !store.records.contains_key(key))
            };
            assert!(changed(&store), "{at}");
            assert_eq!(earlier_records(&store), 0, "{at}");

            // The journal keeps no entry for a browser session, which a restore ends.
            store.records = snapshot;
            second.restore(after(60)).unwrap();
            step(&mut second, &mut store, usize::MAX);
            assert_eq!(second.status(), Status::Serving, "{at}");
            assert!(row == 0 || changed(&store), "{at}");
            (runs, upgrades)
        });
    }
}

/// Contract: two upgrades at one time, such as the one of the operator and its completion by a server that starts, refuse
/// no commit of a third server, and the store then has the forms of this release.
#[test]
fn two_upgrades_at_one_time_refuse_no_commit() {
    let base = earlier_store();
    each_effect(|done, begun| {
        let at = format!("effect {done} of the first upgrade, effect {begun} of the second one");
        let mut store = base.clone();
        let [mut server, mut first, mut second] = [2, 3, 4].map(peer);
        server.start(now());
        step(&mut server, &mut store, usize::MAX);
        let (proposal, plan) = cli(&store);
        let ticket = server.submit(proposal, plan).unwrap();
        first.upgrade(now());
        let firsts = step(&mut first, &mut store, done);
        second.upgrade(now());
        let seconds = step(&mut second, &mut store, begun);
        alternate(&mut [&mut server, &mut first, &mut second], &mut store);
        assert_matches!(server.take(ticket), Some(Answer::Outcome(Outcome::Accepted(_))), "{at}");
        assert_eq!([first.status(), second.status()], [Status::Serving; 2], "{at}");
        assert_eq!(earlier_records(&store), 0, "{at}");
        (firsts, seconds)
    });
}

/// Contract: an upgrade that still runs during a restore converts the records that the restore brought back.
#[test]
fn an_upgrade_converts_the_records_of_a_restore() {
    let base = earlier_store();
    for done in 0.. {
        let mut store = base.clone();
        let [mut operator, mut restorer] = [2, 3].map(peer);
        operator.upgrade(now());
        if !step(&mut operator, &mut store, done) {
            break;
        }
        // The binding installs the snapshot under a fresh instance.
        store.records = base.records.clone();
        store.instance += 1;
        restorer.restore(after(60)).unwrap();
        step(&mut restorer, &mut store, usize::MAX);
        step(&mut operator, &mut store, usize::MAX);
        assert_eq!(operator.status(), Status::Serving, "effect {done} of the upgrade");
        assert_eq!(earlier_records(&store), 0, "effect {done} of the upgrade");
    }
}

/// Contract: a server that still runs during a restore does not take the store from it. The commit of the server waits
/// for the restore. It then conflicts when it wrote nothing, and it is in doubt when the journal holds its end entry,
/// which the restore applied.
#[test]
fn a_commit_of_a_running_server_waits_for_a_restore() {
    let base = Harness::serving(true).double;
    let a1p = key(Kind::Credential, "a1p");
    each_effect(|done, begun| {
        let at = format!("effect {done} of the commit, effect {begun} of the restore");
        let mut store = base.clone();
        let [mut server, mut restorer] = [2, 3].map(peer);
        server.start(now());
        step(&mut server, &mut store, usize::MAX);
        let snapshot = store.records.clone();
        let ticket = server
            .submit(proposal("u-1", &[&a1p], &[]), plan(&passkeys(), &[]))
            .unwrap();
        let commits = step(&mut server, &mut store, done);
        // The binding installs the snapshot under a fresh instance.
        store.records = snapshot;
        store.instance += 1;
        restorer.restore(after(60)).unwrap();
        let restores = step(&mut restorer, &mut store, begun);
        alternate(&mut [&mut server, &mut restorer], &mut store);
        assert_eq!([server.status(), restorer.status()], [Status::Serving; 2], "{at}");
        assert_eq!(store.instance, 3, "{at}: a start took the store from the restore");
        let held = store.records.contains_key(&a1p);
        match server.take(ticket) {
            Some(Answer::Outcome(Outcome::Conflict | Outcome::Refused(transition::Error::Closed))) => {
                assert!(held, "{at}");
            }
            Some(Answer::Outcome(Outcome::Accepted(_))) => assert!(!held, "{at}"),
            answer => assert_matches!(answer, Some(Answer::Outcome(Outcome::Unknown(_))) if done > 0, "{at}"),
        }
        (commits, restores)
    });
}

/// Contract: a server that stopped after its end entry does not hold the mark. The commits of a peer close its change after
/// the patience, with no new start, and move the mark past its entry.
#[test]
fn the_commits_of_a_peer_move_the_mark_past_the_entry_of_a_stopped_server() {
    let mut harness = Harness::serving(true);
    let mut second = peer(2);
    second.start(now());
    drive(&mut second, &mut harness.double);
    let inv = key(Kind::Invitation, "inv-1");
    harness.double.records.insert(inv.clone(), record(1));
    let stopped = harness.submit(proposal("r-1", &[&inv], &[]), Plan::default());
    harness.run_until(committed("r-1"), |_| None);

    // The entries of a third server make the second one move the mark after its commit.
    let patience = super::TURN_PATIENCE.as_secs();
    for (round, seconds) in [1, 2, patience + 5].into_iter().enumerate() {
        let mut head = harness
            .double
            .journal
            .last()
            .map_or(Mark::EMPTY, |entry| Mark::of(entry.sequence, &entry.data));
        for _ in 0..super::ADVANCE_AT {
            let append = head
                .next(&op("other"), &Body::Void(Sequence(0)), Limits::default())
                .unwrap();
            head = append.head();
            harness.double.journal.push(append.entry().clone());
        }
        harness.double.synced = harness.double.journal.len();
        let ended = key(Kind::Invitation, &format!("inv-2{round}"));
        harness.double.records.insert(ended.clone(), record(1));
        let name = format!("r-2{round}");
        second
            .submit(
                request_at(after(seconds), &name, &name, &[&ended], &[]),
                Plan::default(),
            )
            .unwrap();
        drive(&mut second, &mut harness.double);
    }
    assert!(second.core.record.mark.sequence > Sequence(super::ADVANCE_AT as u64));
    harness.run(|_| None);
    assert_matches!(
        harness.answers.remove(&stopped),
        Some(Answer::Outcome(Outcome::Refused(transition::Error::Closed)))
    );
    assert!(harness.holds(&inv));
}

/// A client waits and sends a request again only when the site can serve it later: after a full queue, before a start,
/// and at a server of an earlier release than the store. The refusal of a proposal gives its own recovery. Each other
/// refusal of the driver stays until the operator acts, so the client refuses, and does not send the request again in a
/// loop.
#[test]
fn a_driver_refusal_waits_only_when_the_site_can_serve_the_operation_later() {
    for (error, recovery) in [
        (Error::Full, Recovery::Wait),
        (Error::Down, Recovery::Wait),
        (Error::Release, Recovery::Wait),
        (Error::Transition(transition::Error::Changed), Recovery::Restart),
        (Error::Transition(transition::Error::Reuse), Recovery::Refuse),
        (Error::RecordBytes, Recovery::Refuse),
        (Error::Binding, Recovery::Refuse),
        (Error::Restored, Recovery::Refuse),
    ] {
        assert_eq!(error.recovery(), recovery, "{error:?}");
    }
}
