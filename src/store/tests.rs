use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::assert_matches;
use core::num::NonZeroUsize;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;

use super::{
    CLOCK_LEASE, Capacity, Clock, Commit, CrashInjection, CrashLoss, Declaration, Error, Expiry, ExpiryError, Insert,
    Inserted, Instance, Isolation, Kind, Profile, Progress, Record, Restore, Retention, Store, audit_key, audit_record,
    expire, intent_records, retained, settled,
};
use crate::cbor::{self, Value};
use crate::id::{AuthorityVersion, Human, Id, Principal};
use crate::limits::Limits;
use crate::time::{Reading, ReadingSource, TimeError};
use crate::transition::{Audit, Change, Dependency, Effect, Intent, Key, OperationId, Proposal};

/// The output of a future that is ready at once, as each future of the harness binding is.
fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the harness binding does no I/O"),
    }
}

fn reading(seconds: u64) -> Reading {
    Reading::new(
        Duration::from_secs(seconds),
        Some(Duration::from_secs(1)),
        ReadingSource::Caller,
    )
}

fn declaration() -> Declaration {
    Declaration {
        isolation: Isolation::Serializable,
        crash_loss: CrashLoss::Unsynced,
        retention: Retention {
            audit: Duration::from_secs(86_400),
            outcome: Duration::from_secs(86_400),
        },
        crash_injection: CrashInjection::Unsupported,
        restore: Restore::Unsupported,
        key_bytes_max: Key::BYTES_MAX,
        clock: Clock::Step,
        signatures: Capacity {
            records_max: 2,
            share_max: 1,
            shards: NonZeroUsize::MIN,
        },
        record_bytes_max: 4,
        commit_items_max: usize::MAX,
        commit_bytes_max: usize::MAX,
    }
}

/// A binding with snapshot isolation permits write skew on an absence, one with a smaller key bound cannot store each
/// key of the core, and one whose share of signature records is empty or larger than its capacity refuses each
/// signature or lets one agent fill the store. The profile refuses each at its construction.
#[test]
fn a_declaration_without_an_atomic_commit_refuses_its_profile() {
    for isolation in [Isolation::Serializable, Isolation::AtomicConditional] {
        Profile::new(Declaration {
            isolation,
            ..declaration()
        })
        .unwrap();
    }
    assert_eq!(
        Profile::new(Declaration {
            isolation: Isolation::Weaker,
            ..declaration()
        }),
        Err(Error::Isolation)
    );
    assert_eq!(
        Profile::new(Declaration {
            key_bytes_max: Key::BYTES_MAX - 1,
            ..declaration()
        }),
        Err(Error::KeyBound)
    );
    // A share of no record, a share larger than the capacity, and a share larger than its shard.
    for (records_max, share_max, shards) in [(2, 0, 1), (2, 3, 1), (4, 2, 4)] {
        let shards = NonZeroUsize::new(shards).unwrap();
        assert_eq!(
            Profile::new(Declaration {
                signatures: Capacity {
                    records_max,
                    share_max,
                    shards,
                },
                ..declaration()
            }),
            Err(Error::Capacity),
            "{share_max} of {records_max} in {shards} shards"
        );
    }
}

/// The bound of the binding applies to each record that the commit writes, before the commit: the record form of a
/// write, an intent record, and the audit record, which holds the key of each change. A proposal admits at the bound
/// of its longest stored record, and refuses one byte below it.
#[test]
fn a_record_over_the_bound_of_the_binding_refuses_before_the_commit() {
    let profile = |bytes| {
        Profile::new(Declaration {
            record_bytes_max: bytes,
            ..declaration()
        })
        .unwrap()
    };
    let audit = Audit {
        actor: Principal::Human(Id::<Human>::new("acme", "u-17").unwrap()),
        action: Id::new("acme.auth", "credential.enroll").unwrap(),
        time: reading(1_000),
    };
    let version = AuthorityVersion::new(Id::new("acme", "auth").unwrap(), &[1]).unwrap();
    // Each proposal writes one record of `data`, one more key for each of `keys`, and one intent of `payload`.
    let proposal = |data: usize, keys: u8, payload: usize| {
        let mut proposal = Proposal::new(
            OperationId::new(b"op-1").unwrap(),
            audit.clone(),
            &Value::Null,
            Limits::default(),
        )
        .unwrap();
        for index in 0..=keys {
            let id = [index; 1_000];
            let key = Kind::Credential.key(if index == 0 { b"c-4" } else { &id[..] }).unwrap();
            proposal.read(Dependency::Absent(key.clone())).unwrap();
            let data = if index == 0 { vec![0; data] } else { Vec::new() };
            proposal
                .change(Change::Write {
                    key,
                    version: version.clone(),
                    end: None,
                    data: data.into(),
                })
                .unwrap();
        }
        proposal
            .intend(Intent::new(Effect::Notification, vec![0; payload].into()))
            .unwrap();
        proposal
    };
    // The longest record is the write, the intent record, and the audit record, in this order.
    for (proposal, longest) in [
        (proposal(4_000, 0, 10), Kind::Credential),
        (proposal(10, 0, 4_000), Kind::Intent),
        (proposal(10, 3, 10), Kind::Audit),
    ] {
        let position = audit_key(None, Instance(1), &proposal.operation().id);
        let mut stored = vec![(position, audit_record(&proposal).len())];
        for (key, record) in intent_records(&proposal).unwrap() {
            stored.push((key, record.data.len()));
        }
        for change in proposal.changes() {
            if let Change::Write { key, data, .. } = change {
                stored.push((key.clone(), data.len()));
            }
        }
        let (key, bytes) = stored.into_iter().max_by_key(|(_, bytes)| *bytes).unwrap();
        assert_eq!(Kind::of(&key), Some(longest));
        assert_eq!(profile(bytes).admit(&proposal), Ok(()), "{longest:?}");
        assert_eq!(
            profile(bytes - 1).admit(&proposal),
            Err(Error::RecordBytes),
            "{longest:?}"
        );
    }
}

/// A key names its kind, so the records of two kinds with the same identifier never meet.
#[test]
fn the_keys_of_two_kinds_with_the_same_id_differ() {
    let keys: Vec<Key> = Kind::ALL.into_iter().map(|kind| kind.key(b"u-17").unwrap()).collect();
    for (kind, key) in Kind::ALL.into_iter().zip(&keys) {
        assert_eq!(Kind::of(key), Some(kind));
        assert_eq!(keys.iter().filter(|other| *other == key).count(), 1, "{kind:?}");
    }
    assert_eq!(Kind::of(&Key::new(b"\0u-17").unwrap()), None);
    assert_eq!(
        Kind::Session.key(&[0; Key::BYTES_MAX]),
        Err(crate::transition::Error::Key)
    );
}

/// The records of a binding with their ends, the ends that its index of candidates holds, and the candidate reads that
/// it received. A commit that extends a record changes its current end before the index sees it.
struct Ended {
    records: BTreeMap<Key, Duration>,
    index: BTreeMap<Key, Duration>,
    calls: Vec<(Kind, Duration, usize)>,
    clock: Clock,
    /// Each raise of the clock record, with the number of candidate reads before it.
    raises: Vec<(Duration, usize)>,
}

impl Ended {
    /// The binding of `records`, each with its end, whose index holds the same ends.
    fn new(records: &[(Kind, Duration)]) -> Self {
        let records: BTreeMap<Key, Duration> = (0_u8..)
            .zip(records)
            .map(|(id, &(kind, end))| (kind.key(&[id]).unwrap(), end))
            .collect();
        Self {
            index: records.clone(),
            records,
            calls: Vec::new(),
            clock: Clock::Step,
            raises: Vec::new(),
        }
    }

    /// The current end of each record, in key order.
    fn ends(&self) -> Vec<(Kind, Duration)> {
        self.records
            .iter()
            .map(|(key, &end)| (Kind::of(key).unwrap(), end))
            .collect()
    }
}

impl Store for Ended {
    type Error = !;

    fn declaration(&self) -> Declaration {
        Declaration {
            clock: self.clock,
            ..declaration()
        }
    }

    async fn start(&mut self, _: Instance) -> Result<Instance, !> {
        Ok(Instance(1))
    }

    async fn instance(&mut self) -> Result<Instance, !> {
        Ok(Instance(1))
    }

    async fn read(&mut self, _: &Key) -> Result<Option<Record>, !> {
        Ok(None)
    }

    async fn read_keys<const N: usize>(&mut self, _: [&Key; N]) -> Result<[Option<Record>; N], !> {
        Ok([const { None }; N])
    }

    async fn commit(&mut self, _: &Proposal, _: Instance) -> Result<Commit, !> {
        Ok(Commit::Conflict)
    }

    async fn insert_replay(&mut self, _: &Insert) -> Result<Inserted, !> {
        Ok(Inserted::Floor)
    }

    async fn settle(&mut self, _: Option<&Key>) -> Result<Option<Key>, !> {
        Ok(None)
    }

    async fn raise_clock(&mut self, latest: Duration) -> Result<super::Raise, !> {
        self.raises.push((latest, self.calls.len()));
        Ok(super::Raise::Done)
    }

    async fn range(&mut self, _: &Key, _: Option<&Key>, _: NonZeroUsize) -> Result<Vec<(Key, Record)>, !> {
        Ok(Vec::new())
    }

    async fn candidates(&mut self, kind: Kind, before: Duration, limit: NonZeroUsize) -> Result<Vec<Key>, !> {
        self.calls.push((kind, before, limit.get()));
        Ok(self
            .index
            .iter()
            .filter(|(key, end)| Kind::of(key) == Some(kind) && **end < before)
            .map(|(key, _)| key.clone())
            .take(limit.get())
            .collect())
    }

    async fn remove(&mut self, keys: &[Key], before: Duration, instance: Instance) -> Result<Expiry, !> {
        if instance != Instance(1) {
            return Ok(Expiry::Superseded);
        }
        let mut removed = 0;
        for key in keys {
            if self.records.get(key).is_some_and(|end| *end < before) {
                self.records.remove(key);
                self.index.remove(key);
                removed += 1;
            }
        }
        Ok(Expiry::Removed(removed))
    }
}

/// Each pass makes one call for each kind that can end, and reads the audit log, which is empty here, in its order. Each
/// call removes at most its limit. Five ended sessions need three passes of two. A session that ends at 999.5 seconds stays at a reading of 1,000 ± 1 seconds, because a check can
/// still accept it. A reading with no known bound expires nothing.
#[test]
fn expiry_runs_in_bounded_steps_that_keep_each_record_that_a_check_can_accept() {
    let ended = Duration::from_secs(900);
    let late = Duration::from_millis(999_500);
    let mut records = vec![(Kind::Session, ended); 5];
    records.extend([(Kind::Session, late), (Kind::Credential, ended)]);
    let mut store = Ended::new(&records);
    let limit = NonZeroUsize::new(2).unwrap();

    let mut passes = Vec::new();
    loop {
        let progress = ready(expire(&mut store, reading(1_000), limit, Instance(1))).unwrap();
        passes.push(progress);
        if progress == Progress::Done {
            break;
        }
    }
    assert_eq!(passes, [Progress::More, Progress::More, Progress::Done]);
    let selected = |kind: &Kind| kind.ends() && *kind != Kind::Audit;
    assert_eq!(
        store.calls.len(),
        3 * Kind::ALL.iter().filter(|kind| selected(kind)).count()
    );
    assert!(store.calls.iter().all(|(kind, ..)| selected(kind)));
    assert!(
        store
            .calls
            .iter()
            .all(|&(_, before, limit)| before == Duration::from_secs(999) && limit == 2)
    );
    assert_eq!(store.ends(), [(Kind::Session, late)]);
    assert_eq!(
        store.raises,
        [],
        "a binding with a clock in its step has no clock record"
    );

    let unknown = Reading::new(Duration::from_secs(1_000), None, ReadingSource::SystemClock);
    let calls = store.calls.len();
    assert_matches!(
        ready(expire(&mut store, unknown, limit, Instance(1))),
        Err(ExpiryError::Time(TimeError::UnknownBound))
    );
    assert_eq!(store.calls.len(), calls);
}

/// A late replay insert refuses at a clock record at or after its deadline, so an expiry pass at a binding with a clock
/// record raises the record past its own reading before it reads a candidate: no insert lands after the removal of its
/// record, also when no driver raises the record.
#[test]
fn an_expiry_pass_raises_the_clock_record_before_it_removes() {
    let mut store = Ended::new(&[(Kind::Signature, Duration::from_secs(900))]);
    store.clock = Clock::Record;
    let limit = NonZeroUsize::new(2).unwrap();
    assert_eq!(
        ready(expire(&mut store, reading(1_000), limit, Instance(1))),
        Ok(Progress::Done)
    );
    assert_eq!(store.raises, [(Duration::from_secs(1_001) + CLOCK_LEASE, 0)]);
    assert_eq!(store.ends(), []);
}

/// An index of candidates can lag the commits. A full page of candidates that commits extended removes nothing, and
/// the pass ends, so a host that runs passes while a pass gives more does not loop until the index catches up.
#[test]
fn a_page_of_stale_candidates_ends_the_pass() {
    let mut store = Ended::new(&[(Kind::Session, Duration::from_secs(900)); 2]);
    for end in store.records.values_mut() {
        *end = Duration::from_secs(2_000);
    }
    let limit = NonZeroUsize::new(2).unwrap();
    assert_eq!(
        ready(expire(&mut store, reading(1_000), limit, Instance(1))),
        Ok(Progress::Done)
    );
}

/// A binding that keeps the intent, audit, and outcome records that its commit writes.
#[derive(Default)]
struct Records {
    records: BTreeMap<Key, Record>,
    /// The audit record of a commit in flight, which took its position and has not landed. The settled mark waits for
    /// it.
    late: Option<(Key, Record)>,
}

impl Records {
    fn last_audit(&self) -> Option<Key> {
        let (last, _) = self.records.last_key_value()?;
        (Kind::of(last) == Some(Kind::Audit)).then(|| last.clone())
    }
}

impl Store for Records {
    type Error = !;

    fn declaration(&self) -> Declaration {
        declaration()
    }

    async fn start(&mut self, _: Instance) -> Result<Instance, !> {
        Ok(Instance(1))
    }

    async fn instance(&mut self) -> Result<Instance, !> {
        Ok(Instance(1))
    }

    async fn read(&mut self, key: &Key) -> Result<Option<Record>, !> {
        Ok(self.records.get(key).cloned())
    }

    async fn read_keys<const N: usize>(&mut self, keys: [&Key; N]) -> Result<[Option<Record>; N], !> {
        Ok(keys.map(|key| self.records.get(key).cloned()))
    }

    async fn commit(&mut self, proposal: &Proposal, instance: Instance) -> Result<Commit, !> {
        let position = audit_key(self.last_audit().as_ref(), instance, &proposal.operation().id);
        let (audit, outcome) = retained(proposal, declaration().retention);
        self.records.extend(intent_records(proposal).unwrap());
        self.records.extend([(position, audit), outcome]);
        Ok(Commit::Accepted)
    }

    async fn insert_replay(&mut self, _: &Insert) -> Result<Inserted, !> {
        Ok(Inserted::Floor)
    }

    async fn settle(&mut self, _: Option<&Key>) -> Result<Option<Key>, !> {
        let last = self.last_audit();
        self.records.extend(self.late.take());
        Ok(last)
    }

    async fn raise_clock(&mut self, _: Duration) -> Result<super::Raise, !> {
        Ok(super::Raise::Done)
    }

    async fn range(&mut self, prefix: &Key, after: Option<&Key>, limit: NonZeroUsize) -> Result<Vec<(Key, Record)>, !> {
        let records = self
            .records
            .iter()
            .filter(|(key, _)| key.as_bytes().starts_with(prefix.as_bytes()) && after.is_none_or(|after| *key > after));
        Ok(records
            .take(limit.get())
            .map(|(key, record)| (key.clone(), record.clone()))
            .collect())
    }

    async fn candidates(&mut self, _: Kind, _: Duration, _: NonZeroUsize) -> Result<Vec<Key>, !> {
        Ok(Vec::new())
    }

    async fn remove(&mut self, _: &[Key], _: Duration, _: Instance) -> Result<Expiry, !> {
        Ok(Expiry::Removed(0))
    }
}

/// The operation `id` with an audit record and no change.
fn audited(id: &[u8]) -> Proposal {
    let audit = Audit {
        actor: Principal::Human(Id::<Human>::new("acme", "u-17").unwrap()),
        action: Id::new("acme.auth", "grant.issue").unwrap(),
        time: reading(1_000),
    };
    Proposal::new(OperationId::new(id).unwrap(), audit, &Value::Null, Limits::default()).unwrap()
}

/// Two commits on two servers take one number of the audit log. The one with the lower position lands after a reader
/// can see the other one. The settled mark makes it land first, so the read gives both in order. A cursor at the highest
/// position that a plain read gives would skip it.
#[test]
fn a_commit_that_lands_below_a_visible_record_is_not_skipped() {
    let mut store = Records::default();
    assert_eq!(
        ready(store.commit(&audited(b"op-1"), Instance(1))),
        Ok(Commit::Accepted)
    );
    store.late = store.records.pop_last();
    assert_eq!(
        ready(store.commit(&audited(b"op-2"), Instance(1))),
        Ok(Commit::Accepted)
    );
    let read = ready(settled(&mut store, None, NonZeroUsize::MAX)).unwrap();
    let operations: Vec<_> = read.records.iter().map(|(key, _)| &key.as_bytes()[17..]).collect();
    assert_eq!(operations, [b"op-1", b"op-2"]);
}

/// After a crash, a worker finds the intents of a commit in bounded reads, one after the other. Each record holds the
/// intent, and a commit can change its state: the cancelled intent has a later version than the open one.
#[test]
fn a_worker_reads_the_intents_of_a_commit_in_bounded_passes() {
    let notify = Intent::new(Effect::Notification, Box::new(*b"owner"));
    let sign = Intent::new(Effect::Signer, Box::new(*b"grant"));
    let mut proposal = audited(b"op-1");
    proposal.intend(notify.clone()).unwrap();
    proposal.intend(sign.clone()).unwrap();
    let mut store = Records::default();
    assert_eq!(ready(store.commit(&proposal, Instance(1))), Ok(Commit::Accepted));

    let (intents, limit) = (Kind::Intent.key(&[]).unwrap(), NonZeroUsize::new(1).unwrap());
    let mut found = Vec::new();
    let mut after = None;
    loop {
        let read = ready(store.range(&intents, after.as_ref(), limit)).unwrap();
        assert!(read.len() <= 1);
        let Some((key, record)) = read.into_iter().next() else {
            break;
        };
        let intent = Intent::from_cbor(&cbor::decode(&record.data, Limits::default()).unwrap()).unwrap();
        assert_eq!(record.version, intent.version());
        found.push(intent);
        after = Some(key);
    }
    assert_eq!(found, [notify, sign]);

    let (key, record) = ready(store.range(&intents, None, limit)).unwrap().remove(0);
    let mut cancelled = found.remove(0);
    cancelled.cancel();
    let mut change = audited(b"op-2");
    change.read(Dependency::Version(key.clone(), record.version)).unwrap();
    change
        .change(Change::Write {
            key,
            version: cancelled.version(),
            end: None,
            data: cbor::encode(&cancelled.to_cbor(), Limits::default()).unwrap().into(),
        })
        .unwrap();
}

/// The commit writes the audit and the outcome as records. The audit form names the actor, the action, the time with
/// its bound and source, and the key of each change, so the application and the conformance suite read the same audit
/// from each binding. A reading with no known bound has a null bound. `Store::outcome` reads the outcome record by the
/// operation identity, and no proposal can change an audit or an outcome record.
#[test]
fn the_commit_writes_the_audit_and_the_outcome_as_records() {
    let actor = Principal::Human(Id::<Human>::new("acme", "u-17").unwrap());
    let action = Id::new("acme.auth", "credential.enroll").unwrap();
    let version = AuthorityVersion::new(Id::new("acme", "auth").unwrap(), &[1]).unwrap();
    let [credential, invitation] = [Kind::Credential.key(b"c-4"), Kind::Invitation.key(b"i-9")].map(Result::unwrap);
    let readings = [
        Reading::new(
            Duration::new(1_000, 5),
            Some(Duration::from_millis(1_500)),
            ReadingSource::Caller,
        ),
        Reading::new(Duration::new(1_000, 5), None, ReadingSource::SystemClock),
    ];
    let bounds = [
        Value::Array(vec![Value::Unsigned(1), Value::Unsigned(500_000_000)]),
        Value::Null,
    ];
    for ((time, bound), source) in readings.into_iter().zip(bounds).zip([2, 1]) {
        let audit = Audit {
            actor: actor.clone(),
            action: action.clone(),
            time,
        };
        let mut proposal = Proposal::new(
            OperationId::new(b"op-1").unwrap(),
            audit,
            &Value::Null,
            Limits::default(),
        )
        .unwrap();
        proposal
            .read(Dependency::Version(invitation.clone(), version.clone()))
            .unwrap();
        proposal.read(Dependency::Absent(credential.clone())).unwrap();
        proposal.change(Change::End(invitation.clone())).unwrap();
        proposal
            .change(Change::Write {
                key: credential.clone(),
                version: version.clone(),
                end: None,
                data: Box::new(*b"credential"),
            })
            .unwrap();
        let mut store = Records::default();
        assert_eq!(ready(store.commit(&proposal, Instance(1))), Ok(Commit::Accepted));

        let settled = ready(settled(&mut store, None, NonZeroUsize::MIN)).unwrap();
        let [(_, record)] = settled.records.as_slice() else {
            panic!("one commit gives one audit record");
        };
        let expected = Value::Array(vec![
            Value::Text("rsauthnz.store.audit.5"),
            actor.to_cbor(),
            Value::Null,
            action.to_cbor(),
            Value::Array(vec![
                Value::Array(vec![Value::Unsigned(1_000), Value::Unsigned(5)]),
                bound,
                Value::Unsigned(source),
            ]),
            Value::Array(vec![
                Value::Bytes(invitation.as_bytes()),
                Value::Bytes(credential.as_bytes()),
            ]),
            Value::Null,
            // No grant or policy record changes, so the changed authority is empty, and the proposal states no event.
            Value::Array(vec![]),
            Value::Array(vec![]),
        ]);
        assert_eq!(cbor::decode(&record.data, Limits::default()).unwrap(), expected);
        assert_eq!(
            ready(store.outcome(&proposal.operation().id)),
            Ok(Some(proposal.operation().clone()))
        );
        assert_eq!(ready(store.outcome(&OperationId::new(b"op-2").unwrap())), Ok(None));
    }

    let mut forged = Proposal::new(
        OperationId::new(b"op-3").unwrap(),
        Audit {
            actor,
            action,
            time: reading(1_000),
        },
        &Value::Null,
        Limits::default(),
    )
    .unwrap();
    for kind in [Kind::Audit, Kind::Outcome] {
        let key = kind.key(b"op-2").unwrap();
        forged.read(Dependency::Absent(key.clone())).unwrap();
        let write = Change::Write {
            key,
            version: version.clone(),
            end: None,
            data: Box::new([0; 32]),
        };
        assert_eq!(forged.change(write), Err(crate::transition::Error::Change));
    }
}
