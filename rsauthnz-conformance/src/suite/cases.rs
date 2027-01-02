//! The cases of the suite. Each one takes a new binding and gives `Err` with the check that failed.

use core::cmp::Ordering;
use core::num::NonZeroUsize;
use core::time::Duration;

use rsauthnz::limits::Limits;
use rsauthnz::store::driver::Stamp;
use rsauthnz::store::journal::{self, Append, Body, End, Floor, History, Mark};
use rsauthnz::store::{
    Clock, Commit, CrashLoss, Expiry, Insert, Inserted, Instance, JournalWrite, Raise, Settled, audit_record,
    commit_size, intent_records, outcome_record, policy_key, settled,
};
use rsauthnz::time::{Reading, ReadingSource};

use super::{
    Answer, Build, Checked, DATA, EFFECTS_MAX, Effect, Fault, Journal, Key, Kind, Lookup, Next, Outcome, PAGE, Plan,
    Proposal, Role, Run, Sequence, Status, Store, Subject, Ticket, account, after_commit, anchor, at_commit, audit_of,
    authority, both, commit_of, crashes, driver, ensure, failed, journaled, key, now, once, op, plan, replay_floor,
    sign_in, version,
};

/// The instance number of a start of `binding`.
async fn start<S: Subject>(binding: &mut S) -> Result<Instance, String> {
    binding.start(Instance(0)).await.map_err(failed("start"))
}

/// The result of the commit of `proposal`.
async fn committed<S: Subject>(binding: &mut S, proposal: &Proposal, instance: Instance) -> Result<Commit, String> {
    binding.commit(proposal, instance).await.map_err(failed("commit"))
}

/// Whether the store holds the record `key`.
async fn holds<S: Subject>(binding: &mut S, key: &Key) -> Result<bool, String> {
    Ok(Store::read(binding, key).await.map_err(failed("read"))?.is_some())
}

/// Whether the store holds no record of the commit of `proposal`: no outcome record and no audit record.
async fn unrecorded<S: Subject>(binding: &mut S, proposal: &Proposal) -> Result<bool, String> {
    let outcome = binding
        .outcome(&proposal.operation().id)
        .await
        .map_err(failed("read"))?;
    let audit = audit_of(binding, &proposal.operation().id).await?;
    Ok(outcome.is_none() && audit.is_none())
}

pub(super) async fn commit<S: Subject>(mut binding: S) -> Checked {
    let instance = start(&mut binding).await?;
    let ended = key(Kind::Credential, "c-1");
    let written = key(Kind::Credential, "c-2");
    let first = Build::new("w-1").writes(&ended, 1).done();
    ensure(
        committed(&mut binding, &first, instance).await? == Commit::Accepted,
        "a commit whose dependencies hold refused",
    )?;
    let second = Build::new("w-2").ends(&ended, 1).writes(&written, 1).intends().done();
    let mut reader = binding.clone();
    let (pair, commit) = both(
        reader.read_keys([&ended, &written]),
        committed(&mut binding, &second, instance),
    )
    .await;
    let [old, new] = pair.map_err(failed("read_keys"))?;
    ensure(
        old.is_some() != new.is_some(),
        "a paired read saw records from two sides of one commit",
    )?;
    ensure(commit? == Commit::Accepted, "a commit whose dependencies hold refused")?;
    let [record, removed] = binding
        .read_keys([&written, &ended])
        .await
        .map_err(failed("read_keys"))?;
    ensure(
        record.is_some_and(|record| record.version == version(1) && *record.data == *DATA),
        "a commit did not write its record",
    )?;
    ensure(removed.is_none(), "a commit did not end its record")?;
    let outcome = binding.outcome(&second.operation().id).await.map_err(failed("read"))?;
    ensure(
        outcome.as_ref() == Some(second.operation()),
        "a commit has no outcome record",
    )?;
    let (audit_key, audit) = audit_of(&mut binding, &second.operation().id)
        .await?
        .ok_or("a commit has no audit record")?;
    ensure(
        *audit.data == *audit_record(&second),
        "a commit did not write the audit record of its proposal",
    )?;
    let copies = binding
        .read_keys([&audit_key, &audit_key])
        .await
        .map_err(failed("read_keys"))?;
    ensure(
        copies.iter().all(|record| record.as_ref() == Some(&audit)),
        "a paired read of one audit key did not give the committed audit twice",
    )?;
    for (intent_key, intent) in intent_records(&second).map_err(|error| error.to_string())? {
        let stored = Store::read(&mut binding, &intent_key).await.map_err(failed("read"))?;
        ensure(
            stored.as_ref() == Some(&intent),
            "a commit did not write its intent record",
        )?;
    }
    ensure(
        committed(&mut binding, &second, instance).await? == Commit::Recorded(second.operation().clone()),
        "a second submission of a commit did not get its outcome record",
    )?;

    // A store that loses its state never upgrades, and each activation sets its floor again.
    if binding.declaration().crash_loss == CrashLoss::Everything {
        return Ok(());
    }
    // The reopen of a closed store writes the number of its instance in the replay floor, which keeps its version.
    let mut run = Run::started(binding).await?;
    let floor = replay_floor();
    let before = Store::read(&mut run.binding, &floor).await.map_err(failed("read"))?;
    run.driver.cut_over(now());
    run.settle().await?;
    run.driver.reopen(now());
    run.settle().await?;
    run.serving()?;
    let after = Store::read(&mut run.binding, &floor).await.map_err(failed("read"))?;
    let same = before.as_ref().map(|record| &record.version) == after.as_ref().map(|record| &record.version);
    ensure(
        same && before != after,
        "a commit did not write a record at the version that the record has",
    )
}

pub(super) async fn dependency_conflict<S: Subject>(mut binding: S) -> Checked {
    let instance = start(&mut binding).await?;
    let policy = policy_key(&authority());
    let record = key(Kind::Grant, "g-1");
    let present = key(Kind::Credential, "c-1");
    let target = key(Kind::Credential, "c-2");
    for proposal in [
        Build::new("d-1")
            .writes(&policy, 1)
            .writes(&record, 1)
            .writes(&present, 1)
            .done(),
        Build::new("d-2").replaces(&policy, 1, 2).replaces(&record, 1, 2).done(),
    ] {
        ensure(
            committed(&mut binding, &proposal, instance).await? == Commit::Accepted,
            "a commit whose dependencies hold refused",
        )?;
    }
    let rows = [
        ("policy", Build::new("x-1").policy(1).writes(&target, 1)),
        ("version", Build::new("x-2").reads(&record, 1).writes(&target, 1)),
        ("absence", Build::new("x-3").writes(&present, 1)),
    ];
    for (kind, build) in rows {
        let proposal = build.done();
        ensure(
            committed(&mut binding, &proposal, instance).await? == Commit::Conflict,
            &format!("a commit whose {kind} dependency does not hold did not conflict"),
        )?;
        ensure(
            unrecorded(&mut binding, &proposal).await? && !holds(&mut binding, &target).await?,
            &format!("a commit that conflicted on its {kind} dependency wrote a record"),
        )?;
    }
    let holding = Build::new("x-4").policy(2).reads(&record, 2).writes(&target, 1).done();
    ensure(
        committed(&mut binding, &holding, instance).await? == Commit::Accepted,
        "a commit whose policy and version dependencies hold refused",
    )
}

pub(super) async fn deadline<S: Subject>(mut binding: S) -> Checked {
    let instance = start(&mut binding).await?;
    // The clock of the case reads `now`: 1,000 seconds with a bound of one second, so its latest time is 1,001.
    let latest = Duration::from_secs(1_001);
    let (first, second, third) = (
        key(Kind::Session, "t-1"),
        key(Kind::Session, "t-2"),
        key(Kind::Session, "t-3"),
    );
    let before = Build::new("t-1")
        .writes(&first, 1)
        .until(Duration::new(1_001, 1))
        .done();
    ensure(
        committed(&mut binding, &before, instance).await? == Commit::Accepted,
        "a commit before its deadline refused",
    )?;
    let at = Build::new("t-2").writes(&second, 1).until(latest).done();
    expires(&mut binding, &at, &second, instance, "at its deadline").await?;
    binding.set_clock(Reading::new(Duration::from_secs(1_000), None, ReadingSource::Caller));
    let unbounded = Build::new("t-3")
        .writes(&third, 1)
        .until(Duration::from_secs(3_600))
        .done();
    expires(&mut binding, &unbounded, &third, instance, "at a reading with no bound").await?;
    binding.set_clock(now());
    let again = Build::new("t-1").writes(&first, 1).until(latest).done();
    ensure(
        matches!(committed(&mut binding, &again, instance).await?, Commit::Recorded(_)),
        "a second submission after its deadline did not get its outcome record",
    )
}

pub(super) async fn clock<S: Subject>(mut binding: S) -> Checked {
    // The clock of the case reads 1,000 seconds with a bound of one second, so its latest time is 1,001.
    let far = Duration::from_secs(10_000);
    if binding.declaration().clock == Clock::Step {
        let instance = start(&mut binding).await?;
        ensure(
            binding.raise_clock(far).await.map_err(failed("raise clock"))? == Raise::Done,
            "a raise of the clock with no contention conflicted",
        )?;
        let after = Build::new("k-1")
            .writes(&key(Kind::Session, "k-1"), 1)
            .until(Duration::new(1_001, 1))
            .done();
        return ensure(
            committed(&mut binding, &after, instance).await? == Commit::Accepted,
            "a raise of the clock changed a deadline of a binding with a clock in its step",
        );
    }
    // The driver starts at the clock of the case and writes the replay floor.
    let mut run = Run::seeded(binding).await?;
    let instance = run.driver.instance().map_err(failed("serving instance"))?;
    let record = Duration::from_secs(2_000);
    for latest in [record, Duration::from_secs(1_500)] {
        ensure(
            run.binding.raise_clock(latest).await.map_err(failed("raise clock"))? == Raise::Done,
            "a raise of the clock record with no contention conflicted",
        )?;
    }
    let (at, after) = (key(Kind::Session, "k-1"), key(Kind::Session, "k-2"));
    let expiring = Build::new("k-1").writes(&at, 1).until(record).done();
    expires(
        &mut run.binding,
        &expiring,
        &at,
        instance,
        "at its clock record after a lower raise",
    )
    .await?;
    let landing = Build::new("k-2")
        .writes(&after, 1)
        .until(record + Duration::from_nanos(1))
        .done();
    ensure(
        committed(&mut run.binding, &landing, instance).await? == Commit::Accepted,
        "a commit before the clock record reached its deadline refused",
    )?;
    let digest = [7; 32];
    let insert = |deadline| {
        Insert::new(
            &digest,
            &digest,
            deadline + Duration::from_secs(10),
            deadline,
            Duration::from_secs(1_100),
        )
    };
    ensure(
        inserted(&mut run.binding, &insert(record)).await? == Inserted::Expired,
        "a replay insert at its clock record did not refuse",
    )?;
    ensure(
        inserted(&mut run.binding, &insert(record + Duration::from_nanos(1))).await? == Inserted::Accepted,
        "a replay insert before the clock record reached its deadline refused",
    )
}

/// Checks that the commit of `proposal`, which writes `written`, expires `when` and writes nothing.
async fn expires<S: Subject>(
    binding: &mut S,
    proposal: &Proposal,
    written: &Key,
    instance: Instance,
    when: &str,
) -> Checked {
    ensure(
        committed(binding, proposal, instance).await? == Commit::Expired,
        &format!("a commit {when} did not expire"),
    )?;
    ensure(
        unrecorded(binding, proposal).await? && !holds(binding, written).await?,
        &format!("a commit that expired {when} wrote a record"),
    )
}

/// The result of one checked removal ([`Store::remove`]) of the candidates of `kind` whose end is before `before`
/// ([`Store::candidates`]), at most a page of them.
async fn expired<S: Subject>(
    binding: &mut S,
    kind: Kind,
    before: Duration,
    instance: Instance,
) -> Result<Expiry, String> {
    let keys = binding
        .candidates(kind, before, PAGE)
        .await
        .map_err(failed("candidates"))?;
    binding.remove(&keys, before, instance).await.map_err(failed("remove"))
}

/// The result of the replay insert of `insert`.
async fn inserted<S: Subject>(binding: &mut S, insert: &Insert) -> Result<Inserted, String> {
    binding.insert_replay(insert).await.map_err(failed("replay insert"))
}

/// The replay insert of the nonce `nonce` of the share `share`, of a signature created after the replay floor of a
/// start at `now`. Its deadline is 1,200 seconds, after the clock of the case, and its record ends at 1,300 seconds.
fn replay(share: u64, nonce: u64) -> Insert {
    replay_until(0, share, nonce, 1_300)
}

/// The replay insert for one share in `shard`. The first eight digest bytes select the shard.
/// The next eight distinguish shares in that shard. The insert deadline is 100 seconds before `end`.
fn replay_until(shard: u64, share: u64, nonce: u64, end: u64) -> Insert {
    let (mut share_digest, mut nonce_digest) = ([0; 32], [0; 32]);
    share_digest[..8].copy_from_slice(&shard.to_be_bytes());
    share_digest[8..16].copy_from_slice(&share.to_be_bytes());
    nonce_digest[..8].copy_from_slice(&nonce.to_be_bytes());
    Insert::new(
        &share_digest,
        &nonce_digest,
        Duration::from_secs(end),
        Duration::from_secs(end.saturating_sub(100)),
        Duration::from_secs(1_100),
    )
}

/// The end of a live record of [`replay_reclaim`], in seconds: after each clock of the case.
const LIVE: u64 = 3_000;

/// The capacity of `binding` as counts: the share, the bound of one shard, and the shards.
fn counts<S: Subject>(binding: &S) -> Result<(u64, u64, u64), String> {
    let capacity = binding.declaration().signatures;
    let count = |count: usize| u64::try_from(count).map_err(|_| "the capacity has no 64-bit count".to_owned());
    Ok((
        count(capacity.share_max)?,
        count(capacity.shard_max())?,
        count(capacity.shards.get())?,
    ))
}

/// Fills shard zero one share at a time. Each pair in `ended` gives a record position and its end in seconds.
/// The other records live to [`LIVE`]. The clock then reads 1,400 seconds. Returns the run and its number of shares.
async fn filled<S: Subject>(binding: S, ended: &[(u64, u64)]) -> Result<(Run<S>, u64), String> {
    let (share_max, shard_max, _) = counts(&binding)?;
    let mut run = Run::seeded(binding).await?;
    for position in 0..shard_max {
        let end = ended
            .iter()
            .find(|(at, _)| *at == position)
            .map_or(LIVE, |(_, end)| *end);
        let record = replay_until(0, position / share_max, position % share_max, end);
        ensure(
            inserted(&mut run.binding, &record).await? == Inserted::Accepted,
            "a replay insert within the share and the bound of its shard refused",
        )?;
    }
    run.binding.set_clock(Reading::new(
        Duration::from_secs(1_400),
        Some(Duration::from_secs(1)),
        ReadingSource::Caller,
    ));
    Ok((run, shard_max.div_ceil(share_max)))
}

pub(super) async fn replay_reclaim<S: Subject>(make: &mut impl FnMut() -> S) -> Checked {
    let (share_max, shard_max, _) = counts(&make())?;
    let replay = |share, nonce, end| replay_until(0, share, nonce, end);

    // A full share: its own ended record goes, not the earlier one of another share of the shard.
    let (mut run, held) = filled(make(), &[(0, 1_350), (share_max, 1_300)]).await?;
    let (own, other) = (replay(0, 0, 1_350), replay(1, 0, 1_300));
    ensure(
        inserted(&mut run.binding, &replay(0, share_max, 1_350)).await? == Inserted::Expired,
        "a replay insert after its deadline at a full share did not refuse",
    )?;
    ensure(
        holds(&mut run.binding, own.key()).await?,
        "a replay insert that refused at its deadline removed an ended record",
    )?;
    let new = replay(0, share_max, LIVE);
    ensure(
        inserted(&mut run.binding, &new).await? == Inserted::Accepted,
        "a replay insert at a full share with an ended record refused",
    )?;
    ensure(
        !holds(&mut run.binding, own.key()).await? && holds(&mut run.binding, new.key()).await?,
        "a replay insert at a full share did not replace the ended record of the share with its own",
    )?;
    if held > 1 {
        ensure(
            holds(&mut run.binding, other.key()).await?,
            "a replay insert at a full share removed a record of another share",
        )?;
    }
    ensure(
        inserted(&mut run.binding, &replay(0, share_max.saturating_add(1), LIVE)).await? == Inserted::Full,
        "a replay insert at a share of live records did not refuse: the binding removed a live record",
    )?;
    ensure(
        inserted(&mut run.binding, &own).await? != Inserted::Accepted && !holds(&mut run.binding, own.key()).await?,
        "a removed signature landed again",
    )?;

    // In a shard with two ended records, the second key ends first.
    let (mut run, held) = filled(make(), &[(0, 1_301), (1, 1_300)]).await?;
    let later = replay(0, 0, 1_301);
    let earlier = replay(1 / share_max, 1 % share_max, 1_300);
    let first = if shard_max == 1 { &later } else { &earlier };
    let new = replay(held, 0, LIVE);
    ensure(
        inserted(&mut run.binding, &new).await? == Inserted::Accepted,
        "a replay insert at a full shard with an ended record refused",
    )?;
    ensure(
        !holds(&mut run.binding, first.key()).await? && holds(&mut run.binding, new.key()).await?,
        "a replay insert at a full shard did not replace its ended record with the earliest end",
    )?;
    if shard_max == 1 {
        // The insert used the only ended record. Give the commit a fresh full shard.
        (run, _) = filled(make(), &[(0, 1_301)]).await?;
    } else {
        ensure(
            holds(&mut run.binding, later.key()).await?,
            "a replay insert removed a second record",
        )?;
    }
    let instance = run.driver.instance().map_err(failed("serving instance"))?;
    let write = |share: u64, name: &str| {
        let key = replay(share, 0, LIVE).key().clone();
        let proposal = Build::new(name)
            .writes_until(&key, 1, Some(Duration::from_secs(LIVE)))
            .done();
        (key, proposal)
    };
    let (key, proposal) = write(held.saturating_add(1), "reclaim-1");
    ensure(
        committed(&mut run.binding, &proposal, instance).await? == Commit::Accepted,
        "a commit of a new replay record at a full shard with an ended record did not commit",
    )?;
    ensure(
        !holds(&mut run.binding, later.key()).await? && holds(&mut run.binding, &key).await?,
        "a commit at a full shard did not replace its ended record",
    )?;
    let (key, proposal) = write(held.saturating_add(2), "reclaim-2");
    ensure(
        committed(&mut run.binding, &proposal, instance).await? == Commit::Full,
        "a commit of a new replay record at a shard of live records did not refuse",
    )?;
    ensure(
        !holds(&mut run.binding, &key).await? && unrecorded(&mut run.binding, &proposal).await?,
        "a commit that did not fit wrote a record",
    )?;
    ensure(
        inserted(&mut run.binding, &replay(held.saturating_add(3), 0, LIVE)).await? == Inserted::Full,
        "a replay insert at a shard of live records did not refuse: the binding removed a live record",
    )
}

/// A snapshot exceeds either the new share limit or the new shard limit. One removal cannot admit another record.
#[test]
fn a_restored_replay_share_or_shard_over_its_limit_refuses_each_write_until_expiry() -> Checked {
    use rsauthnz::store::Capacity;

    use crate::memory::{Memory, Schedule};

    crate::ready(async {
        for (records_max, share_max, incoming_share) in [(4, 1, 0), (2, 2, 2)] {
            let mut run = Run::started(Memory::new(Schedule::None)).await?;
            run.binding.set_clock(now());
            let stored = [replay(0, 0), replay(0, 1), replay_until(0, 1, 0, LIVE)];
            for record in &stored {
                assert_eq!(inserted(&mut run.binding, record).await?, Inserted::Accepted);
            }
            let snapshot = run.binding.snapshot();
            run.binding = run.binding.with_capacity(Capacity {
                records_max,
                share_max,
                shards: NonZeroUsize::MIN,
            });
            run.restore(&snapshot).await?;
            let instance = run.driver.instance().map_err(failed("serving instance"))?;
            let before = Duration::from_secs(1_400);
            run.binding
                .set_clock(Reading::new(before, Some(Duration::ZERO), ReadingSource::Caller));

            let new = replay_until(0, incoming_share, 2, LIVE);
            let session = key(Kind::Session, "session");
            let proposal = Build::new("restored-replay")
                .writes(&session, 1)
                .writes(new.key(), 1)
                .done();
            assert_eq!(inserted(&mut run.binding, &new).await?, Inserted::Full);
            assert_eq!(committed(&mut run.binding, &proposal, instance).await?, Commit::Full);
            for record in &stored {
                assert!(run.holds(record.key()).await?);
            }
            assert!(!run.holds(new.key()).await? && !run.holds(&session).await?);
            assert!(unrecorded(&mut run.binding, &proposal).await?);

            assert_eq!(
                expired(&mut run.binding, Kind::Signature, before, instance).await?,
                Expiry::Removed(2)
            );
            assert_eq!(inserted(&mut run.binding, &new).await?, Inserted::Accepted);
            assert!(run.holds(stored[2].key()).await?);
        }
        Ok(())
    })
}

pub(super) async fn replay_insert<S: Subject>(binding: S) -> Checked {
    // The driver starts at `now` and writes the replay floor of the instance.
    let mut run = Run::seeded(binding).await?;
    let first = replay(0, 0);
    ensure(
        inserted(&mut run.binding, &first).await? == Inserted::Accepted,
        "a replay insert after the floor, before its deadline, and within the capacity refused",
    )?;
    let stored = Store::read(&mut run.binding, first.key())
        .await
        .map_err(failed("read"))?;
    ensure(
        stored.is_some_and(|record| record.end == first.record().end),
        "a replay insert did not write its record with its end",
    )?;
    ensure(
        inserted(&mut run.binding, &first).await? == Inserted::Present,
        "a second replay insert of a key did not find its record",
    )?;
    // The clock passes the end of the record, so expiry removes it, and the deadline of the insert.
    run.binding.set_clock(Reading::new(
        Duration::from_secs(1_400),
        Some(Duration::from_secs(1)),
        ReadingSource::Caller,
    ));
    let instance = run.driver.instance().map_err(failed("serving instance"))?;
    let removed = expired(&mut run.binding, Kind::Signature, Duration::from_secs(1_399), instance).await?;
    ensure(
        removed == Expiry::Removed(1) && !holds(&mut run.binding, first.key()).await?,
        "expiry did not remove an ended replay record",
    )?;
    ensure(
        inserted(&mut run.binding, &first).await? == Inserted::Expired,
        "a replay insert after its deadline did not refuse: a late insert accepts a signature twice",
    )?;
    ensure(
        !holds(&mut run.binding, first.key()).await?,
        "a replay insert after its deadline wrote its record",
    )?;
    run.binding.set_clock(now());
    // A start of the store, before the driver writes the replay floor of the new instance.
    start(&mut run.binding).await?;
    ensure(
        inserted(&mut run.binding, &replay(0, 1)).await? == Inserted::Floor,
        "a replay insert landed before the replay floor of its start",
    )
}

pub(super) async fn replay_capacity<S: Subject>(binding: S) -> Checked {
    let (share_max, shard_max, shards) = counts(&binding)?;
    let mut run = Run::seeded(binding).await?;
    // Each share of shard zero holds up to `share_max` records. The last share can hold fewer.
    let mut held = 0;
    let mut share = 0;
    while held < shard_max {
        let records = share_max.min(shard_max.saturating_sub(held));
        for nonce in 0..records {
            ensure(
                inserted(&mut run.binding, &replay(share, nonce)).await? == Inserted::Accepted,
                "a replay insert within the share and the bound of its shard refused",
            )?;
        }
        if share == 0 {
            ensure(
                inserted(&mut run.binding, &replay(0, share_max)).await? == Inserted::Full,
                "a replay insert past the share of its key did not refuse",
            )?;
        }
        held = held.saturating_add(records);
        share = share.saturating_add(1);
    }
    ensure(
        inserted(&mut run.binding, &replay(share, 0)).await? == Inserted::Full,
        "a replay insert past the bound of its shard did not refuse",
    )?;
    if shards > 1 {
        ensure(
            inserted(&mut run.binding, &replay_until(1, 0, 0, 1_300)).await? == Inserted::Accepted,
            "a replay insert in a shard with room refused, because another shard was full",
        )?;
    }
    Ok(())
}

pub(super) async fn concurrent_consumption<S: Subject>(mut binding: S) -> Checked {
    let instance = start(&mut binding).await?;
    let value = key(Kind::Invitation, "inv-1");
    let seed = Build::new("c-0").writes(&value, 1).done();
    ensure(
        committed(&mut binding, &seed, instance).await? == Commit::Accepted,
        "a commit whose dependencies hold refused",
    )?;
    // Each consumption reads the value at version 1, ends it, and creates its own credential.
    let proposals = ["c-1", "c-2"].map(|name| {
        Build::new(name)
            .ends(&value, 1)
            .writes(&key(Kind::Credential, name), 1)
            .done()
    });
    let mut other = binding.clone();
    let (first, second) = both(
        binding.commit(&proposals[0], instance),
        other.commit(&proposals[1], instance),
    )
    .await;
    let commits = [first.map_err(failed("commit"))?, second.map_err(failed("commit"))?];
    let accepted = commits.iter().filter(|commit| **commit == Commit::Accepted).count();
    ensure(
        accepted == 1 && commits.contains(&Commit::Conflict),
        "two consumptions of one value did not give one commit and one conflict",
    )?;
    let mut recorded = 0;
    for proposal in &proposals {
        recorded += usize::from(!unrecorded(&mut binding, proposal).await?);
    }
    ensure(recorded == 1, "two consumptions of one value wrote two outcome records")?;
    ensure(!holds(&mut binding, &value).await?, "a consumed value is still valid")
}

pub(super) async fn provider_link<S: Subject>(mut binding: S) -> Checked {
    let instance = start(&mut binding).await?;
    let pair = key(Kind::ProviderLink, "pair-1");
    let logins = [key(Kind::Login, "login-1"), key(Kind::Login, "login-2")];
    let seed = Build::new("l-0").writes(&logins[0], 1).writes(&logins[1], 1).done();
    ensure(
        committed(&mut binding, &seed, instance).await? == Commit::Accepted,
        "a commit whose dependencies hold refused",
    )?;
    // Each link consumes its own transaction, and reads the absence of the pair and of its own account link.
    let links = [key(Kind::AccountLink, "link-1"), key(Kind::AccountLink, "link-2")];
    let proposals = [0, 1].map(|at| {
        Build::new(&format!("l-{}", at + 1))
            .ends(&logins[at], 1)
            .writes(&pair, 1)
            .writes(&links[at], 1)
            .done()
    });
    let mut other = binding.clone();
    let (first, second) = both(
        binding.commit(&proposals[0], instance),
        other.commit(&proposals[1], instance),
    )
    .await;
    let commits = [first.map_err(failed("commit"))?, second.map_err(failed("commit"))?];
    let accepted = commits.iter().filter(|commit| **commit == Commit::Accepted).count();
    ensure(
        accepted == 1 && commits.contains(&Commit::Conflict),
        "two links of one provider identity did not give one commit and one conflict",
    )?;
    let mut linked = 0;
    for link in &links {
        linked += usize::from(holds(&mut binding, link).await?);
    }
    ensure(linked == 1, "two accounts link one provider identity")
}

pub(super) async fn budget_charge<S: Subject>(mut binding: S) -> Checked {
    let instance = start(&mut binding).await?;
    // The clock of the case reads 1,000 seconds with a bound of one second, so a window that ends at 1,060 is open.
    let end = Duration::from_secs(1_060);
    let floor = replay_floor();
    let seed = Build::new("w-0").writes(&floor, 1).done();
    ensure(
        committed(&mut binding, &seed, instance).await? == Commit::Accepted,
        "a commit whose dependencies hold refused",
    )?;
    // A charge reads the floor at its version and the window record at `from`, or its absence, and writes the record.
    let charge = |name: &str, window: &Key, from: Option<u64>, end: Duration| {
        let build = Build::new(name).reads(&floor, 1);
        let build = build.write(window, from, from.map_or(1, |from| from + 1), Some(end));
        build.until(end).done()
    };
    let (first, second) = (key(Kind::Budget, "w-1"), key(Kind::Budget, "w-2"));
    let last = ["w-1", "w-2"].map(|name| charge(name, &first, None, end));
    let mut other = binding.clone();
    let (a, b) = both(binding.commit(&last[0], instance), other.commit(&last[1], instance)).await;
    let commits = [a.map_err(failed("commit"))?, b.map_err(failed("commit"))?];
    ensure(
        commits.iter().filter(|commit| **commit == Commit::Accepted).count() == 1
            && commits.contains(&Commit::Conflict),
        "two charges of one window did not give one commit and one conflict",
    )?;
    let apart = [charge("w-3", &first, Some(1), end), charge("w-4", &second, None, end)];
    let (a, b) = both(binding.commit(&apart[0], instance), other.commit(&apart[1], instance)).await;
    let commits = [a.map_err(failed("commit"))?, b.map_err(failed("commit"))?];
    ensure(
        commits.iter().all(|commit| *commit == Commit::Accepted),
        "two charges of two windows that read one floor did not both commit",
    )?;
    let ended = key(Kind::Budget, "w-5");
    let late = charge("w-5", &ended, None, Duration::from_secs(1_001));
    expires(&mut binding, &late, &ended, instance, "after the end of its window").await
}

pub(super) async fn hold<S: Subject>(mut binding: S) -> Checked {
    let instance = start(&mut binding).await?;
    // The key of a grant: 16 bytes of its owner, then 16 bytes of its agent. The index entry of an open hold: the kind
    // `OpenHold`, the key of its grant, and 32 bytes of its hold. An open hold has no end.
    let grant = |owner: u8, agent: u8| [[owner; 16], [agent; 16]].concat();
    let prefix = |bytes: &[u8]| Kind::OpenHold.key(bytes).expect("a key of at most 65 bytes");
    let entry = |grant: &[u8], hold: u8| prefix(&[grant, &[hold; 32]].concat());
    // A hold: the charge of its window at `from`, or its absence, and the record of the hold and its entry, each new.
    let hold = |name: &str, window: &Key, from: Option<u64>, entry: &Key| {
        let build = match from {
            Some(from) => Build::new(name).replaces(window, from, from + 1),
            None => Build::new(name).writes(window, 1),
        };
        build.writes(&key(Kind::Hold, name), 1).writes(entry, 1).done()
    };
    let (ours, other, stranger) = (grant(1, 1), grant(1, 2), grant(2, 1));
    let window = key(Kind::Budget, "h-w");
    let (first, second) = (entry(&ours, 1), entry(&ours, 2));
    let race = [hold("h-1", &window, None, &first), hold("h-2", &window, None, &second)];
    let mut peer = binding.clone();
    let (a, b) = both(binding.commit(&race[0], instance), peer.commit(&race[1], instance)).await;
    let commits = [a.map_err(failed("commit"))?, b.map_err(failed("commit"))?];
    ensure(
        commits.iter().filter(|commit| **commit == Commit::Accepted).count() == 1
            && commits.contains(&Commit::Conflict),
        "two holds of the last units of one window did not give one commit and one conflict",
    )?;
    let (held, name) = if commits[0] == Commit::Accepted {
        (first, "h-1")
    } else {
        (second, "h-2")
    };
    let more = [
        hold("h-3", &window, Some(1), &entry(&other, 3)),
        hold("h-4", &key(Kind::Budget, "h-x"), None, &entry(&stranger, 4)),
    ];
    for proposal in &more {
        ensure(
            committed(&mut binding, proposal, instance).await? == Commit::Accepted,
            "a hold whose dependencies hold refused",
        )?;
    }
    let all = NonZeroUsize::MAX;
    ensure(
        ranged(&mut binding, &prefix(&ours), None, all).await? == [held.clone()],
        "the range of the entries of a grant did not give only its open hold",
    )?;
    ensure(
        ranged(&mut binding, &prefix(&ours[..16]), None, all).await?.len() == 2,
        "the range of the entries of an owner did not give the open holds of its two grants",
    )?;
    ensure(
        ranged(&mut binding, &prefix(&[]), None, all).await?.len() == 3,
        "the range of the entries of the site did not give each open hold",
    )?;
    let end = Duration::from_secs(1_030);
    let settle = Build::new("h-5")
        .write(&key(Kind::Hold, name), Some(1), 2, Some(end))
        .ends(&held, 1)
        .done();
    ensure(
        committed(&mut binding, &settle, instance).await? == Commit::Accepted,
        "a settlement whose dependencies hold refused",
    )?;
    ensure(
        ranged(&mut binding, &prefix(&ours), None, all).await?.is_empty(),
        "a settled hold stayed in the range of its grant",
    )?;
    let after = end.saturating_add(Duration::from_secs(1));
    let ended = binding.candidates(Kind::Hold, after, all).await;
    let ended = ended.map_err(failed("candidates"))?;
    ensure(
        ended == [key(Kind::Hold, name)],
        "a read of candidates did not give only the settled hold after its end",
    )?;
    let removed = binding
        .remove(&ended, after, instance)
        .await
        .map_err(failed("remove"))?;
    ensure(
        removed == Expiry::Removed(1),
        "expiry did not remove the settled hold after its end",
    )
}

pub(super) async fn absence_race<S: Subject>(mut binding: S) -> Checked {
    let instance = start(&mut binding).await?;
    let grant = key(Kind::Grant, "g-1");
    let revoked = key(Kind::Grant, "g-1.revoked");
    let seed = Build::new("a-0").writes(&grant, 1).done();
    ensure(
        committed(&mut binding, &seed, instance).await? == Commit::Accepted,
        "a commit whose dependencies hold refused",
    )?;
    // The revocation writes the revocation record, and the change reads its absence. Their writes differ.
    let revocation = Build::new("a-1").reads(&grant, 1).writes(&revoked, 1).done();
    let change = Build::new("a-2").lacks(&revoked).replaces(&grant, 1, 2).done();
    let mut other = binding.clone();
    let (first, second) = both(binding.commit(&revocation, instance), other.commit(&change, instance)).await;
    let commits = [first.map_err(failed("commit"))?, second.map_err(failed("commit"))?];
    ensure(
        commits.iter().filter(|commit| **commit == Commit::Accepted).count() == 1,
        "a grant change and a revocation that read the absence of each other's write both committed, or neither did",
    )
}

pub(super) async fn expiry<S: Subject>(mut binding: S) -> Checked {
    let previous = start(&mut binding).await?;
    let instance = start(&mut binding).await?;
    let seconds = |s: u64| Some(Duration::from_secs(s));
    let rows = [
        (key(Kind::Session, "s-a"), seconds(10), false),
        (key(Kind::Session, "s-b"), seconds(20), true),
        (key(Kind::Session, "s-c"), seconds(25), true),
        (key(Kind::Session, "s-d"), None, true),
        (key(Kind::Grant, "g-a"), seconds(10), true),
    ];
    let mut build = Build::new("e-0");
    for (key, end, _) in &rows {
        build = build.writes_until(key, 1, *end);
    }
    ensure(
        committed(&mut binding, &build.done(), instance).await? == Commit::Accepted,
        "a commit whose dependencies hold refused",
    )?;
    ensure(
        matches!(
            rsauthnz::store::expire(&mut binding, now(), PAGE, previous).await,
            Err(rsauthnz::store::ExpiryError::Superseded)
        ),
        "a delayed expiry passed the new storage instance",
    )?;
    let before = Duration::from_secs(25);
    let one = binding
        .candidates(Kind::Session, before, NonZeroUsize::MIN)
        .await
        .map_err(failed("candidates"))?;
    ensure(
        one.len() == 1,
        "a read of candidates with a limit of one did not give one key",
    )?;
    let mut selected = binding
        .candidates(Kind::Session, before, PAGE)
        .await
        .map_err(failed("candidates"))?;
    selected.sort();
    ensure(
        selected == [rows[0].0.clone(), rows[1].0.clone()],
        "a read of candidates did not give each record of its kind that ended before its time, and only them",
    )?;
    // A commit extends `s-b` after its selection, as a commit does before a lagging index sees it.
    let extension = Build::new("e-1").replaces(&rows[1].0, 1, 2).done();
    ensure(
        committed(&mut binding, &extension, instance).await? == Commit::Accepted,
        "a commit whose dependencies hold refused",
    )?;
    ensure(
        binding
            .remove(&selected, before, instance)
            .await
            .map_err(failed("remove"))?
            == Expiry::Removed(1),
        "a removal did not remove exactly the selected records that are still ended",
    )?;
    for (key, _, kept) in &rows {
        ensure(
            holds(&mut binding, key).await? == *kept,
            "a removal removed a record that a commit extended after its selection, a record that did not end \
             before its time, or a record that it was not given",
        )?;
    }
    Ok(())
}

/// The keys of the range read of `prefix` after `after`, whose records hold what the suite wrote.
async fn ranged<S: Subject>(
    binding: &mut S,
    prefix: &Key,
    after: Option<&Key>,
    limit: NonZeroUsize,
) -> Result<Vec<Key>, String> {
    let records = binding.range(prefix, after, limit).await.map_err(failed("range"))?;
    ensure(
        records
            .iter()
            .all(|(_, record)| record.version == version(1) && *record.data == *DATA),
        "a range read did not give the records of its keys",
    )?;
    Ok(records.into_iter().map(|(key, _)| key).collect())
}

pub(super) async fn range<S: Subject>(make: &mut impl FnMut() -> S) -> Checked {
    let mut binding = make();
    let instance = start(&mut binding).await?;
    // The administrator bindings of one authority, and the keys around its prefix: a shorter key before it, the binding
    // of the next authority, and a record of the next kind.
    let prefix = key(Kind::Administrator, "auth-1/");
    let inside = ["auth-1/a", "auth-1/b", "auth-1/c"].map(|id| key(Kind::Administrator, id));
    let before = key(Kind::Administrator, "auth-1");
    let outside = [
        before.clone(),
        key(Kind::Administrator, "auth-2/a"),
        key(Kind::Agent, "auth-1/a"),
    ];
    let mut build = Build::new("r-0");
    for key in inside.iter().chain(&outside) {
        build = build.writes(key, 1);
    }
    ensure(
        committed(&mut binding, &build.done(), instance).await? == Commit::Accepted,
        "a commit whose dependencies hold refused",
    )?;
    let two = NonZeroUsize::new(2).expect("two is not zero");
    ensure(
        ranged(&mut binding, &prefix, None, two).await? == inside[..2],
        "a range read did not give the first records of its prefix in key order, up to its limit",
    )?;
    ensure(
        ranged(&mut binding, &prefix, Some(&inside[1]), two).await? == inside[2..],
        "a range read gave a record at or before its key, or of another prefix",
    )?;
    ensure(
        ranged(&mut binding, &prefix, Some(&before), NonZeroUsize::MAX).await? == inside,
        "a range read gave a record of another prefix",
    )?;
    published(make()).await
}

/// Each prefix that the core reads ([`Kind::prefix_bytes`]) holds two records. The next prefix of the same length holds
/// one, unless the prefix is the whole kind. A range read of each prefix gives its two records and no other one, and a
/// range read of the kind gives the records of both prefixes. Only a commit writes the audit log, which has its own case.
async fn published<S: Subject>(mut binding: S) -> Checked {
    let instance = start(&mut binding).await?;
    let mut build = Build::new("r-1");
    let mut expected = Vec::new();
    for kind in Kind::ALL {
        let Some(bytes) = kind.prefix_bytes().filter(|_| kind != Kind::Audit) else {
            continue;
        };
        // The key of `kind` whose identifier is `bytes - 1` bytes of `fill`, then `tail`.
        let named = |fill: u8, tail: &[u8]| {
            kind.key(&[&vec![fill; bytes.saturating_sub(1)][..], tail].concat())
                .map_err(|_| "a published prefix is longer than a key")
        };
        let mut records = vec![named(b'p', b"a")?, named(b'p', b"b")?];
        expected.push((named(b'p', b"")?, records.clone()));
        if bytes > 1 {
            records.push(named(b'q', b"a")?);
            expected.push((key(kind, ""), records.clone()));
        }
        build = records.iter().fold(build, |build, key| build.writes(key, 1));
    }
    ensure(
        committed(&mut binding, &build.done(), instance).await? == Commit::Accepted,
        "a commit whose dependencies hold refused",
    )?;
    for (prefix, records) in &expected {
        ensure(
            ranged(&mut binding, prefix, None, NonZeroUsize::MAX).await? == *records,
            "a range read of a published prefix, or of a whole kind, did not give its records alone in key order",
        )?;
    }
    Ok(())
}

pub(super) async fn largest_commit<S: Subject>(binding: S) -> Checked {
    let declaration = binding.declaration();
    let limits = super::limits(&declaration);
    let mut run = Run::started(binding).await?;
    // The reservation of the turns also reads the absence of the outcome record, so one owner less than the
    // dependencies. Each owner holds two passkeys, and the first owner a third one, so the end of one passkey of each
    // owner and of the third one keeps a sign-in method of each owner.
    let owners: Vec<(String, Vec<Key>)> = (0..limits.dependencies.saturating_sub(1))
        .map(|index| {
            let name = format!("z{index}");
            let tails: &[&str] = if index == 0 { &["p", "q", "r"] } else { &["p", "q"] };
            let passkeys = tails
                .iter()
                .map(|tail| key(Kind::Credential, &format!("{name}{tail}")))
                .collect();
            (name, passkeys)
        })
        .collect();
    // The creation entry of a seed holds each of its anchors, so each seed creates the passkeys of a few owners.
    let per_seed = (limits.dependencies / 3).clamp(1, 16);
    for (index, chunk) in owners.chunks(per_seed).enumerate() {
        let mut build = Build::new(&format!("z-seed-{index}"));
        let mut anchors = Vec::new();
        for (name, passkeys) in chunk {
            for passkey in passkeys {
                build = build.writes(passkey, 1);
                anchors.push((passkey.clone(), sign_in(name)));
            }
        }
        let plan = Plan {
            anchors,
            ..Plan::default()
        };
        run.commit(build.done(), plan, "a seed of the largest commit").await?;
    }
    // Each end is a dependency, a change, a dead-version record, and the turn of its owner.
    let mut build = Build::new("z-end");
    let mut held = Vec::new();
    for (name, passkeys) in &owners {
        let ended = if name == "z0" { &[0, 2][..] } else { &[0][..] };
        for &index in ended {
            build = build.ends(&passkeys[index], 1);
        }
        held.extend(passkeys.iter().map(|passkey| anchor(passkey, sign_in(name))));
    }
    for _ in 0..limits.intents {
        build = build.intends();
    }
    let operation = op("z-end");
    let ticket = run.submit(
        build.done(),
        Plan {
            held,
            ..Plan::default()
        },
    )?;
    let mut size = None;
    run.steps(|effect| {
        if let Effect::Commit(proposal, _) = effect
            && proposal.operation().id == operation
        {
            size = Some(commit_size(proposal));
        }
        Next::Run(None)
    })
    .await?;
    ensure(
        size.is_some_and(|size| size.items == driver::commit_items_min(limits, &declaration)),
        "the largest commit of the suite is not the largest commit of its limits",
    )?;
    ensure(
        matches!(run.outcome(ticket).await?, Outcome::Accepted(_)),
        "the largest commit that the limits admit did not commit at the commit bound of the binding",
    )
}

/// Whether the store refused the old instance and wrote nothing.
async fn fenced<S: Subject>(binding: &mut S, proposal: &Proposal, instance: Instance) -> Result<bool, String> {
    Ok(committed(binding, proposal, instance).await? == Commit::Superseded && unrecorded(binding, proposal).await?)
}

pub(super) async fn fencing<S: Subject>(mut binding: S) -> Checked {
    let proposal = |name: &str| Build::new(name).writes(&key(Kind::Credential, name), 1).done();
    let first = start(&mut binding).await?;
    let mut current = start(&mut binding).await?;
    let mut rows = vec![("a start", first)];
    binding.restart();
    rows.push(("a restart", current));
    current = start(&mut binding).await?;
    if journaled(&binding.declaration()) {
        // The start after the snapshot begins a history that the restore abandons.
        let snapshot = binding.snapshot();
        let abandoned = start(&mut binding).await?;
        binding.restore(&snapshot);
        // The restored store takes commits before the next start, for example a delayed commit of an old process.
        for (index, (event, stale)) in [
            ("at the snapshot", current),
            ("of a start after the snapshot", abandoned),
        ]
        .into_iter()
        .enumerate()
        {
            ensure(
                fenced(&mut binding, &proposal(&format!("f-r{index}")), stale).await?,
                &format!(
                    "between a restore and the next start, a commit with the instance number {event} did not refuse"
                ),
            )?;
        }
        current = start(&mut binding).await?;
        rows.push(("a restore", abandoned));
    }
    for (index, (event, stale)) in rows.into_iter().enumerate() {
        ensure(
            fenced(&mut binding, &proposal(&format!("f-{index}")), stale).await?,
            &format!("after {event}, a commit with the instance number of an earlier start did not refuse"),
        )?;
    }
    ensure(
        committed(&mut binding, &proposal("f-current"), current).await? == Commit::Accepted,
        "a commit with the instance number of the latest start refused",
    )?;

    // A join reads the installed instance and writes none, so a commit of a peer in that instance still lands.
    let joined = binding.instance().await.map_err(failed("instance"))?;
    ensure(joined == current, "a join changed the installed instance")?;
    ensure(
        committed(&mut binding, &proposal("f-joined"), current).await? == Commit::Accepted,
        "after a join, a commit with the instance number of the latest start refused",
    )?;

    let journal = journaled(&binding.declaration());
    let mut old = Run::started(binding).await?;
    let first = proposal("f-first");
    let in_flight = old.submit(first, Plan::default())?;
    old.until_commit("f-first").await?;
    let queued = old.submit(proposal("f-queued"), Plan::default())?;
    let mut peer = Run::started(old.binding.clone()).await?;
    old.settle().await?;
    ensure(
        old.driver.status() == Status::Serving,
        "a peer that joined stopped a driver of the open instance",
    )?;
    for ticket in [in_flight, queued] {
        ensure(
            matches!(old.outcome(ticket).await?, Outcome::Accepted(_)),
            "a driver of the open instance lost a commit when a peer joined",
        )?;
    }
    peer.commit(proposal("f-peer"), Plan::default(), "the peer").await?;

    if journal {
        // A restore fences each driver of the earlier instance at the primary store and at the journal. The driver joins
        // the new instance, and it takes no decision of the earlier one there.
        let in_flight = old.submit(proposal("f-stale"), Plan::default())?;
        old.until_commit("f-stale").await?;
        let end = Build::new("f-end").ends(&key(Kind::Credential, "f-first"), 1).done();
        let queued = old.submit(end, Plan::default())?;
        peer.activate().await?;
        peer.serving()?;
        old.settle().await?;
        ensure(
            old.driver.instance() == peer.driver.instance(),
            "a driver that a restore fenced did not join the new instance",
        )?;
        for ticket in [in_flight, queued] {
            ensure(
                matches!(old.outcome(ticket).await?, Outcome::Conflict),
                "a commit crossed a restore",
            )?;
        }

        // The end entry of a driver of the earlier instance, delayed across a later activation, refuses.
        let mut late = Run::started(peer.binding.clone()).await?;
        let end = Build::new("f-late").ends(&key(Kind::Credential, "f-peer"), 1).done();
        late.submit(end, Plan::default())?;
        late.steps(|effect| {
            if matches!(effect, Effect::Append(..)) {
                Next::Stop
            } else {
                Next::Run(None)
            }
        })
        .await?;
        let Some(Effect::Append(append, instance)) = late.driver.effect() else {
            return Err("the change of a fact issued no end entry".into());
        };
        peer.activate().await?;
        let result = peer
            .binding
            .append(append, instance)
            .await
            .map_err(failed("delayed append"))?;
        ensure(
            result == JournalWrite::Conflict,
            "an end entry of an earlier instance landed after an activation",
        )?;
        ensure(
            peer.holds(&key(Kind::Credential, "f-peer")).await?
                && !peer.holds(&key(Kind::Credential, "f-stale")).await?,
            "a stale operation changed the store after an activation",
        )?;
    }

    let before = proposal("f-before-start");
    let original = before.operation().clone();
    let queued = peer.submit(before, Plan::default())?;
    peer.start().await?;
    ensure(
        matches!(peer.outcome(queued).await?, Outcome::Unknown(op) if op == original),
        "a queued operation crossed a requested start",
    )?;
    ensure(
        !peer.holds(&key(Kind::Credential, "f-before-start")).await?,
        "a queued operation wrote a credential after a new start",
    )
}

pub(super) async fn servers<S: Subject>(binding: S) -> Checked {
    let mut first = Run::seeded(binding).await?;
    // A second driver joins the open instance: it installs none.
    let mut second = Run::new(first.binding.clone())?;
    second.driver.start(now());
    ensure(
        matches!(second.driver.effect(), Some(Effect::Instance)),
        "a second driver did not join the open instance",
    )?;
    second.settle().await?;
    second.serving()?;
    ensure(
        second.driver.instance() == first.driver.instance(),
        "two drivers of one store serve in two instances",
    )?;

    // A restart of either driver leaves the other one committing: the restart is a new driver that joins.
    for (index, restarts) in ["the second", "the first"].into_iter().enumerate() {
        let (holder, other) = if index == 0 {
            (&mut first, &mut second)
        } else {
            (&mut second, &mut first)
        };
        let name = format!("w-{index}");
        let ticket = holder.submit(
            Build::new(&name).writes(&key(Kind::Credential, &name), 1).done(),
            Plan::default(),
        )?;
        holder.until_commit(&name).await?;
        *other = Run::started(other.binding.clone()).await?;
        holder.settle().await?;
        ensure(
            matches!(holder.outcome(ticket).await?, Outcome::Accepted(_)),
            &format!("a restart of {restarts} driver stopped a commit of its peer"),
        )?;
    }

    // Two removals of the two sign-in methods of `a1` race on two drivers.
    let (a1p, a1q) = (key(Kind::Credential, "a1p"), key(Kind::Credential, "a1q"));
    let held = [anchor(&a1p, sign_in("a1")), anchor(&a1q, sign_in("a1"))];
    let race = first.submit(Build::new("r-1").ends(&a1p, 1).done(), plan(&held, &[], &[]))?;
    first.until_commit("r-1").await?;
    let lost = second.submit(Build::new("r-2").ends(&a1q, 1).done(), plan(&held, &[], &[]))?;
    second.settle().await?;
    ensure(
        matches!(second.outcome(lost).await?, Outcome::Conflict),
        "a removal entered an owner turn that a peer holds",
    )?;
    first.settle().await?;
    ensure(
        matches!(first.outcome(race).await?, Outcome::Accepted(_)),
        "the removal that holds the owner turn did not commit",
    )?;
    let retry = second.submit(
        Build::new("r-3").ends(&a1q, 1).done(),
        plan(&[anchor(&a1q, sign_in("a1"))], &[], &[]),
    )?;
    second.settle().await?;
    ensure(
        matches!(
            second.outcome(retry).await?,
            Outcome::Refused(rsauthnz::transition::Error::LastAnchor)
        ),
        "a removal ended the last sign-in method of an account",
    )?;
    ensure(
        second.holds(&a1q).await? && !second.holds(&a1p).await?,
        "the race of two removals left no sign-in method",
    )
}

/// The most that a store rounds up the end of an audit or outcome record: a store that keeps whole seconds.
const PRECISION_MAX: Duration = Duration::from_secs(1);

pub(super) async fn audit_log<S: Subject>(mut binding: S) -> Checked {
    // The names are against the order of the commits, and the clock of the second commit is ahead.
    let (time, ahead) = (now(), Duration::from_secs(100));
    let late = Reading::new(time.estimate() + ahead, time.bound(), time.source());
    let mut instance = start(&mut binding).await?;
    let mut log: Vec<Key> = Vec::new();
    for (name, time, source) in [
        ("o-7", time, None),
        ("o-6", time, None),
        ("o-5", late, None),
        ("o-4", time, Some(Instance(0))),
        ("o-3", time, Some(Instance(instance.0 + 10))),
    ] {
        if let Some(source) = source {
            let next = binding.start(source).await.map_err(failed("start"))?;
            ensure(
                next > instance.max(source),
                "a start did not give an instance number above the installed one and the one of its source",
            )?;
            instance = next;
        }
        let proposal = Build::at(name, time).writes(&key(Kind::Credential, name), 1).done();
        ensure(
            committed(&mut binding, &proposal, instance).await? == Commit::Accepted,
            "a commit whose dependencies hold refused",
        )?;
        let (key, _) = audit_of(&mut binding, &op(name))
            .await?
            .ok_or("a commit has no audit record")?;
        let mark = binding.settle(log.last()).await.map_err(failed("settle"))?;
        ensure(
            log.last() < Some(&key) && mark.as_ref() == Some(&key),
            "the audit record of the last commit is not the last one of the audit log",
        )?;
        log.push(key);
    }
    let [first, second] = ["o-1", "o-2"].map(|name| Build::new(name).writes(&key(Kind::Credential, name), 1).done());
    let mut peer = binding.clone();
    let (a, b) = both(
        committed(&mut binding, &first, instance),
        committed(&mut peer, &second, instance),
    )
    .await;
    ensure(
        a? == Commit::Accepted && b? == Commit::Accepted,
        "two concurrent commits with no common record did not both land",
    )?;
    let mut pair = Vec::new();
    for name in ["o-1", "o-2"] {
        let found = audit_of(&mut binding, &op(name)).await?;
        pair.push(found.ok_or("a commit has no audit record")?.0);
    }
    pair.sort();
    log.extend(pair);

    let Some(end) = now().estimate().checked_add(binding.declaration().retention.audit) else {
        return Ok(());
    };
    // Each pass gives the cursor of a read, whether the store lost its record, and the first record that it gives. The
    // last ended record stays until the next one ends.
    for (elapsed, cursor, gap, from) in [
        (None, 1, false, 2),
        (Some(Duration::ZERO), 1, false, 2),
        (Some(Duration::ZERO), 0, true, 1),
        (Some(ahead), 2, true, log.len() - 1),
    ] {
        if let Some(elapsed) = elapsed {
            let latest = end.saturating_add(elapsed + 3 * PRECISION_MAX);
            let time = Reading::new(latest, Some(PRECISION_MAX), ReadingSource::Caller);
            rsauthnz::store::expire(&mut binding, time, PAGE, instance)
                .await
                .map_err(|error| format!("an expiry pass failed: {error:?}"))?;
        }
        let read = settled(&mut binding, Some(&log[cursor]), PAGE)
            .await
            .map_err(failed("read of the audit log"))?;
        let keys: Vec<_> = read.records.iter().map(|(key, _)| key).collect();
        ensure(
            read.gap == gap && keys.iter().copied().eq(&log[from..]),
            "a read after a cursor did not give each later record of the audit log, and a gap for a lost cursor only",
        )?;
    }
    let read = settled(&mut binding, log.last(), PAGE)
        .await
        .map_err(failed("read of the audit log"))?;
    ensure(
        read == Settled::default(),
        "a read after the newest record of the audit log gave a record or a gap",
    )
}

pub(super) async fn retention<S: Subject>(binding: S) -> Checked {
    let mut run = Run::started(binding).await?;
    let instance = run.driver.instance().map_err(failed("serving instance"))?;
    let credential = key(Kind::Credential, "t-1");
    let proposal = Build::new("t-1").writes(&credential, 1).done();
    let operation = proposal.operation().clone();
    ensure(
        matches!(run.lookup(&operation).await?, Lookup::Unknown),
        "a status read reported a decision before the first write",
    )?;
    let retention = run.binding.declaration().retention;
    let time = proposal.audit().time.estimate();
    let ends = [retention.audit, retention.outcome].map(|keep| time.saturating_add(keep));
    let outcome_key = outcome_record(&proposal).0;
    run.commit(proposal, Plan::default(), "the credential after a status read")
        .await?;
    let (audit_key, audit) = audit_of(&mut run.binding, &operation.id)
        .await?
        .ok_or("a commit has no audit record")?;
    for ((kind, key), end) in [(Kind::Audit, &audit_key), (Kind::Outcome, &outcome_key)]
        .into_iter()
        .zip(ends)
    {
        let stored = Store::read(&mut run.binding, key).await.map_err(failed("read"))?;
        let latest = end.saturating_add(PRECISION_MAX);
        ensure(
            stored.is_some_and(|record| record.end.is_some_and(|stored| end <= stored && stored <= latest)),
            &format!(
                "the {kind:?} record does not end at the estimate of the audit time plus its retention, rounded up by \
                 at most {PRECISION_MAX:?}"
            ),
        )?;
        expired(&mut run.binding, kind, end, instance).await?;
    }
    let stored = Store::read(&mut run.binding, &audit_key)
        .await
        .map_err(failed("read"))?;
    ensure(
        stored.as_ref() == Some(&audit),
        "an expire before the retention end removed the audit record",
    )?;
    ensure(
        matches!(run.lookup(&operation).await?, Lookup::Committed(receipt) if receipt.operation() == &operation.id),
        "a lookup lost the committed receipt at its retention end",
    )?;
    if let Some(after) = ends[1]
        .saturating_add(PRECISION_MAX)
        .checked_add(Duration::from_nanos(1))
    {
        expired(&mut run.binding, Kind::Outcome, after, instance).await?;
        ensure(
            !run.holds(&outcome_key).await? && run.holds(&credential).await?,
            "expiry did not remove the receipt and keep the issued credential",
        )?;
        ensure(
            matches!(run.lookup(&operation).await?, Lookup::Unknown),
            "a missing receipt gave a definite answer for a committed credential",
        )?;
    }
    Ok(())
}

pub(super) async fn lost_response<S: Subject>(mut binding: S) -> Checked {
    let instance = start(&mut binding).await?;
    let written = key(Kind::Credential, "l-1");
    let lost = Build::new("l-1").writes(&written, 1).done();
    binding.inject(Fault::LostResponse);
    ensure(
        binding.commit(&lost, instance).await.is_err(),
        "a commit whose response is lost gave a result",
    )?;
    let instance = start(&mut binding).await?;
    let outcome = binding.outcome(&lost.operation().id).await.map_err(failed("read"))?;
    ensure(
        outcome.as_ref() == Some(lost.operation()),
        "after a start, a commit whose response was lost has no outcome record",
    )?;
    ensure(
        audit_of(&mut binding, &lost.operation().id).await?.is_some() && holds(&mut binding, &written).await?,
        "after a start, a commit whose response was lost has no audit record or no record",
    )?;
    ensure(
        committed(&mut binding, &lost, instance).await? == Commit::Recorded(lost.operation().clone()),
        "a second submission of a commit whose response was lost did not get its outcome record",
    )?;

    let crashed = Build::new("l-2").writes(&key(Kind::Credential, "l-2"), 1).done();
    binding.inject(Fault::CrashBeforeCommit);
    ensure(
        binding.commit(&crashed, instance).await.is_err(),
        "a commit that crashed before it landed gave a result",
    )?;
    start(&mut binding).await?;
    ensure(
        unrecorded(&mut binding, &crashed).await? && !holds(&mut binding, &key(Kind::Credential, "l-2")).await?,
        "a commit that crashed before it landed wrote a record",
    )
}

fn floor_append(after: Mark, name: &str, value: u64) -> Append {
    let body = Body::Floor(Floor {
        kind: Kind::Session,
        value,
    });
    after
        .next(&op(name), &body, Limits::default())
        .expect("the floor fits the journal form")
}

pub(super) async fn journal_fence<S: Subject>(mut binding: S) -> Checked {
    let old = start(&mut binding).await?;
    let left = floor_append(Mark::EMPTY, "left", 1);
    let right = floor_append(Mark::EMPTY, "right", 2);
    let mut peer = binding.clone();
    let (a, b) = both(binding.append(&left, old), peer.append(&right, old)).await;
    let (first, other) = match (a.map_err(failed("append"))?, b.map_err(failed("append"))?) {
        (JournalWrite::Accepted, JournalWrite::Conflict) => (&left, &right),
        (JournalWrite::Conflict, JournalWrite::Accepted) => (&right, &left),
        _ => return Err("one journal predecessor must have exactly one successor".into()),
    };
    let foreign = floor_append(other.head(), "foreign", 3);
    ensure(
        peer.append(&foreign, old).await.map_err(failed("append"))? == JournalWrite::Conflict,
        "the journal accepted a predecessor with the correct sequence and the wrong link",
    )?;
    ensure(
        binding.sync(old).await.map_err(failed("sync"))? == JournalWrite::Accepted,
        "the first sync refused",
    )?;
    let next = floor_append(first.head(), "next", 4);
    let current = start(&mut binding).await?;
    ensure(
        peer.append(&next, old).await.map_err(failed("append"))? == JournalWrite::Conflict,
        "the journal accepted an old writer at an unchanged head",
    )?;
    ensure(
        binding.append(&next, current).await.map_err(failed("append"))? == JournalWrite::Accepted,
        "the current writer could not extend the durable head",
    )?;
    ensure(
        peer.sync(old).await.map_err(failed("sync"))? == JournalWrite::Conflict,
        "the journal confirmed durability to a replaced writer",
    )?;
    ensure(
        binding.sync(current).await.map_err(failed("sync"))? == JournalWrite::Accepted,
        "the current writer could not sync its append",
    )?;
    let entries = Journal::read(&mut binding, Sequence(0), PAGE)
        .await
        .map_err(failed("journal read"))?;
    ensure(
        entries == [first.entry().clone(), next.entry().clone()],
        "the durable journal differs from the two accepted entries",
    )
}

pub(super) async fn failed_sync<S: Subject>(mut binding: S) -> Checked {
    let instance = start(&mut binding).await?;
    let first = floor_append(Mark::EMPTY, "first", 1);
    let second = floor_append(first.head(), "second", 2);
    ensure(
        binding.append(&first, instance).await.map_err(failed("append"))? == JournalWrite::Accepted,
        "the first append refused",
    )?;
    ensure(
        binding.sync(instance).await.map_err(failed("sync"))? == JournalWrite::Accepted,
        "the first sync refused",
    )?;
    ensure(
        binding.append(&second, instance).await.map_err(failed("append"))? == JournalWrite::Accepted,
        "the second append refused",
    )?;
    binding.inject(Fault::FailedSync);
    ensure(
        binding.sync(instance).await.is_err(),
        "a sync that failed returned success",
    )?;
    ensure(
        binding.sync(instance).await.is_err(),
        "a sync after a failed sync returned success before a start",
    )?;
    let proposal = Build::new("y-1").writes(&key(Kind::Credential, "y-1"), 1).done();
    ensure(
        binding.commit(&proposal, instance).await.is_err(),
        "a commit after a failed sync returned a result before a start",
    )?;
    let current = start(&mut binding).await?;
    let entries = Journal::read(&mut binding, Sequence(0), PAGE)
        .await
        .map_err(failed("read of the journal"))?;
    ensure(
        entries == core::slice::from_ref(first.entry()),
        "after a failed sync, the journal does not hold exactly the entries whose sync returned",
    )?;
    ensure(
        binding
            .append(&floor_append(first.head(), "third", 3), current)
            .await
            .map_err(failed("append"))?
            == JournalWrite::Accepted,
        "the append after a failed sync did not get the sequence after the last durable entry",
    )
}

pub(super) async fn restart<S: Subject>(binding: S) -> Checked {
    let mut run = Run::seeded(binding).await?;
    let (a1p, a1q, reg) = (
        key(Kind::Credential, "a1p"),
        key(Kind::Credential, "a1q"),
        key(Kind::Registration, "reg-1"),
    );
    let unlink = Build::new("u-1").ends(&a1q, 1).done();
    let operation = unlink.operation().clone();
    let held = [anchor(&a1p, sign_in("a1")), anchor(&a1q, sign_in("a1"))];
    run.commit(unlink, plan(&held, &[], &[]), "an unlink").await?;
    run.binding.restart();
    let declaration = run.binding.declaration();
    match declaration.crash_loss {
        CrashLoss::Unsynced => {
            run.start().await?;
            ensure(
                run.holds(&a1p).await? && !run.holds(&a1q).await? && run.holds(&reg).await?,
                "a restart lost a commit that the declaration keeps",
            )?;
            ensure(
                matches!(run.lookup(&operation).await?, Lookup::Committed(_)),
                "after a restart, a lookup does not report a commit that the store keeps",
            )
        }
        CrashLoss::Everything if journaled(&declaration) => {
            run.driver.start(now());
            run.settle().await?;
            ensure(
                run.driver.status() == Status::Refused(driver::Error::Restored),
                "a start after the loss of the store did not refuse: the store kept a state that its declaration loses",
            )?;
            run.activate().await?;
            run.serving()?;
            ensure(
                run.holds(&a1p).await? && !run.holds(&a1q).await?,
                "a restore after the loss of the store did not apply the journal",
            )?;
            ensure(
                !run.holds(&reg).await?,
                "a restart kept a record that the declaration loses",
            )?;
            ensure(
                matches!(run.lookup(&operation).await?, Lookup::Unknown),
                "after the loss of the store, a lookup of a lost outcome is not unknown",
            )
        }
        CrashLoss::Everything => {
            run.start().await?;
            ensure(
                !run.holds(&reg).await?,
                "a restart kept a record that the declaration loses",
            )
        }
    }
}

/// The enrollment `name` of `a1s` that consumes `reg-1`.
fn enrollment(name: &str) -> (Proposal, Plan) {
    let a1s = key(Kind::Credential, "a1s");
    let proposal = Build::new(name)
        .ends(&key(Kind::Registration, "reg-1"), 1)
        .writes(&a1s, 1)
        .done();
    (proposal, plan(&[], &[], &[(&a1s, sign_in("a1"))]))
}

/// Whether `history` holds an entry of `operation` whose body `matches` accepts.
fn has(history: &History, operation: &str, matches: impl Fn(&Body) -> bool) -> bool {
    let operation = op(operation);
    history
        .entries()
        .iter()
        .any(|entry| entry.operation == operation && matches(&entry.body))
}

/// The answer of `ticket` at the first moment that the driver gives it, and whether the creation entry of `created`
/// was durable at that moment.
async fn answered<S: Subject>(run: &mut Run<S>, ticket: Ticket, created: &str) -> Result<(Answer, bool), String> {
    let created = op(created);
    for _ in 0..EFFECTS_MAX {
        if let Some(answer) = run.driver.take(ticket) {
            let history = run.history().await?;
            let state = journal::replay(history.entries()).map_err(|error| error.to_string())?;
            return Ok((answer, state.acknowledges([&created])));
        }
        ensure(
            run.step(&mut |_| Next::Run(None)).await?,
            "the driver waits with no answer",
        )?;
    }
    Err(format!("the driver gave no answer in {EFFECTS_MAX} effects"))
}

pub(super) async fn crash_points<S: Subject>(binding: S) -> Checked {
    let mut run = Run::seeded(binding).await?;
    let (reg, a1s) = (key(Kind::Registration, "reg-1"), key(Kind::Credential, "a1s"));
    let ended = |history: &History| has(history, "e-1", |body| matches!(body, Body::End(_)));

    // cChecked: the sync of the end entry fails, so no entry is durable.
    let (proposal, plan_e) = enrollment("e-1");
    let operation = proposal.operation().clone();
    let ticket = run.submit(proposal, plan_e)?;
    run.drive(once(|effect| matches!(effect, Effect::Sync(_)), Fault::FailedSync))
        .await?;
    ensure(
        run.driver.status() == Status::Down,
        "cChecked: the driver serves after a failed sync",
    )?;
    ensure(
        matches!(run.outcome(ticket).await?, Outcome::Unknown(_)),
        "cChecked: a crash before the commit did not give an unknown outcome",
    )?;
    run.start().await?;
    let history = run.history().await?;
    ensure(!ended(&history), "cChecked: an end entry whose sync failed is durable")?;
    ensure(
        matches!(run.lookup(&operation).await?, Lookup::Unknown),
        "cChecked: a status read with no receipt reported a decision",
    )?;

    // cJournaled: a crash before the commit, after the durable end entry. The start voids the entry.
    let (proposal, plan_e) = enrollment("e-2");
    let operation = proposal.operation().clone();
    run.submit(proposal, plan_e)?;
    run.drive(at_commit("e-2", Fault::CrashBeforeCommit)).await?;
    run.start().await?;
    let history = run.history().await?;
    ensure(
        has(&history, "e-2", |body| matches!(body, Body::Void(_))),
        "cJournaled: the start did not void an end entry whose commit did not land",
    )?;
    ensure(
        matches!(run.lookup(&operation).await?, Lookup::Unknown) && run.holds(&reg).await? && !run.holds(&a1s).await?,
        "cJournaled: a commit that crashed before it landed changed the store",
    )?;

    // cCommitted: the commit lands and its response is lost. The next start writes the creation entry. A peer joins
    // while that append is in flight: it finishes the turn of the owner itself, and a lookup and an anchor change of
    // the owner are answered only after the creation entry.
    let (proposal, plan_e) = enrollment("e-3");
    let operation = proposal.operation().clone();
    run.submit(proposal, plan_e)?;
    run.drive(at_commit("e-3", Fault::LostResponse)).await?;
    run.driver.start(now());
    run.steps(|effect| {
        if matches!(effect, Effect::Append(..)) {
            Next::Stop
        } else {
            Next::Run(None)
        }
    })
    .await?;
    let profile = super::Profile::new(run.binding.declaration()).map_err(failed("profile"))?;
    let peer = super::Driver::new(profile, super::limits(&run.binding.declaration()), &mut super::random())
        .map_err(failed("driver"))?;
    let mut old = core::mem::replace(&mut run.driver, peer);
    let Some(Effect::Append(append, instance)) = old.effect() else {
        return Err("recovery did not issue its pending creation append".into());
    };
    let mut pending = History::new(append.after());
    pending
        .extend(core::slice::from_ref(append.entry()), Limits::default())
        .map_err(failed("creation entry"))?;
    ensure(
        has(&pending, "e-3", |body| matches!(body, Body::Creation(_))),
        "recovery did not append the committed anchor",
    )?;
    // The peer joins the open instance, so the worker before it keeps its instance.
    run.driver.start(now());
    ensure(
        matches!(run.driver.effect(), Some(Effect::Instance)),
        "the peer did not join the open instance",
    )?;
    run.settle().await?;
    run.serving()?;
    let a1p = key(Kind::Credential, "a1p");
    let held = [
        anchor(&a1p, sign_in("a1")),
        anchor(&key(Kind::Credential, "a1q"), sign_in("a1")),
        anchor(&a1s, sign_in("a1")),
    ];
    let unlink = run.submit(Build::new("u-1").ends(&a1p, 1).done(), plan(&held, &[], &[]))?;
    let (answer, created) = answered(&mut run, unlink, "e-3").await?;
    ensure(
        created && matches!(answer, Answer::Outcome(Outcome::Accepted(_))),
        &format!(
            "cCommitted: an anchor change of the owner was answered before the creation entry of its anchor commit: \
             {answer:?}"
        ),
    )?;
    let lookup = run
        .driver
        .lookup(operation)
        .map_err(|error| format!("the driver refused a lookup: {error}"))?;
    let (answer, created) = answered(&mut run, lookup, "e-3").await?;
    ensure(
        created && matches!(answer, Answer::Lookup(Lookup::Committed(_))),
        "cCommitted: a lookup did not report the commit after its creation entry",
    )?;
    // The delayed append of the earlier worker is at a head that the peer moved, so it refuses, and the worker
    // finds the creation entry of the peer and appends none.
    let result = run
        .binding
        .append(append, instance)
        .await
        .map_err(failed("delayed recovery append"))?;
    ensure(
        result == JournalWrite::Conflict,
        "a delayed creation append landed at a head that a peer moved",
    )?;
    old.give(super::Output::Appended(result))
        .map_err(failed("recovery output"))?;
    while let Some(effect) = old.effect() {
        let output = super::execute(&mut run.binding, effect).await;
        let output = output.map_err(failed("recovery call"))?;
        old.give(output).map_err(failed("recovery output"))?;
    }
    ensure(
        old.status() == Status::Serving,
        "a worker stopped at a conflict with the entries of a peer",
    )?;
    let history = run.history().await?;
    let creations = history
        .entries()
        .iter()
        .filter(|entry| entry.operation == op("e-3") && matches!(entry.body, Body::Creation(_)))
        .count();
    ensure(
        creations == 1,
        "the journal holds the creation entry of one commit twice",
    )?;
    run.serving()?;
    ensure(
        run.holds(&a1s).await? && !run.holds(&reg).await?,
        "cCommitted: a commit whose response was lost did not land",
    )?;

    // cCreated: a crash after the creation entry of an anchor commit with no consumption, before the end of its
    // journal intent. The answer stands, and the start ends the intent.
    let a1d = key(Kind::Recovery, "a1d");
    let proposal = Build::new("i-1").writes(&a1d, 1).done();
    let operation = proposal.operation().clone();
    let ticket = run.submit(proposal, plan(&[], &[], &[(&a1d, Role::Recovery(account("a1")))]))?;
    run.drive(after_commit(
        "i-1",
        |effect| matches!(effect, Effect::Commit(..)),
        Fault::CrashBeforeCommit,
    ))
    .await?;
    ensure(
        run.driver.status() == Status::Down,
        "cCreated: the crash did not stop the driver",
    )?;
    run.start().await?;
    ensure(
        matches!(run.outcome(ticket).await?, Outcome::Accepted(_)),
        "cCreated: a commit with a durable creation entry was not accepted",
    )?;
    let prefix = Kind::Intent.key(&[]).expect("a key of one byte is valid");
    let intents = run.binding.range(&prefix, None, PAGE).await.map_err(failed("range"))?;
    ensure(
        intents.is_empty(),
        "cCreated: the start did not end the journal intent of a commit with a durable creation entry",
    )?;
    ensure(
        matches!(run.lookup(&operation).await?, Lookup::Committed(_)),
        "cCreated: a lookup did not report the commit",
    )
}

/// The unlink `name` of the passkey `a1q` of `a1`, which the store holds with `a1p` at version 1.
fn unlink_a1q(name: &str) -> (Proposal, Plan) {
    let (a1p, a1q) = (key(Kind::Credential, "a1p"), key(Kind::Credential, "a1q"));
    let held = [anchor(&a1p, sign_in("a1")), anchor(&a1q, sign_in("a1"))];
    (Build::new(name).ends(&a1q, 1).done(), plan(&held, &[], &[]))
}

pub(super) async fn refusal_void<S: Subject>(binding: S) -> Checked {
    let crash = crashes(&binding.declaration());
    let mut run = Run::seeded(binding).await?;
    let a1q = key(Kind::Credential, "a1q");
    let snapshot = run.binding.snapshot();
    // The passkey changes to version 2 with no journal entry, so an unlink that read version 1 conflicts.
    let mut rows = vec![("u-1", None)];
    if crash {
        rows.push(("u-2", Some(Fault::CrashAfterAppend)));
    }
    for (index, (name, fault)) in rows.into_iter().enumerate() {
        let change = Build::new(&format!("v-{index}")).replaces(&a1q, 1, 2).done();
        run.commit(change, Plan::default(), "a change of a passkey").await?;
        let (proposal, plan_u) = unlink_a1q(name);
        let ticket = run.submit(proposal, plan_u)?;
        match fault {
            None => {
                run.settle().await?;
                ensure(
                    matches!(run.outcome(ticket).await?, Outcome::Conflict),
                    "an unlink whose dependency changed did not conflict",
                )?;
                run.restore(&snapshot).await?;
                ensure(
                    run.holds(&a1q).await?,
                    "a restore applied the end entry of an unlink that returned its refusal",
                )?;
            }
            Some(fault) => {
                // The crash stops the void of the refusal.
                run.drive(after_commit(name, |effect| matches!(effect, Effect::Append(..)), fault))
                    .await?;
                ensure(
                    matches!(run.outcome(ticket).await?, Outcome::Unknown(_)),
                    "a refusal whose void was not durable reached its client",
                )?;
                run.start().await?;
            }
        }
    }
    Ok(())
}

pub(super) async fn restore_journal<S: Subject>(binding: S) -> Checked {
    let mut run = Run::seeded(binding).await?;
    let floor = Store::read(&mut run.binding, &replay_floor())
        .await
        .map_err(failed("read"))?;
    let snapshot = run.binding.snapshot();
    let (a1q, grant, invitation) = (
        key(Kind::Credential, "a1q"),
        key(Kind::Grant, "g-1"),
        key(Kind::Invitation, "inv-1"),
    );
    let (unlink, plan_u) = unlink_a1q("u-1");
    let operation = unlink.operation().clone();
    run.commit(unlink, plan_u, "an unlink").await?;
    let change = Build::new("g-2").replaces(&grant, 1, 2).done();
    run.commit(change, plan(&[], &[&grant], &[]), "a grant change").await?;
    let revocation = Build::new("r-1").ends(&invitation, 1).done();
    run.commit(revocation, Plan::default(), "a revocation of an invitation")
        .await?;

    run.binding.restore(&snapshot);
    run.driver.restore(now()).map_err(failed("restore"))?;
    let mut cleanup = false;
    let mut closing = false;
    run.steps(|effect| {
        match effect {
            Effect::Candidates(..) | Effect::Remove(..) => cleanup = true,
            Effect::Commit(proposal, _) if cleanup && proposal.audit().action.value() == "store.mark" => closing = true,
            Effect::Sync(_) if closing => return Next::Stop,
            _ => {}
        }
        Next::Run(None)
    })
    .await?;
    ensure(
        matches!(run.driver.effect(), Some(Effect::Sync(_))),
        "restore did not reach its final journal sync",
    )?;
    let signature = replay(1, 2);
    ensure(
        inserted(&mut run.binding, &signature).await? == Inserted::Floor,
        "a signed request committed before the final journal sync of a restore",
    )?;
    run.step(&mut |_| Next::Run(None)).await?;
    let mut replacement = Run::started(run.binding.clone()).await?;
    run.settle().await?;
    ensure(
        run.driver.status() == Status::Refused(driver::Error::Superseded),
        "the old restore opened admission after its replacement started",
    )?;
    let earlier = Insert::new(
        &[1; 32],
        &[2; 32],
        Duration::from_secs(1_300),
        signature.deadline(),
        now().estimate(),
    );
    ensure(
        inserted(&mut replacement.binding, &earlier).await? == Inserted::Floor,
        "the replacement admitted a signature from before recovery",
    )?;
    ensure(
        inserted(&mut replacement.binding, &signature).await? == Inserted::Accepted,
        "the replacement did not open admission after recovery",
    )?;
    let mut run = replacement;
    for (key, what) in [
        (&a1q, "the passkey of an unlink"),
        (&grant, "the grant revision that a change replaced"),
        (&invitation, "a revoked invitation"),
    ] {
        ensure(
            !run.holds(key).await?,
            &format!("{what} after the snapshot is valid again after a restore"),
        )?;
    }
    let restored = Store::read(&mut run.binding, &replay_floor())
        .await
        .map_err(failed("read"))?;
    let raised = match (&floor, &restored) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(floor), Some(restored)) => restored.version.compare(&floor.version) == Ok(Ordering::Greater),
    };
    ensure(raised, "a restore did not set the replay floor")?;
    ensure(
        matches!(run.lookup(&operation).await?, Lookup::Unknown),
        "after a restore, a lookup of an outcome that the snapshot lacks is not unknown",
    )
}

/// The commit `name` of a new session with the next stamp of the driver, and that stamp.
async fn release<S: Subject>(run: &mut Run<S>, name: &str) -> Result<Stamp, String> {
    let value = run
        .driver
        .allocate()
        .map_err(|error| format!("the driver gave no stamp: {error}"))?;
    let proposal = Build::new(name).writes(&key(Kind::Session, name), value.clock).done();
    run.commit(proposal, Plan::default(), "a session").await?;
    Ok(value)
}

pub(super) async fn restore_floors<S: Subject>(binding: S) -> Checked {
    let mut run = Run::seeded(binding).await?;
    let older = run.binding.snapshot();
    let mut released = vec![release(&mut run, "f-1").await?];
    let newer = run.binding.snapshot();
    run.restore(&older).await?;
    released.push(release(&mut run, "f-2").await?);
    run.restore(&newer).await?;
    released.push(release(&mut run, "f-3").await?);
    ensure(
        released
            .iter()
            .enumerate()
            .all(|(at, stamp)| !released[..at].contains(stamp)),
        "a restore released a stamp that an earlier commit released",
    )
}

/// Install the surviving store on a binding with an empty journal and no earlier counter.
async fn surviving<S: Subject>(mut binding: S, snapshot: &S::Snapshot) -> Result<Run<S>, String> {
    start(&mut binding).await?;
    binding.restore(snapshot);
    Run::new(binding)
}

/// Cut recovery before each write. The restored snapshot drops any append that did not reach its sync.
async fn interrupted_replacement<S: Subject>(
    make: &mut impl FnMut() -> S,
    store: &S::Snapshot,
    later: Reading,
) -> Checked {
    for cut in 1..EFFECTS_MAX {
        let mut run = surviving(make(), store).await?;
        run.driver.replace_journal(now()).map_err(failed("replace"))?;
        let mut left = cut;
        let mut renewed = false;
        run.steps(|effect| {
            if matches!(
                effect,
                Effect::Start(_) | Effect::Append(..) | Effect::Sync(_) | Effect::Commit(..) | Effect::Remove(..)
            ) {
                if left == 0 {
                    return Next::Stop;
                }
                renewed |= matches!(effect, Effect::Commit(..));
                left -= 1;
            }
            Next::Run(None)
        })
        .await?;
        if run.driver.effect().is_none() {
            return run.serving();
        }
        run.binding.restore(&run.binding.snapshot());
        let mut next = Run::new(run.binding)?;
        if !renewed {
            next.driver.start(now());
            next.settle().await?;
            ensure(
                matches!(next.driver.status(), Status::Refused(driver::Error::Journal(_))),
                "a start admitted a partial replacement before the new mark",
            )?;
        }
        next.driver.replace_journal(later).map_err(failed("resume"))?;
        next.settle().await?;
        next.serving()?;
        ensure(
            next.holds(&key(Kind::Credential, "a1p")).await? && !next.holds(&key(Kind::Session, "s-1")).await?,
            "a resumed replacement lost a passkey or kept a session",
        )?;
    }
    Err("the replacement did not finish within the effect limit".into())
}

/// Stop at admission. The next job can advance the mark and hide an empty one.
async fn at_admission<S: Subject>(run: &mut Run<S>) -> Checked {
    for _ in 0..EFFECTS_MAX {
        if !run.step(&mut |_| Next::Run(None)).await? || run.driver.status() == Status::Serving {
            break;
        }
    }
    run.serving()
}

pub(super) async fn replace_journal<S: Subject>(make: &mut impl FnMut() -> S) -> Checked {
    let mut source = Run::new(make())?;
    source.driver.start(now());
    at_admission(&mut source).await?;
    let initial = source.binding.snapshot();
    source.settle().await?;
    let (seed, plan) = super::seed();
    source.commit(seed, plan, "the seed").await?;
    let early = source.binding.snapshot();
    let (unlink, plan) = unlink_a1q("unlink");
    source.commit(unlink, plan, "an unlink").await?;
    let store = source.binding.snapshot();

    // A wrong command must leave both the serving instance and the original journal intact.
    let mut wrong = Run::new(source.binding.clone())?;
    wrong.driver.replace_journal(now()).map_err(failed("replace"))?;
    let mut wrote = false;
    wrong
        .drive(|effect| {
            wrote |= matches!(
                effect,
                Effect::Start(_) | Effect::Append(..) | Effect::Commit(..) | Effect::Remove(..)
            );
            None
        })
        .await?;
    ensure(
        !wrote && wrong.driver.status() == Status::Refused(driver::Error::Occupied),
        "replacement did not refuse an intact journal before its first write",
    )?;

    let mut run = surviving(make(), &store).await?;
    run.driver.start(now());
    run.settle().await?;
    ensure(
        matches!(
            run.driver.status(),
            Status::Refused(driver::Error::Journal(journal::Error::Missing(_)))
        ),
        "a start did not report the lost journal",
    )?;
    let uncertain = Reading::new(now().estimate(), None, ReadingSource::Caller);
    ensure(
        run.driver.replace_journal(uncertain) == Err(driver::Error::RecoveryTime),
        "a recovery took a clock with no bound",
    )?;
    run.driver.replace_journal(now()).map_err(failed("replace"))?;
    run.settle().await?;
    run.serving()?;
    let identity = run.driver.allocate().map_err(failed("stamp"))?.identity;
    ensure(
        identity > 999_000_000_000,
        "the new identity did not clear the recovery time",
    )?;
    let new = run.binding.snapshot();
    run.start().await?;
    ensure(
        run.driver.allocate().map_err(failed("stamp"))?.identity > identity,
        "a restart repeated an identity",
    )?;
    run.binding.restore(&initial);
    run.activate().await?;
    ensure(
        matches!(
            run.driver.status(),
            Status::Refused(driver::Error::Journal(journal::Error::Changed(_)))
        ),
        "an empty mark from an earlier backup accepted a replacement journal",
    )?;
    run.restore(&new).await?;
    for (kind, name, held) in [
        (Kind::Credential, "a1p", true),
        (Kind::Credential, "a2p", true),
        (Kind::Credential, "a4p", true),
        (Kind::Recovery, "a2c", true),
        (Kind::Grant, "g-1", true),
        (Kind::Credential, "a1q", false),
        (Kind::Session, "s-1", false),
        (Kind::SignIn, "ch-1", false),
        (Kind::AgentSecret, "as-1", false),
    ] {
        ensure(
            run.holds(&key(kind, name)).await? == held,
            &format!("wrong state of {name} after replacement"),
        )?;
    }

    // A second loss. The first replacement raised the replay floor above this same reading.
    let mut second = surviving(make(), &new).await?;
    second.driver.replace_journal(now()).map_err(failed("replace"))?;
    second.settle().await?;
    ensure(
        second.driver.status() == Status::Refused(driver::Error::RecoveryTime),
        "the recovery clock did not clear the earlier replay floor",
    )?;
    let later = Reading::new(Duration::from_secs(1_001), now().bound(), ReadingSource::Caller);
    second.driver.replace_journal(later).map_err(failed("replace"))?;
    at_admission(&mut second).await?;
    let mut second = Run::started(second.binding).await?;
    second.binding.restore(&new);
    second.activate().await?;
    ensure(
        matches!(second.driver.status(), Status::Refused(driver::Error::Journal(_))),
        "a backup of the first replacement opened on the second journal",
    )?;

    source.driver.cut_over(now());
    source.settle().await?;
    ensure(
        source.driver.status() == Status::Refused(driver::Error::Closed),
        "the cut-over did not close the store",
    )?;
    let mut closed = surviving(make(), &source.binding.snapshot()).await?;
    closed.driver.replace_journal(now()).map_err(failed("replace"))?;
    closed.settle().await?;
    ensure(
        closed.driver.status() == Status::Refused(driver::Error::Closed),
        "replacement opened a closed store",
    )?;
    closed.driver.start(later);
    closed.settle().await?;
    ensure(
        closed.driver.status() == Status::Refused(driver::Error::Closed),
        "a start opened a closed store",
    )?;
    interrupted_replacement(make, &store, later).await?;

    // Loss of both disks. Only the backup remains, so the later unlink is absent.
    let mut both = surviving(make(), &early).await?;
    both.driver.replace_journal(now()).map_err(failed("replace"))?;
    both.settle().await?;
    both.serving()?;
    ensure(
        both.holds(&key(Kind::Credential, "a1q")).await? && !both.holds(&key(Kind::Session, "s-1")).await?,
        "recovery from a backup changed a stored passkey or kept a session",
    )
}

pub(super) async fn restore_refusal<S: Subject>(make: &mut impl FnMut() -> S) -> Checked {
    for (loss, gap) in [("a gap", true), ("the loss of the journal before a later entry", false)] {
        let mut run = Run::seeded(make()).await?;
        let head = run.history().await?.head().sequence;
        let snapshot = run.binding.snapshot();
        let (unlink, plan_u) = unlink_a1q("u-1");
        run.commit(unlink, plan_u, "an unlink").await?;
        let revocation = Build::new("r-1").ends(&key(Kind::Grant, "g-1"), 1).done();
        run.commit(revocation, Plan::default(), "a revocation of a grant")
            .await?;
        let lost = Sequence(head.0.saturating_add(1));
        if gap {
            run.binding.lose(lost..=lost);
        } else {
            run.binding.lose(..=lost);
        }
        run.binding.restore(&snapshot);
        run.activate().await?;
        ensure(
            matches!(
                run.driver.status(),
                Status::Refused(driver::Error::Journal(journal::Error::Missing(_)))
            ),
            &format!("a restore with {loss} after the mark of its snapshot did not refuse"),
        )?;
    }
    Ok(())
}

pub(super) async fn restore_anchors<S: Subject>(binding: S) -> Checked {
    let crash = crashes(&binding.declaration());
    let mut run = Run::seeded(binding).await?;
    let (a4p, a4s, reg) = (
        key(Kind::Credential, "a4p"),
        key(Kind::Credential, "a4s"),
        key(Kind::Registration, "reg-4"),
    );
    let snapshot = run.binding.snapshot();
    // The account has one passkey. An enrollment and an unlink of the first passkey overlap: the unlink keeps the
    // enrolled passkey.
    let enroll = run.submit(
        Build::new("e-4").ends(&reg, 1).writes(&a4s, 1).done(),
        plan(&[], &[], &[(&a4s, sign_in("a4"))]),
    )?;
    let unlink = run.submit(
        Build::new("u-4").ends(&a4p, 1).done(),
        plan(&[anchor(&a4p, sign_in("a4"))], &[], &[]),
    )?;
    run.settle().await?;
    for ticket in [enroll, unlink] {
        ensure(
            matches!(run.outcome(ticket).await?, Outcome::Accepted(_)),
            "an enrollment, or an unlink that keeps the enrolled passkey, did not commit",
        )?;
    }
    run.restore(&snapshot).await?;
    ensure(
        run.holds(&a4s).await?,
        "a restore lost an anchor that an acknowledged commit saw: the account has no sign-in method",
    )?;
    ensure(
        !run.holds(&a4p).await?,
        "a restore made an unlinked passkey valid again",
    )?;
    if crash {
        // An anchor commit with no consumption crashes before its commit lands.
        let snapshot = run.binding.snapshot();
        let a4d = key(Kind::Recovery, "a4d");
        run.submit(
            Build::new("i-4").writes(&a4d, 1).done(),
            plan(&[], &[], &[(&a4d, Role::Recovery(account("a4")))]),
        )?;
        run.drive(at_commit("i-4", Fault::CrashBeforeCommit)).await?;
        run.restore(&snapshot).await?;
        ensure(
            !run.holds(&a4d).await?,
            "a restore created an anchor whose commit did not land",
        )?;
    }
    Ok(())
}

pub(super) async fn restore_completions<S: Subject>(binding: S) -> Checked {
    let mut run = Run::seeded(binding).await?;
    let rows = [
        (
            "c-boot",
            key(Kind::Bootstrap, "b-1"),
            key(Kind::Administrator, "adm-1"),
            Role::Administrator(authority()),
            None,
        ),
        (
            "c-recover",
            key(Kind::Recovery, "a2c"),
            key(Kind::Credential, "a2n"),
            sign_in("a2"),
            Some(key(Kind::Credential, "a2p")),
        ),
        (
            "c-invite",
            key(Kind::Invitation, "inv-1"),
            key(Kind::Credential, "a3p"),
            sign_in("a3"),
            None,
        ),
        (
            "c-enroll",
            key(Kind::Registration, "reg-1"),
            key(Kind::Credential, "a1s"),
            sign_in("a1"),
            None,
        ),
    ];
    for (name, value, created, role, retired) in rows {
        let snapshot = run.binding.snapshot();
        let mut build = Build::new(name).ends(&value, 1);
        if let Some(retired) = &retired {
            build = build.ends(retired, 1);
        }
        let proposal = build.writes(&created, 1).done();
        let operation = proposal.operation().clone();
        run.submit(proposal, plan(&[], &[], &[(&created, role)]))?;
        // The commit lands, and the crash comes before its creation entry.
        run.drive(at_commit(name, Fault::LostResponse)).await?;
        run.binding.restore(&snapshot);
        run.driver
            .restore(now())
            .map_err(|error| format!("the driver refused the restore: {error}"))?;
        let user = format!("x-{name}");
        run.submit(
            Build::new(&user).writes(&key(Kind::Session, &user), 1).done(),
            Plan::default(),
        )?;
        let (completion, user) = (op(name), op(&user));
        let (mut completed, mut early) = (false, false);
        run.drive(|effect| {
            completed |= commit_of(effect, &completion);
            early |= !completed && commit_of(effect, &user);
            None
        })
        .await?;
        run.serving()?;
        ensure(
            completed && !early,
            &format!("{name}: the restored store served before it completed an in-doubt consumption"),
        )?;
        ensure(
            run.holds(&created).await? && !run.holds(&value).await?,
            &format!("{name}: a restore did not complete an in-doubt consumption"),
        )?;
        if let Some(retired) = &retired {
            ensure(
                !run.holds(retired).await?,
                &format!("{name}: a completion did not retire the displaced passkey"),
            )?;
        }
        ensure(
            matches!(run.lookup(&operation).await?, Lookup::Committed(_)),
            &format!("{name}: a lookup did not report the completed consumption"),
        )?;
        // A second restore of the same snapshot completes nothing again: the creation entry keeps the anchor.
        run.binding.restore(&snapshot);
        run.driver
            .restore(now())
            .map_err(|error| format!("the driver refused the restore: {error}"))?;
        let mut again = false;
        run.drive(|effect| {
            again |= commit_of(effect, &completion);
            None
        })
        .await?;
        run.serving()?;
        ensure(
            !again && run.holds(&created).await?,
            &format!("{name}: a second restore completed a consumption again, or lost its anchor"),
        )?;
    }

    // A crash during the completions: the next start completes the rest before it serves.
    let (a4s, reg) = (key(Kind::Credential, "a4s"), key(Kind::Registration, "reg-4"));
    let snapshot = run.binding.snapshot();
    let proposal = Build::new("c-crash").ends(&reg, 1).writes(&a4s, 1).done();
    let operation = proposal.operation().clone();
    run.submit(proposal, plan(&[], &[], &[(&a4s, sign_in("a4"))]))?;
    run.drive(at_commit("c-crash", Fault::LostResponse)).await?;
    run.binding.restore(&snapshot);
    run.driver
        .restore(now())
        .map_err(|error| format!("the driver refused the restore: {error}"))?;
    run.drive(at_commit("c-crash", Fault::CrashBeforeCommit)).await?;
    ensure(
        run.driver.status() == Status::Down,
        "the crash during a completion did not stop the driver",
    )?;
    run.start().await?;
    ensure(
        run.holds(&a4s).await? && matches!(run.lookup(&operation).await?, Lookup::Committed(_)),
        "after a crash during the completions, the next start did not complete the in-doubt consumption",
    )
}

pub(super) async fn restore_ends<S: Subject>(binding: S) -> Checked {
    let mut run = Run::seeded(binding).await?;
    let (challenge, approval, session, secret) = (
        key(Kind::SignIn, "ch-1"),
        key(Kind::Approval, "ap-1"),
        key(Kind::Session, "s-1"),
        key(Kind::AgentSecret, "as-1"),
    );
    let (proposal, plan_e) = enrollment("e-1");
    run.commit(proposal, plan_e, "an enrollment").await?;
    let snapshot = run.binding.snapshot();
    let sign_in_commit = Build::new("s-in")
        .ends(&challenge, 1)
        .ends(&session, 1)
        .writes_until(&key(Kind::Session, "s-2"), 1, Some(super::LATER))
        .done();
    run.commit(sign_in_commit, Plan::default(), "a sign-in").await?;
    let history = run.history().await?;
    ensure(
        !has(&history, "s-in", |_| true),
        "a consumption of a sign-in challenge, or the end of a session, wrote a journal entry",
    )?;
    ensure(
        has(&history, "e-1", |body| {
            matches!(
                body,
                Body::End(End {
                    consumption: Some(_),
                    ..
                })
            )
        }),
        "an enrollment that consumes its ceremony wrote no consumption entry",
    )?;
    run.binding.restore(&snapshot);
    run.driver.restore(now()).map_err(failed("restore"))?;
    run.steps(|effect| match effect {
        Effect::Candidates(Kind::SignIn, ..) => Next::Stop,
        _ => Next::Run(None),
    })
    .await?;
    ensure(
        matches!(run.driver.effect(), Some(Effect::Candidates(Kind::SignIn, ..))),
        "restore did not request sign-in cleanup",
    )?;
    let signature = replay(0, 1);
    ensure(
        inserted(&mut run.binding, &signature).await? == Inserted::Floor,
        "a signed request committed while old sign-in challenges still awaited cleanup",
    )?;
    let mut replacement = Run::started(run.binding.clone()).await?;
    ensure(
        inserted(&mut replacement.binding, &signature).await? == Inserted::Accepted,
        "a signed request that waited for recovery could not commit after admission opened",
    )?;
    let fresh = key(Kind::SignIn, "new-challenge");
    let proposal = Build::new("fresh-challenge")
        .writes_until(&fresh, 1, Some(Duration::from_secs(2_000)))
        .done();
    replacement
        .commit(proposal, Plan::default(), "a sign-in challenge after restore")
        .await?;
    run.settle().await?;
    ensure(
        run.driver.status() == Status::Refused(driver::Error::Superseded) && replacement.holds(&fresh).await?,
        "a replaced restore worker continued or removed the new sign-in challenge",
    )?;
    for (index, value) in [challenge, approval, session, secret].iter().enumerate() {
        let name = format!("p-{index}");
        let proposal = Build::new(&name)
            .ends(value, 1)
            .writes(&key(Kind::Session, &name), 1)
            .done();
        let ticket = replacement.submit(proposal, Plan::default())?;
        replacement.settle().await?;
        ensure(
            matches!(replacement.outcome(ticket).await?, Outcome::Conflict),
            "after a restore, a sign-in challenge, an approval, a session, or a short secret of the snapshot did not refuse",
        )?;
    }
    replacement.start().await?;
    ensure(
        replacement.holds(&fresh).await?,
        "an ordinary start after recovery removed a fresh sign-in challenge",
    )
}

pub(super) async fn start_after_restore<S: Subject>(binding: S) -> Checked {
    let mut run = Run::seeded(binding).await?;
    let a1q = key(Kind::Credential, "a1q");
    let (unlink, plan_u) = unlink_a1q("u-1");
    let ticket = run.submit(unlink, plan_u)?;
    // The snapshot holds the state after the durable end entry, before the commit.
    run.until_commit("u-1").await?;
    let snapshot = run.binding.snapshot();
    run.settle().await?;
    ensure(
        matches!(run.outcome(ticket).await?, Outcome::Accepted(_)),
        "an unlink did not commit",
    )?;
    run.restore(&snapshot).await?;
    ensure(
        !run.holds(&a1q).await?,
        "a restore did not apply the end entry of an unlink that landed after the snapshot",
    )?;
    run.start().await?;
    let history = run.history().await?;
    ensure(
        !has(&history, "u-1", |body| matches!(body, Body::Void(_))),
        "a start after a restore voided an entry that the restore applied",
    )?;
    run.restore(&snapshot).await?;
    ensure(
        !run.holds(&a1q).await?,
        "a second restore made the passkey of an unlink valid again",
    )
}
