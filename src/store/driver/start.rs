//! A start or a restore: a join of the open instance, or the activation of a new one.

use alloc::boxed::Box;
use alloc::collections::{BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::mem;
use core::time::Duration;

use super::help::{Reserving, Settling};
use super::record::Forms;
use super::{
    Committing, Core, Effect, Error, Fetching, Gathering, Listing, Output, Owed, Pending, Refreshing, Scanning,
    Settled, Status, Writing, record, release, written,
};
use crate::event::Type;
use crate::id::AuthorityVersion;
use crate::store::journal::{self, Body, History, Mark, Reads};
use crate::store::{Commit, Expiry, Instance, Kind, Record, Sequence, earlier, ended_key, prefix};
use crate::transition::{Change, Dependency, Key, Operation, OperationId, Proposal};

/// The most pages of candidates in a row whose removal removes no record, while a restore ends the records of a kind.
/// Such a page holds only records that a removal already removed, so the index of the binding lags. Past this limit, the
/// start refuses with [`Error::Binding`], and a later start resumes the restore.
const STALE_PAGES: u32 = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Begin {
    /// A join of the instance that serves, or the activation of a new one.
    Start,
    /// A join only, for work that a later instance refused. The reading of the work can be older than a signature that a
    /// peer accepted, so this start sets no replay floor.
    Join,
    /// A start that takes the instance which an upgrade named.
    Upgrade,
    Restore,
    /// The earliest trusted time in nanoseconds, above every prior allocation.
    Replace(Instance),
    /// The cut-over of an export: an activation that ends with the store closed.
    CutOver,
    /// An activation that opens a closed store.
    Reopen,
    /// The restore of an import, whose stream has the closed instance `source`, the low-water mark `mark`, and the
    /// journal head `head`.
    Import {
        source: Instance,
        mark: Mark,
        head: Mark,
    },
}

#[derive(Debug)]
pub(super) struct Start {
    begin: Begin,
    /// The replay floor names the installed instance, so the start joins it.
    joining: bool,
    /// The anchors of the journal that the last reads of a join did not find.
    missing: Vec<Key>,
    phase: StartPhase,
    /// The journal intents that the store holds.
    owed: Vec<Owed>,
    /// The reads of the store state.
    reads: Reads,
    /// The restore decision, for a restore.
    activation: Option<journal::Activation>,
    /// The replay floor that the store holds.
    floor: Option<record::Floor>,
    /// The number that the next instance is above.
    after: Instance,
}

#[derive(Debug)]
enum StartPhase {
    /// The installed instance number.
    Installed,
    /// The replay floor, which names the open instance.
    Admission(Gathering),
    /// The new instance number.
    Instance,
    /// The read of the mark record.
    Mark,
    /// The journal after the mark.
    Journal(Refreshing),
    /// The two counter floors of a replacement journal, before the new mark commits.
    Seed(Writing),
    /// The anchors that the journal created, which a store state of a restore can lack, for a join.
    Anchors(Gathering),
    /// The journal intents.
    Intents(Scanning),
    /// The reads of the store state.
    Reads(Fetching),
    /// The mark record with the completions that the restore owes, before the restore applies anything.
    Record(Committing),
    /// The owner turns that the snapshot of a restore holds.
    Turns(Listing),
    /// The end of those turns, and the facts and anchors of a restore.
    Apply(Committing),
    /// The end of each record of the kinds that lapse at a restore.
    Ends(Ending),
    /// The completions that the restore owes.
    Complete(VecDeque<Proposal>),
    /// The reads for reconciliation after a restore.
    Recheck(Fetching),
    /// The missing creation entries and the voids.
    Reconcile(Writing),
    /// The end of the journal intents.
    Release(Committing),
    /// The final mark and its journal sync.
    Close(Committing),
    /// The replay floor that admits work for this instance.
    Open(Committing),
    /// The work of the operations that a crash of this driver cut.
    Settle(Box<Settling>),
    /// The identity of this start.
    Reserve(Box<Reserving>),
    Done,
}

/// The end of each record of some kinds: a page of candidates of the first kind, then their removal, until the kind gives
/// no candidate.
#[derive(Debug)]
struct Ending {
    kinds: VecDeque<Kind>,
    /// The candidates of the first kind, before their removal.
    keys: Option<Vec<Key>>,
    /// The pages in a row whose removal removed no record.
    stale: u32,
}

impl Ending {
    fn give(&mut self, output: Output) -> Result<(), Error> {
        match (self.keys.take(), output) {
            (None, Output::Candidates(keys)) if keys.is_empty() => {
                self.kinds.pop_front();
                self.stale = 0;
            }
            (None, Output::Candidates(keys)) => self.keys = Some(keys),
            (Some(_), Output::Removed(Expiry::Removed(0))) => {
                self.stale = self.stale.saturating_add(1);
                (self.stale <= STALE_PAGES).ok_or(Error::Binding)?;
            }
            (Some(_), Output::Removed(Expiry::Removed(_))) => self.stale = 0,
            (Some(_), Output::Removed(Expiry::Superseded)) => return Err(Error::Superseded),
            _ => return Err(Error::Binding),
        }
        Ok(())
    }
}

impl Start {
    pub(super) fn new(begin: Begin) -> Self {
        Self {
            begin,
            joining: false,
            missing: Vec::new(),
            phase: match begin {
                Begin::Start | Begin::Join | Begin::Upgrade | Begin::Replace(_) => StartPhase::Installed,
                Begin::Restore | Begin::CutOver | Begin::Reopen | Begin::Import { .. } => StartPhase::Instance,
            },
            owed: Vec::new(),
            reads: Reads::default(),
            activation: None,
            floor: None,
            after: match begin {
                Begin::Import { source, .. } | Begin::Replace(source) => source,
                _ => Instance(0),
            },
        }
    }

    /// Leaves the work to the start in the instance that superseded this one. Gives `false` for each other activation.
    pub(super) fn resume(&mut self) -> bool {
        self.phase = StartPhase::Done;
        self.begin == Begin::Start
    }

    /// Whether the start activates an import.
    const fn imports(&self) -> bool {
        matches!(self.begin, Begin::Import { .. })
    }

    pub(super) fn effect<'a>(&'a self, core: &'a Core) -> Option<Effect<'a>> {
        match &self.phase {
            StartPhase::Installed => Some(Effect::Instance),
            StartPhase::Admission(gathering) | StartPhase::Anchors(gathering) => gathering.effect(),
            StartPhase::Instance => Some(Effect::Start(self.after)),
            StartPhase::Mark => Some(Effect::Read(&core.mark_key)),
            StartPhase::Journal(refreshing) => refreshing.effect(core),
            StartPhase::Intents(scanning) => scanning.effect(),
            StartPhase::Reads(reading) | StartPhase::Recheck(reading) => reading.effect(),
            StartPhase::Turns(listing) => listing.effect(),
            StartPhase::Record(committing)
            | StartPhase::Apply(committing)
            | StartPhase::Release(committing)
            | StartPhase::Close(committing)
            | StartPhase::Open(committing) => committing.effect(core),
            StartPhase::Ends(ending) => match &ending.keys {
                Some(keys) => Some(Effect::Remove(keys, Duration::MAX, core.instance)),
                None => ending
                    .kinds
                    .front()
                    .map(|kind| Effect::Candidates(*kind, Duration::MAX, super::PAGE)),
            },
            StartPhase::Complete(proposals) => proposals
                .front()
                .map(|proposal| Effect::Commit(proposal, core.instance)),
            StartPhase::Seed(writing) | StartPhase::Reconcile(writing) => writing.effect(core),
            StartPhase::Settle(settling) => settling.effect(core),
            StartPhase::Reserve(reserving) => reserving.effect(core),
            StartPhase::Done => None,
        }
    }

    pub(super) fn give(&mut self, core: &mut Core, output: Output) -> Result<(), Error> {
        match &mut self.phase {
            StartPhase::Installed => {
                let Output::Instance(instance) = output else {
                    return Err(Error::Binding);
                };
                core.instance = instance;
                self.phase = if matches!(self.begin, Begin::Replace(_)) {
                    core.history = History::new(Mark::EMPTY);
                    StartPhase::Journal(Refreshing::default())
                } else if instance == Instance(0) {
                    StartPhase::Instance
                } else {
                    StartPhase::Admission(Gathering::new([core.floor_key.clone()]))
                };
                Ok(())
            }
            StartPhase::Admission(gathering) | StartPhase::Anchors(gathering) => gathering.give(output),
            StartPhase::Instance => {
                let Output::Started(instance) = output else {
                    return Err(Error::Binding);
                };
                core.instance = instance;
                self.joining = false;
                self.phase = if let Begin::Replace(number) = self.begin {
                    (instance > number).ok_or(Error::Binding)?;
                    let floor = journal::Floor {
                        kind: super::COUNTER,
                        value: number.0,
                    };
                    let counters = [(); 2].map(|()| (core.operation(), Pending::Body(Body::Floor(floor))));
                    StartPhase::Seed(Writing::new(core, counters)?)
                } else {
                    StartPhase::Mark
                };
                Ok(())
            }
            StartPhase::Mark => {
                let Output::Read(record) = output else {
                    return Err(Error::Binding);
                };
                core.record = match record {
                    None => record::State::default(),
                    Some(record) => record::State::read(&record, core.limits)?,
                };
                // A start of a closed store refuses before it writes, so the export reads a store that no write
                // changes. The final mark of a reopen or an import opens the store ([`Start::close`]).
                match (self.begin, core.record.closed) {
                    (Begin::Start | Begin::Join | Begin::Upgrade, Some(_)) => return Err(Error::Closed),
                    (Begin::Replace(number), closed) => {
                        core.record.version.is_some().ok_or(Error::Record)?;
                        let previous = [
                            Some(core.instance),
                            self.floor.map(|f| f.instance),
                            closed,
                            core.record.restore,
                        ];
                        (previous.into_iter().flatten().all(|value| number > value) && number.0 > core.floor()?)
                            .ok_or(Error::RecoveryTime)?;
                        self.phase = StartPhase::Instance;
                        return Ok(());
                    }
                    (Begin::Import { mark, .. }, closed) => {
                        (closed.is_some() && core.record.mark == mark).ok_or(Error::Record)?;
                    }
                    _ => {}
                }
                if self.joining && core.record.restore == Some(core.instance) {
                    // The replay floor names the restore instance, so its recovery finished.
                    core.record.restore = None;
                }
                self.phase = if self.joining && core.record.restore.is_some() {
                    // An unfinished recovery: activate a new instance, which resumes it.
                    self.joining = false;
                    StartPhase::Instance
                } else if core.journal {
                    core.history = History::new(core.record.mark);
                    StartPhase::Journal(Refreshing::default())
                } else if self.joining {
                    StartPhase::Settle(Box::new(Settling::new(mem::take(&mut core.abandoned))))
                } else {
                    StartPhase::Reads(Fetching::new([core.floor_key.clone()], []))
                };
                Ok(())
            }
            StartPhase::Journal(refreshing) => refreshing.give(core, output),
            StartPhase::Intents(scanning) => scanning.give(core.limits, output),
            StartPhase::Reads(reading) | StartPhase::Recheck(reading) => reading.give(output),
            StartPhase::Turns(listing) => listing.give(output),
            StartPhase::Record(committing)
            | StartPhase::Apply(committing)
            | StartPhase::Release(committing)
            | StartPhase::Close(committing)
            | StartPhase::Open(committing) => committing.give(core, output),
            StartPhase::Ends(ending) => ending.give(output),
            StartPhase::Complete(proposals) => {
                // A completion that does not commit leaves its value consumed. One that the store recorded
                // completed before a crash.
                match output {
                    Output::Committed(Commit::Superseded) => return Err(Error::Superseded),
                    Output::Committed(_) => {}
                    _ => return Err(Error::Binding),
                }
                proposals.pop_front();
                Ok(())
            }
            // A changed head invalidates the check that the journal holds only floors.
            StartPhase::Seed(_) if matches!(output, Output::Appended(super::JournalWrite::Conflict)) => {
                Err(Error::Superseded)
            }
            StartPhase::Seed(writing) | StartPhase::Reconcile(writing) => writing.give(core, output),
            StartPhase::Settle(settling) => settling.give(core, output),
            StartPhase::Reserve(reserving) => reserving.give(core, output),
            StartPhase::Done => Err(Error::Binding),
        }
    }

    pub(super) fn settle(&mut self, core: &mut Core) -> Settled {
        loop {
            let pending = match &mut self.phase {
                StartPhase::Settle(settling) => !settling.settle(core)?,
                StartPhase::Reserve(reserving) => !reserving.settle(core)?,
                _ => self.effect(core).is_some(),
            };
            if pending {
                return Ok(None);
            }
            self.phase = match mem::replace(&mut self.phase, StartPhase::Done) {
                StartPhase::Admission(gathering) => {
                    let floor = gathering
                        .get(&core.floor_key)
                        .map(|record| record::Floor::read(&record.data).ok_or(Error::Record))
                        .transpose()?;
                    if matches!(self.begin, Begin::Replace(_)) {
                        self.floor = floor;
                        self.phase = StartPhase::Mark;
                        continue;
                    }
                    match floor.filter(|floor| floor.serves(core.instance)) {
                        Some(floor) if floor.instance == core.instance || self.begin != Begin::Upgrade => {
                            core.since = floor.since;
                            self.joining = true;
                            StartPhase::Mark
                        }
                        // A peer activates the installed instance, or it stopped before the end.
                        _ if self.begin == Begin::Join => return Err(Error::Superseded),
                        _ => StartPhase::Instance,
                    }
                }
                StartPhase::Journal(_) if matches!(self.begin, Begin::Replace(_)) => {
                    core.history
                        .entries()
                        .iter()
                        .all(|entry| matches!(entry.body, Body::Floor(_)))
                        .ok_or(Error::Occupied)?;
                    StartPhase::Admission(Gathering::new([core.floor_key.clone()]))
                }
                StartPhase::Seed(_) => {
                    // The first counter binds the mark to this history. The second stays in the tail for a restart.
                    let last = core.history.entries().len().checked_sub(1).ok_or(Error::Binding)?;
                    core.record.mark = core.history.before(last);
                    core.history = core.history.after(core.record.mark);
                    self.begin = Begin::Restore;
                    StartPhase::Intents(Scanning::all(core))
                }
                StartPhase::Journal(_)
                    if core.history.entries().is_empty() && (self.joining || core.record.mark != Mark::EMPTY) =>
                {
                    return Err(Error::Journal(journal::Error::Missing(Sequence(
                        core.record.mark.sequence.0.saturating_add(1),
                    ))));
                }
                // The empty mark has the same link in each history. Only the original journal starts with a mark floor.
                StartPhase::Journal(_)
                    if core.record.mark == Mark::EMPTY
                        && core.history.entries().first().is_some_and(
                            |first| matches!(first.body, Body::Floor(floor) if floor.kind == super::COUNTER),
                        ) =>
                {
                    return Err(Error::Journal(journal::Error::Changed(Sequence(1))));
                }
                StartPhase::Journal(_) if self.joining => {
                    // A crash loses no commit, so a journal that shows a commit that the store lacks shows a restore. A
                    // peer can commit between two reads: it writes the mark record before its floor entry, and the end
                    // entry of an anchor before the commit that ends it. So a later read of the record shows each write,
                    // and a later read of the journal shows the end of each anchor that the store lacked.
                    let state = core.history.state()?;
                    let mut keys = Vec::new();
                    if written(state) > core.record.written {
                        keys.push(core.mark_key.clone());
                    }
                    for anchor in state.anchors().filter(|anchor| anchor.end.is_none()) {
                        if !state.ends(&anchor.key, &anchor.version)? {
                            (!self.missing.contains(&anchor.key)).ok_or(Error::Restored)?;
                            keys.push(anchor.key.clone());
                        }
                    }
                    StartPhase::Anchors(Gathering::new(keys))
                }
                StartPhase::Anchors(gathering) => {
                    if let Some(record) = gathering.get(&core.mark_key) {
                        core.record.written = record::State::read(record, core.limits)?.written;
                    }
                    (written(core.history.state()?) <= core.record.written).ok_or(Error::Restored)?;
                    let missing = gathering.records.into_iter().filter(|(_, record)| record.is_none());
                    self.missing = missing.map(|(key, _)| key).collect();
                    if self.missing.is_empty() {
                        StartPhase::Settle(Box::new(Settling::new(mem::take(&mut core.abandoned))))
                    } else {
                        StartPhase::Journal(Refreshing::default())
                    }
                }
                StartPhase::Journal(_) => {
                    if let Begin::Import { head, .. } = self.begin {
                        let found = core.history.head();
                        let refusal = if found.sequence < head.sequence {
                            journal::Error::Missing(Sequence(found.sequence.0.saturating_add(1)))
                        } else {
                            journal::Error::Changed(head.sequence)
                        };
                        (found == head).ok_or(Error::Journal(refusal))?;
                    }
                    StartPhase::Intents(Scanning::all(core))
                }
                StartPhase::Intents(scanning) => {
                    self.owed = scanning.owed;
                    StartPhase::Reads(self.reading(core))
                }
                StartPhase::Reads(reading) => {
                    self.reads = reading.reads;
                    self.floor = reading.floor;
                    self.prepare(core)?
                }
                StartPhase::Record(_) => Self::turns(),
                StartPhase::Turns(listing) => StartPhase::Apply(Committing::new(self.apply(core, &listing.records)?)),
                StartPhase::Apply(_) => StartPhase::Ends(Ending {
                    kinds: match &self.activation {
                        // The stream has each commit of the source, so each session is current, and it has no value in
                        // progress.
                        Some(activation) if !self.imports() => activation.ends.iter().copied().collect(),
                        _ => VecDeque::new(),
                    },
                    keys: None,
                    stale: 0,
                }),
                StartPhase::Ends(_) => StartPhase::Complete(self.completions(core)?),
                StartPhase::Complete(_) => StartPhase::Recheck(self.reading(core)),
                StartPhase::Recheck(reading) => {
                    self.reads = reading.reads;
                    self.floor = reading.floor;
                    self.reconcile(core)?
                }
                StartPhase::Reconcile(_) => {
                    let state = core.history.state()?;
                    self.owed.retain(|owed| state.acknowledges([&owed.operation]));
                    let releases: Vec<Proposal> = self
                        .owed
                        .iter()
                        .map(|owed| release(core, &owed.key, &owed.version))
                        .collect::<Result<_, _>>()?;
                    StartPhase::Release(Committing::new(releases))
                }
                StartPhase::Release(_) if self.imports() => self.open(core)?,
                StartPhase::Release(_) => {
                    if self.activation.is_some() {
                        core.record.restore = Some(core.instance);
                    }
                    self.close(core)?
                }
                // The final mark opens the store of an import, so it is the last write. A start after a crash refuses, or
                // it joins the whole import. It never resumes the import as a restore, which ends each session.
                StartPhase::Open(_) if core.record.closed.is_some() => {
                    core.record.restore = None;
                    self.close(core)?
                }
                // A cut-over, or a restore of a closed store: it publishes no replay floor and serves nothing.
                StartPhase::Close(_) if core.record.closed.is_some() => return Err(Error::Closed),
                StartPhase::Close(_) if !self.imports() => self.open(core)?,
                StartPhase::Open(_) | StartPhase::Close(_) => {
                    core.record.restore = None;
                    StartPhase::Settle(Box::new(Settling::new(mem::take(&mut core.abandoned))))
                }
                // Each start takes a new identity, so no stamp of an earlier start or instance repeats.
                StartPhase::Settle(_) => StartPhase::Reserve(Box::new(Reserving::new())),
                StartPhase::Reserve(_) => {
                    core.status = Status::Serving;
                    return Ok(Some(None));
                }
                StartPhase::Installed | StartPhase::Instance | StartPhase::Mark | StartPhase::Done => {
                    return Ok(Some(None));
                }
            };
        }
    }

    /// Reconcile, start a restore, or resume the recorded one.
    fn prepare(&mut self, core: &mut Core) -> Result<StartPhase, Error> {
        if core.journal && self.floor.is_some() && core.history.head() == Mark::EMPTY {
            return Err(Error::Journal(journal::Error::Missing(Sequence(1))));
        }
        // An upgrade names the next instance before its start, so peers can serve in this one: a start joins them. Each
        // other activation works alone, so it takes the number after the floor.
        if let Some(floor) = self.floor.filter(|floor| floor.instance >= core.instance) {
            self.after = floor.instance;
            let joins = matches!(self.begin, Begin::Start | Begin::Upgrade) && floor.instance == core.instance;
            return Ok(if joins {
                StartPhase::Installed
            } else {
                StartPhase::Instance
            });
        }
        if core.record.restore == self.floor.map(|floor| floor.instance) {
            core.record.restore = None;
        }
        if !core.journal {
            core.record.restore.is_none().ok_or(Error::Unsupported)?;
            return self.close(core);
        }
        let restores = self.begin == Begin::Restore || self.imports();
        if !restores {
            self.check(core)?;
            if core.record.restore.is_none() {
                return self.reconcile(core);
            }
        }
        let activation = journal::restore(&core.history, &self.reads)?;
        // A snapshot from the other side of an upgrade than its journal gets anchors in both forms.
        let completed = activation
            .completions
            .iter()
            .flat_map(|completion| &completion.consumption.anchors);
        let mut created = activation.anchors.iter().chain(completed);
        if created.any(|anchor| earlier::forms(&anchor.data).is_some_and(|forms| forms != core.record.forms)) {
            core.record.forms = Forms::Mixed;
        }
        let owed = activation.completions.iter().map(|completion| completion.sequence);
        let owed = owed.collect();
        self.activation = Some(activation);
        if !restores {
            return Ok(Self::turns());
        }
        core.record.restore = Some(core.instance);
        core.record.owed = owed;
        Ok(StartPhase::Record(core.marking()?))
    }

    /// The reads of each key and outcome record that the rules read: those of the journal after the mark, those of
    /// the journal intents, and the replay floor.
    fn reading(&self, core: &Core) -> Fetching {
        let keys: Vec<Key> = core
            .history
            .keys()
            .into_iter()
            .cloned()
            .chain([core.floor_key.clone()])
            .collect();
        let operations: Vec<OperationId> = core
            .history
            .operations()
            .into_iter()
            .cloned()
            .chain(self.owed.iter().map(|owed| owed.operation.clone()))
            .collect();
        Fetching::new(keys, operations)
    }

    /// The read of the turns of the snapshot, before a restore applies its decision.
    fn turns() -> StartPhase {
        StartPhase::Turns(Listing::new(prefix(Kind::Turn, &[])))
    }

    /// End each turn of `turns`, and each record at or below its fact. Raise the dead-version record of each key whose
    /// end writes one. Restore each anchor from its creation entry. A second run reads each affected key and applies the
    /// changes that remain.
    ///
    /// The journal decides each change that held a turn at the snapshot, and this activation fenced its server. A turn
    /// that stays would let a peer retire it later, and the void of a change that committed takes its facts out of the
    /// journal.
    fn apply(&mut self, core: &mut Core, turns: &[(Key, Record)]) -> Result<VecDeque<Proposal>, Error> {
        let activation = self.activation.as_mut().ok_or(Error::Record)?;
        let records = &self.reads.records;
        let end = |key: &Key, version: &AuthorityVersion| {
            (
                Dependency::Version(key.clone(), version.clone()),
                Change::End(key.clone()),
            )
        };
        let mut ended = BTreeSet::new();
        let mut ends: Vec<_> = turns.iter().map(|(key, turn)| end(key, &turn.version)).collect();
        for fact in &activation.facts {
            if let Some(Some(version)) = records.get(&fact.key)
                && version.compare(&fact.version).map_err(|_| Error::Record)? != core::cmp::Ordering::Greater
            {
                ended.insert(&fact.key);
                ends.push(end(&fact.key, version));
            }
        }
        let mut anchors = Vec::new();
        // A move, not a copy: a long journal creates many anchors.
        for anchor in mem::take(&mut activation.anchors) {
            let read = match records.get(&anchor.key) {
                _ if ended.contains(&anchor.key) => Dependency::Absent(anchor.key.clone()),
                Some(None) => Dependency::Absent(anchor.key.clone()),
                Some(Some(version))
                    if version.compare(&anchor.version).map_err(|_| Error::Record)? == core::cmp::Ordering::Less =>
                {
                    Dependency::Version(anchor.key.clone(), version.clone())
                }
                _ => continue,
            };
            let write = Change::Write {
                key: anchor.key,
                version: anchor.version,
                end: anchor.end,
                data: anchor.data,
            };
            anchors.push((read, write));
        }
        let mut proposals = VecDeque::new();
        // The snapshot can predate the dead-version record of an end that the journal keeps. Each fact is the highest
        // dead version of its key after the mark, so it is at or above the record of the snapshot.
        let marked: Vec<&journal::Fact> = activation
            .facts
            .iter()
            .filter(|fact| Kind::of(&fact.key).is_some_and(|kind| kind.marks()))
            .collect();
        for chunk in marked.chunks(core.limits.dependencies.max(1)) {
            let mut proposal = record::proposal(core.operation(), record::RESTORE, core.now, core.limits);
            for fact in chunk {
                proposal.mark(ended_key(&fact.key), fact.version.clone());
            }
            proposals.push_back(proposal);
        }
        for changes in [ends, anchors] {
            let mut changes = changes.into_iter().peekable();
            while changes.peek().is_some() {
                let mut proposal = record::proposal(core.operation(), record::RESTORE, core.now, core.limits);
                for (read, change) in changes.by_ref().take(core.limits.dependencies.max(1)) {
                    proposal.change(read, change)?;
                }
                proposals.push_back(proposal);
            }
        }
        Ok(proposals)
    }

    /// The completions that the mark record owes: each in-doubt consumption, under its operation identity and its
    /// request binding, with no outcome record yet. Each one depends on the absence of the anchors that it creates.
    fn completions(&self, core: &Core) -> Result<VecDeque<Proposal>, Error> {
        let mut proposals = VecDeque::new();
        for sequence in &core.record.owed {
            let entry = core
                .history
                .entries()
                .iter()
                .find(|entry| entry.sequence == *sequence)
                .ok_or(Error::Record)?;
            let Body::End(journal::End {
                consumption: Some(consumption),
                ..
            }) = &entry.body
            else {
                return Err(Error::Record);
            };
            if self.reads.outcomes.get(&entry.operation) == Some(&true) {
                continue;
            }
            let operation = Operation {
                id: entry.operation.clone(),
                binding: consumption.binding,
            };
            let mut proposal = Proposal::again(operation, record::audit(record::RESTORE, core.now), core.limits);
            for anchor in &consumption.anchors {
                proposal.write(
                    anchor.key.clone(),
                    None,
                    anchor.version.clone(),
                    anchor.end,
                    anchor.data.clone(),
                )?;
            }
            proposals.push_back(proposal);
        }
        Ok(proposals)
    }

    /// The missing creation entries and the voids of reconciliation.
    fn reconcile(&self, core: &mut Core) -> Result<StartPhase, Error> {
        let candidates: Vec<(OperationId, Vec<journal::Anchor>)> = self
            .owed
            .iter()
            .map(|owed| (owed.operation.clone(), owed.anchors.clone()))
            .collect();
        let decision = journal::reconcile(&core.history, &self.reads, &candidates)?;
        let creations = decision
            .creations
            .into_iter()
            .map(|(operation, anchors)| (operation, Pending::Body(Body::Creation(anchors))));
        let voids = decision
            .voids
            .into_iter()
            .map(|(operation, sequence)| (operation, Pending::Body(Body::Void(sequence))));
        Ok(StartPhase::Reconcile(Writing::new(core, creations.chain(voids))?))
    }

    /// Refuses a start on a store state that a restore made: a later write of the mark record than the store holds,
    /// or a creation entry of an anchor with no end that the store lacks, shows a commit that the store lost. A crash
    /// loses no commit, so a start after a crash passes.
    fn check(&self, core: &mut Core) -> Result<(), Error> {
        let state = core.history.state()?;
        (written(state) <= core.record.written).ok_or(Error::Restored)?;
        if core.record.restore.is_none() {
            for anchor in state.anchors().filter(|anchor| anchor.end.is_none()) {
                let held = self.reads.records.get(&anchor.key).is_some_and(Option::is_some);
                (held || state.ends(&anchor.key, &anchor.version)?).ok_or(Error::Restored)?;
            }
        }
        Ok(())
    }

    /// The final mark. It keeps the restore instance until its replay floor is durable. It closes the store of a cut-over,
    /// and it opens the store of a reopen or an import.
    fn close(&self, core: &mut Core) -> Result<StartPhase, Error> {
        match self.begin {
            Begin::CutOver => core.record.closed = Some(core.instance),
            Begin::Reopen | Begin::Import { .. } => core.record.closed = None,
            _ => {}
        }
        core.record.owed.clear();
        Ok(StartPhase::Close(core.marking()?))
    }

    /// Publish the replay floor after the journal and the final mark are durable. An import publishes it before its final
    /// mark. A durable store keeps its floor on an ordinary start.
    fn open(&self, core: &mut Core) -> Result<StartPhase, Error> {
        let instance = core.instance;
        let version = self.reads.records.get(&core.floor_key).cloned().flatten();
        let mut proposal = record::proposal(core.operation(), record::REPLAY_FLOOR, core.now, core.limits);
        let sets = self.activation.is_some() || core.loses;
        core.since = match (self.floor, version) {
            (Some(kept), Some(version)) if !sets => {
                // The release before this one reads no `since`.
                let earlier = core.record.forms == Forms::Earlier;
                let since = if earlier { instance } else { kept.since };
                let floor = record::Floor {
                    instance,
                    since,
                    ..kept
                };
                // The reading stays, so each decision that read the floor stays valid.
                proposal.rewrite(core.floor_key.clone(), version, None, floor.form());
                since
            }
            (_, version) => {
                let unset = (Duration::ZERO, Some(Duration::ZERO));
                let (estimate, bound) = if sets {
                    (core.now.estimate(), core.now.bound())
                } else {
                    unset
                };
                let floor = record::Floor {
                    estimate,
                    bound,
                    instance,
                    since: instance,
                };
                floor.write(&mut proposal, version.as_ref()).ok_or(Error::Record)?;
                instance
            }
        };
        // A restore loses each commit after its snapshot. An import has each commit of its source.
        if self.activation.is_some() && !self.imports() {
            proposal.event(Type::Lost, &[]);
        }
        Ok(StartPhase::Open(Committing::new([proposal])))
    }
}
