//! The upgrade of a store to the record forms of this release: the commit that names the forms and the next instance, the
//! start that takes this instance, and the pages that convert each stored record.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::mem;

use super::help::{MarkChange, MarkWrite};
use super::record::{self, Forms};
use super::start::{Begin, Start};
use super::{Core, Deciding, Effect, Error, Gathering, Output, PAGE, Settled, WRITE_ATTEMPTS};
use crate::store::{Commit, Kind, Record, earlier};
use crate::transition::Key;

#[derive(Debug)]
pub(super) struct Upgrade {
    /// Upgrade a store of the release before this one. Without it, the work only completes an upgrade that stopped.
    begins: bool,
    /// The prefix of each kind whose pages remain, and the last key that a page of the first one passed.
    prefixes: VecDeque<Key>,
    after: Option<Key>,
    /// The conflicts in a row: with a commit of the page, or with a start of a peer.
    attempts: u32,
    phase: Phase,
}

#[derive(Debug)]
enum Phase {
    Begin,
    /// The replay floor, which names the instance that serves, or the next one.
    Floor(Gathering),
    /// The write of the mark record that begins or ends the upgrade.
    Mark(Box<MarkWrite>),
    /// The start that takes the next instance.
    Start(Box<Start>),
    /// A page of the records of the first prefix.
    Page(Option<Vec<(Key, Record)>>),
    /// The new form of the records of a page to this key.
    Convert(Box<Deciding>, Key),
    Done,
}

impl Upgrade {
    pub(super) fn new(begins: bool) -> Self {
        let whole = |kind: Kind| kind.key(&[]).expect("a key of one byte is valid");
        Self {
            begins,
            prefixes: earlier::KINDS.map(whole).into(),
            after: None,
            attempts: 0,
            phase: Phase::Begin,
        }
    }

    /// A restore can have brought back an earlier form, so each page repeats.
    pub(super) fn resume(&mut self) {
        *self = Self::new(self.begins);
    }

    pub(super) fn effect<'a>(&'a self, core: &'a Core) -> Option<Effect<'a>> {
        match &self.phase {
            Phase::Floor(gathering) => gathering.effect(),
            Phase::Mark(write) => write.effect(core),
            Phase::Start(start) => start.effect(core),
            Phase::Page(None) => (self.prefixes.front()).map(|prefix| Effect::Range(prefix, self.after.as_ref(), PAGE)),
            Phase::Convert(deciding, _) => deciding.effect(core),
            Phase::Begin | Phase::Page(Some(_)) | Phase::Done => None,
        }
    }

    pub(super) fn give(&mut self, core: &mut Core, output: Output) -> Result<(), Error> {
        match (&mut self.phase, output) {
            (Phase::Floor(gathering), output) => gathering.give(output),
            (Phase::Mark(write), output) => write.give(core, output),
            (Phase::Start(start), output) => start.give(core, output),
            (Phase::Page(page @ None), Output::Range(records)) => {
                *page = Some(records);
                Ok(())
            }
            (Phase::Convert(deciding, _), output) => deciding.give(output),
            _ => Err(Error::Binding),
        }
    }

    pub(super) fn settle(&mut self, core: &mut Core) -> Settled {
        loop {
            let pending = match &mut self.phase {
                Phase::Mark(write) => !write.settle(core)?,
                Phase::Start(start) => start.settle(core)?.is_none(),
                _ => self.effect(core).is_some(),
            };
            if pending {
                return Ok(None);
            }
            self.phase = match mem::replace(&mut self.phase, Phase::Done) {
                Phase::Begin if core.record.forms == Forms::Current => return Ok(Some(None)),
                Phase::Begin if core.record.forms == Forms::Earlier && !self.begins => return Ok(Some(None)),
                Phase::Begin => Phase::Floor(Gathering::new([core.floor_key.clone()])),
                Phase::Floor(gathering) => {
                    let record = gathering.get(&core.floor_key).ok_or(Error::Record)?;
                    let floor = record::Floor::read(&record.data).ok_or(Error::Record)?;
                    if floor.instance != core.instance {
                        // A server of the release before can still write in this instance, so no page can pass a key.
                        self.again()?;
                        Phase::Start(Box::new(Start::new(Begin::Upgrade)))
                    } else if core.record.forms == Forms::Earlier {
                        Phase::Mark(Box::new(MarkWrite::new(MarkChange::Upgrade(record.clone()))))
                    } else {
                        Phase::Page(None)
                    }
                }
                Phase::Mark(_) | Phase::Start(_) => Phase::Begin,
                Phase::Page(None) => Phase::Mark(Box::new(MarkWrite::new(MarkChange::Upgraded))),
                Phase::Page(Some(page)) => self.convert(core, page),
                Phase::Convert(deciding, last) => match deciding.result {
                    Some(Commit::Accepted) => self.pass(Some(last)),
                    Some(Commit::Conflict) => {
                        // A record of the page changed, so read the page again.
                        self.again()?;
                        Phase::Page(None)
                    }
                    _ => return Err(Error::Binding),
                },
                Phase::Done => return Ok(Some(None)),
            };
        }
    }

    /// Counts a conflict.
    fn again(&mut self) -> Result<(), Error> {
        self.attempts = self.attempts.saturating_add(1);
        (self.attempts <= WRITE_ATTEMPTS).ok_or(Error::Superseded)
    }

    /// The commit that converts the records of `page` within the limits of a commit, or the next page.
    fn convert(&mut self, core: &mut Core, page: Vec<(Key, Record)>) -> Phase {
        let mut proposal = record::proposal(core.operation(), record::UPGRADE, core.now, core.limits);
        let mut last = None;
        for (key, record) in page {
            if let Some(data) = earlier::current(&record.data, core.limits) {
                if proposal.changes().len() >= core.limits.dependencies.max(1) {
                    break;
                }
                proposal.rewrite(key.clone(), record.version, record.end, data);
            }
            last = Some(key);
        }
        match last {
            Some(last) if !proposal.changes().is_empty() => Phase::Convert(Box::new(Deciding::new(proposal)), last),
            last => self.pass(last),
        }
    }

    /// The page after the key `last`, or the first page of the next kind after a page with no record.
    fn pass(&mut self, last: Option<Key>) -> Phase {
        if last.is_none() {
            self.prefixes.pop_front();
        }
        self.after = last;
        self.attempts = 0;
        Phase::Page(None)
    }
}
