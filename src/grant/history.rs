//! The grants of a store at each time, from a replay of its audit stream.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::time::Duration;

use super::{Error, Grant};
use crate::agent::anchor_key;
use crate::id::{Authority, AuthorityVersion, Id};
use crate::limits::Limits;
use crate::store::{self, Kind, Record};
use crate::transition::Key;

/// The grants of a store at each time: a base state at a start, and the changed authority of each later audit record
/// ([`store::audit_state`]), in the order of the audit stream. A time before the start, or after a gap of the stream,
/// has no answer: the history does not know it.
///
/// ```
/// use core::time::Duration;
///
/// use rsauthnz::grant::History;
/// use rsauthnz::id::Id;
///
/// // A store of the authority `rsauthnz:site` that held no grant at 100 s.
/// let history = History::new(Id::new("rsauthnz", "site")?, Duration::from_secs(100), []);
/// assert_eq!(history.grants(Duration::from_secs(99)), None);
/// assert_eq!(history.grants(Duration::from_secs(100)).map(|grants| grants.len()), Some(0));
/// # Ok::<(), rsauthnz::id::IdError>(())
/// ```
#[derive(Clone, Debug)]
pub struct History {
    /// The authority of the store, which names the anchor of the agents of each owner.
    authority: Id<Authority>,
    /// The time of the base state.
    start: Duration,
    /// The time of the last audit record before a gap, after which each answer is unknown.
    gap: Option<Duration>,
    /// The audit time of the last applied record.
    last: Duration,
    /// Each state of each record, in the order of the stream: its time, and the record, or `None` after its end.
    states: BTreeMap<Key, Vec<(Duration, Option<Record>)>>,
}

impl History {
    /// The history of the store of `authority` from `base`: the grant and policy records of one store state at `start`
    /// whose agents serve then, or nothing for a history from the start of the store.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn new(authority: Id<Authority>, start: Duration, base: impl IntoIterator<Item = (Key, Record)>) -> Self {
        let states = base
            .into_iter()
            .map(|(key, record)| (key, vec![(start, Some(record))]))
            .collect();
        Self {
            authority,
            start,
            gap: None,
            last: start,
            states,
        }
    }

    /// Applies the next audit record of the stream.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Record`] for a record that is not an audit record of [`store::audit_record`].
    pub fn apply(&mut self, audit: &Record) -> Result<(), Error> {
        let (time, changes) = store::audit_state(audit, Limits::default()).ok_or(Error::Record)?;
        for (key, record) in changes {
            self.states.entry(key).or_default().push((time, record));
        }
        self.last = self.last.max(time);
        Ok(())
    }

    /// Records a gap of the stream after the last applied record, such as a cursor older than the audit retention.
    /// Each later answer is unknown.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    pub fn gap(&mut self) {
        self.gap.get_or_insert(self.last);
    }

    /// The grants that were live at `at`: a written grant record before its deadline, under the current policy version
    /// of its owner, with no one stop of the owner since the write. `None` when the history does not know: before its
    /// start, after a gap, or with no known policy record of an owner.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). Linear in the states of the history.
    #[must_use]
    pub fn grants(&self, at: Duration) -> Option<Vec<Grant>> {
        if at < self.start || self.gap.is_some_and(|gap| at > gap) {
            return None;
        }
        // The last state of `key` at or before `at`: its time and its record, or `None` with no state.
        let state = |key: &Key, at: Duration| self.states.get(key)?.iter().rev().find(|(time, _)| *time <= at);
        // The version of `key` at `at`: `None` with no state, `Some(None)` after its end.
        let version = |key: &Key, at: Duration| state(key, at).map(|(_, record)| record.as_ref().map(|r| &r.version));
        let mut live = Vec::new();
        for key in self.states.keys().filter(|key| Kind::of(key) == Some(Kind::Grant)) {
            // The entry of an agent under its owner shares the kind, so only a grant record parses.
            let Some((written, Some(record))) = state(key, at) else {
                continue;
            };
            let Some(grant) = Grant::parse(record, Limits::default()) else {
                continue;
            };
            let policy: &AuthorityVersion = version(&store::policy_key(grant.policy.owner()), at)??;
            // A one stop ends the anchor of the owner, and so each agent that the anchor bound.
            let anchor = anchor_key(&self.authority, &grant.owner);
            if grant.deadline > at && *policy == grant.policy && version(&anchor, *written) == version(&anchor, at) {
                live.push(grant);
            }
        }
        Some(live)
    }
}
