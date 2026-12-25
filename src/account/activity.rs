//! The activity of an account: each committed change of its access, for the person to check.
//!
//! The commit of a change writes one record for the account that its [security events](crate::event) name, and for an
//! owner who approves or denies a request of an agent, which gives no event. An operation of an agent, a renewal, and a
//! check of a session write none. A record ends after [`ACTIVITY_LIFETIME`], or with the erasure of its account
//! ([`Records::purge`](super::Records::purge)). It is not an anchor.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::num::NonZeroUsize;
use core::time::Duration;

use crate::cbor::{self, Value};
use crate::client::Client;
use crate::crypto;
use crate::event::Type;
use crate::id::{Action, Agent, Human, Id, Principal};
use crate::limits::Limits;
use crate::passkey::{Error, Failure};
use crate::store::{self, Kind, Store};
use crate::transition::{self, Key, Proposal};

/// The time that a site keeps the activity of an account: 90 days.
pub const ACTIVITY_LIFETIME: Duration = Duration::from_secs(90 * 24 * 60 * 60);

/// The most records of one page.
const PAGE: NonZeroUsize = NonZeroUsize::new(64).expect("the bound is not zero");

/// The record form, and the domain of the prefix of an account.
const FORM: &str = "rsauthnz.account.activity.1";

/// One committed change of the access of an account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Activity {
    /// The action of the audit record of the commit, such as `rsauthnz:passkey.sign-in`.
    pub action: Id<Action>,
    /// The time of the audit record.
    pub time: Duration,
    /// The browser of the session that made the change. `None` for a change that no session of the account made, such as
    /// a sign-out at the provider.
    pub client: Option<Client>,
    /// The agent that the change concerns.
    pub agent: Option<Id<Agent>>,
}

impl Activity {
    fn parse(data: &[u8]) -> Option<Self> {
        let form = cbor::decode(data, Limits::FORM).ok()?;
        let Value::Array(items) = &form else { return None };
        let [Value::Text(FORM), action, Value::Unsigned(time), client, agent] = items.as_slice() else {
            return None;
        };
        Some(Self {
            action: Id::from_cbor(action).ok()?,
            time: Duration::from_nanos(*time),
            client: match client {
                Value::Unsigned(number) => Some(Client::from_number(*number)),
                _ => None,
            },
            agent: match agent {
                Value::Text(agent) => {
                    let (namespace, value) = agent.split_once(':')?;
                    Some(Id::new(namespace, value).ok()?)
                }
                _ => None,
            },
        })
    }
}

/// The prefix of the activity of the account with the text `account`.
pub(super) fn prefix(account: &str) -> Key {
    let form = cbor::form([Value::Text(FORM), Value::Text(account)]);
    store::prefix(Kind::Activity, &crypto::sha256(&form))
}

/// Adds the activity of `proposal` to its writes. The key holds the complement of the time, so a range gives the newest
/// record first.
pub(crate) fn note(proposal: &mut Proposal) -> Result<(), transition::Error> {
    let person = match &proposal.audit().actor {
        Principal::Human(person) => person.to_string(),
        Principal::Workload(_) | Principal::Agent(_) => String::new(),
    };
    let mut accounts: BTreeMap<String, Option<String>> = BTreeMap::new();
    for event in &proposal.events {
        // A request that waits for its owner changes no access. The decision of the owner does.
        let waits = event.is(Type::ApprovalRequested) || event.is(Type::GrantRequested);
        if let Some(user) = event.member("user").filter(|_| !waits) {
            let agent = || event.member("application").map(ToOwned::to_owned);
            accounts.entry(user.to_owned()).or_insert_with(agent);
        }
    }
    if let Some(agent) = &proposal.decided {
        accounts.insert(person.clone(), Some(agent.to_string()));
    }
    // A sign-in also ends the session of another account in the same browser, which is no change by that account.
    if accounts.contains_key(&person) {
        accounts.retain(|account, _| *account == person);
    }
    for (account, agent) in accounts {
        let time = proposal.audit().time.estimate();
        let nanos = u64::try_from(time.as_nanos()).unwrap_or(u64::MAX);
        let operation = crypto::sha256(proposal.operation().id.as_bytes());
        let key = [prefix(&account).as_bytes(), &(!nanos).to_be_bytes(), &operation[..16]].concat();
        let client = proposal.client.filter(|_| account == person);
        let data = cbor::form([
            Value::Text(FORM),
            proposal.audit().action.to_cbor(),
            Value::Unsigned(nanos),
            client.map_or(Value::Null, |client| Value::Unsigned(client.number())),
            agent.as_deref().map_or(Value::Null, Value::Text),
        ]);
        let end = time.saturating_add(ACTIVITY_LIFETIME);
        proposal.write(Key::new(&key)?, None, store::written_once("activity"), Some(end), data)?;
    }
    Ok(())
}

/// The page after `after`, or the first page, of the activity of `account`, and the key after which the next one starts.
pub(crate) async fn list<S: Store>(
    store: &mut S,
    account: &Id<Human>,
    after: Option<&Key>,
) -> Result<(Vec<Activity>, Option<Key>), Failure<S::Error>> {
    let page = store.range(&prefix(&account.to_string()), after, PAGE).await;
    let page = page.map_err(Failure::Store)?;
    let next = page.get(PAGE.get() - 1).map(|(key, _)| key.clone());
    let activity = page.iter().map(|(_, record)| Activity::parse(&record.data));
    Ok((activity.collect::<Option<_>>().ok_or(Error::Record)?, next))
}
