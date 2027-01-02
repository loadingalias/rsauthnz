//! The activity of an account: each committed change of its access, for the person to check and to show.
//!
//! The commit of a change writes one record for the account that its [security events](crate::event) name, and the commit
//! of a [`Decision`] one for each request. An operation of an agent, a renewal, and a check of a session write none. A
//! record ends after [`ACTIVITY_LIFETIME`], or with the erasure of its account
//! ([`Records::purge`](super::Records::purge)). It is not an anchor. The site signs one when its person asks
//! ([`Auth::activity_proof`](crate::auth::Auth::activity_proof)).

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::mem;
use core::num::NonZeroUsize;
use core::time::Duration;

use crate::approval::Decision;
use crate::cbor::{self, Value};
use crate::client::Client;
use crate::crypto;
use crate::event::Type;
use crate::id::{Action, Agent, Human, Id, Principal};
use crate::limits::{Limit, Limits};
use crate::passkey::{Error, Failure};
use crate::store::{self, Kind, Record, Store};
use crate::transition::{self, Key, Proposal};

/// The time that a site keeps the activity of an account: 90 days.
pub const ACTIVITY_LIFETIME: Duration = Duration::from_secs(90 * 24 * 60 * 60);

/// The most records of one page.
const PAGE: NonZeroUsize = NonZeroUsize::new(64).expect("the bound is not zero");

/// The record form.
const FORM: &str = "rsauthnz.account.activity.2";

/// The record form of the release before this one, which has no name and no decision, and the domain of the prefix of an
/// account.
const EARLIER: &str = "rsauthnz.account.activity.1";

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
    /// The name of the agent at the change.
    pub name: Option<String>,
    /// The decision about an operation of the agent.
    pub decision: Option<Decision>,
}

impl Activity {
    /// The change of the record `data`, or `None` for another form.
    pub(crate) fn parse(data: &[u8], limits: Limits) -> Option<Self> {
        let form = cbor::decode(data, limits).ok()?;
        let Value::Array(items) = &form else { return None };
        let [
            Value::Text(form),
            action,
            Value::Unsigned(time),
            client,
            agent,
            more @ ..,
        ] = items.as_slice()
        else {
            return None;
        };
        let (name, decision) = match (*form, more) {
            (FORM, [name, decision]) => (name, decision),
            (EARLIER, []) => (&Value::Null, &Value::Null),
            _ => return None,
        };
        Some(Self {
            action: Id::from_cbor(action).ok()?,
            time: Duration::from_nanos(*time),
            client: match client {
                Value::Unsigned(number) => Some(Client::from_number(*number)),
                _ => None,
            },
            agent: match agent {
                Value::Text(agent) => Some(agent.parse().ok()?),
                _ => None,
            },
            name: match name {
                Value::Text(name) => Some((*name).into()),
                _ => None,
            },
            decision: match decision {
                Value::Null => None,
                decision => Some(Decision::from_cbor(decision)?),
            },
        })
    }
}

/// The prefix of the activity of the account with the text `account`.
pub(super) fn prefix(account: &str) -> Key {
    let form = cbor::form([Value::Text(EARLIER), Value::Text(account)]);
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
    // A sign-in also ends the session of another account in the same browser, which is no change by that account.
    if accounts.contains_key(&person) {
        accounts.retain(|account, _| *account == person);
    }
    let (name, decided) = (proposal.agent.take(), mem::take(&mut proposal.decided));
    // A commit has one entry for each request, or one for the change itself.
    let entries = decided.iter().map(Some).chain(decided.is_empty().then_some(None));
    let time = proposal.audit().time.estimate();
    let nanos = u64::try_from(time.as_nanos()).unwrap_or(u64::MAX);
    for (account, agent) in accounts {
        let client = proposal.client.filter(|_| account == person);
        let prefix = prefix(&account);
        for entry in entries.clone() {
            // A request can repeat at the same time. One commit can decide a set of requests.
            let operation = proposal.operation().id.as_bytes();
            let (digest, decision) = match entry {
                Some((id, decision)) => (crypto::sha256_parts(&[operation, id.as_bytes()]), decision.as_ref()),
                None => (crypto::sha256(operation), None),
            };
            let id = digest.first_chunk::<16>().expect("a digest has 32 bytes");
            let request = decision.map(|decision| decision.request.form()).transpose();
            let request = request.map_err(|_| transition::Error::Limit(Limit::Bytes))?;
            let decision = decision.zip(request.as_deref());
            let mut items = vec![
                Value::Text(EARLIER),
                proposal.audit().action.to_cbor(),
                Value::Unsigned(nanos),
                client.map_or(Value::Null, |client| Value::Unsigned(client.number())),
                agent.as_deref().map_or(Value::Null, Value::Text),
            ];
            let earlier = cbor::form(items.clone());
            items[0] = Value::Text(FORM);
            items.push(name.as_deref().map_or(Value::Null, Value::Text));
            items.push(decision.map_or(Value::Null, |(decision, request)| decision.to_cbor(request)));
            let data = cbor::encode(&Value::Array(items), Limits::default()).map_err(transition::Error::Request)?;
            let key = Key::new(&[prefix.as_bytes(), &(!nanos).to_be_bytes(), id].concat())?;
            let end = Some(time.saturating_add(ACTIVITY_LIFETIME));
            proposal.write(key, None, store::written_once("activity"), end, data.into())?;
            proposal.earlier(earlier);
        }
    }
    Ok(())
}

/// The page after `after`, or the first page, of the activity of `account`, each change with its key, and the key after which
/// the next page starts.
pub(crate) async fn list<S: Store>(
    store: &mut S,
    account: &Id<Human>,
    after: Option<&Key>,
) -> Result<(Vec<(Key, Activity)>, Option<Key>), Failure<S::Error>> {
    let page = store.range(&prefix(&account.to_string()), after, PAGE).await;
    let page = page.map_err(Failure::Store)?;
    let next = page.get(PAGE.get() - 1).map(|(key, _)| key.clone());
    let changes = page.into_iter().map(|(key, record)| {
        let change = Activity::parse(&record.data, Limits::default())?;
        Some((key, change))
    });
    Ok((changes.collect::<Option<_>>().ok_or(Error::Record)?, next))
}

/// The record of the change `key` of the activity of `account`, or `None` for no such change of this account.
pub(crate) async fn change<S: Store>(
    store: &mut S,
    account: &Id<Human>,
    key: &Key,
) -> Result<Option<Record>, S::Error> {
    if !key.as_bytes().starts_with(prefix(&account.to_string()).as_bytes()) {
        return Ok(None);
    }
    store.read(key).await
}
