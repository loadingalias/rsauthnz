# Propose a transition

A transition changes authority: it enrolls a credential, renews a session, issues a grant, or revokes one.
rsauthnz decides a transition with a pure function and gives a `rsauthnz::transition::Proposal`. Only the storage
binding of the application accepts a proposal. It checks each dependency of the proposal again and commits the
state changes, the audit, the effect intents, and the outcome record in one atomic commit. A proposal is not a
commit and grants no authority.

The commit driver commits a proposal: `driver.submit(proposal, plan)` gives a ticket, and `driver.take(ticket)`
gives the `Outcome` ([The commit driver](restore.md#the-commit-driver)). [Storage contract](storage.md) gives the
commit that a storage binding implements.

## Build a proposal

1. Start the proposal with `Proposal::new(id, audit, &request, limits)`. `id` is the `OperationId` of the
   operation. `audit` is the required `Audit`: the actor, the action of the transition, and the time of the
   decision. `request` is the canonical CBOR value of the bounded request. The actor is a human or a workload: an
   agent acts only under the grant of its owner, and its proposal comes from the scope of its request
   (`Granted::propose`, [Check the request of an agent](authorization.md#check-the-request-of-an-agent)).
2. Add each read of the decision with `proposal.read(dependency)`. Add the policy version, each record version,
   and each absence that the decision used, also when the transition does not change that record.
3. Add each state change with `proposal.write(…)` or `proposal.end(…)`. Each one also adds the read of its record
   ([State changes](#state-changes)).
4. Add each notification, signer, or provider call that must survive a crash with `proposal.intend(intent)`.
5. Set a prepared artifact, for example the credential that `credential::Draft::finish` gives, with
   `proposal.prepare(prepared)?`. A `Prepared` value names its issuance record, and the proposal must already write
   that record at its version, for example with `draft.record(&mut proposal)`. A `Prepared` value has no accessor of
   its bytes. Only the receipt of the accepted commit gives them, with `receipt.artifact()`.
6. Set the deadline of the authority that the decision read, if it has one: `proposal.until(deadline)`. The
   proposal keeps its earliest deadline ([Deadlines](#deadlines)).

This example is also the example of the `rsauthnz::transition` module documentation, and `cargo xtask test` runs
it. The decision consumes an invitation and creates a credential:

```rust
use core::time::Duration;

use rsauthnz::cbor::Value;
use rsauthnz::id::{Authority, AuthorityVersion, Human, Id, Principal};
use rsauthnz::limits::Limits;
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::{Audit, Key, OperationId, Proposal};

let owner: Id<Authority> = Id::new("acme", "auth")?;
let version = |n: u64| AuthorityVersion::new(owner.clone(), &n.to_be_bytes());
let audit = Audit {
    actor: Principal::Human(Id::<Human>::new("acme", "u-17")?),
    action: Id::new("acme.auth", "credential.enroll")?,
    time: Reading::new(Duration::from_secs(1_000), Some(Duration::from_secs(1)), ReadingSource::Caller),
};
let invitation = Key::new(b"invitation/i-9")?;
let credential = Key::new(b"credential/c-4")?;
let request = Value::Array(vec![Value::Bytes(b"i-9"), Value::Bytes(b"c-4")]);

// The decision read the invitation at version 3 and no credential. It consumes the one and creates the other.
let mut proposal = Proposal::new(OperationId::new(b"op-1")?, audit, &request, Limits::default())?;
proposal.end(invitation, version(3)?)?;
proposal.write(credential, None, version(1)?, None, Box::new(*b"the credential record"))?;
assert_eq!(proposal.dependencies().len(), 2);
```

## Dependencies

A `Dependency` is one read of the decision. The commit checks each one in the same atomic step as the changes, so
a concurrent change between the decision and the commit gives a conflict.

| `Dependency` | The commit checks that |
| --- | --- |
| `Policy(version)` | The policy of the owner of `version` is at `version`: its [policy record](storage.md#policy-records) is at `version` |
| `Version(key, version)` | The record `key` is at `version` |
| `Absent(key)` | No record has the key `key`. A uniqueness condition is the absence of a record under a unique key, for example the provider link of one issuer and subject |

A `Key` names a record: 1 to 2048 opaque bytes (`Key::BYTES_MAX`), the largest partition key of DynamoDB. A key is
not a secret. A record that a secret finds has a keyed digest of the secret as its key.

`proposal.read` adds a second equal read only one time. A second read of the same policy or record with another
result gives `Error::Changed`: the state changed between the two reads, so the decision starts again.
`proposal.dependencies()` gives the reads in the order of the first read of each policy and record.

## State changes

A change writes or ends one record. You give it the version that the decision read, and it adds the change and the
dependency on that version together:

| Call | Change | Dependency |
| --- | --- | --- |
| `write(key, None, version, end, data)` | A new record | `Absent(key)` |
| `write(key, Some(&previous), version, end, data)` | A new version of a record, later than `previous` and of the same owner | `Version(key, previous)` |
| `end(key, version)` | The end of a record: a consumption of a one-use value, a revocation, or a removal | `Version(key, version)` |

The `end` of a write is the time since the Unix epoch after which expiry can remove the record, or `None`. Set it
past the last time that a check can accept the record.

A change refuses with `Error::Change` in these cases:

- Its version is not later than `previous`.
- Another change of the proposal names its record.
- It names an audit or an outcome record. Only the commit writes these records.

A change refuses with `Error::Changed` if the proposal read the record with another result. Thus two consumptions of
one value cannot both commit: the second one reads a version that the first one ended. A write cannot make an earlier
version current again. The changes of a proposal are at most `Limits::dependencies`.

`proposal.changes()` gives a storage binding each `Change`: `Write { key, version, end, data }` or `End(key)`.

## Operation identity and request binding

Each externally submitted transition has an `OperationId` of 1 to 64 bytes (`OperationId::BYTES_MAX`). The client
chooses it, for example 16 random bytes, or an existing ceremony or grant identity supplies it. The store keeps
one outcome record for each identity.

`proposal.operation()` gives the `Operation`: the identity and the request binding. The binding is the SHA-256
digest of the canonical CBOR form `["rsauthnz.transition.binding.1", actor, action, request]`. The same actor,
action, and request give the same binding in each process and each release that keeps this form. The binding
holds no request bytes, so the outcome record holds no secret of the request. `Debug` does not show the binding.
`Proposal::new` encodes `request` within the `limits` that you give it, and it refuses a request past them with
`Error::Request` before more work ([Parser limits](parser-limits.md#cbor)).

Put each fact that selects the effect of the request into `request`, such as the authority or the issuer. Then the
same identity under another authority or issuer is another request, and it refuses with `Error::Reuse`. The
operations of rsauthnz do this: each local operation binds its authority, and each workload operation binds its
issuer.

The outcome record is the `Operation` of the commit. When the store has an outcome record for the identity of a
submission, the commit driver answers from that record:

- The same request gets `Outcome::Accepted` with the receipt of the first commit, and nothing commits again.
- Another actor, action, or request gets `Outcome::Refused(Error::Reuse)`.

Only the commit driver makes a `Receipt`: after an accepted commit, or from a stored outcome record. Thus each receipt
shows a durable commit, and an artifact or evidence that a receipt releases never leaves before its commit.

## Outcomes and recovery

The commit of a proposal has one of four outcomes. `outcome.recovery()` gives the `Recovery` of the caller:

| `Outcome` | Meaning | `Recovery` |
| --- | --- | --- |
| `Accepted(receipt)` | The commit accepted the proposal | `None` |
| `Conflict` | A dependency changed before the commit. Nothing committed | `Restart`: read the current state again, and propose again as a new operation |
| `Refused(error)` | The commit refused the proposal. Nothing committed, and the refusal stays true | `error.recovery()` |
| `Unknown(operation)` | The commit can have occurred: its response was lost, or a restore lost its outcome record | `Lookup`: look up the outcome of the same operation identity |

Keep the original operation after an unknown outcome. A new operation can issue a second grant if the first one committed.
A lookup with the same identity and request binding returns the retained receipt. A missing receipt leaves the outcome unknown.
Only a recovery (`driver.recover(handle, now)`) can establish that a fresh attempt is safe: it closes a missing
operation, so the original never commits, and gives `Recovered::Fresh`. Take the handle with
`driver.handle(&proposal)` before the submission ([Recover a lost reply](servers.md#recover-a-lost-reply)). A later
copy of a closed operation gives `Refused(Error::Closed)`, whose recovery is `Restart` with a fresh identity.
When upgrading from an alpha with `Lookup::Absent`, remove its restart branch and handle a missing receipt with `Lookup::Unknown`.
On a site, the server looks up an unknown outcome itself, because the browser does not know the operation.
`rsauthnz_http::problem(recovery)` gives the response of each recovery to the browser ([Lost
responses](http-binding.md#lost-responses)). No outcome gives `Recovery::Verify`: only the gate of a sensitive change
refuses with it, before the proposal ([Fresh user verification](accounts.md#fresh-user-verification)).

`receipt.artifact()` gives the prepared artifact. Only the acceptance of the exact proposal releases it: a
proposal has no accessor for it, and only a proposal that writes its issuance record takes it. The store never keeps
the artifact, so the receipt of a lookup has none. An artifact can be a bearer value, such as a bootstrap value, so
the memory of the artifact is cleared when the receipt drops. Read it in place, and clear each copy that you make.

## Deadlines

A decision can read authority with an end: a one-use value, a challenge, the credential of evidence, or a checked
scope (`authz::Checked::deadline`). `proposal.until(deadline)` gives the proposal that end. The binding reads its own
clock in the atomic step of the commit ([Commit](storage.md#commit)). When the reading can be at or after the
deadline, or has no bound, the commit writes nothing: the outcome is `Refused(Error::Expired)`, and the driver voids
the end entry of the proposal before the answer. A reading before the commit is not sufficient, because the time
from that reading to the commit has no bound.

## Effect intents

Notification, signer, and provider calls are not part of the commit. An `Intent` records such a call in the
commit, so that the call survives a crash. The application calls the effect after the commit. [Storage
contract](storage.md#effect-intents) gives how a worker finds the stored intents and changes their state. An intent of
`Effect::Journal` belongs to the commit driver, and a worker skips it.

| `State` | Meaning |
| --- | --- |
| `Open` | The application can call the effect |
| `Cancelled` | `intent.cancel()` stopped new calls. A call can still be in progress, so the record stays |
| `Ended(Ended::Completed)` or `Ended(Ended::Returned)` | `intent.observe(ended)` recorded that the call completed, or that its resource came back or the call did not occur. The application can remove the record |

The first observed end stays. A cancel after an observed end changes nothing. A proposal holds at most
`Limits::intents` intents.

## Errors

Each `rsauthnz::transition::Error` is a small `Copy` value with no secret. `error.recovery()` gives its recovery.

`recovery()` is the method of the trait `transition::Recover`. Each error that a request can reach implements it:
`transition::Error`, `passkey::Error`, `account::Error`, `session::Error`, `store::driver::Error`, and
`passkey::Failure` and `session::Failure`, whose failed read gives `Restart`. Bring it into scope with
`use rsauthnz::transition::Recover as _;`. After a submission, the driver gives `Restart` after `Error::Full` and
`Error::Down`, the recovery of the proposal after `Error::Transition`, and `Refuse` after each other error, which stays
until the operator acts. A refused lookup (`Driver::lookup`) is a `driver::InDoubt`, whose recovery is `Lookup`: the
operation stays in doubt, so the client never starts it again as a new operation.

| `Error` | Cause | `Recovery` |
| --- | --- | --- |
| `OperationId` | The operation identity has no bytes or more than 64 bytes | `Refuse` |
| `Key` | The key has no bytes or more than 2048 bytes | `Refuse` |
| `Request(error)` | The request has no CBOR encoding | `Refuse` |
| `Limit(Limit::Dependencies)` | A read past `Limits::dependencies` | `Refuse` |
| `Limit(Limit::Intents)` | An intent past `Limits::intents` | `Refuse` |
| `Changed` | The decision read the same policy or record twice, with two results | `Restart` |
| `Change` | The version of a write is not later than the version that it read, another change names its record, or it names an audit or an outcome record | `Refuse` |
| `Reuse` | The operation identity has the outcome record of another request | `Refuse` |
| `LastAnchor` | The change ends the last sign-in method of an account, or the last administrator binding, that the restore journal records as live | `Refuse` |
| `Prepared` | The proposal has an artifact, or no change writes the issuance record of the artifact at its version | `Refuse` |
| `Expired` | The reading of the clock of the binding at the commit can be at or after the deadline of the proposal, or it has no bound. Nothing committed | `Refuse` |
| `Full` | The replay record of a signature that the proposal writes does not fit the capacity of the store. Nothing committed: sign the request again later | `Restart` |
| `Agent` | The actor of `Proposal::new` is an agent. Take the proposal from the scope of the request of the agent | `Refuse` |
| `Closed` | Recovery closed the operation identity after a lost reply. The operation did not commit, and it never commits | `Restart` with a fresh identity |
| `Voided` | The application [voided](grants.md#hold-a-budget-for-an-effect-in-your-store) the operation before its hold committed. The operation did not commit, and it never commits | `Refuse` |

## Limits

| `Limits` field | Default | Bound |
| --- | --- | --- |
| `dependencies` | 64 | The reads of one proposal, and so its changes |
| `intents` | 8 | The effect intents of one proposal |

Each operation of `rsauthnz::transition` is in the cost class `Parse`. `Proposal::new` does one SHA-256 digest of
the bounded request. [Admit rsauthnz work](admission.md) gives the classes.

`Debug` of a proposal, a receipt, and an outcome shows the length of record data, intent payloads, and the
prepared artifact, and never their bytes. A version shows its coordinate, so no coordinate holds a secret or a
challenge: the version of a challenge record holds the SHA-256 digest of the challenge.
