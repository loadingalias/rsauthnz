# Storage contract

rsauthnz stores nothing itself, and its core holds no storage backend. The application chooses a store: the official
[PostgreSQL binding](postgresql.md), or a binding of its own: the primitives of `rsauthnz::store::Store`, of `rsauthnz::store::Journal` when it supports
restore, and of `rsauthnz::store::Import` when it takes an [authority export](export.md). The commit driver of the core orders the primitives. A binding executes each primitive and decides no step
of the protocol. [Propose a transition](transitions.md) gives the proposal that a commit takes.

This release has the contract, the [PostgreSQL binding](postgresql.md), its reference binding (the [memory
binding](memory-binding.md)), and the commit driver
`rsauthnz::store::driver`, which gives the binding each primitive call ([The commit driver](restore.md#the-commit-driver)).
The [conformance suite](conformance.md) checks a binding against the contract. [Write a storage
binding](storage-binding.md) gives the steps from the primitives to a binding that passes the suite.

## Declare the binding

A binding states its guarantees in a `Declaration`. `Profile::new(declaration)` accepts it or refuses it. The commit
driver takes only an accepted `Profile` (`Driver::new(profile, limits, &mut random)`), so no driver exists for a
refused binding.

| `Declaration` field | Meaning | Refusal |
| --- | --- | --- |
| `isolation` | `Isolation::Serializable`, `Isolation::AtomicConditional` (one atomic step that checks the complete dependency set, absences included), or `Isolation::Weaker` (snapshot isolation or weaker) | `Error::Isolation` for `Weaker`: it permits write skew on an absence |
| `crash_loss` | `CrashLoss::Unsynced`: a crash loses only the writes whose commit or sync did not return. `CrashLoss::Everything`: the store is in the memory of the process | — |
| `retention` | `Retention { audit, outcome }`: the minimum time after the proposal's audit time that the binding keeps its audit record and its outcome record. A lookup after the removal of the outcome record gives `Lookup::Unknown` | — |
| `crash_injection` | `CrashInjection::Supported` when the binding injects a crash at each commit point, or `Unsupported` | — |
| `restore` | `Restore::Unsupported`, or `Restore::Journal { location, failure_domain }` for a binding that implements `Journal`. The failure domain of the journal is outside that of the snapshots that it protects. [Restore journal](restore.md) gives what the journal keeps | — |
| `clock` | `Clock::Step` when the commit and the replay insert read a clock with its bound in their atomic step, such as `clock_timestamp()` in a SQL transaction. `Clock::Record` when the store reads no clock in a conditional write, as DynamoDB and etcd do. See [A store with no clock in its write](#a-store-with-no-clock-in-its-write) | — |
| `key_bytes_max` | The most bytes in a key that the binding stores | `Error::KeyBound` below 2048 (`transition::Key::BYTES_MAX`), the longest key of the core |
| `signatures` | The `Capacity` of the replay records of HTTP signatures (`Kind::Signature`): `records_max`, the most records, `share_max`, the most records of one agent key in one audience, and `shards`, the parts of the count. Each shard holds `capacity.shard_max()` records, and the records of one share fall in one shard (`capacity.shard(&key)`). Declare one shard for a store whose writes run one at a time. Declare more for a store where concurrent writes of one counter conflict or wait, such as a SQL row or a DynamoDB item: an insert can then refuse while another shard has room | `Error::Capacity` for a `share_max` of 0 or above `shard_max()` |
| `record_bytes_max` | The most bytes in one record that the binding stores: the record form of a write, an intent record, an audit record, or an outcome record. The audit record holds the key of each change | `Driver::new(profile, limits, &mut random)` gives `driver::Error::RecordBound(least)` below `driver::record_bytes_min(limits)`, the longest record that the driver writes for itself. `profile.admit(&proposal)` gives `Error::RecordBytes` for a longer record. `driver.submit` calls it and refuses with `driver::Error::RecordBytes`, so the binding never gets the proposal |
| `commit_items_max` | The most records that one atomic commit checks or writes, counted as `store::commit_size(&proposal).items`: each record of a dependency, a change, an intent, the audit record, and the outcome record. Count only these records: subtract the records of the binding itself, such as its instance number or its count of signature records, from the limit of the store | `Driver::new` gives `driver::Error::CommitItems(least)` below `driver::commit_items_min(limits, &declaration)`, the largest commit that `limits` admit. A binding with no journal gets no dead-version records, so its largest commit is smaller. A commit never splits, so give smaller `Limits::dependencies` to a store with a small transaction |
| `commit_bytes_max` | The most bytes of one atomic commit, counted as `store::commit_size(&proposal).bytes`: the key of each of these records, and the data of each record that the commit writes, after the bytes of the binding itself | `Driver::new` gives `driver::Error::CommitBytes(least)` below `driver::commit_bytes_min(limits, &declaration)` |

The driver also refuses a proposal with more dependencies or intents than its own `limits` at `driver.submit`, with
`driver::Error::Transition(transition::Error::Limit(..))`, so each commit stays within the commit bounds. Build each
proposal with the limits of the driver. For example, a DynamoDB transaction holds 100 items and 4 MB. A binding that
needs one item for its instance number declares `commit_items_max` of 99. With a journal and the default 8 intents,
`commit_items_min` is three records for each dependency, less one, plus the intents and two, so it admits
`Limits::dependencies` of at most 30.

## Primitives

Each method of `Store` and `Journal` returns a future, and the core runs no executor. A binding that does no I/O
gives futures that are ready at once. A binding with asynchronous I/O awaits it in its futures.

An error of a primitive is a crash of the handle that called it. The handle stops serving and does not retry the
primitive. It serves again only after `Store::start` or `Store::instance`. A failed sync of the journal stops each
handle. The binding gives its own error type, `Store::Error` or `Journal::Error`.

| Primitive | Effect |
| --- | --- |
| `Store::declaration()` | Gives the `Declaration` |
| `Store::start(after)` | Writes the next store instance number (`Instance`) durably, before reconciliation, and gives it: one more than the installed number and than `after`. An import gives the number of its source in `after`, and each other start gives `Instance(0)`. Keep the number where a restore cannot lower it, for example in the failure domain of the journal. A restored lower number lets a delayed commit of the abandoned history land. The driver calls it only to activate the store |
| `Store::instance()` | Gives the number that the latest start installed, or `Instance(0)` before the first start, and writes nothing. A server joins the store with it ([Run several servers on one store](servers.md)) |
| `Store::read(&key)` | Gives the current `Record` of the key (`version`, `end`, and `data`), or `None`. It is a keyed read: it never scans other records |
| `Store::read_keys([&first, &second, …])` | Looks up each key in one store state, in one round trip, such as one `IN` query or one batch read. Returns the results in request order. Each absent key gives `None`. A repeated key gives the same result again. The core reads at most `store::READ_KEYS_MAX` (20) keys at once: the four records of the check of an agent and up to 16 records of the decision of its policy ([Decide from records of the store](authorization.md#decide-from-records-of-the-store)) |
| `Store::commit(&proposal, instance)` | The conditional atomic commit. See [Commit](#commit) |
| `Store::settle(after)` | Gives the settled mark of the audit log: its last key, after no commit can land at or before it any more. See [Read the audit log](#read-the-audit-log) |
| `Store::insert_replay(&insert)` | The atomic insert of the replay record of one HTTP signature, with no audit record. See [The replay insert](#the-replay-insert) |
| `Store::raise_clock(latest)` | Raises the clock record of a binding with `Clock::Record`, each copy of it included, to at least `latest`, and never lowers it. Gives `Raise::Done`, or `Raise::Conflict` when contention aborted a write. A binding with `Clock::Step` gives `Raise::Done`, and the driver never calls it |
| `Store::candidates(kind, before, limit)` | Gives the keys of at most `limit` records of `kind` whose end is before `before`. An index of the ends can serve it, and the index can lag the commits. See [Expiry](#expiry) |
| `Store::remove(&keys, before, instance)` | Removes each record of `keys` whose current end is still before `before`, and keeps each other one. Checks the instance and the current end in the step that deletes each record. Returns `Expiry::Removed(count)`, or `Expiry::Superseded` |
| `Store::outcome(&id)` | A provided method, so a binding does not implement it. It reads the outcome record of the operation identity with `Store::read`, and gives its `transition::Operation`, or `None`. See [Audit and outcome records](#audit-and-outcome-records) |
| `Store::range(&prefix, after, limit)` | Gives the first `limit` records whose key starts with `prefix` and comes after `after`, in key order, or from the prefix for `None`. It gives fewer only when no more remain, and never a record of another prefix. See [Range reads](#range-reads) |
| `Journal::append(&append, instance)` | Compares the instance and the full head at the journal. Stores the entry and its new head in one write. A failed comparison gives `JournalWrite::Conflict` |
| `Journal::sync(instance)` | Confirms durability of earlier appends in the same instance. An old instance gives `JournalWrite::Conflict`. An I/O error stops the binding |
| `Journal::read(after, limit)` | Gives at most `limit` durable entries (`Entry`) after the sequence `after`, in sequence order |

The entries of the journal have the record format of `rsauthnz::store::journal`. [Restore journal](restore.md) gives
the format, the chain check, and the rules of a restore.

A binding that takes an [authority export](export.md) also implements `Import`. Its two writes go into a store that no
start opened, and the importer orders them. Each write is durable before it returns, and each result except
`Installed::Accepted` writes nothing:

| Primitive | Effect |
| --- | --- |
| `Import::install(&records)` | Writes each record at its key in one atomic step. Gives `Installed::Occupied` when a record has a key of the batch, and `Installed::Open` when a start opened the store (`Store::instance` gives another instance than `Instance(0)`) |
| `Import::install_journal(after, &entries)` | Appends the entries, at least one, after the mark `after`. A journal with no entry takes `after` as its head first, so the first entry follows the low-water mark of the stream. Gives `Installed::Occupied` when the journal has another head, and `Installed::Open` as `install` does |

The importer writes the closed mark record of the stream first, alone. Thus each start of the store refuses with
`driver::Error::Closed` until `driver.import` activates it, also after a partial import.

## Commit

`Store::commit(&proposal, instance)` is the only primitive that writes state, audit, or an outcome record. In one
serializable step, or in one equivalent atomic step, it checks that:

1. `instance` is the current store instance number. Thus a commit from an earlier instance refuses after a start.
2. Each dependency of `proposal.dependencies()` holds. `Version(key, version)` holds when the record `key` is at
   `version`. `Policy(version)` holds when the policy record of its owner is at `version` ([Policy
   records](#policy-records)). `Absent(key)` holds when no record has the key.
3. No outcome record has the operation identity of the proposal: no record has the key of
   `store::outcome_record(&proposal)`.
4. For a proposal with a deadline (`proposal.deadline()`), the clock of the binding is before it. The binding reads
   its clock in the step, after the checks of the dependencies, and gives `Commit::Expired` when
   `store::expired(proposal.deadline(), reading)` holds. A reading before the step is not sufficient: the time from
   that reading to the write has no bound. A binding with `Clock::Record` compares its clock record in the step, and
   gives `Commit::Expired` when the record is at or after the deadline.
5. Each write of a new record of `Kind::Signature` fits the capacity: `signatures.admits(records, share)` holds for
   the count of these records in its shard (`signatures.shard(&key)`) and the count of its share
   (`store::share(&key)`). When the counts leave no room, `store::reclaim(&signatures, records, share)` selects a group.
   It selects the share if the share is full. Otherwise it selects the shard.
   Choose the record with the earliest end before the clock of the step. Check both counts after its proposed removal.
   Give `Commit::Full` if no eligible record exists or the new record still does not fit.

Then it writes each change of `proposal.changes()`, each intent record of `store::intent_records(&proposal)`, and the
audit and the outcome record of `store::retained(&proposal, retention)` together. Otherwise it writes nothing.
`store::audit_key(last, instance, &id)` gives the key of the audit record. `last` is the last key of the audit log,
which the step reads after it takes its locks.

| `Commit` | Meaning |
| --- | --- |
| `Accepted` | The commit wrote everything. It is durable when it returns |
| `Conflict` | An authority dependency changed. The caller can prepare a new proposal |
| `Superseded` | A newer store instance owns the write. Stop the old driver and keep each uncertain operation identity |
| `Expired` | The proposal has a deadline, and the clock of the binding can be at or after it, or has no bound. The driver gives `Refused(Error::Expired)` |
| `Full` | One removal cannot make room for a new replay record. The driver gives `Refused(Error::Full)`, and `Auth` gives `Error::Overload` |
| `Recorded(record)` | The store has an outcome record of the operation identity, and `record` is its `transition::Operation` (`store::outcome_of`). The commit driver gives the outcome from it: the receipt of the first commit for the same request, `Error::Reuse`, or `Error::Closed` for the closure of a recovery ([Recover a lost reply](servers.md#recover-a-lost-reply)) |

An error of the commit is a crash with an unknown outcome. The commit takes a proposal, so state changes cannot
commit without their audit and their outcome record. The rustdoc of `rsauthnz::store` shows it with a compiled
example and an example that does not compile.

## A store with no clock in its write

A DynamoDB condition and an etcd compare read no clock. A store of this kind decides each write from its state and
the request alone, so it cannot refuse a late write unless some writer changed its state in time. Such a binding
declares `Clock::Record` and keeps one clock record:

1. Keep one number in the store, beside the instance number, where a restore cannot lower it. A store that pays for
   each item of a transaction keeps it in the item of the instance number, which each commit reads anyway.
2. Implement `Store::raise_clock(latest)` as a conditional write that sets the number to the larger of the two. Give
   `Raise::Conflict` when contention aborted the write: the driver then keeps its earlier raise.
3. In the step of each commit and each replay insert with a deadline, refuse when the number is at or after the
   deadline (`Commit::Expired`, `Inserted::Expired`).

Each driver raises the record to the latest time of its reading plus `store::CLOCK_LEASE` (5 s): at its start, and
at each `driver.raise_clock(now)`. Call `driver.raise_clock(now)` on each server at least once in each
`store::CLOCK_PERIOD` (1 s), with the same reading of the clock as the requests. An expiry pass raises the record to
its own reading before it removes a record.

| The drivers | Result |
| --- | --- |
| Some driver raises the record in each period | Each commit and each replay insert that lands after its deadline refuses |
| Every driver stops, or no clock source has a bound | The record stops. A request in flight can land after its deadline, up to the next raise. A replay insert still accepts each signature once, because the expiry pass raises the record before it removes a replay record |
| A driver whose latest raise is not after the audit time of a proposal with a deadline | `driver.submit` refuses with `driver::Error::Clock` (recovery `Wait`), and the binding never gets the proposal. Raise the clock, then retry |

A store whose transactions conflict on a shared item, as DynamoDB transactions do, keeps the instance number, the
clock record, and the replay floor in several copies, so that two requests rarely read one item. [Spread the records
that each request reads](storage-binding.md) gives the rules, and `models/replica-commit/CopyFence.tla` checks them.

A deadline of a binding with a clock record refuses up to the lease and twice the bound of the clock earlier than at a
binding with `Clock::Step`. The [store clock model](../../models/store-clock/README.md) checks these results, and the
conformance case `Clock` checks the record of a binding.

## Record kinds

The first byte of a key names the kind of its record: `Kind::key(id)` makes the key, and `Kind::of(&key)` gives the
kind back. The records of two kinds with the same identifier have two keys.

| `Kind` | Record | `consumption()` |
| --- | --- | --- |
| `Credential` | A passkey, or the issuance record of a credential or a receipt of the format: the record of its serial ([Issue a credential](credential-format.md#issue-a-credential)) | `None` |
| `ProviderLink` | The pair record of a provider identity: the account that links it, and the scope of its user handle. Its key holds an HMAC-SHA256 tag of the relying party, the issuer, and the subject, so one identity names one account. It has no end ([Link provider identities to accounts](provider-sign-in.md#link-identities-to-accounts)) | `None` |
| `Registration` | A pending passkey registration ceremony | `Pays::Anchor` |
| `SignIn` | A pending sign-in challenge, or the challenge of the next call of a [CLI](cli.md) | `Pays::Nothing` |
| `Login` | A pending login transaction of an external identity provider ([Sign in with an identity provider](provider-sign-in.md)) | `Pays::Anchor` |
| `CliEnrollment` | A pending enrollment request of a CLI, which a human approves in a browser ([Enroll the CLI from a browser](cli.md#enroll-the-cli-from-a-browser)) | `Pays::Anchor` |
| `Invitation` | An invitation value | `Pays::Anchor` |
| `Session` | A session family and its current generation ([Keep a browser session](sessions.md)) | `None` |
| `Recovery` | A recovery value | `Pays::Anchor` |
| `Bootstrap` | A bootstrap value of an authority | `Pays::Anchor` |
| `Administrator` | An administrator binding of an authority. It ends with its CLI credential, so expiry removes it | `None` |
| `Agent` | An agent identity: its owner, its public key, its name, and the verified workload of a hosted agent ([Enroll an agent](agent-enrollment.md)). The identity of a child ends with its grant, and each other one has no end | `None` |
| `Grant` | The grant of an agent at its current revision: its owner, audiences, permissions, deadline, and policy version. The last use of the grant is at the key of the grant with one more byte, 0: its revision and the start of its window ([Grant an agent access](grants.md#show-the-active-access)). The entry of the agent under its owner is at the key of the grant with one more byte, 1: the agent and the route of its enrollment ([The active-access page](grants.md#show-the-active-access)) | `None` |
| `Approval` | A pending approval instance, a one-use approval of an operation, or a slot of the pending instances of an agent | `Pays::Nothing` |
| `Replay` | A consumed passkey challenge or the issuer and client digest of a completed logout ID until token expiry | `None` |
| `ReplayFloor` | The replay floor of the store: the reading of the start or restore that set it, and the instance number of the start that wrote it. The driver writes it at each start and each restore. A sign-in and the charge of a budget read it as a dependency, and a replay insert reads it in its step | `None` |
| `Audit` | The audit record of a commit. Its key is the position of the commit in the audit log: the store instance number and a number, 8 big-endian bytes each, then the operation identity ([Audit and outcome records](#audit-and-outcome-records)) | `None` |
| `Outcome` | The outcome record of a commit. Its key is the operation identity ([Audit and outcome records](#audit-and-outcome-records)) | `None` |
| `Intent` | An effect intent that the application did not end yet | `None` |
| `Policy` | The current policy version of an owner ([Policy records](#policy-records)) | `None` |
| `Mark` | The low-water mark, its write number, the restore instance, the consumptions that still need completion, and the instance of a cut-over that closed the store ([Move an authority to another store](export.md)). | `None` |
| `Local` | The record of a [local authority](local-authority.md): its host grant, its issuer key, and the log of its bootstrap values | `None` |
| `Issuer` | An issuer of workload credentials: its authority, its current key and its previous key, its audiences, and its ceiling ([Issue and manage workload credentials](workload.md)) | `None` |
| `Workload` | The registration of a workload: the workload, its registered proof key, and its generation | `None` |
| `Removal` | The removal mark of a passkey, at the identifier of its credential key. It ends after 400 days, and a restore can lose it: a sign-in then refuses, which is safe ([Remove a passkey](accounts.md#remove-a-passkey)) | `None` |
| `AccountState` | The newest recovery revision or enrollment revision of an account. An erasure writes the last recovery revision, with no data. Also a pending deletion of the records that an ended revision holds ([Erase an account](accounts.md#erase-an-account)). It has no end | `None` |
| `AgentEnrollment` | A pending enrollment request of an agent, which its owner approves in a browser, or a pairing offer of an owner, at the keyed digest of its code ([Enroll an agent](agent-enrollment.md)) | `Pays::Nothing` |
| `Signature` | The replay record of one accepted HTTP signature of an agent: the share of the agent key in its audience, then the digest of the nonce ([Sign the requests of an agent](http-signatures.md#the-replay-store)) | `None` |
| `Ended` | The dead version of a key that can name a record again: a grant, an agent identity, an account name, or an anchor. The commit that ends the key writes it, and the commit that creates the key again compares it. Its key is `store::ended_key(&key)`, and it has no end ([Run several servers on one store](servers.md#what-changes-when-servers-share-a-store)) | `None` |
| `Turn` | The turn of one owner of anchors, an account, an authority, a name of the directory, or a provider identity: the anchor change that holds it, its attempt, and its phase. The driver writes it, and it has no end ([Run several servers on one store](servers.md#what-changes-when-servers-share-a-store)) | `None` |
| `BridgeCode` | An authorization code of the bearer bridge, and after its exchange the mark of its use until its end ([Bearer bridge](bearer-bridge.md)) | `Pays::Nothing` |
| `Name` | The name record of an account name: the account that the name finds. Its key holds an HMAC-SHA256 tag of the relying party and the name, so it can name a record again for another account. A rename consumes it ([Manage accounts](accounts.md#the-model)) | `Pays::Anchor` |
| `Account` | The account record of an account: its user handle, its name, and its display name. It has no end | `None` |
| `Retired` | The retired set of an authority: each retired signature primitive and its time of compromise. It is an anchor of the authority, so a restore keeps it, and it has no end ([Retire a broken algorithm](algorithm-retirement.md)) | `None` |
| `Site` | A site key record of a relying party: the check value of the site secret, a key that the secret derives, and the fingerprint of the issuer key, with the previous key of a rotation. A server whose secret or issuer key differs refuses to start. Also the sealed key of the names after a move whose site secret [stayed behind](export.md#keys-that-stay-behind). Also the [event stream](events.md) of a receiver: its configuration and its place in the audit log. Also the head of the log of [receipts](receipts.md): its place in the audit log, the hashes of its open tiles, and its last checkpoint. It has no end | `None` |
| `BridgeRefresh` | The refresh family of a client agent of the bearer bridge: the generation of its current refresh token. It ends at the grant deadline ([Refresh a token](bearer-bridge.md#refresh-a-token)) | `Pays::Nothing` |
| `BridgeToken` | A reference access token of the bearer bridge: the claims of the token at the digest of its handle, until its end. A restore keeps it, and introspection reads the current grant ([Introspect a reference token](bearer-bridge.md#introspect-a-reference-token)) | `None` |
| `ProviderSession` | A [provider session](provider-sign-in.md#sign-out-with-a-provider) entry under the subject and, when present, the session ID. Both end with the family. A logout in progress uses a separate key without a family suffix. It ends at completion or token expiry. | `None` |
| `ProviderTokens` | The [sealed grant](provider-api.md#request-provider-api-access) of one link version. A refresh first replaces it with a reservation, which keeps the refresh token. Each replacement ends the previous version in the journal. | `None` |
| `AccountLink` | A provider link in the sign-in methods of an account: the issuer and the subject, under the prefix of the method generation of the account, so a full recovery ends it. It has no end ([Link provider identities to accounts](provider-sign-in.md#link-identities-to-accounts)) | `None` |
| `Budget` | The sum of the committed charges of one window of the budget of one permission of a grant. Its key is a digest of the grant, the permission, the unit, the window, and the start of the budget, then the start of the window. Each charge reads it at its version, or its absence, and writes the next version. It ends with its window, and it is not an anchor, so a restore can give a lower sum ([Set a budget](budgets.md#set-a-budget)) | `None` |
| `Hold` | The hold of the budget of one operation whose effect commits in a store of the application: its facts, the key of its window record, and its settlement. Its key holds a digest of the operation identity. An open hold has no end, and a settled one ends after the retention of the outcome records. It is not an anchor, so a restore can lose it or give an earlier settlement: the replay floor then refuses each charge of its window ([Hold a budget for an effect in your store](budgets.md#hold-the-amount-for-an-effect-in-your-database)) | `None` |
| `OpenHold` | The entry of one open hold under one grant that it counts in, with the data of its `Hold` record. Its key holds the key of the grant, then the key of the hold. It has no end: the settlement of the hold removes it ([A revocation waits for each open hold](budgets.md#wait-for-open-holds-after-a-revocation)) | `None` |
| `Tuple` | A record of a stored policy, such as a tuple or a link of [`rsauthnz-policy`](policy.md#record-forms). A decision reads it by its key. Its key can name a record again after a removal. It is not an anchor: a restore keeps no record of the kind from after its snapshot, and brings back no removed one | `None` |
| `Tile` | 256 hashes of the log of [receipts](receipts.md), side by side. An append writes a complete tile one time. It ends after each audit record that it covers | `None` |
| `Activity` | One change of the access of an account. Its key holds a digest of the account, then the complement of the time. It ends after 90 days, or with the erasure of the account ([Show the activity of an account](accounts.md#show-the-activity-of-an-account)) | `None` |

`consumption()` states what the consumption of a one-use record pays for. The restore journal records a
consumption that pays for an anchor, and a restore completes it when it is in doubt. A consumption that pays for
nothing has no journal entry, and a restore ends each pending record of its kind.

## Policy records

The current policy version of an owner is a record in the store, so the commit checks a policy dependency in the
same atomic step as each other dependency. `store::policy_key(&owner)` gives the key of the policy record of the
owner: `Kind::Policy` with the SHA-256 digest of the canonical CBOR form of the owner. The digest keeps the key short,
because an owner identifier can be longer than a key.

A policy change is a commit like each other transition. Its proposal reads the policy record at its current version,
or as absent for the first policy of the owner. Then it writes the record at the new version, which is later. After
that commit, each proposal that read the earlier policy version conflicts.

The record of a compiled policy holds only its version. The record of a [stored policy](policy.md#record-forms) holds
its rules, and it is an anchor of the authority, so a restore keeps the current rules.

## Audit and outcome records

The commit writes the audit and the outcome record of its proposal as records. The key of the outcome record is
`Kind::Outcome` with the operation identity, so `Store::read` finds it. The key of the audit record is its position in
the [audit log](#read-the-audit-log). Only the commit writes them: `proposal.write` gives `transition::Error::Change`
for a change of an audit or an outcome record.

`store::outcome_record(&proposal)` gives the key and the record of the outcome. The record form is the request
binding of `proposal.operation()`: 32 bytes. `Store::outcome(&id)` reads this record, and
`store::outcome_of(&id, &record)` gives its `transition::Operation`. A record in another form gives `None`.

`store::audit_record(&proposal)` gives the audit record: the CBOR array
`["rsauthnz.store.audit.5", actor, owner, action, time, keys, cost, state, events]`:

- `actor` and `action` are the canonical CBOR forms of `audit.actor` and `audit.action`.
- `owner` is the canonical CBOR form of the human owner of an agent actor (`proposal.owner()`). It is null for a
  human, a workload, and the enrollment request of an agent, which has no owner yet. Only rsauthnz sets it, from the
  identity record of the agent ([Check the request of an agent](grants.md#check-each-request)).
- `time` is `[estimate, bound, source]` of the reading `audit.time`. The estimate and the bound are
  `[seconds, nanoseconds]`, and the bound is null when it is unknown. The source is 1 for the system clock, 2 for the
  caller, and 0 for another source.
- `keys` is the key of each change of the proposal, in order.
- `cost` is `[unit, cost]` of an operation that charges a budget (`proposal.cost()`), with the canonical CBOR form of
  the unit. It is null for each other operation.
- `state` is the changed authority, in order: `[key, version, data]` for each write of a grant, policy, or tuple record,
  `[key, version, null]` for each write of an agent record, whose data can name a person, and `[key, null, null]` for
  each end of one. `store::audit_state(&record, limits)` reads the audit time
  and this state back ([Who had access at a time](grants.md#find-who-had-access-at-a-time)).
- `events` is each [security event](events.md) of the commit: the number of its type, then the name and the text of each
  member. The number is the place of the type in `event::TYPES`, from 1, or 0 for a verification.

The binding writes both records with `store::retained`, which sets the end of each one to the estimate of `audit.time`
plus its retention, or to `Duration::MAX` when the sum is past it. A store that keeps coarser times rounds the end up,
by at most one second.

## Read the audit log

The audit log (`Kind::Audit`) holds one record for each commit, in the order of the commits. A commit that starts after
another one returned comes after it, also across a start, a restore, and a move to another store. Two commits that run
at one time can take one number, and their operation identities then order them. No commit waits for the order.

`store::settled(&mut store, cursor, limit)` reads one page of the log after a cursor. Keep the key of its last record as
the next cursor, in the store or outside it. A reader that keeps its cursor skips no record:

- A commit in flight can land before a record that is visible already. Thus the read stops at the settled mark of
  `Store::settle(cursor)`: no commit can land at or before that mark any more. A driver that commits nothing delays it
  by nothing.
- `Settled::gap` is true when the store holds the record of the cursor no more, because its retention ended or a restore
  lost it. Records after it can be lost too, so read the current state again, then go on with the page.

Take the first cursor of a new reader from `Store::settle(None)`, or read from the first record with `None`. The [audit
order model](../../models/audit-order/README.md) checks these rules, and the conformance case `AuditLog` checks a
binding.

## Effect intents

The commit writes each intent of a proposal as a record of `Kind::Intent`. `store::intent_records(&proposal)` gives
them: the key of each one is its operation identity and its index, and its record holds `intent.version()` and the
CBOR form `intent.to_cbor()`.

After a crash, a worker finds each intent with bounded range reads of the prefix `Kind::Intent.key(&[])`
(`Store::range(&prefix, after, limit)`), a read after the other, and reads each one back with `Intent::from_cbor`. A change of the state of an intent is a commit: the
proposal reads the record at its version, and writes the intent at the version of its new state, which is later. After
the worker observes the end of the call, a commit ends the record (`Change::End`).

An intent of `Effect::Journal` belongs to the commit driver: it names the anchors whose creation entry the journal
still owes. A worker skips it.

## Range reads

A range read gives the records of one key prefix in key order. It reads only the keys of the prefix, so an ordered
index serves it without a scan of other records. The core reads these prefixes:

| Prefix | Records | Reader |
| --- | --- | --- |
| `Kind::Intent.key(&[])`: the kind byte | The effect intents | The driver at each activation, and a worker after a crash |
| `Kind::Intent` and an operation identity | The intents of one operation, and of each longer identity that starts with it | The driver at a lookup, a recovery, and the help of an owner turn |
| `Kind::Turn.key(&[])`: the kind byte | The held owner turns | The driver at each move of the mark |
| The kind byte of `Kind::Administrator` and the SHA-256 digest of a local authority: 33 bytes | The administrator bindings of the authority | The report, the issue, and the unlink of a [local authority](local-authority.md), and its open after a restore lost its record |
| That prefix and the SHA-256 digest of the authority and an administrator: 65 bytes | The bindings of the administrator | The bootstrap, the challenge, and the recovery of a credential of a [local authority](local-authority.md) |
| `Kind::Credential` and the current passkey prefix (33 bytes) | Current passkeys of one account and passkey site | [Manage passkeys](accounts.md) |
| `Kind::ProviderSession` and a subject or session ID digest for the issuer and client (33 bytes) | At most 16 entries per read, including one to detect another page | [Back-channel logout](provider-sign-in.md#accept-a-signed-logout) |
| `Kind::ProviderTokens` and the digest of the current method generation (33 bytes) | Up to 16 provider grants of one account | [Full recovery](provider-sign-in.md#link-identities-to-accounts) |
| `Kind::AccountLink` and the digest of the current method generation (33 bytes) | Current provider links of one account and passkey site | [Link provider identities to accounts](provider-sign-in.md#link-identities-to-accounts) |
| `Kind::Credential` and the device prefix for the issuer, account, and recovery number (33 bytes) | Connected account CLIs | [List and disconnect a CLI](cli.md#list-and-disconnect-a-cli) |
| `Kind::AccountState` and the 32-byte scope | Newest account recovery revision or newest passkey or CLI enrollment revision | [Recover](recovery.md#recover) and [enroll a CLI](cli.md) |
| `Kind::AccountState` and the digest of the passkey site (33 bytes) | The pending deletions of the site | [Erase an account](accounts.md#erase-an-account) |
| `Kind::Activity` and a digest of an account (33 bytes) | The changes of the access of the account, the newest first | [Show the activity of an account](accounts.md#show-the-activity-of-an-account) |
| `Kind::Session` and the 16-byte locator | Browser sessions of the current account revision | [List sessions](sessions.md#sign-out-list-and-revoke) |
| `Kind::Grant` and the 16-byte locator of the authority and the owner | The agents and the grants of an owner | [The active-access page](grants.md#show-the-active-access) |
| `Kind::OpenHold` and the key of a grant (33 bytes), or its first 16 bytes, the locator of the owner | The open holds of a grant, or of each grant of an owner | [The acknowledgement of a revocation, a change, or a stop](budgets.md#wait-for-open-holds-after-a-revocation) |
| `Kind::OpenHold.key(&[])`: the kind byte | The open holds of the site | [The acknowledgement of a policy change](budgets.md#wait-for-open-holds-after-a-revocation) |
| `Kind::Issuer.key(&[])` and `Kind::Workload.key(&[])`: the kind byte | The workload issuers and registrations | The issue of a [trust snapshot](trust-snapshots.md) |
| `Kind::Audit.key(&[])`: the kind byte | The audit log | `store::settled` and each expiry pass |
| `Kind::Audit` and a position (17 bytes) | The commits that took the position | The [receipt](receipts.md) of a commit |
| The kind byte of each kind of `export::Form::Record` | Each record of the kind | An [authority export](export.md), after the cut-over closed the store |

Recovery keys end with the bitwise complement of the big-endian revision number. A range of one record gives the newest revision.
The first recovery also writes a permanent marker for revision zero. Each later recovery replaces the previous revision with a new key.
Restore can therefore complete a second recovery from a snapshot before either one.
A recovery also writes a pending deletion. The next commits of the site delete the sessions and the CLIs of the previous
revision, and after a full recovery its passkeys and provider links.
Full recovery selects a new method generation, so a new passkey prefix and a new provider link prefix. Stored public keys and
provider links under an earlier prefix cannot sign in.

`kind.prefix_bytes()` gives the bytes of the shortest prefix that the core reads of each kind, or `None` for a kind
that it reads with no range: 33 for `Credential`, `AccountLink`, `ProviderTokens`, `ProviderSession`, `AccountState`,
`Administrator`, and `Activity`, 17 for `Grant` and `Session`, and 1, the whole kind, for `Intent`, `Turn`, `Issuer`,
`Workload`, `OpenHold`, and `Audit`. No range read of the core reads a shorter
prefix, except an authority export, which reads each kind whole. A store that partitions its keys can use the first
`prefix_bytes` bytes of each key of a kind as its partition key, and the whole key for a kind with `None`. Then each
range read of the core reads one partition, except an export. A binding can also spread a kind with 1 over more
partitions, read each one in turn, and merge them in key order. Except for the audit log, these reads are rare: an
activation, a move of the mark, the issue of a trust snapshot, and a policy lookup.

## The replay insert

`Store::insert_replay(&insert)` accepts the signature of one HTTP request once ([Sign the requests of an
agent](http-signatures.md#the-replay-store)). It is one atomic step, with no audit record, no outcome record, and no
commit driver, so the requests of many agents insert at the same time. In that step, in this order, the binding:

1. Reads the replay floor record (`store::floor_key()`). When `insert.admits(floor, instance)` does not hold for it and
   the current instance number, it gives `Inserted::Floor`. The driver publishes that floor after cleanup, reconciliation, and the final journal sync.
2. Gives `Inserted::Present` when a record has `insert.key()`: the signature is a repetition.
3. Counts the records of `Kind::Signature` in the shard of `insert.key()` and the records of `insert.share()`. When
   `signatures.admits(records, share)` does not hold, it chooses one ended record where `store::reclaim` gives, as the
   commit does. It gives `Inserted::Full` if no eligible record exists or its removal cannot make room.
4. Reads its clock. When `store::expired(Some(insert.deadline()), reading)` holds, it gives `Inserted::Expired`. A
   binding with `Clock::Record` gives it when its clock record is at or after `insert.deadline()`.
5. Removes the record of step 3, if any, writes `insert.record()` at `insert.key()`, makes both durable, and gives
   `Inserted::Accepted`. Each other result removes nothing.

A share at its limit can accept the next insert as soon as one record ends. A restored share above its limit can
need an expiry pass before an insert fits.

When contention aborts the transaction, return `Inserted::Conflict` only after the store confirms that this attempt wrote nothing.
The binding can keep serving. If the reply was lost, return a primitive error and stop the binding.
The insert outcome is unknown. The verifier refuses the request and releases no evidence.

## Expiry

A record expires after the `end` of its write (`transition::Change::Write`). The binding sets the end of each audit
and outcome record from its retention. Expiry goes forward in bounded passes. Each pass reads candidates and removes
them in two primitives, so an index of the ends that lags the commits can serve the first one:

- `Store::candidates(kind, before, limit)` gives the keys of at most `limit` records of `kind` whose end is before
  `before`, in any order. It can give the key of a record that a commit extended or removed after the index saw it.
  It gives each candidate that the store held at its latest start, unless it gives `limit` keys, because a restore
  removes the pending records of the kinds that pay for no anchor with it ([Restore](restore.md)).
- `Store::remove(&keys, before, instance)` compares the instance and the current end of each record in the step that
  deletes it. A record that a commit extended after its selection stays. Deletions in one call need not be one atomic
  write.

This example is also the example of
`rsauthnz::store::expire`, and `cargo xtask test` compiles it:

```rust
use core::num::NonZeroUsize;

use rsauthnz::store::{self, ExpiryError, Instance, Progress, Store};
use rsauthnz::time::Reading;

/// At most 100 records of each kind in one pass.
const LIMIT: NonZeroUsize = NonZeroUsize::new(100).unwrap();

/// Removes each ended record, one bounded pass after the other.
async fn expire_all<S: Store>(binding: &mut S, now: Reading, instance: Instance) -> Result<(), ExpiryError<S::Error>> {
    while store::expire(binding, now, LIMIT, instance).await? == Progress::More {}
    Ok(())
}
```

Capture `driver.instance()?` when scheduling cleanup. Pass that instance through every page of the job.
If a pass returns `ExpiryError::Superseded`, stop the job. Earlier pages can have completed.

One pass of `store::expire(binding, now, limit, instance)` reads the candidates of each kind that can end
(`kind.ends()`), and removes them in one `Store::remove` call when there are any. No call goes to the pair records and
the account links of providers, the replay floor, the intents, the policy records, the mark record, the records of local
authorities, the issuers, the workload registrations, the account states, the owner turns, the dead-version records, or
the name and account records, because their records have no end. Each pass removes at most `limit` records of each kind
whose end is before the earliest time of `now`, so a record that a check can still accept stays. The audit log ends in
its order: the pass removes a record at its start when that record and the next one ended. Thus a reader has the whole
retention of the next record to move its cursor. The newest record always stays, so the next commit takes the next
number. The pass gives `Progress::More` when a kind gave `limit` candidates and the removal removed at least one of
them. A page of candidates that commits extended removes nothing and ends the pass, so a lagging index does not keep the
loop of the host running. A reading with no known bound gives `ExpiryError::Time` and removes nothing. The host chooses
when to run each pass, and its cost class is `Mutate` ([Admit rsauthnz work](admission.md)).
