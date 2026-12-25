# Manage accounts

`rsauthnz::account` adds the account journeys to [passkeys](passkeys.md) and [sessions](sessions.md): the directory
of account names, an invitation that activates a new account, an additional passkey, the list, the rename, and the
removal of passkeys, and the fresh user verification that each sensitive change needs. Each operation proposes one
commit, and the storage binding of the application accepts it ([Propose a transition](transitions.md)).

For a site, start with [Manage the account](quickstart.md#manage-the-account): one `Auth` and its route set run each
journey below and its commit. This page gives the explicit path, on the same mechanisms.

## The model

- An **account name** (`Name`) finds an account, such as at a [recovery](recovery.md#recover). It has 1 to
  `ACCOUNT_NAME_BYTES_MAX` (254) bytes of ASCII letters, digits, `.`, `-`, `_`, `+`, and `@`, and `Name::new` folds
  each uppercase letter to lowercase. Thus `Alice@Example.com` and `alice@example.com` are one name, and an ASCII
  email address is a name. A name in another script refuses with `Error::Name`: write it in the display name, which
  takes text of any script, of 1 to `passkey::NAME_BYTES_MAX` (256) bytes.
- A **display name** and the **name of a passkey** show on pages, so each new one passes the [text
  check](parser-limits.md#text-shown-to-a-person): in NFC, with no bidirectional control or other character of the
  general category C. A sign-up, an invitation, a rename of the account, `set_display_name`, and a rename of a passkey
  refuse another one with `Error::Name`. The check applies one time, before the write. An added passkey and a recovery
  give the stored display name again and bound only its length. Thus an account also recovers at a server with earlier
  Unicode tables than the server that wrote the name.
- The **directory** is in the store. Each account has one **name record** (`Kind::Name`), whose key holds a tag of
  the name, and one **account record** (`Kind::Account`), with the user handle, the name, and the display name. The tag
  is HMAC-SHA256 under the **key of the names** (`passkey::Keys::names`), which an `Auth` derives from its site secret.
  Thus only the key can find an account by its name.
  The commit that makes an account claims its name: the finish of a sign-up
  ([Register](passkeys.md#register)) and the activation of an invitation. It reads the absence of both records, so
  two servers never give one name to two accounts. Both records are anchors of the restore journal, so a restore
  keeps each name that an acknowledged commit left, and it revives no name that a rename or an erasure ended
  ([Restore](restore.md)).
- An **invitation** lets one recipient activate one account. Its record (`Kind::Invitation`) holds the recipient
  account, its user handle, its name and display name, the issuer, and the action and the resource of the issuer. Its
  key is the SHA-256 digest of the CBOR form `["rsauthnz.invitation.2", authority, relying party ID, value]`. The **invitation value** is
  `INVITATION_BYTES` (32) random bytes, such as in the link that the issuer sends. The store keeps only the digest,
  so a read of the store gives no usable invitation. An invitation ends after its lifetime, at most
  `INVITATION_LIFETIME_MAX` (7 days).
- An **activation** registers the first passkey of the recipient and consumes the invitation in one commit. The
  invitation is the registration ceremony of the activation, so the activation writes no pending registration. Its
  challenge is 104 bytes: 32 random bytes, the time of its creation, the digest in the invitation key, and an
  HMAC-SHA256 tag of the three under the key of the relying party. It serves for `REGISTRATION_LIFETIME` (300
  seconds).
- A **sign-in method** of an account is a passkey or a provider link ([Link provider identities to
  accounts](account-linking.md)). A recovery code is no sign-in method.
- A **fresh user verification** (`Fresh`) is a session whose evidence has user verification and is at most
  `FRESH_MAX` (300 seconds) old. A **sensitive change** needs one: an additional passkey, the removal of a passkey,
  a new recovery code ([Recover an account](recovery.md#make-a-recovery-code)), the approval of a CLI ([Enroll the CLI
  from a browser](cli.md#enroll-the-cli-from-a-browser)), the link and the unlink of a provider identity, the end
  of another session of the account, a new account name ([Rename an account](#rename-an-account)), and the
  [erasure](#erase-an-account) of the account. The [export](#export-an-account) of the account needs one too. The rename
  of a passkey, a new display name, and a sign-out need none.

## Find an account

- `rp.find(&mut store, &name)` gives the `Account` whose name is `name`, or `None`, from two keyed reads.
- `rp.account(&mut store, &account)` gives the `Account` of an account identifier, such as the account of a session,
  from one keyed read. `None` is an account that is not in the directory. `rename_account` refuses it with
  `Error::Account`.

An `Account` gives its `account()`, its `handle()`, its `name()`, and its `display_name()`. `account.user()` gives the
`User` of a ceremony of the account, such as an additional passkey or a recovery.

## Issue an invitation

1. The issuer signs in, for example with a passkey, and the application has the `Evidence` of the sign-in.
2. Draw an account identifier and a user handle for the new account (`UserHandle::random`). Draw both at random, so
   two servers never draw one.
3. Refuse a name that an account holds: `rp.find(&mut store, &name)` gives `None` for a free name. The activation
   claims the name, so this read only gives the issuer an early answer.
4. Check the issuer: `authz::check(&evidence, action, resource, &policy, now)` gives the `Checked` scope of the action
   on the resource, such as `acme:team.invite` on `acme:team-1`. For a policy that reads records, use
   `authz::check_stored(&mut store, …).await` ([Authorize an operation](authorization.md)).
5. Call `rp.invite(&checked, &invite, now, &mut random, &mut driver)`. `invite` is an `Invite`: the `recipient`
   account, its `handle`, its `name` and `display_name`, the `action` and the `resource` of the scope, and the
   `lifetime`. A scope of another action or resource refuses with `passkey::Error::Authorization(Refusal::Scope)`. The
   proposal reads the scope (`checked.gate`), and its deadline is the deadline of the scope.
6. Submit the proposal with its plan. Only the accepted commit releases the invitation value:
   `receipt.artifact()`. Encode it with base64url, and send the link to the recipient.
7. After a lost response, issue again. The receipt of a lookup has no artifact, and the earlier invitation ends
   unused.

## Activate an invitation

1. The recipient opens the link. The page posts the invitation value to the options path of the server, for example
   with the `register` function of the [browser adapter](browser-adapter.md#register).
2. Call `rp.activation_options(&mut store, &value, now, &mut random)`. The options hold the names of the
   invitation. The call reads the invitation. It refuses with `Error::Activated` when the account has a passkey: an
   authenticator would replace that passkey. It refuses with `Error::Taken` when another account holds the name. It
   writes nothing. Send the options with `rsauthnz_http::json`.
3. The browser sends `credential.toJSON()`. Check the request with `site.json_change`, and read the body with
   `Response::parse`.
4. Call `rp.activate(&mut store, &response, &policy, now, &mut driver)`. It checks the tag and the lifetime of the
   challenge before any read. Then it reads the invitation of the challenge, checks that its recipient has no passkey,
   and checks the response as a registration does. The policy must still
   permit the action of the issuer on its resource: an issuer that lost the authority refuses with `Error::Issuer`.
   It gives an `Activation`: `account()`, `credential()`, `action()`, and `resource()`.
5. Call `activation.propose(&reads)` with the reads of the decision of the application, and submit the proposal with
   its plan. The commit reads the invitation at its version and the policy version, ends the invitation, writes the
   credential record, and claims the name of the invitation. Its deadline is the earliest end of the challenge, of the invitation, and of the permit of
   the issuer.

The operation identity is a digest of the invitation key and the credential key. Thus the same response again gets
the receipt of the first commit. Two passkeys for one invitation are two operations: one commits, and the read of the
invitation makes the other conflict. After the commit, each activation and each new options of the value refuse with
`Error::Invitation`. After a lost response, look up the operation of the proposal (`proposal.operation()`).

The plan names the passkey as a sign-in method of the account, and the name records as anchors. So a restore from a
snapshot before the commit completes an activation that a crash left in doubt, once, before the store serves, and the
account has its sign-in method and its name ([Restore](restore.md)). The account signs in with that passkey as each account does ([Sign
in](passkeys.md#sign-in)).

## Fresh user verification

1. The account signs in again, and the new session replaces the current session of the browser:
   - with a passkey: `sign_in.open(&sessions, Some(&access), &mut random, &mut driver)` ([Sign
     in](passkeys.md#sign-in)). The new session holds the evidence of the assertion, with its time and its user
     verification.
   - with a provider, for an account that has a provider link: a sign-in whose start asked for a `max_age` of at most
     `FRESH_MAX`, such as `Some(Duration::ZERO)`, with `Some(&access)` as `replaces` ([Sign in or sign
     up](account-linking.md#sign-in-or-sign-up)). The provider authenticated the person within `max_age`, plus
     `CLOCK_SKEW_MAX` (60 seconds), before the callback. A provider sign-in with no `max_age`, or a longer one, has no
     user verification.
2. On the request of the change, check the session (`sessions.check`), and call
   `Fresh::check(&access, max_age, now)`. `max_age` is at most `FRESH_MAX`: an application can make the window
   shorter, never longer. The check refuses with `account::Error::Stale` when the evidence has no user verification,
   or when its earliest time is `max_age` or more before the latest time of `now`.
3. Give the `Fresh` to the sensitive change. For an application proposal, call `fresh.gate(&mut proposal)?`.
   The commit checks the account revision and session version. Account recovery, revocation, or a
   renewal of the session makes it conflict. Its deadline is `fresh.deadline()`: the time of the verification plus
   `max_age`, or the end of the session when that is earlier. A commit after the deadline refuses with
   `transition::Error::Expired`.

After `Error::Stale`, `passkey::Error::Fresh`, or `session::Error::Fresh`, the recovery is `Recovery::Verify`. The
HTTP binding answers `403 Forbidden` with `{"recovery":"verify"}`, and the page signs in again and starts the change
again ([HTTP binding](http-binding.md)).

## Add a passkey

Run the registration of [Register](passkeys.md#register) with `Decision::Add(&fresh, &reads)` at the start and at
the finish. A `Decision::SignUp` of an account that has a passkey refuses with `Error::Fresh`, at the start and at the
finish. The finish reads the passkeys of the account again, so a passkey that another ceremony added in the meantime
also needs the verification. The verification must hold at the commit of the finish: after `Error::Fresh` or an
expired commit, verify the user again and finish again. The pending registration stays until its end.

## List and rename passkeys

- **List:** `rp.passkeys(&mut store, &handle)` gives each `account::Passkey` of the account, from one range read of
  at most `CREDENTIALS_MAX` (32) records. Each one gives its `key()`, its `account()`, and its `credential()`: the
  ID, the algorithm, the signature counter, the backup state, the `name()`, and the facts that name it on a page
  ([Names on the account page](#names-on-the-account-page)).
- **Rename:** `rp.rename(&access, &passkey, name, now, &mut random, &mut driver)` proposes the name `name` (1 to 256
  bytes) of a listed passkey of the account of `access`. It needs no fresh user verification. The commit reads the
  session and the credential record at their versions, so a sign-in that advanced the counter makes it conflict: list
  again. A passkey of another account refuses with `Error::Credential`.

## Names on the account page

The owner tells each passkey and each session apart with no name to type. A passkey shows, in this order, the name
that the owner gave it, the name of its provider, or the client label and the day of its registration:

| Value | Source |
| --- | --- |
| `rp.provider(credential.aaguid())` | The name of the provider of the AAGUID of the registration, such as `"Apple Passwords"` or `"Google Password Manager"`, or `None` for 16 zero bytes or an AAGUID that the table does not have |
| `credential.client()` | The client label of the registration, such as `Chrome on macOS` (`rsauthnz::client::Client`, which `Display` writes) |
| `credential.created()` | The time of the registration, in seconds since the Unix epoch |
| `credential.used()` | The start of the UTC day of the registration or of the last sign-in. A sign-in writes it only when the day changes, in the commit that exists |
| `credential.backup()` | `Backup::BackedUp` for a passkey that its provider syncs, such as a passkey in Apple Passwords |

A session shows `session.client()`, the client label of its sign-in, `session.started()`, and `session.issued()`, its
last use within half the idle time. A session check still writes nothing.

The table `rsauthnz::passkey::PROVIDERS` holds the common providers of the community list
[passkey-authenticator-aaguids](https://github.com/passkeydeveloper/passkey-authenticator-aaguids). To replace it,
give a table of `Provider { aaguid, name }` to `rp.with_providers(&TABLE)`, or to `Auth::builder(…).providers(&TABLE)`.
Each name must pass the [text check](parser-limits.md#text-shown-to-a-person), or the call refuses with `passkey::Error::Name`.

The HTTP binding derives the client label from the `User-Agent` field of each ceremony request:
`Client::from_user_agent(bytes)` reads at most `client::USER_AGENT_BYTES_MAX` (1024) bytes. A label is one browser and
one operating system of a closed set. A field that names none gives `Client::UNKNOWN`. A record keeps only the label,
never the text of the field. On the explicit path, give the label to the ceremony input before its check:
`passkey::Response::with_client`, `passkey::Assertion::with_client`, or `oidc::SignIn::with_client`.

## Remove a passkey

Call `rp.remove(&mut store, &fresh, &passkey, now, &mut random, &mut driver)` with a listed `passkey`, and submit
the proposal with its plan. The commit ends the credential record of the passkey. It reads another sign-in method of
the account at its version, a passkey or a provider link, so two removals of the last two sign-in methods cannot both
commit. The plan holds each sign-in method of the account, and the commit driver refuses the removal of the last one
that the restore journal records as live.

The commit also writes the **removal mark** of the passkey (`Kind::Removal`), which ends after
`REMOVAL_MARK_LIFETIME` (400 days). A provider that no Signals call reached still offers the passkey. Until the mark
ends, a sign-in with it refuses with `Error::Removed`, whose recovery is `Forget`, so the provider can forget it. A
passkey that the store never held refuses with `Error::Credential`: its registration finish can come late, so the
provider keeps it. Each commit that writes a passkey reads its removal mark as absent, so a removed passkey never
registers again. A recovery ends passkeys with no mark ([Recover](recovery.md#recover)).

The removal of the last sign-in method refuses with `Error::Transition(transition::Error::LastAnchor)`, also when the
account has a [recovery code](recovery.md): a recovery code is no sign-in method. An account whose provider link stays
can remove its last passkey. A removal ends no session. To end the sessions of
a lost device, list them and end each one with `Revoker::Fresh` ([Sign out, list, and
revoke](sessions.md#sign-out-list-and-revoke)).

Add the reads of the decision of the application to a removal or a rename with `proposal.read` before the submission.

## Rename an account

1. Check the session of the request (`sessions.check`), and read its account: `rp.account(&mut store, &account)`.
2. For a new display name alone, call `rp.set_display_name(&access, &account, display_name, now, &mut random, &mut
   driver)`. It needs only the session. The commit reads the session and the account record at their versions.
3. For a new name, call `Fresh::check`, because the name finds the account at a [recovery](recovery.md#recover).
   Without it, a stolen session can rename the account and hide it from the recovery of its owner. Then call
   `rp.rename_account(&mut store, &fresh, &name, display_name, now, &mut random, &mut driver)`. It refuses with
   `Error::Taken` when an account holds the name, also the account itself. The commit consumes the earlier name
   record, and writes the new name record and the account record. Another account can claim the earlier name after
   the commit.
4. Submit the proposal with its plan. A commit that another rename or claim of one of the names overtook conflicts:
   read the account again.
5. On the page, call `signalRenamed({ rpId, userId, name, displayName })` of the [browser
   adapter](browser-adapter.md#keep-the-password-manager-in-step). `userId` is the user handle as base64url. Also call
   it at each sign-in, so a provider on another device learns the new names.

One change of a name runs at a time, and one change of an account: the commit driver takes the turn of each name and
of the account. Under these turns and before its journal entry, it reads the new name, so a name that another account
took first makes the rename conflict with no entry. Thus a crash never leaves a rename in doubt toward a taken name,
and a restore completes each rename that a crash left in doubt. A new display name alone writes no journal entry, so a
restore can give an earlier display name.

## Show the activity of an account

The activity gives each change of the access of an account, the newest first, so the person finds a change that they did
not make. `auth.activity(&access, after)` gives a page of at most 64 changes, and the key after which the next page
starts. In the page, call `activity()` of the [browser adapter](browser-adapter.md#the-short-path):

```json
{"activity":[{"action":"rsauthnz:passkey.sign-in","time":1800000000,"client":"Chrome on macOS","agent":null}],"next":null}
```

- `time` is in seconds since the Unix epoch.
- `client` is the browser of the session that made the change. It is `null` for a change that no session of the account
  made, such as a sign-out at the provider.
- `agent` is the identifier of the agent that the change concerns, as in `agents()`, or `null`.
- `action` is the action of the [audit record](storage.md#audit-and-outcome-records) of the change:

| Action after `rsauthnz:` | Change |
| --- | --- |
| `passkey.sign-in`, `oidc.sign-in` | A sign-in with a passkey, or with a provider |
| `session.revoke`, `session.reuse`, `oidc.logout` | The end of a session: by the person, after a second use of an old cookie, or by the provider |
| `passkey.register`, `invitation.activate`, `passkey.remove` | A new passkey, or the end of one |
| `oidc.sign-up`, `oidc.link`, `oidc.unlink` | A new provider link, or the end of one |
| `recovery.issue`, `recovery.use` | A new recovery code, or a recovery |
| `cli.bind`, `cli.disconnect` | A new CLI, or the end of one |
| `agent.enroll`, `agent.pair`, `agent.workload`, `agent.child`, `agent.rotate` | A new agent, an approved workload, a new child of an agent, or a new key |
| `agent.revoke`, `agent.child.end`, `agent.stop`, `bridge.reuse` | The end of an agent, of a child, or of each agent, or the end of a client after a second use of its token |
| `grant.issue`, `grant.change`, `grant.revoke`, `bridge.approve`, `bridge.token` | A grant of an agent, or of an OAuth client that the person or the policy approved |
| `approval.approve`, `approval.deny` | The decision on a request of an agent |

`passkey.sign-in` and `approval.approve` have the suffix `.possible-clone` when the signature counter shows that the
passkey can be a [copy](passkeys.md#sign-in). Show an action that the page does not know as its text.

The commit of a change writes its record, so the activity holds each change that committed and no other one. A request of
an agent, a renewal, and a new name write none. A record ends after `account::ACTIVITY_LIFETIME` (90 days), or with the
erasure of the account. A restore gives the activity of its snapshot. For a longer history, read the audit log.

## Export an account

`auth.export_account(&access, &account, after)` gives one page of the data that the site holds about the account: its
passkeys, provider links, CLIs, sessions, agents with their grants, and [activity](#show-the-activity-of-an-account). It
needs a [fresh user verification](#fresh-user-verification). Start with `None`, and then give the `next` of the page
before. In the browser, `exportAccount()` of the [browser adapter](browser-adapter.md#the-short-path) gives each page in
one object.

An export holds no secret and no digest of one. On the explicit path, read the same lists: `rp.passkeys`, `rp.links`,
`authority.account_clis`, `sessions.list`, and `grants.list`.

## Erase an account

`auth.erase_account(&access, &account)` erases the account of the session for good. It needs a [fresh user
verification](#fresh-user-verification). In the page, call `eraseAccount(name)` of the [browser
adapter](browser-adapter.md#the-short-path).

1. One commit ends the account: its name, sign-in methods, recovery code, sessions, CLIs, agents, and grants. Another
   person can then take the name.
2. More commits delete the records of the account, before the answer. When a crash stops them, the next requests of the
   site continue.

After a lost response, load the session: an erased account has none. A restore from an earlier snapshot applies the
erasure again. A sign-in with an erased passkey refuses with `Error::Removed`, so its provider forgets the passkey. An
open [hold](grants.md#hold-a-budget-for-an-effect-in-your-store) of an agent can still commit its effect until your
application settles it.

These places keep data of the account:

| Place | Data | Until |
| --- | --- | --- |
| The [audit log](storage.md#audit-and-outcome-records), and the [receipts](receipts.md) that an auditor holds | The identifier of the account, and the grants of its agents. | The end of their retention |
| The [restore journal](restore.md#what-the-binding-keeps), and each snapshot of the store | Each record of the account from before the erasure | You delete them |
| Open ceremonies, enrollments, and approvals | Names and public keys | Their deadline, at most 24 hours |
| The [holds](grants.md#hold-a-budget-for-an-effect-in-your-store) of its agents | The identifiers of the account and of the agent, and the amount | Your settlement, and then the retention of the outcome records |
| Your application | Its own records, and the tuples of a [stored policy](policy.md) | You delete them |

On the explicit path, make an `account::Records` from the parts of the site:

1. Submit the proposal of `records.erase(&mut store, &fresh, now, &mut random, &mut driver)` with its plan. After a lost
   response, look up its operation.
2. Submit the proposal of `records.purge(&mut store, Some(&handle), now, &mut random)`. Do this again until it gives
   `None`. Each commit ends at most `ENDS_MAX` (32) records.
3. On each server, also submit the proposal of `records.purge(&mut store, None, now, &mut random)` about once in each
   second. It continues a deletion that a crash stopped, and it deletes what a [recovery](recovery.md#recover) ended.

Never give the identifier of an erased account to another account.

## Example

This example is also the example of the `rsauthnz::account` module documentation, and `cargo xtask test` runs it. It
asks for the options of an activation on the memory binding of `rsauthnz-conformance`. A value that is not an open
invitation refuses after one keyed read. An issue needs the evidence of a signed-in issuer, and a finish needs a
browser and an authenticator.

```rust
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;

use rsauthnz::account::INVITATION_BYTES;
use rsauthnz::id::Id;
use rsauthnz::limits::Limits;
use rsauthnz::passkey::{Error, Failure, Keys, RelyingParty};
use rsauthnz::store::driver::Driver;
use rsauthnz::store::{Profile, Store};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rscrypto::ChaCha20Rng;

/// The output of a future of the memory binding, which is ready at its first poll.
fn ready<T>(future: impl Future<Output = T>) -> T {
    let Poll::Ready(output) = pin!(future).poll(&mut Context::from_waker(Waker::noop())) else {
        unreachable!("the memory binding does no I/O");
    };
    output
}

let now = Reading::new(Duration::from_secs(1_800_000_000), Some(Duration::from_secs(1)), ReadingSource::Caller);
let mut memory = Memory::new(Schedule::None);
let mut random = ChaCha20Rng::from_seed([7; 32]);
let mut driver = Driver::new(Profile::new(memory.declaration())?, Limits::default(), &mut random)?;
driver.start(now);
ready(driver.run(&mut memory))?;
let keys = Keys { challenges: [3; 32], names: [4; 32] };
let rp = RelyingParty::new(Id::new("acme", "auth")?, "app.example", "https://app.example", "Acme", keys, Limits::default())?;

// Bob opens the link of an invitation with a value that the store does not hold.
let refused = ready(rp.activation_options(&mut memory, &[1; INVITATION_BYTES], now, &mut random));
assert!(matches!(refused, Err(Failure::Refused(Error::Invitation))));
```

## Errors

The account operations of `RelyingParty` refuse with `passkey::Error` ([Errors](passkeys.md#errors)): `Fresh`,
`Name`, `Taken`, `Account`, `Invitation`, `Activated`, `Issuer`, `Lifetime`, `Authorization`, and `Credential`. The operations that
read the store return `passkey::Failure`. `Fresh::check` refuses with an `account::Error`:

| `account::Error` | Cause | Recovery |
| --- | --- | --- |
| `Stale` | The evidence of the session has no user verification, or it is older than the maximum age | `Verify`: sign in again with a passkey that replaces the session |
| `Replaced` | The identifier holds the replaced generation of its session | `Restart`: the next request holds the current identifier |
| `Window` | The maximum age is longer than `FRESH_MAX` | `Refuse` |
| `Time` | A reading has no bound, or a time overflows | `Refuse`: give a reading with a known bound |

The cost class of `invite`, `rename`, `set_display_name`, `Fresh::check`, and `Activation::propose` is `Parse`. The
cost class of `find`, `account`, `rename_account`, `activation_options`, `activate`, `passkeys`, and `remove` is
`Verify`. The cost class of `Records::erase` and `Records::purge` is `Mutate`.
Activation reads the invitation, recovery revision, and current passkey page.
Its finish also reads the enrollment revision. Listing reads the recovery revision and one passkey page. Removal reads one passkey page using fresh verification.
The application supplies the policy check. [Admit rsauthnz work](admission.md)

## Support

The tests on this Mac (macOS aarch64) run on the memory binding with the test authenticator of the passkey tests. They
cover one activation of an invitation, two concurrent activations, the claim of the name of an invitation, a policy
that no longer permits the issuer, an activation in doubt at a restore, and a dump of the store with no invitation
value. For the directory, they cover two sign-ups of one name on two servers, the held turn of a name, a rename that
frees a name for another account, a rename toward a name that another account took first, a restore from a snapshot
before each of these commits, and a sign-up in doubt at a restore. They also cover
an old and an unverified assertion, the deadline of a verification, the last passkey with a recovery value, two
concurrent removals, a rename, a sign-in with a removed passkey and its second registration, and the end of another
session. For an erasure, they scan each record of the store on the memory, file, and PostgreSQL bindings, also after a
restore and after a stop at each commit. The [web example](web-example.md) tests the rename of an account and a sign-in
with a removed passkey through its HTTP API. No real browser or authenticator has run an activation or a Signals call
yet.
