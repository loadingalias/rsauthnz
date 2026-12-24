# One name for each account, across renames and restores

Each account has one name, and the name finds the account at a recovery ([AUTH Application API], account names). The
name record has a key of the relying party and the name. After a rename, another account can claim the freed name, so
the key of a name repeats across owners. The authority-restore model checks the anchors of one owner. It has no key
that two owners hold in turn. `Directory.tla` checks that case.

## Promise

A restore keeps each name that an acknowledged commit left, and it never revives a name that a committed rename ended.
An account holds at most one name, and no restore leaves an account that held a name with none. A concrete failure: a
restore from an old snapshot gives a name to an account that renamed away from it, while another account holds it
now, or it completes one of two claims of one name, and not the one that committed.

## Model boundary

The store keeps one record for each name key: its owner and its version. Each operation takes its version from one
counter, in the order of the operations. That keeps the order that the stamps of the drivers keep for one key: each
new version is above the version that it replaces and above the dead version of its key. The authority-restore model
checks that no restore gives a stamp twice, and the [repeated-key model](../replica-commit/README.md#a-key-that-names-a-record-again)
checks that a new version is above each dead version. A crash stops each commit in flight (`Fencing.tla`).

| Action | Atomic event |
| --- | --- |
| Turns | An operation holds the turn of its account and of each name that it claims or consumes, from before its entry through its creation entry or its void. It starts only when no operation in flight holds one of these turns |
| `Claim` | A sign-up finish or an invitation activation of a new account. Under its turns, it reads its new name, and a present one makes it conflict with no entry. Its consumption entry is durable before the commit, and it records the name as an anchor of its transition. Each account claims once |
| `Rename` | A rename consumes the name that the owner holds at the version that it read, and pays for the new name. It reads its new name as a claim does |
| `Commit` | One conditional write: the new name is absent and above its dead version, a rename finds its earlier name at the version read, and a claim finds no name of its owner. The outcome record is part of the commit. A refusal writes its void first |
| `Create`, `Ack` | The creation entry follows the commit, and the acknowledgement follows the creation entry |
| `Snapshot`, `Crash`, `Start` | A start writes each missing creation entry of a commit, and voids the entry of each consumption that did not commit. It voids no entry that a restore applied |
| `Restore` | It installs a snapshot, ends each name that a rename entry consumed, applies the creation entries above the dead versions, and writes the missing creation entry of each commit that the snapshot holds, as the reconciliation of each start does. Then it completes each in-doubt consumption in journal order when its name is absent and its owner holds no name. A completion that does not commit leaves its value consumed |

The code keeps the owner check with the account record: one record at a key of the account, which each claim and
rename writes together with the name record. Its absence shows that the account holds no name. The passkey of a
sign-up is an anchor of one owner, which the authority-restore model checks, so this model holds only the name.

An erasure of an account needs no action of its own. It consumes the name of the account, and it pays for records at
keys that only this account has: its last revision and its pending deletion. Thus it is a rename toward a name that no
other account can take, and the account starts no operation after it. The searches hold each such rename. `NoRevive`
then states that no restore gives the name back to the erased account. A claim of the freed name is a claim after a
rename.

## Results

| Profile | Constants | Result |
| --- | --- | --- |
| `Directory.cfg` | Two owners, three keys, five operations, two starts, two snapshots | `NameKept`, `NoRevive`, `OneName`, `NoDoubtRefused`, and `NoZeroName` hold |
| `Directory.Ops6.cfg`, `Directory.Owners3.cfg`, `Directory.Starts3.cfg` | One bound raised by one each: six operations; three owners and four keys; three starts and three snapshots | The same properties hold |
| `Directory.Reclaim_reach.cfg` | As `Directory.cfg` | An account claims a name that a rename of another account freed |
| `Directory.DoubtCompleted_reach.cfg` | As `Directory.cfg` | A restore completes an in-doubt claim or rename |
| `Directory.NoJournal_bad.cfg` | A name that is no anchor | `NameKept` fails: a restore loses an acknowledged claim |
| `Directory.NoEnd_bad.cfg`, `Directory.NoEndOneName_bad.cfg` | A rename that writes no fact for its earlier name | `NoRevive` fails: a restore revives the earlier name. `OneName` fails: the account then holds both names |
| `Directory.NoNameTurn_bad.cfg` | A name that is no owner of turns | `NoDoubtRefused` fails: two claims of one name are in flight at a crash, and the restore refuses one of them |
| `Directory.NoRead_bad.cfg`, `Directory.NoReadRefused_bad.cfg` | An operation that does not read its new name under its turns | `NoZeroName` and `NoDoubtRefused` fail: a rename toward a name that another account took first is in doubt at a crash, and the restore leaves the account with no name |

The declared bounds reach each named failure. The base bound has two snapshots, so a restore can install a snapshot
of a history that an earlier restore abandoned: the failure of the repair in [Decisions](#decisions) needed one.
`Symmetry` permits each permutation of the owners and of the keys, because no
action names one of them. Each `_bad` profile still fails, and each `_reach` profile still reaches its target, under
it.

## Decisions

The first design of the directory missed three rules, and the searches found each one. Two more decisions follow
from them:

- A name is an owner of turns. Without it, two claims of one name can both be in flight at a crash. The store commits
  one, and the restore completes the other one, because it completes in journal order (`NoNameTurn_bad`).
- An operation reads its new name under its turns, before its entry. Without it, a rename toward a name that another
  account took first can be in doubt at a crash, and the restore leaves the account with no name (`NoRead_bad`).
- A completion needs no check of its own for the absence of its name. The name turn and the read keep the name of an
  in-doubt operation free until a restore: no other operation can claim it while the turn is held, and a snapshot that
  holds it from before shows its end in a fact. So that variant has no failure to find, and this model has no profile
  of it. The code keeps the check, because the driver gives each completion the absence of each anchor
  of its transition.
- No operation repairs an account with no name. An earlier design had one: it gave a name to an account that a
  restore left with none. A restore from a snapshot of an abandoned history then brought back a lost repair beside a
  later one, and the account had two names. The read under the turns removes the state that the repair served.

The six-operation search also found a gap of the model, not of the design. The first `Restore` wrote no creation
entry for a commit that its snapshot holds, which the reconciliation of the design writes at each start. A later
restore then saw such a commit in doubt again, after a rename of its account had consumed its name.

## Rust implementation

`src/account/directory.rs` holds the name record (`Kind::Name`, role `Role::Name`) and the account record
(`Kind::Account`, role `Role::Account`). The owner of the turn of a name record is its name, and a rename lists its
earlier name record in `Plan::held`, so it takes that turn too. `Kind::Name` repeats, and its consumption pays for an
anchor. In the check of a commit, under the held turns and before the end entry, the driver reads each record that
the change creates, and a present one gives `Outcome::Conflict` (`src/store/driver/commit.rs`). The driver gives each
completion the absence of each anchor of its transition, so the absence of the account record is the owner check. The
facts apply first, so the account record that an in-doubt rename replaces is absent at its completion
(`journal::restore`). A rename ends no sign-in method, so the last-anchor check passes it. The erasure is in
`src/account/erasure.rs`.

`tests/passkey/directory.rs` runs the claim race on two servers, the held turn of a name, a rename toward a taken name
before a crash, the rename that frees a name, the restore, and the in-doubt sign-up and rename.

## Evidence record

2026-11-29, this Mac (macOS 27.2.1, aarch64, 10 TLC workers), TLC2 Version 2026.11.15.002146 (rev: bc1b506), model
files `sha256:8c79eee893ced08280364615a70722b16529891223fa7a08d2f45d560eadadb4` (13 files). Each profile gave its
required result: the four searches passed with 0 states left on the queue, each `_bad` profile violated its one
property, and each `_reach` profile reached its target in less than 2 seconds.

| Profile | Distinct states | Time |
| --- | ---: | ---: |
| `Directory.cfg` | 6,165,711 | 3 min 10 s |
| `Directory.Ops6.cfg` | 55,316,270 | 30 min 31 s |
| `Directory.Owners3.cfg` | 39,236,566 | 33 min 9 s |
| `Directory.Starts3.cfg` | 55,726,497 | 51 min 55 s |

`Directory.Starts3.cfg` is the largest profile. It fits the budget of one hour on this Mac, which has fewer cores
than the 16 vCPUs of the budget host.

[AUTH Application API]: ../../docs/specs/authentication.md#application-api
