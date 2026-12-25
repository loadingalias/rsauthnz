# Check the design models

rsauthnz has TLA+ models of its authority and restore rules, in
[`models/authority-restore/`](../../models/authority-restore/README.md), and of agent grants and
operation approval, in [`models/grant-approval/`](../../models/grant-approval/README.md).

The [account recovery model](../../models/account-recovery/README.md) covers online operations that cross a
recovery commit and generation checks after restore.

The [replica commit model](../../models/replica-commit/README.md) checks the design for several application servers on one store.
It covers peer restarts, competing passkey removals, and an acknowledged revocation after restore.
Its [shared recovery checks](../../models/replica-commit/README.md#shared-recovery) cover abandoned commits, delayed journal writes, snapshot marks, and the stamps of several drivers.
Its [repeated-key check](../../models/replica-commit/README.md#a-key-that-names-a-record-again) covers a key that names a record again after its end.
Its [copy fence](../../models/replica-commit/README.md#copies-of-the-instance-number) covers a store that keeps the instance number in several copies.
The Rust driver keeps these rules for several servers on one store ([Run several servers on one store](servers.md)).

The [account directory model](../../models/account-directory/README.md) checks the name of each account across renames
and restores. A name can pass from one account to another, and a restore keeps each name that an acknowledged commit
left, revives no ended name, gives no account two names, and leaves no account with no name.

The [store clock model](../../models/store-clock/README.md) checks the deadline of a commit and of a replay insert at a
store that reads no clock in its write. While a driver raises the clock record in time, each late write refuses. When
every driver stops, a request in flight can land late, and the store still accepts each signature once. An insert at
a full share that removes an ended record in its own step keeps that property, and one that evicts a live record breaks
it.

The [audit order model](../../models/audit-order/README.md) checks the audit log of concurrent commits and a reader that
keeps a cursor. The reader gets each record, or a gap, across restarts, a restore, a move, and expiry. A reader that
goes to the last visible record skips a commit that lands later.

The lost-reply model checks when recovery can tell a caller to start a fresh operation.
It covers the race with a delayed first write, duplicate delivery, receipt expiry, and restore.
A status read leaves the operation open. [Lost-reply model and results](../../models/outcome-resolution/README.md)

The authority models check that after crashes, restarts, and restores from an older snapshot,
nothing that a committed change ended is valid again: no revoked passkey, no consumed one-use value,
and no reused stamp. They check that a restore adds no anchor whose commit did not complete,
and that each account and the authority keep their anchors. An erased account keeps none, and it stays
erased after each restore. A recovery value cannot justify the removal of the last sign-in method.
They also check recovery progress, the refusal of requests from an earlier store instance, and the
replay window. The models check the design, not the Rust code. Change the model when you change one
of these rules.

| Module | Checker | Check |
| --- | --- | --- |
| `Authority.tla`, `AuthorityCached.tla` | TLC | A complete search of authority and restore at declared bounds |
| `AuthorityInd.tla`, `AuthorityIndAnchors.tla`, `AuthorityIndProcess.tla` | Apalache | An inductive proof of every authority property, at the declared domains and with each domain raised by one (the anchor domains and the process domains in two groups): for any number of crashes, restarts, and restores over the operations and snapshots of those domains |
| `AuthorityRecovery.tla` | TLC | Recovery returns to service after crashes stop, with weak fairness for local recovery work, for one operation and at most one restore |
| `Fencing.tla` | TLC | The instance check refuses delayed old requests: two requests and one restart, then the raised bounds of three requests and two restarts |
| `Replay.tla` | Apalache | An inductive proof of the replay window, for each clock error in its bound |

Status (2026-12-24): each of the 129 authority profiles passes at the current model files. The
[evidence record](../../models/authority-restore/README.md#evidence-record) gives the results, and the
[limits](../../models/authority-restore/README.md#limits) name what the models do not check.

The grant models check that an agent acts only within its grant, within its owner's current
authority under the current policy version, and before the grant deadline, and that a revoked
agent has no access. A child agent that a parent agent enrolls also acts only within each grant
above it, and an end of a grant above it ends it. They check that one passkey assertion pays for
at most one effect for each operation that its card lists, of the exact approved operation, also
after a lost response, a lost request, a retry, or a restore.
In each window of a budget, the committed charges never pass its limit, also with concurrent
operations, the charges of child agents, and a restore (`BudgetHolds`). An operation over the threshold of its budget commits
only with an approval of that exact operation (`ThresholdHolds`). After the acknowledgement of a
revocation, a grant change, or a policy change, the application commits the effect of no hold that
the change covers, also not in a transaction that started before (`AckHolds`).

| Module | Checker | Check |
| --- | --- | --- |
| `GrantAccess.tla` | TLC | A complete search of grant authority and the request check and commit, at the declared bounds and with each bound raised by one. The budget profiles `GrantAccess.Budget*.cfg` search the budget of each permission with concurrent operations, windows, and a restore, also with each bound raised by one. The hold profiles `GrantAccess.Holds*.cfg` search the holds of a budget and the acknowledgements that wait for their settlement, also with the windows, the limit, and the restores raised by one. The application checks the deadline of a hold in one step and commits the effect in a later one, so a pause can pass the deadline. With holds, the raise to three operations runs with no acknowledgement, and a written proof gives the bound of operations for `AckHolds`. The chain profiles `GrantAccess.Chain*.cfg` search the child grants of a parent agent: the chain that each check reads, the budgets of a chain, and the acknowledgements that wait for the holds of a child |
| `Approval.tla` | TLC | A complete search of one-use approval with the operation commit, request loss, and restore, at the declared bounds, for one instance and for a set of instances that one assertion approves. A written proof shows that two instances check sets of each size. `Approval.Threshold.cfg` adds the threshold of a budget |
| `ApprovalSnapshotNumber.tla` | TLC | A known-bad variant of `Approval.tla`: a restore raises the store instance number of its snapshot. It must fail with two restores and pass with one |

The grant models assume that cryptographic verification is correct: two different challenges or
operations never give the same digest, and a nonce never repeats. Each grant model takes the
other model's concern as an environment that can do each thing that the concern can do. In
`Approval.tla`, a restore installs any earlier state of each part of the store, so it covers each
real snapshot, and more. The declared profile has one restore. A written argument shows that one
restore is enough while a store instance number never repeats. The `grant-approval` README gives
that argument, and it names each bound, reduction, and decision.

## Install the checkers

The model command uses the Rust toolchain that `rust-toolchain.toml` pins and three checkers. Put
one version of each checker under `~/.local/opt/<name>/<version>/`:

| Name | Version of the last evidence | Source | Path that the command uses |
| --- | --- | --- | --- |
| `temurin-jre` | 21.0.13.1+2 | [Eclipse Temurin](https://adoptium.net/temurin/releases/?version=21) JRE 21 | `bin/java` (on macOS, `Contents/Home/bin/java`) |
| `tla2tools` | 1.8.0, rev cc8aa01 (TLC2 Version 2026.12.24.201134) | [TLA+ release v1.8.0](https://github.com/tlaplus/tlaplus/releases/tag/v1.8.0) | `tla2tools.jar` |
| `apalache` | 0.63.0 | [Apalache release v0.63.0](https://github.com/apalache-mc/apalache/releases/tag/v0.63.0), `apalache-0.63.0.tgz` without its top directory | `bin/apalache-mc` |

Compare each download with the SHA-256 that its release publishes. The TLA+ project builds the
v1.8.0 release again from its main branch, so its `tla2tools.jar` changes in place. A newer build
can give other state counts, but it must give the same verdicts. Each evidence record names its build.

The command does not install anything. If a checker is missing, or two versions of one are
present, it stops and names the directory.

## Run the model

From the repository root:

```sh
cargo xtask model authority-restore/Authority.TwoOps.cfg         # one profile; TwoOps is the edit-loop bound
cargo xtask model authority-restore                              # every authority profile
cargo xtask model grant-approval                                 # every grant profile
cargo xtask model account-recovery                               # five recovery profiles
cargo xtask model replica-commit                                 # application server restart and store restore
cargo xtask model replica-commit/SharedTurns.cfg                 # owner turns, outcome lookup, and journal replay
cargo xtask model outcome-resolution                             # recover one lost reply
cargo xtask model audit-order                                    # the audit log and a reader with a cursor
cargo xtask model store-clock                                    # deadlines at a store with no clock in its write
cargo xtask model authority-restore/AuthorityCached.cfg          # a full TLC search
cargo xtask model authority-restore/AuthorityInd.Step.apalache   # a complete inductive step
```

One model run at a time holds the host lock; another run waits for it.

The command prints the digest of the model files, then one result for each profile:

```text
files of .../target/model/inputs/<run>/authority-restore: sha256:<digest> (<count> files)
── tlc authority-restore/Authority.SlotsA1AckEarly_bad.cfg
   authority-restore/Authority.SlotsA1AckEarly_bad.cfg: `AnchorKept` is violated: as the known-bad variant requires, in 2.50s (exit status: 12)
```

- A main profile passes with `ok` and exit status 0: a complete search or proof with no
  violation. The command reads the checker's own summary: TLC must report 0 states left on the
  queue, and Apalache the outcome `NoError` after a check, with no timed-out query. A search that
  stopped early or checked nothing fails as inconclusive, also when the checker exits with 0. Each
  checker runs with a cleared environment, and Apalache uses an explicit empty JSON configuration.
- A `_bad` profile is a known-bad variant. It passes only when the checker reports a violation
  of its one property.
- A `_reach` profile is a reachability witness. It passes only when the checker reaches its
  target.
- A profile that runs longer than one hour fails. At that cap, the command kills the checker and
  waits for it. Each checker is a direct child of the command: TLC runs as java, and
  `apalache-mc` replaces itself with java through `exec`.

The command checks a retained copy of the model under `target/model/inputs/<run>/`. An edit
during a batch cannot change its inputs. The command exits 0 when every selected profile passes.
Each run has its own directory under `target/model/authority-restore/<profile>/`. It keeps the
command, the checker identities, the checked source closure, the verdict, `checker.log`, and a
trace for a violation. A new run never replaces an earlier one.

Each `AuthorityInd*.Step.apalache` profile runs 61 native jobs. Together, they check each
action/component pair of the inductive step one time
([Inductive proofs](../../models/authority-restore/README.md#inductive-proofs)). All jobs of a Step share its
one-hour cap, and a partial or interrupted Step never passes.

The TLC profiles and the Steps run one at a time. The other Apalache profiles follow side by side, each with its own cap.
On Linux, there is one slot for each core that has 6 GiB of available memory for a job of a Step, and 14 GiB for another
Apalache profile. Their Java heaps have at most 4 GiB and 8 GiB. Another host has one slot. Run each Step on a Linux
host with 16 cores and 96 GiB of available memory, such as EC2 r8g.4xlarge.

## Large profiles

Most profiles take seconds to minutes. `Authority.TwoOps.cfg` is the local bound for an edit loop.
Each `GrantAccess` profile with no hold and no child grant, and each known-bad variant of the grant
models, finishes in seconds. These profiles need a large host (16 vCPUs). Each Apalache job uses one core.

| Profile | Size | Time |
| --- | --- | --- |
| `AuthorityCached.cfg` | 250,053,455 distinct states | 51 minutes on r8g.4xlarge (128 GiB) |
| `AuthorityCached.Erasure.cfg` | 133,320,514 distinct states | 34 minutes on r8g.4xlarge |
| `AuthorityCached.Bootstrapped.cfg` | 114,182,116 distinct states | 24 minutes on r8g.4xlarge |
| `AuthorityInd.Step.apalache` | 61 jobs | 8 minutes on r8g.4xlarge, 16 jobs at a time |
| `AuthorityIndAnchors.Step.apalache` | 61 jobs | 36 minutes on r8g.4xlarge, 16 jobs at a time |
| `AuthorityIndProcess.Step.apalache` | 61 jobs | 29 minutes on r8g.4xlarge, 16 jobs at a time |
| `GrantAccess.Holds.cfg` | 29,918,296 distinct states | 2 minutes on m8g.4xlarge (64 GiB) |
| `GrantAccess.HoldsOps3.cfg` | 38,837,662 distinct states | 7 minutes on m8g.4xlarge (64 GiB) |
| `GrantAccess.HoldsWin3.cfg`, `GrantAccess.HoldsLimit3.cfg`, `GrantAccess.HoldsRestore2.cfg` | 65.2 to 82.0 million distinct states | 6 to 8 minutes each on m8g.4xlarge |
| `GrantAccess.Chain4.cfg` | 20,984,150 distinct states | 17 minutes on c8g.4xlarge |
| `GrantAccess.ChainOps2.cfg` | 14,756,584 distinct states | 5 minutes on c8g.4xlarge |
| `GrantAccess.ChainActs2.cfg`, `GrantAccess.ChainAuds3.cfg`, `GrantAccess.ChainRev3.cfg`, `GrantAccess.ChainPerms2.cfg` | 8.0 to 13.5 million distinct states | 2 to 4 minutes each on c8g.4xlarge |
| `Approval.cfg` | 13,720,168 distinct states | 6 minutes on m8g.4xlarge (64 GiB) |
| `Approval.Rev3.cfg` | 33,810,105 distinct states | 27 minutes on m8g.4xlarge |
| `ApprovalSnapshotNumber.cfg` | 17,223,996 distinct states | 13 minutes on m8g.4xlarge |
| `Approval.Threshold.cfg` | 34,427,864 distinct states | 14 minutes on m8g.4xlarge |

A large TLC search writes its state queue under `target/model/`, so it also needs free disk.
Each profile must finish within one hour on a 16-vCPU host, so that a run of every profile after a
change stays short. Before you run a new large profile in full, run it for 10 minutes, and estimate
its full size from the growth of the distinct states and the queue. A profile that does not finish
in that time gives no result, and a larger host does not change the limit.

Make the model smaller
only in a way that keeps the result sound: symmetry over identical processes, a bound that the
model proves, or an inductive proof. Each such change needs a known-bad variant that still fails
under it. A smaller bound must still reach each failure that the model names, and it needs a
profile with that bound raised by one.

On a smaller host, select the profiles that your change touches, and run every profile before you
record evidence.

## When a profile fails

- A main TLC profile, or a main Apalache profile that starts at `Init`, reports a violation. The
  trace starts at an initial state. Compare each step with the design's transitions. If the model
  follows the design, the trace is a counterexample to a design rule: the design changes first,
  and then the model. If the model does not follow the design, correct the model.
- A `Step` or `Safety` profile of a proof (`AuthorityInd*.Step.apalache`,
  `AuthorityInd*Safety.apalache`, `Replay.Step.apalache`, `Replay.Safety.apalache`) reports a
  violation. Its trace starts at a state that the proof assumes, not at an initial state, and that
  state can be one that no run reaches. Add the part of `IndInv` that excludes it to the
  assumptions of the proof. If no part excludes it, the invariant is too weak, not the design. Then
  add a clause that excludes that state and holds in each reachable state, and run every profile
  again. To check a new clause against the reachable states of a small bound, add it first as an
  invariant of `Authority.TwoOps.cfg`. The trace shows a design defect only when a run from an
  initial state reaches the same violation.
- A `_bad` profile reports "no violation". The variant no longer breaks its property, so the
  property or the module changed. Find which one changed before you change the profile.
- A profile reports a violation of a property other than its own. The variant fails for another
  reason, so it shows nothing about its own property.

After a change, run every profile and update the evidence record in the model's README with the
digest that the command prints.
