# authority-restore: design model of authority and restore

Status (2026-12-23, A735): each of the 129 profiles passes at the current files ([Evidence record](#evidence-record)).

The [statecharts](statechart.md) show the shape of each protocol.
The [shared recovery model](../replica-commit/README.md#shared-recovery) checks owner turns and journal writes across application servers.
It checks the separate destination fences that establish the crash boundary used here.

## Promise

- **Authority and restore** (`Authority.tla`). After any sequence of crashes, restarts, and
  restores, nothing that a committed transition ended is valid again. At most one bootstrap value
  is valid, and the local owner can issue a new one after the first is consumed. No stamp
  is issued twice. A missing outcome after restore is unknown. Restore adds no anchor whose commit did not
  complete. A refusal that a client received stays true. Each one-use value is spent at most once
  in the store's history. While the store serves, each account and the authority keep the anchors
  that acknowledged commits left them. An erased account keeps none, and each later restore applies
  its erasure again. A concrete failure: a restore from yesterday's snapshot
  makes a revoked passkey valid again, or removes the last sign-in method of an account.
- **Recovery progress** (`AuthorityRecovery.tla`, `AuthorityInd.tla`). When crashes stop and
  enabled recovery work is weakly fair, reconciliation completes and the store serves. A failure:
  every required journal write completes, but the store remains in reconciliation.
- **Store fencing** (`Fencing.tla`). A request from an earlier store instance cannot commit after
  a start installs a new instance number. A failure: a delayed request changes the store during
  reconciliation with a request from the previous instance.
- **Replay window** (`Replay.tla`). For every clock error within its bound, no signature is
  accepted twice, and no record is removed while a verifier can still accept its signature. A
  concrete failure: two verifiers that share one store both accept one captured request.

## Run it

```sh
cargo xtask model authority-restore/Authority.TwoOps.cfg   # one profile
cargo xtask model authority-restore/Authority.TwoOps.cfg authority-restore/Replay.Step.apalache
cargo xtask model authority-restore                        # every profile
cargo xtask model authority-restore/AuthorityInd.Step.apalache   # one complete inductive step
```

`cargo xtask model authority-restore` includes the three declared-bounds searches of `AuthorityCached` and the
step checks of the proofs.
Each profile has a cap of one hour. Run each Step on a Linux host with 16 cores and 96 GiB of
available memory, where it runs 16 native jobs at a time. Run selected profiles by name.
The output and each trace go to `target/model/authority-restore/<file>/`: `checker.log`, and
`trace.json` (TLC) or `<Module>.tla/<run>/violation1.itf.json` (Apalache). [Check the design
models](../../docs/content/design-models.md) tells how to install the checkers and what a
failure means.

## Profiles

The first part of a profile's name names its module (`cargo xtask model --help`). A `_bad` profile is a known-bad
variant and a `_reach` profile is a reachability witness: each checks one property and passes only on a violation of it.
"TwoOps" is the local bound: two operations of three, clocks and identities up to 3, and at most one owner re-bootstrap.
"Declared" is three operations, clocks and identities up to 4, and at most one owner re-bootstrap. The constant `Origin`
is "new" (the first bootstrap value is not consumed) or "bootstrapped" (it is consumed, and administrator `adm1` is
live), so that a re-bootstrap and its consequences fit in the operation bound. The constant `Raise` is "none" for the
declared domains, "anchors" and "process" for the two raised proofs, and "slotsA1" (the fourth slot of `a1`) for
`SlotsA1AckEarly_bad`.

| Profile | Checker | Check | Bound |
| --- | --- | --- | --- |
| `AuthorityCached.cfg` | TLC | Every authority property, `Origin = "new"`, in each run with no erasure | Declared |
| `AuthorityCached.Erasure.cfg` | TLC | Every authority property, `Origin = "new"`, in each run with an erasure | Declared |
| `AuthorityCached.Bootstrapped.cfg` | TLC | Every authority property, `Origin = "bootstrapped"` | Declared |
| `Authority.TwoOps.cfg` | TLC | Every authority property, `Origin = "new"` | TwoOps |
| `Authority.TwoOpsBootstrapped.cfg` | TLC | Every authority property, `Origin = "bootstrapped"` | TwoOps |
| `Authority.Race.cfg` | TLC | Every authority property, with `Turn = "entry"`: each turn ends at the first journal write, so two consumptions of one value can be in doubt at one restore | TwoOps |
| `Authority.<Rule>_bad.cfg` | TLC | One known-bad variant ([Known-bad variants](#known-bad-variants)) | TwoOps; `Unserialized_bad` Declared |
| `Authority.<Target>_reach.cfg` | TLC | One reachability witness ([Reachability](#reachability)) | TwoOps; `AdminReplaced_reach` Declared |
| `AuthorityInd.Init.apalache` | Apalache | `Init => IndInv` | Declared domains |
| `AuthorityInd*.Step.apalache` | Apalache | Complete `IndInv /\ Next => IndInv'`, in 61 groups that cover each pair one time | Declared and both raised domains |
| `AuthorityInd*Safety.apalache` | Apalache | `IndInv => Safety`, from the parts of `IndInv` that imply it | Declared and both raised domains |
| `AuthorityInd*.RecoveryRank.apalache`, `AuthorityInd*.RecoveryReady.apalache` | Apalache | Each recovery step decreases a non-negative rank, and a step is enabled whenever the store does not serve | Declared and both raised domains |
| `AuthorityInd.<Witness>_reach.apalache` | Apalache | `IndInit` contains a key state ([Inductive proofs](#inductive-proofs)) | — |
| `AuthorityIndOwnMark.SnapshotOwnMark_bad.apalache` | Apalache | Known-bad variant `ownMark`: the full `Next` breaks `SnapshotEnds`, the snapshot-entry clause of `EndInv` | Declared domains |
| `AuthorityIndAnchors.<Check>.apalache`, `AuthorityIndAnchorsDoubt.KeepsNow_reach.apalache` | Apalache | Each check of `AuthorityInd` with the anchor domains raised by one, and the witnesses `AccountsUsed_reach` and `AdminUsed_reach` | Three accounts, four slots in `a1`, three in `a2`, three administrator slots |
| `AuthorityIndProcess.<Check>.apalache` | Apalache | Each check of `AuthorityInd` with the process domains raised by one, and the witness `ProcessUsed_reach` | Four operations, three snapshots, five bootstrap-value identities |
| `Authority.AllIssueValues_reach.cfg`, `Authority.RaisedIssueValues_reach.cfg` | TLC | The initial value and every issue operation produce four values, or five in the process raise | Issue operations only; no snapshots |
| `AuthorityRecovery.cfg` | TLC | `Recovers` under the recovery fairness rule | One submitted operation, at most one restore, and any number of crashes and restarts |
| `AuthorityRecovery.NoServe_bad.cfg` | TLC | A disabled `Serve` violates `Recovers` under the same fairness | No submitted operation |
| `Fencing.cfg`, `Fencing.Raised.cfg` | TLC | Each committed request belongs to the instance that accepted it | Two requests and one restart; three requests and two restarts |
| `Fencing.NoInstance_bad.cfg`, `Fencing.Crossing_reach.cfg` | TLC | The missing instance check fails; an old request refuses while a new one commits | Two requests and one restart |
| `Replay.Init.apalache`, `Replay.Step.apalache`, `Replay.Safety.apalache` | Apalache | The inductive invariant of the replay window, and `IndInv => Safety` | Unbounded integers and time |
| `Replay.AcceptedGone_reach.apalache` | Apalache | `IndInv` contains an acceptance whose record expired while a verifier holds a check | — |
| `Replay.<Rule>_bad.apalache` | Apalache | One known-bad variant, 10 steps | Unbounded integers and time |

`AuthorityCached` searches the transitions of `Authority` faster, and its comments give each equivalence. It computes
the constant anchor sets one time, and each `Start` action enumerates only the pairs that its constant guards allow. The
sign-in slots `a1p`, `a1q`, and `a1r` are model values that `AnchorSymmetry` permutes. They have one owner, one initial
state, and one class, and no rule distinguishes them. `NoErasure` and `SomeErasure` divide the search from a new
authority into two searches, so that each fits its cap. An operation keeps its kind from its start, so each run is
complete in one of them. `AuthorityCached.CountRecovery_bad.cfg` uses each of these forms and must still fail. Review
each change to `Authority.tla` against the copies in `AuthorityCached.tla`.

The runner reads `induction.matrix` and requires the `Init`, `Step`, and `Safety` profiles of each domain. A missing one
stops it before a checker starts.

## Correspondence: authority and restore

Each action is one atomic design step. The source is [AUTH Storage Contract and Bindings] unless
the row names [AUTH Authority Transitions]. The code column names the A007 code of each action in
`src/transition/mod.rs`, the A008 storage primitive in `src/store/mod.rs`, the A009 journal rule
in `src/store/journal/` (`journal::` below), and the A017 driver transition in `src/store/driver/`
(after "Driver:"), and the case of the conformance suite `rsauthnz_conformance::suite` (A011) that checks
it (after "Case:").

| Action | Design rule | Atomicity | Crash point after it (`pc`) | Code |
| --- | --- | --- | --- | --- |
| `Start(o)`: `StartEnroll`, `StartUnlink`, `StartRecover`, `StartBoot`, `StartRenew`, `StartRevoke`, `StartIssue`, `StartErase` | The core checks the request and proposes a transition of one kind. A bootstrap takes a valid bootstrap value and binds a new administrator. `StartIssue` is the owner re-bootstrap ([AUTH Authority Transitions], selected on 2026-11-08): it plans to end the valid bootstrap value, if any. An unlink of an administrator binding keeps another administrator that the journal records as live ([AUTH Authority Transitions]). An anchor change takes its owner's turn. An unlink keeps an anchor that the journal records as live ("counts the journaled anchors that the change does not end"). A recovery binds its new anchor in the commit that consumes its value. An erasure (A735) needs a live sign-in method, and it plans to end each anchor of its account. It leaves no anchor, so it has no last-anchor check | Check and turn, one step | Before a journal write (`cChecked`) | `Proposal::new` binds the operation identity to the actor, the action, and the request. `Proposal::read` lists each read as a dependency (`Dependency`). `Proposal::change` admits a change only with a read that allows it. The check of each kind comes with its transition. `journal::keeps_anchor` is the last-anchor check (`Journaled`, `Protected`): it counts the anchors that the store holds or that a creation entry made, that no unvoided fact ends, and the sign-in methods that the same consuming commit creates. Driver: `Driver::submit` queues the operation. When it runs, it holds the turn of every owner, because the driver runs one operation at a time, and `CommitPhase::Check` runs `journal::overtaken` and `journal::keeps_anchor`. `journal::overtaken` gives a conflict when an entry of a peer ended the value, an anchor, or the account revision that the change read, so the check and the turn are one step. `account::Records::erase` proposes `StartErase`. Local authority (A105): `local::Authority::issue` proposes `StartIssue`. It reads the record of the authority (`Kind::Local`), whose log names the one value that can be valid, and that value at its version or its absence (`DepOK`). It ends that value and writes a value with a new random identity (`bnext`). `local::Authority::bootstrap` and `Pending::finish` propose `StartBoot`: the value at its version and the absence of the administrator binding, whose key ends with the serial of its credential, so each bootstrap binds an absent slot. The plan names it as an `Administrator` anchor. `local::Authority::unlink` proposes an unlink of an administrator binding, with each binding in `Plan::held`: one range read of the bindings of the authority (`Store::range`). It also reads, at its version, a binding that stays and whose CLI credential is valid (`keep`), so a concurrent unlink of that binding conflicts on a binding with no journal too. An administrator binding ends with its CLI credential, and expiry removes it outside the model: the driver keeps no rule for it, a start skips an anchor with an end (`Restored`), and the unlink counts no binding whose credential ended. Case: `RestoreAnchors` (an unlink keeps the enrolled anchor), `Bootstrap` (two concurrent unlinks of the last two administrators), `Rebootstrap` |
| `JournalEnd(o)` | Write rule: the end entry is durable before its commit. A consumption entry records its transition. The entry of an erasure names its account, so it covers each anchor of the account. The model releases the turn of an unlink and of an erasure early, as the abstraction below explains | One journal append | Between a journal write and its commit (`cJournaled`) | `Journal::append`, then `Journal::sync`. `journal::entries` gives the end entry (`Body::End`, `PreWrite`): a fact for each end and each replaced version, and for a consumption (`Consumes`) its transition. `Mark::next` gives its stored form, with the link of the entry before it. Driver: `CommitPhase::Entries` appends the floor entries and the end entry (`Effect::Append`), then one `Effect::Sync`. Case: `CrashPoints` (`cChecked`, `cJournaled`), `RestoreJournal` |
| `Commit(o)` | Serializable conditional commit of every dependency, the state change, and the outcome record ([AUTH Authority Transitions]). The record keeps the anchors of the owner that the commit leaves live (`left`): what the commit promises when it is acknowledged. An owner re-bootstrap depends on the valid bootstrap values that it checked; its commit adds a value with a new identity and ends the value that it checked. The outcome record and the audit stand for the authority's report of each issue and each consumption. Stamps (A731): each value is a stamp, the clock of the driver above the version that it replaces and the identity of its start | One step, because the storage contract makes the commit atomic | Between a commit and its creation entry, or before the acknowledgement (`cCommitted`) | The commit checks `Proposal::dependencies` and writes `Proposal::changes`, `Proposal::audit`, `Proposal::intents`, and the outcome record `Operation`. `Proposal::accept` gives the `Receipt`. `Store::commit` checks the instance number, each dependency, and the absence of an outcome record, and writes them together (`Commit::Accepted`). `Driver::allocate` and `Driver::allocate_after` give the stamp (`Tick`), with no I/O. Driver: `CommitPhase::Commit` gives `Effect::Commit` with the instance number of the latest start. The report of the local authority is the issue log of `Kind::Local`, which the commit of each issue writes, and the administrator bindings of one range read (`local::Authority::report`). Each binding holds the issue of its value, so a restore that keeps a binding keeps its issue in the report. Case: `Commit`, `DependencyConflict`, `ConcurrentConsumption`, `AbsenceRace`, `RestoreFloors`, `Bootstrap` |
| `Conflict(o)` | A changed dependency refuses the commit. An erasure can always refuse, because it also reads the name, the revision, and the session of its account, which the model does not have. Write rule: the refusal voids each entry of its operation before it returns | One step: a crash before the void is the crash at `journaled` | — | `Outcome::Conflict`, with the recovery `Recovery::Restart`. `Store::commit` gives `Commit::Conflict` and writes nothing. `Entry::void` gives the void (`Body::Void`) of the end entry. Driver: `CommitPhase::Void` appends the void of the end entry and syncs before the answer, also for `Commit::Recorded` of another request. Case: `DependencyConflict`, `RefusalVoid` |
| `JournalCreate(o)` | The creation entry, after its commit and before its acknowledgement. It ends the turn | One journal append | Before an acknowledgement (`cCreated`) | `Journal::append`, then `Journal::sync`. `Entries::creation` gives the anchors of the creation entry (`Body::Creation`). Driver: `CommitPhase::Creation` appends the creation entry and syncs. `CommitPhase::Release` then ends the `Effect::Journal` intent of an anchor commit with no consumption. Case: `CrashPoints` (`cCommitted`, `cCreated`), `RestoreAnchors` |
| `Ack(o)` | The response. Acknowledgement order (selected on 2026-11-08): an anchor change of an owner is acknowledged only after each other commit of that owner that created an anchor has its creation entry (`CreationPending`), so a restore keeps each anchor in the state that the acknowledged commit saw. The acknowledgement adds the anchor set of its outcome record to the promises (`promised`) | One step | — | `Outcome::Accepted`: `Receipt::artifact` releases the prepared artifact. `State::acknowledges` is the acknowledgement order (`CreationPending`). Driver: `Driver::take` gives the answer only after the creation entry is durable. One operation runs at a time, so no other anchor commit of the owner lacks its creation entry. Case: `CrashPoints` (`cCommitted`) |
| `Resolve(o)` | A client whose response was lost looks up its operation identity and receives the committed outcome ([AUTH Authority Transitions]: "Resolve it through the accepted receipt/current-state contract"). A lookup that reports a commit is an acknowledgement too, so it has the same `CreationPending` guard (selected on 2026-11-08). It promises the anchor set of the outcome record that it finds: after a restore, the record of the snapshot (2026-11-09) | One step | — | `Outcome::recovery` gives `Recovery::Lookup` for `Outcome::Unknown`. `Operation::answer` gives the receipt of the same request, with no artifact, and refuses another request (`Error::Reuse`). `Store::outcome` reads the outcome record. `Commit::Recorded` gives it to a second submission. `State::acknowledges` also holds a lookup that reports a commit. Driver: `Driver::lookup` reads the outcome record after each earlier operation and after the reconciliation of the start, and gives `Lookup::Unknown` for a missing record after a restore. Case: `LostResponse`, `CrashPoints`, `RestoreJournal` |
| `Crash` | A crash stops each operation in flight at its point; the store and the journal keep their durable state | One step | — | Driver: `Output::Failed` stops the driver (`Status::Down`). The operation in progress gets `Outcome::Unknown`, unless its creation entry or its void was durable. Case: `CrashPoints`, `LostResponse`, `FailedSync` |
| `Restart`, `Serve` | A start reconciles before it serves; the store serves only with no missing creation entry, no entry to void, and no in-doubt consumption | One step each | — | `Store::start` writes the next `Instance`. `Profile::new` refuses a binding without an atomic conditional commit. `History::extend` reads the journal after the mark and checks its chain, from the link of the mark. The store serves when `journal::reconcile` gives nothing and `Activation::completions` is done. Driver: `Driver::start` gives `Effect::Start`, reads the mark record (`Kind::Mark`), the journal after its mark, the journal intents, and the keys, refuses a store state that a restore made (`Error::Restored`, which the model does not have), then reconciles. `StartPhase::Close` writes the mark record and the floor entry of its write, and sets `Status::Serving`. Case: `Restart`, `CrashPoints` |
| `ReconcileCreate(o)`, `ReconcileVoid(o)` | Reconciliation writes the missing creation entry of each anchor whose commit has an outcome record, and a void for each end entry whose fact does not hold in the store | One journal append each | A crash during reconciliation | `journal::reconcile`: `Reconciliation::creations` (`NeedsCreate`), and `Reconciliation::voids` for each end entry whose fact does not hold (`NeedsVoid`, never for a missing outcome). Driver: `StartPhase::Reconcile` appends the creation entries and the voids of `journal::reconcile`, with the journal intents as candidates. `StartPhase::Release` then ends those intents. Case: `CrashPoints`, `StartAfterRestore` |
| `Redrive(o)`, `RedriveFail(o)` | Restore completes each in-doubt consumption: the first in journal order for each value commits again under its operation identity when its dependencies hold; otherwise the value stays consumed. A bootstrap value must be one that the restored store holds and that no re-bootstrap entry ended | One step each, because the commit is atomic | A crash during reconciliation | `journal::restore` gives `Activation::completions`: in journal order (`First`), each candidate whose `AgainOK` holds. A candidate whose `AgainOK` fails is left out (`RedriveFail`), and a completion removes the other candidates of its value. Driver: `StartPhase::Complete` commits `Proposal::again` for each completion that the mark record owes and that has no outcome record. A conflict leaves the value consumed. Case: `RestoreCompletions`, `Rebootstrap` |
| `Snapshot` | A snapshot with its low-water mark: the highest journal sequence at or below which every entry is reflected. It holds the outcome records with their anchor sets | One step | — | `journal::low_water` (`LowWater`, `Unreflected`) across all owners. A floor entry is reflected only when a later floor of its counter covers it, so a restore reads the newest floor of each counter. Driver: the mark record is store state, so each snapshot holds its mark. `Driver::advance`, also after each start and after `ADVANCE_AT` entries, moves it, and writes the floor of each counter again when a floor entry holds the mark. Case: `RestoreJournal`, `RestoreFloors`, `StartAfterRestore` |
| `Restore(s)` | Restore from any retained snapshot of a store that is down: apply each entry after the low-water mark that no void cancels, keep an ended anchor ended, start with a new identity, and mark each in-doubt consumption; reconciliation follows. The store holds the snapshot's bootstrap values and outcome records, so a value issued after the snapshot is lost; consumption and re-bootstrap entries apply as facts. The entry of an erasure ends each anchor of its account, also an anchor that the entry does not list | One step before reconciliation | — | `journal::restore`: `Activation::facts` (`endedX`), `Activation::anchors` (`madeX`), `Activation::floors` (the identities that earlier starts reserved), `Activation::ends` (the kinds that pay for no anchor), and the candidates (`doubt`, `known`, `taken`). `journal::replay` gives the state of the entries in any order (`Applies`). `History::extend` refuses a journal that does not reach back to the mark, or that is of another history, which the model does not have. Driver: `Driver::restore` decides from the reads of the snapshot state, writes the mark record with the completions owed and `restored` before any change (`StartPhase::Record`), then commits the facts, the anchors, and the replay floor (`StartPhase::Apply`), ends the pending records (`StartPhase::Ends`), completes, and reconciles. A start after a crash during a restore applies it again from the mark record. Case: `RestoreJournal`, `RestoreRefusal`, `RestoreAnchors`, `RestoreCompletions`, `RestoreEnds` |

The design retains the owner lock of an unlink and of an erasure until the commit or the refusal.
The model maps that retained lock to `"none"` after the durable end entry.
This abstraction permits additional starts between the entry and the commit or refusal.
The implementation's eventual lock release maps to a model step that changes no state.
The proof must cover those additional model behaviors. This abstraction does not change the design's lock rule.

Turn release points of the driver (A017). The driver runs one operation at a time, so each
operation holds the turn of every owner from its first effect to its last. An anchor creator
holds it through its durable creation entry, and through the end of its journal intent. An
unlink holds it through its commit result, and through its void when it refuses. A cancelled
operation keeps it until then. Each release of an anchor creator is at or after its durable
creation entry, as the full inductive checks select (`Turn = "creation"`). Each release of an
unlink is after the model's release at its durable end entry, so it maps to a model step that
changes no state. The driver uses no earlier release, so it does not depend on the bounded TLC
evidence of `Turn = "entry"`.

The erasure of an account (A735) is one step of the model. In the code (`account::Records::erase`) it consumes the name
of the account, which pays for two anchors. The first one is the last revision of the account. Each sign-in method,
recovery code, and CLI credential is valid only under the revision that its record names, so the last revision ends them
all. The second one names the records that later commits delete (`account::Records::purge`).

1. A restore applies the facts of the entry, and it completes an erasure that is in doubt before the store serves. The
   two steps together are the one step of the model.
2. The completion cannot fail. The turn of the account stays held until the end of the erasure. So no other change spends
   the name or writes the next revision before it. In the model, this is the clause of `TurnInv` with one unvoided end
   entry for each consumed value.
3. A crash between the two steps leaves the store down, and the next start completes the erasure.
4. The later commits delete records that have no authority. They end no valid anchor, so the model does not have them.

Merged rules, each with the same journal rule in the design:

- The authority anchors are passkeys, provider links, CLI credentials, recovery values, and
  administrator bindings (CLI credentials selected on 2026-11-08). `SignIns` represents passkeys
  and provider links. `Recoveries` has separate slots, with the same journal rules. `Protected`
  excludes recovery values, so one cannot justify removal of the last sign-in method. The
  `countRecovery` variant breaks this rule.
- A CLI credential of an account has the same journal rule, but it is not a sign-in method and does not count toward the
  last sign-in method, so the model does not merge it into the account kind (that would weaken
  `AccountKeepsAnchorP`). The administrator bindings (`adm1`, `adm2`) stand for the headless CLI
  credential that a bootstrap value pays for: only a bootstrap creates one, and an unlink with
  the last-anchor check ends one. A bootstrap binds the first absent slot; the slots are
  interchangeable.
- An agent identity is not an anchor: a restore can lose an agent enrollment that came after its
  snapshot, and the agent enrolls again. A ceremony or a short-lived one-use value whose
  consumption pays for no anchor (a sign-in challenge, an operation approval) has no journal
  entry, and a restore ends it. Neither is in the model (selected on 2026-11-08).
- A bootstrap value is a random secret, so no identity repeats: `bnext` gives each issued value a
  new identity, and no restore changes it.
- Enrollment and link are one action kind (`enroll`). Credential removal and unlink are one kind
  (`unlink`).
- Session generations and grant revisions are one versioned value (`cur`, `dead`). Session
  renewal and grant change are one kind (`renew`): its entry is the death of the replaced value,
  never the new value. Revocation (`revoke`) ends the session family or grant as an identity.
- One allocation counter stands for every counter whose values appear in artifacts. The
  enrollment, recovery, bootstrap, and renewal artifacts each carry a value from it.
- A bootstrap and a recovery are the consumptions that pay for an anchor. An enrollment that
  consumes its ceremony follows the same rule; the model's enrollment consumes nothing.
- `StartRecover` consumes a member of `Recoveries`, retires the displaced `SignIns` in its
  `retire` set, and creates a new sign-in method in the same commit. The design requires
  credential/session revocation with recovery ([AUTH Authority Transitions]) and retirement
  of displaced authority ([AUTH Passkey Profile]). The model checks the credential part;
  session invalidation has the separate `revoke` transition. The consumed value and displaced
  methods share one journal entry and atomic commit, and `Ends` applies both effects. The
  same-commit creation pays the last-sign-in check, so every displaced method can retire.
  `AccountAfterDoubt_reach` requires a real recovery value and a nonempty retirement set.
- The old recovery abstraction used one anchor identity for both the payment and the displaced
  sign-in method. The revised `NoAgainAccount_bad` consumes a recovery value and retires the last
  displaced method before its unresolved replacement; it fails `AccountKeepsAnchorP`.
  `NoAgainRecovery_bad` checks `NoDoubtServing` even when no method retires.
  `RestoreRetirement_bad` applies the payment's end but omits retirement; it fails
  `NothingEndedValid`. `RecoveryOnly` selects actual recovery requests;
  `RecoveryWithoutRetirement` additionally keeps every existing sign-in method in the
  unresolved-work canary, so that check cannot rely on the last-sign-in failure.

## Correspondence: store fencing

`Fencing.tla` checks the instance dependency of [AUTH Storage Contract and Bindings], "Fencing".
`Submit` retains the sender's instance number. `Crash` leaves remote requests pending. `Start`
writes the next durable instance number before it enters reconciliation. `Complete` reads that
number in the same atomic conditional transaction as its commit.

All other dependencies hold, so the check cannot rely on an unrelated conflict to refuse an old request. `Serve` ends
reconciliation. The model does not copy the authority or journal algorithm.

A request can complete after a physical crash and before the new instance write. Reconciliation
must observe that durable completion. In the atomic `Authority` abstraction, it is a completion
before `Crash`. After the new instance write, the old request must refuse, also while the store
reconciles. The companion checks this boundary at its declared and raised finite bounds. It
does not prove storage durability or the complete authority model under a weaker transaction.
The case `Fencing` of the conformance suite checks the instance dependency of a binding.

## Correspondence: replay window

The source is [AUTH HTTP-Signature Replay].

| Action | Design rule |
| --- | --- |
| `Check(v)` | The verifier checks `created` against its reading plus the skew, `expires`, and the maximum window |
| `Insert(v)` | Atomic acceptance: with its own reading, the store inserts the replay identity if it is absent, above the replay floor, and the reading is before `expires` plus the skew; otherwise the verifier refuses |
| `Expire` | Retention: the record stays until the store's reading passes `expires` plus the skew and twice the uncertainty bound |
| `Start` | Restart and restore floor: the store loses its records and refuses each `created` at or below its start reading plus the skew and twice the uncertainty bound. A record that a snapshot keeps can only refuse a signature, so the model uses the case with no records |
| `Tick` | True time passes by any amount |

## Physical assumptions

Each assumption names its primary source and how the model represents it.

| Assumption | Source | In the model |
| --- | --- | --- |
| A write is durable only after its sync returns. A file's data and its directory entry need separate syncs. After a failed sync, the kernel can drop the dirty pages, so a later sync can return success for data that is lost: a binding must treat a failed sync as a crash, not retry it | [fsync(2)](https://man7.org/linux/man-pages/man2/fsync.2.html); PostgreSQL, [Fsync Errors](https://wiki.postgresql.org/wiki/Fsync_Errors) | Each journal append and each commit is one action whose end state is durable. Each crash point (`pc` values `cChecked` to `cCreated`) is between two durable steps. The binding's declaration of what a crash can lose owns the evidence that its syncs hold ([AUTH Storage Contract and Bindings], "Backend declaration") |
| A crash stops every commit in flight at the model's atomic boundary. The binding drives each journaled commit to a commit or refusal; an uncertain completion or a failed sync counts as a crash | [AUTH Storage Contract and Bindings], "Fencing" (selected on 2026-11-08) | `Authority.Crash` stops each in-flight operation. `Fencing` separately checks the instance dependency that refuses a delayed old request after the new instance write; a completion before that write belongs before the abstract crash |
| The journal is in its own failure domain, outside the domain of the snapshots that it protects. The loss of its newest entries is outside its declared domain | [AUTH Storage Contract and Bindings], "Restore journal" and "Refusal" | `Crash` and `Restore` change no journal variable. The loss of newest entries is not modeled: a limit |
| The conditional commit is atomic over its complete dependency set: serializable isolation, or an equivalent atomic conditional commit. Snapshot isolation is not enough: it permits write skew on absence | [AUTH Storage Contract and Bindings], "Contract"; Berenson et al., [A Critique of ANSI SQL Isolation Levels](https://arxiv.org/abs/cs/0701157) (write skew, A5B) | `Commit` and `Conflict` are one step each, which read every dependency. A weaker isolation would split them; the A011 broken binding "write skew on absence" owns that failure, and this model has no variant for it |
| Each clock reading is within the uncertainty bound U of true time and is not monotonic: a system clock can step and slew | [clock_gettime(2)](https://man7.org/linux/man-pages/man2/clock_gettime.2.html) (`CLOCK_REALTIME` "is affected by discontinuous jumps"); [AUTH HTTP-Signature Replay], "Window" | `Reading(r)` takes any integer within `[now - U, now + U]`, independently for each reading. No variable keeps the last reading |
| Time has no bound between two steps of one process: a verifier can stop between its window check and its insert for any time (scheduling, a stopped virtual machine) | [RFC 9421 section 7.2.2](https://www.rfc-editor.org/rfc/rfc9421.html#section-7.2.2) (a creation time limits validity; it does not prevent repetition) | `Tick` adds any positive amount, at any point. This is the cause of F2: no retention alone covers the time between `Check` and `Insert` |
| A client can lose its state and its response at any point, and can come back later to look up its outcome | [AUTH Authority Transitions] ("A lost response can mean the transition committed"); [draft-ietf-httpapi-idempotency-key-header-08](https://datatracker.ietf.org/doc/draft-ietf-httpapi-idempotency-key-header/) | `Crash` stops each operation at its point; `Resolve` is the later lookup. A client that never looks up stays at its crash point. The client rule (a client stores an anchor's private part before it submits) has no variable: the model has no keys |
| Only the local application owner can issue an owner re-bootstrap, through the host/origin grant that opens local authority | [AUTH Authority Transitions], "Owner re-bootstrap" | The model has no authentication: any operation can issue. That adds behaviors, so it also covers an attacker who holds the owner's grant |
| The attacker holds a one-use value, or raced for it and lost. It acts after a restore as any client can | [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), sec. 4.2.1.1 (a recovery code is invalidated after use) | `Start` does not tell a user from an attacker: any operation can consume any value that its check accepts. `Turn = "entry"` lets two consumptions of one value race. `OneUse` and `RefusalHolds` are the checks |

**Fairness.** Safety needs no fairness. `RecoverySpec` adds weak fairness only for enabled
local recovery work: `Restart`, `Serve`, reconciliation, and redrive. It gives no fairness to a
client, a crash, a restore request, or an owner re-bootstrap. `Recovers` requires service after
crashes stop. There can be at most one restore after the last crash, because restore enters
reconciliation and needs a down store.

`RecoveryRank` is zero in service. With `n = Cardinality(Ops)` and `w = 2*n + 1`, its value in
reconciliation is `1 + w*Cardinality(pend)` plus the number of missing creations and needed
voids. A redrive removes at least one pending operation and adds at most `2*n` such needs.
Each other recovery step removes a need or enters service. The down-state rank is
`w*(n + 1) + 1`, above every reconciliation rank.

`RecoveryRank` profiles check the strict decrease, and `RecoveryReady` profiles check that the
guards permit work whenever the store does not serve. Together with a complete inductive safety
check, these establish progress under the stated fairness.

`AuthorityRecovery.cfg` also checks the temporal property on a finite behavior slice: one
submitted operation, at most one restore, then recovery and crashes only. It bounds neither
the counter nor the number of crashes, and it removes no recovery step. The disabled-`Serve`
canary still fails under the same fairness, even with no client work. This catches a progress
failure that `NoDoubtServing`, a safety property, cannot detect.

## Bounds, faults, and reductions

- Authority: two accounts (three sign-in slots in `a1` and two in `a2`; `a1p`, `a1q`, `a1r`, and `a2p` live at the
  start), one live recovery-value slot per account, the administrator binding, three operation identities, and at most
  two snapshots, with two administrator slots and at most one owner re-bootstrap in each run (an owner event with no
  bound in the design), from either origin. A completion that a crash stops before its creation entry runs again after
  the next restore and allocates a new value each time, so the counter needs a bound: values up to 5 for the declared
  search (one value again after three allocations), up to 4 for the local bound. With two anchor slots, no second unlink
  can make the first one refuse, so F3 needs three. Each bound is a state constraint, so a TLC pass is a complete search
  of the bounded space only. The Apalache proofs have no counter, journal, or re-bootstrap bound. An operation identity
  starts once and commits through `Commit` once, and a snapshot is never removed, so the operation and snapshot bounds
  count all the operations and snapshots of a run; the proofs hold for any number of crashes, restarts, restores, and
  reconciliation steps over them.
- Faults: a crash at each point in the correspondence table, restart, restore from any retained snapshot, a commit
  conflict, a lost response, and a crash during reconciliation.
- Replay: one signature with symbolic `created` and `expires`, symbolic non-negative `Skew`, `U`, and `MaxWin`, and
  integer time with no bound.
- Fencing: two request identities and one restart; the raised search has three requests and two restarts. Request
  completion has no fairness, because the remote store controls it.

Each reduction names the failure that it could hide, and a known-bad variant with that failure still fails under it ([FP
Design Models]):

| Reduction | The failure that it could hide | Known-bad variant that still fails |
| --- | --- | --- |
| Operations start in identity order (`Rank`); the identities are interchangeable | A race that needs a later identity to start first | `RefusalNoVoid_bad`, `RaceNoVoid_bad`, and `Unserialized_bad` need two or three concurrent operations |
| Passkeys and provider links share `SignIns`; recovery values have separate `Recoveries` slots | A recovery value that incorrectly counts as a sign-in method | `CountRecovery_bad` removes the only sign-in method while a recovery value remains |
| One driver, whose start takes the least identity above each identity that an artifact holds (`FreshNode`) | Several drivers, and an identity that no artifact holds | `replica-commit` `Stamps` checks several drivers and the journal comparison of identities; `KeepIdentity_bad` fails |
| Session generations and grant revisions as one versioned value, whose entry is the death of the replaced value | A renewal that journals the new value | `NoJournal_bad` fails on any end entry; a renewal that journals the new value is A009's wrong-implementation case |
| A lost response leaves the store state, and the client resolves it by lookup (`Resolve`) | A release through the lookup path. The first model had no lookup, and this hid F4 | The F4 trace released a value through `Resolve` |
| The model keeps every journal entry; retention reaches each retained snapshot's low-water mark | A gap in the journal | `NoJournal_bad` fails; the refusal for a gapped journal is a conformance case |
| One replay signature stands for each identity, and a restart loses every record | Interaction between records, and a kept record | Records of different identities share only the capacity bound (A409); `FloorNoSkew_bad` fails |
| A bootstrap binds the first absent administrator slot | A failure that depends on which slot a bootstrap takes | The slots are interchangeable; `NoAgainAdmin_bad` fails, and `AdminReplaced_reach` reaches a new binding in the second slot |
| At most one owner re-bootstrap in each run | A failure that needs two re-bootstraps | Each re-bootstrap ends the valid value and adds one, so a second one repeats the first one's step; `IssueNoEnd_bad` and `IssueNoJournal_bad` fail with one |

## Properties for the conformance suite (A011)

| Property | Module | Conformance case | Suite case |
| --- | --- | --- | --- |
| `NothingEndedValid` | Authority | Restore with no resurrected revocation, grant revision, or one-use material; no restore makes an ended bootstrap value valid again; restore without its journal (broken binding) | `RestoreJournal`, `StartAfterRestore`, `Rebootstrap` |
| `NoCounterReuse` | Authority | Each start takes a new identity from the journal, so no restore, also from a snapshot of an abandoned history, releases a stamp twice | `RestoreFloors` |
| `MissingOutcomeUnknown` | Authority | Restore returns unknown for a missing outcome; lost outcome records (broken binding) | `RestoreJournal`, `LostResponse` |
| `NoUncommittedAnchor` | Authority | No anchor from an uncommitted creation | `RestoreAnchors` |
| `AnchorKept` | Authority | Restore keeps each anchor created after the snapshot; a commit that returned its refusal leaves no entry that applies at restore; a lookup after a restore reports the anchor set of the outcome record that it finds | `RestoreAnchors`, `RefusalVoid`, `CrashPoints` |
| `AccountKeepsAnchorP` | Authority | No restore leaves a serving store with an account that has no sign-in method, unless its owner erased the account; restore completes an in-doubt recovery once | `RestoreAnchors`, `RestoreCompletions` |
| `ErasedStays` | Authority | An erased account has no valid anchor after any restore, also an anchor that the snapshot holds or that a creation entry records | None. The journey of `tests/support/erasure.rs` runs on the memory, file, and PostgreSQL bindings |
| `AdminKeptP` | Authority | The serving authority has an administrator while the store holds a consumed bootstrap value that no re-bootstrap ended; restore completes an in-doubt bootstrap once | `RestoreCompletions`, `Bootstrap`, `Rebootstrap` |
| `OneBootValid` | Authority | An owner re-bootstrap ends the earlier bootstrap value; at most one bootstrap value is valid | `Bootstrap`, `Rebootstrap` |
| `RefusalHolds` | Authority | A refusal that reached its client never commits later. After a crash between the refusal and its void, the outcome is unknown, and the memory binding injects that crash | `RefusalVoid` |
| `OneUse`, `PendExact` | Authority | Concurrent consumption; at most one commit spends each value in a store's history | `ConcurrentConsumption`, `RestoreCompletions`, `Bootstrap` |
| `NoDoubtServing` | Authority | The store serves only after each in-doubt consumption completes or stays consumed | `RestoreCompletions` |
| `Recovers` | AuthorityRecovery | After crashes stop, weakly fair recovery work returns the store to service | `Restart`, `CrashPoints` |
| `NoStaleCommit` | Fencing | A delayed commit from an earlier instance refuses after the new instance write | `Fencing` |
| `NoDoubleAccept` | Replay | Replay record insert; an insert after `expires` plus the skew refuses; restart and restore floor | `ReplayInsert`: a repetition finds its record, a late insert after expiry refuses, and no insert lands before the floor of a start. `RestoreJournal` checks that a restore sets the replay floor |
| `NoLiveRemoved` | Replay | Incremental expiry | `Expiry` |

## Decisions

The user selected each rule. The design text is in [AUTH Storage Contract and Bindings], [AUTH Authority Transitions],
and [AUTH HTTP-Signature Replay].

- **F1, lockout after a restore: the restore completes the in-doubt transition** (2026-11-07). A bootstrap or a recovery
  consumes a one-use value and creates an anchor in one commit. The consumption entry before the commit applies unless a
  void cancels it, and the creation entry after the commit is absent unless written. So a restore applied one half of a
  transaction whose outcome it did not know. Now the consumption entry records its whole transition. Before the restored
  store serves, the first in-doubt consumption of each value commits again under its operation identity, when its
  dependencies hold (`Redrive`). To the client this is a commit whose response was lost. The client stores the private
  part of the anchor before it submits, so that the completed anchor is usable.
- **F2, one signature accepted twice: the insert refuses once the store's reading reaches `expires` plus the skew**
  (2026-11-07). No rule at expiry alone can work, because the time between the window check and the insert has no bound.
  `expires` plus the skew is the latest threshold that the retention `expires + Skew + 2U` allows: `InsertLate_bad`
  moves it one bound later and fails. The check adds no refusal where the window check promises acceptance. A refusing
  reading `r >= expires + Skew` puts true time at or past `expires - U`, where a verifier's own reading can already
  refuse.
- **F3, a refused unlink applied at a restore: a refusal voids its entries before it returns** (2026-11-07). It is the
  abort record of presumed-commit logging. It costs one write, on the refusal path only.
- **F4, a counter value released twice: each value is a stamp** (A731, 2026-12-14). It carries the identity of its
  start, which the journal reserves at the start.
- **Reconciliation voids by fact** (2026-11-07). It voids an end entry only when its fact does not hold in the store. It
  needs no outcome lookup and no restored flag, and the retention of outcome records does not affect it.
- **The last-anchor check** counts the journaled anchors that the change does not end, and each anchor that the same
  commit creates when that commit consumes the value that pays for it.
- **Owner re-bootstrap** (2026-11-08). Only the local application owner, through the host/origin grant that opens local
  authority, issues a new one-use bootstrap value. Its commit ends each earlier value that is not consumed, with a
  journaled end entry, so at most one value is valid. The value is not an anchor and has no creation entry: a restore
  loses a value issued after its snapshot, and the owner issues again. The new administrator ends a lost or compromised
  binding through an unlink with the last-anchor check. So `AdminKeptP` holds while the store holds a consumed bootstrap
  value that no re-bootstrap ended. When an in-doubt consumption and an in-doubt re-bootstrap name one value, the
  authority has no administrator from that value, and the owner issues a new one.
- **Acknowledgement order of anchor changes** (2026-11-08). The binding acknowledges an anchor change of an owner, and a
  lookup reports it, only after each other commit of that owner that created an anchor has its creation entry
  (`CreationPending`). Without the order, an unlink is acknowledged with a new anchor in the state that it saw, and a
  restore then removes that anchor. `ackEarly` keeps the old order and fails.
- **The outcome record keeps the anchor set of its commit** (2026-11-09). A restore can lose a commit, and a redrive
  then commits the same identity again with another anchor set. A lookup after a later restore must promise the set of
  the record that it finds, not of the latest commit.
- **`Uncertain` needs the end entry** (2026-11-09). `AnchorKept` excuses an anchor that an in-doubt end entry ended. An
  operation that crashed before it wrote its entry ended nothing, so it excuses nothing.
- **Two grouped raises** (2026-11-10). The raise of every domain at once did not fit the one-hour cap. Rule 4 of [FP
  Design Models] asks for each bound raised by one. `AuthorityIndAnchors` raises the anchor domains, and
  `AuthorityIndProcess` raises the process domains.
- **An erased account keeps no anchor** (2026-12-23, A735). `AccountKeepsAnchor` counts only accounts that no erasure
  ended. `ErasedStays` is the promise for the others: no restore and no completion gives one of their anchors back.
- **The entry of an erasure names the account** (2026-12-23, A735). An entry that lists only the anchors that the
  erasure read misses an anchor of another commit. `EraseListed_bad` keeps that rule and fails.

Rejected options:

- **(a) A restore applies the consumption and the creation at once**, and **(c) the consumption entry after the
  commit**. Each fails a security property (`PairApplies_bad`, `AfterCommit_bad`).
- **(b) The client commits the same operation again.** The in-doubt consumption stays pending while the store serves.
  The lockout stays when a client lost its state, for example a CLI that bootstraps.
- **(d) A human procedure as the fix.** It changes nothing in the write path, and until a human acts, the lockout stays.
  The owner re-bootstrap is that backstop for a client that lost the private part of its anchor.
- **Reconciliation that trusts a missing outcome.** Read as "never void after any restore", an unlink that crashed
  before its commit ends its anchor at each later restore. Read as "a normal start trusts a missing outcome again", it
  is unsafe (`VoidOnMissing_bad`).

## Known-bad variants

Each variant changes one rule through the constant `Bad` or `Turn`, and its profile checks one property. It passes only
on a violation of that property. Each TLC variant starts at `Origin = "new"` with the TwoOps bound, unless its row names
another one.

| Profile | The changed rule and its failure | Violates |
| --- | --- | --- |
| `Authority.AfterCommit_bad.cfg` | Option (c): the consumption entry comes after the commit. After a crash between the two, a restore makes the used value valid again | `NothingEndedValid` |
| `Authority.CreateBeforeCommit_bad.cfg` | A creation entry comes before its commit. After a crash between the two, a restore makes the anchor live with no commit | `NoUncommittedAnchor` |
| `Authority.EraseListed_bad.cfg` | The entry of an erasure lists the live anchors and does not name the account. After a restore, an anchor of another commit is valid | `ErasedStays` |
| `Authority.EraseNoJournal_bad.cfg` | An erasure writes no entry. A restore from a snapshot before it brings the anchors back | `NothingEndedValid` |
| `Authority.IgnoreVoids_bad.cfg` | A restore applies voided entries, so it ends an anchor that the store kept | `AnchorKept` |
| `Authority.IssueNoEnd_bad.cfg` | An owner re-bootstrap does not end the earlier value, so two values are valid | `OneBootValid` |
| `Authority.IssueNoJournal_bad.cfg` | An owner re-bootstrap ends the earlier value with no entry, so a restore makes it valid again | `NothingEndedValid` |
| `Authority.KeepIdentity_bad.cfg` | A start keeps the identity of the driver and sets its clock to 0, so one stamp is released twice | `NoCounterReuse` |
| `Authority.LookupAbsent_bad.cfg` | A missing outcome after a restore reads as absent, although the operation committed | `MissingOutcomeUnknown` |
| `Authority.NoAgainAccount_bad.cfg` | F1: the store serves before an in-doubt recovery completes. The recovery retired the last sign-in method, and its replacement is absent | `AccountKeepsAnchorP` |
| `Authority.NoAgainAdmin_bad.cfg` | F1: the store serves before an in-doubt bootstrap completes. The value is consumed, and the authority has no administrator | `AdminKeptP` |
| `Authority.NoAgainRecovery_bad.cfg` | The store serves before an in-doubt recovery completes, although no method was retired | `NoDoubtServing` |
| `Authority.NoJournal_bad.cfg` | A restore reads no journal, so what a later commit ended is valid again | `NothingEndedValid` |
| `Authority.OwnMark_bad.cfg` | `ownMark`: the mark of a snapshot counts the entries of `a1` and the authority only, so a restore skips an entry of `a2` | `NothingEndedValid` |
| `Authority.PairApplies_bad.cfg` | Option (a): a restore applies the consumption and creates the anchor at once, also for an attempt that did not commit | `NoUncommittedAnchor` |
| `Authority.RaceNoVoid_bad.cfg` | F3 with `Turn = "entry"`: a refusal writes no void, so a restore commits the refused consumption | `RefusalHolds` |
| `Authority.RefusalNoVoid_bad.cfg` | F3: a refusal writes no void, so a restore applies the refused unlink | `AnchorKept` |
| `Authority.RestoreRetirement_bad.cfg` | A restore applies a recovery without the sign-in methods that it retired | `NothingEndedValid` |
| `Authority.SlotsA1AckEarly_bad.cfg` | `ackEarly`: an unlink is acknowledged while an anchor that its commit saw has no creation entry, and a restore removes that anchor. It needs the fourth slot of `a1` | `AnchorKept` |
| `Authority.Unserialized_bad.cfg` | The anchor changes of one account take no turn. Three unlinks each keep an anchor that another one ends. Declared bound | `AccountKeepsAnchorP` |
| `Authority.VoidOnMissing_bad.cfg` | A normal start after a restore voids each entry with no outcome record, so the next restore makes the ended anchor live | `NothingEndedValid` |
| `AuthorityCached.CountRecovery_bad.cfg` | A recovery value counts as a sign-in method, so an unlink ends the last one | `AccountKeepsAnchorP` |
| `AuthorityRecovery.NoServe_bad.cfg` | `Serve` is disabled, so recovery never ends | `Recovers` |
| `AuthorityIndOwnMark.SnapshotOwnMark_bad.apalache` | `ownMark` in the complete `Next` of the proof | `SnapshotEnds` |
| `Fencing.NoInstance_bad.cfg` | The commit does not read the instance number of the store | `NoStaleCommit` |
| `Replay.FloorNoSkew_bad.apalache` | The floor of a restart omits the skew, so a signature from before the start is accepted again | `NoDoubleAccept` |
| `Replay.InsertLate_bad.apalache` | The insert threshold is one bound later (`expires + Skew + U`), so an insert after an expiry accepts the signature again | `NoDoubleAccept` |
| `Replay.NoInsertCheckDouble_bad.apalache` | F2: no insert check. A verifier waits between its window check and its insert while the record expires | `NoDoubleAccept` |
| `Replay.NoInsertCheckLive_bad.apalache` | F2: no insert check. Expiry removes a record while a verifier that holds a check can still insert it | `NoLiveRemoved` |
| `Replay.RetentionOneU_bad.apalache` | Retention with one uncertainty bound. Expiry removes a record while the window still passes | `NoLiveRemoved` |

## Reachability

Each witness passes only when the checker reaches its target. The same origin and bound apply, unless a row names
another one. [Inductive proofs](#inductive-proofs) gives the witnesses of the proofs.

| Profile | Target |
| --- | --- |
| `Authority.AccountAfterDoubt_reach.cfg` | F1: after an in-doubt recovery and a restore, the serving store has the new anchor |
| `Authority.AdminAfterDoubt_reach.cfg` | F1: after an in-doubt bootstrap and a restore, the serving store has its administrator |
| `Authority.AdminReplaced_reach.cfg` | The administrator of a re-bootstrap ends the earlier binding through an unlink. Declared bound, `Origin = "bootstrapped"` |
| `Authority.AllIssueValues_reach.cfg` | Each bootstrap identity of the declared domain is in use |
| `Authority.RaisedIssueValues_reach.cfg` | Each bootstrap identity of the process raise is in use |
| `Authority.CrashBeforeJournal_reach.cfg` | A restore after a crash before a journal write |
| `Authority.CrashBeforeCommit_reach.cfg` | A restore after a crash between an end entry and its commit |
| `Authority.CrashBeforeCreation_reach.cfg` | A restore after a crash between a commit and its creation entry |
| `Authority.CrashBeforeAck_reach.cfg` | A restore after a crash before an acknowledgement |
| `Authority.EraseEntryApplied_reach.cfg` | A restore applies the entry of an erasure whose commit is not known |
| `Authority.ErasedAgain_reach.cfg` | A restore from a snapshot before an erasure ends each anchor of the account again, and the store serves |
| `Authority.ErasedInDoubt_reach.cfg` | A recovery in doubt at a restore, whose account an erasure ended |
| `Authority.IssueEndApplied_reach.cfg` | A restore applies the end entry of a re-bootstrap whose commit is not known |
| `Authority.Rebootstrapped_reach.cfg` | After the first value was consumed, a re-bootstrap gives the authority a new administrator. `Origin = "bootstrapped"` |
| `Authority.ReconciledCreate_reach.cfg` | Reconciliation writes the creation entry of a crashed commit |
| `Authority.ReconciledVoid_reach.cfg` | Reconciliation voids the entry of a crashed operation that did not commit |
| `Authority.RefusedKept_reach.cfg` | F3: a refused unlink voided its entry, and a restored store keeps its anchor |
| `Authority.TwoInDoubt_reach.cfg` | `Turn = "entry"`: two consumptions of one value in doubt at one restore |
| `Fencing.Crossing_reach.cfg` | An old request refuses while a new one commits |

## Inductive proofs

`AuthorityInvariant.tla` defines `IndInv`. Three checks prove it for each domain:

| Profile | Check |
| --- | --- |
| `Init` | `Init => IndInv` |
| `Step` | `IndInv /\ Next => IndInv'` |
| `Safety` | `IndInv => Safety` |

So each property of `Safety` holds after any number of crashes, restarts, restores, completions, and reconciliation
steps, from both origins. Clocks, driver identities, and journal sequences are integers with no bound. An operation
starts once, and no step removes a snapshot. So the proof covers at most three operations and two snapshots in a run, or
four and three in the process raise. That is the scope of rule 4 of [FP Design Models].

The modules `AuthorityInd`, `AuthorityIndAnchors`, and `AuthorityIndProcess` set `Bad`, `Turn`, and `Raise` to literals,
so the checker drops each unused branch first. The proof is for `Turn = "creation"`, the turn of the design.

### The invariant

| Part | What it states |
| --- | --- |
| `TypeInd` | The types. The next bootstrap identity is one more than the number of committed issues |
| `JournalInv` | Each entry has its target and its own sequence number, and the entries of an operation follow the order of its steps |
| `EndInv` | A committed end holds in the store and in each later snapshot |
| `OutcomeInv` | Each outcome record is of a commit. Before the first restore, each commit has its record |
| `DoubtInv` | A consumption in doubt has an unvoided entry that holds, and the store has no commit of its value. A serving store has none in doubt. One value is spent at most one time |
| `AnchorInv` | Each anchor has the commit that made it. The store and each snapshot hold the anchor of each of their outcome records, and a snapshot holds that of each creation entry up to its mark |
| `BootInv` | At most one bootstrap value is valid |
| `CounterInv` | No two released stamps are equal, and none is above the clock and the identity of the driver |
| `AnchorStateInv` | An anchor that the journal or an operation in flight names is never absent. An ended anchor has a committed end, or the unvoided entry of a crashed end that holds in the store. So a restore makes no promised anchor absent, and no void revives an ended anchor |
| `PromiseInv` | Each promised anchor has a creation entry. Each live anchor has one, or the operation that made it still owes it. While the store serves, that operation is in flight |
| `KeptNowInv` | Each account is erased, or it has a live sign-in method, or a pending recovery makes one. The authority has an administrator while it holds a consumed bootstrap value, or a pending bootstrap makes one |
| `RestoreAccountInv`, `RestoreAdminInv` | The same after a restore from each retained snapshot |
| `RestoreNowAccountInv`, `RestoreNowAdminInv` | The same after a restore from a snapshot of the current store |
| `TurnInv` | The turn of an owner has one holder. An unlink keeps an anchor that the journal records as live, and each end of that anchor that counts comes after the entry of the unlink. One value has at most one unvoided consumption |
| `ServingInv` | Each snapshot is of a serving store, in which each account that is not erased has a sign-in method. While the store serves, each unvoided entry of a crashed operation holds in it |

An erasure names its account and no single anchor (`Names`). So its entry ends each anchor of the account (`Ends`), also
one that no commit made. `Erased(a)` holds when each anchor of `a` is ended and an unvoided erasure entry counts. The
restore parts ask nothing more of an erased account.

Three arguments carry the anchor parts:

- Take the last journaled unlink of an owner. No later unlink ends the anchor that it keeps. A recovery that ends it
  makes the next one, also when it is in doubt. An erasure leaves nothing to keep.
- A new snapshot is a copy of the current store. So the `RestoreNow` parts give the restore parts of that snapshot.
- One value has at most one unvoided consumption. So a creation entry ends a pending replacement only when it makes that
  same anchor.

### The starting set

`IndStart` gives each variable a free value of its type and then requires `IndInv`. So it is exactly the set of the
invariant states:

- An issue commit adds one bootstrap identity, and an operation commits through `Commit` once. So each set of bootstrap
  values is a subset of `BootIds`, which is `1..(1 + Cardinality(Ops))`.
- `snaps` has the fixed slots `1..NSnaps`, and `nSnaps` counts the slots in use. `Snapshot` fills the next slot, or none
  when a slot in use holds an equal record. No guard, restore, or property reads another slot.
- `AboveNow(n)` is `n > LowWater` as one condition for each operation, so the restore parts need no minimum.

Each `_reach` witness shows that the starting set contains a state that a step must cover:

| Witness | The starting set contains |
| --- | --- |
| `DoubtSnapshot_reach` | A snapshot from which a restore puts a consumption in doubt |
| `Pending_reach` | An in-doubt consumption that a redrive can commit |
| `TwoReleased_reach` | Two released artifacts |
| `IssueReady_reach` | An owner re-bootstrap that can commit and end the valid value |
| `EndedValueSnapshot_reach` | A snapshot whose valid bootstrap value a later re-bootstrap entry ends at a restore |
| `MadePromise_reach` | A promised anchor that an operation made, whose end is checked and journaled |
| `CreationDue_reach` | An outcome record that left an anchor whose creation entry is still due |
| `DoubtKeeps_reach` | A snapshot whose restore retires the last sign-in method of an account, so its pending recovery must make the next one |
| `DoubtKeepsNow_reach` | The same for a snapshot of the current store. In the anchor domains, it is `AuthorityIndAnchorsDoubt.KeepsNow_reach` |
| `PendKeeps_reach` | The same for a store that reconciles |
| `DoubtAdmin_reach` | An authority that keeps an administrator after a restore only through an in-doubt bootstrap |
| `UncertainEnded_reach` | An ended anchor that only an in-doubt end entry accounts for |
| `TurnHeld_reach` | A consumption that committed and still holds the turn of its owner |
| `CrashedHolds_reach` | A serving store with a crashed operation that did not commit and whose end entry holds |
| `ErasedSnapshot_reach` | A store that is down with an erased account, and a snapshot in which that account has a live sign-in method |
| `EraseReady_reach` | An erasure that can commit during the turn of a recovery of its account |
| `AccountsUsed_reach` | The second anchor of the third account, and the extra slots of `a1` and `a2`, all live |
| `AdminUsed_reach` | The third administrator, live |
| `RecoverySlotsUsed_reach` | The second recovery slot of each original account, live |
| `ProcessUsed_reach` | Three different snapshots, the fourth operation, and all five bootstrap values |

### The step

`AuthorityPreservation.tla` divides the step into 61 groups. A group has actions of `Next`, components of `IndInv`, and
the few parts of `IndInv` that it assumes. For the actions `A`, the assumptions `G`, and the components `C`, the checker
proves `G /\ A => C'`. `IndInv` implies each `G`, and the groups cover each of the 408 pairs of 24 actions and 17
components one time. So together they prove `IndInv /\ Next => IndInv'`.

Before a checker starts, the runner reads the lists of the groups and of the model, and it requires that:

1. the groups cover the product of `Next` and `IndInv` one time;
2. each assumption is a part of `IndInv`, and `TypeInd` is one of them;
3. each group starts from `IndStartWith(<group>Assumptions)`, which is `IndStart` with the assumptions in the place of
   `IndInv`;
4. no module replaces a group, its lists, or its start.

`Safety` starts from the 11 parts of `IndInv` that imply it (`AuthoritySafety.tla`), and the runner checks that start in
the same way. With all 17 parts, the proof of `RefusalHolds` did not end in 30 minutes in either raise.

Each group is one native job. The jobs of a Step share one cap of 3600 seconds, and one failure stops them all. On
Linux, the runner starts one job for each core that has 6 GiB of available memory.

The option `search.invariantFilter=1->.*` checks the components after the step only, because a start need not satisfy
them. The checker then splits each component into its clauses, and it gives the solver one query for each clause and
action. In the process raise, one query for a complete component gave no result in one hour. A filter that matches
nothing also ends with `NoError`. So the runner requires the line of the checker that counts the clauses after the step.
`--discard-disabled=false` and `--no-deadlock=true` omit queries that the proof does not need.

### Rewrites that a review checks

`AuthorityPreservation.tla` gives the solver simpler forms of some definitions. The runner does not check that each form
is equal to its original. Review each change to these definitions, and to the text that they copy:

| Rewrite | Why the proof keeps its meaning |
| --- | --- |
| `LiftInit`, `LiftStep`, `OVERRIDE_AboveNow` | The new variable `cutoff` is `LowWater` before and after the step, and `AboveNow(n)` is `n > cutoff`. Each invariant state and each successor has exactly one such value |
| `UnusedCutoffInit`, `UnusedCutoffStep` | `cutoff` is any integer. `LowWater` is one of them, so the group proves more |
| `OVERRIDE_SnapshotMark` | A new snapshot takes `cutoff` as its mark. So its restore predicates are those of the current store, for each value of `cutoff`. The groups that need the true mark (`StepSnapshotAnchors`, `StepSnapshotRecords`) fix `cutoff` to `LowWater` |
| `HeldInit`, `HeldStep`, `OVERRIDE_Unreflected`, `OVERRIDE_AnchorStateInv` | The new variable `heldEnds` is the set of the operations whose end entry holds in the store. Each copy reads this set in the place of one `EndHolds(o)`, and there `o` has an end entry. The other text is the original |
| `UnusedHeldInit`, `UnusedHeldStep` | No definition of the group reads `heldEnds`, so it is empty |
| `OVERRIDE_RestoreAccountInv`, `OVERRIDE_RestoreAdminInv`, `OVERRIDE_RestoreNowAccountInv`, `OVERRIDE_RestoreNowAdminInv` | One clause for each account and for each part of the predicate. No domain has a fourth account |
| `OVERRIDE_Next...`, one operation: `o1` takes each step | `IndInv` and each action treat all operation names alike. Only `Propose` reads their order, and its guard is true for the first name. So an exchange of two names gives the step of any operation to `o1` |
| `OVERRIDE_Next...`, one snapshot: `nSnaps <= 1` | Each clause of `IndInv` reads at most one snapshot in use, and `IndInv` stays true with fewer of them. Only `Snapshot` and `Restore` use one. So the snapshot of a false clause goes in slot 1 |
| `OVERRIDE_NextSnapshot`: `nSnaps = 0` | `Snapshot` changes no clause of an earlier snapshot, and its guard bounds `nSnaps`. So the new snapshot goes in slot 1 |
| `OVERRIDE_NextRestore`: slot 1 of at most 2 | The restore reads slot 1, and slot 2 holds the snapshot of the false clause |
| The frame of `StepSnapshotAnchors`, `StepSnapshotRecords`, and `StepSnapshotNow` | `Snapshot` changes no store, plan, or journal. So `cutoff` and `heldEnds` stay exact |

`LowWater` and `heldEnds` are defined in each invariant state and after each action: `JournalInv` gives each entry its
target, and each action that writes an entry has a target as its guard.

### The fault `ownMark` and the replay window

`AuthorityIndOwnMark.SnapshotOwnMark_bad.apalache` starts from one reachable state of a TLC trace, after
`StartUnlink(o1)` and `JournalEnd(o1)`, and it checks that this state is in `IndInv`. The faulty snapshot ignores the
entry of the other account, so the clause `SnapshotEnds` of `EndInv` must fail.

`Replay.tla` proves `Safety` of the replay window with the same three checks, for each `Skew`, `U`, and `MaxWin` that is
not negative and for each integer time. `Replay.AcceptedGone_reach.apalache` shows that its invariant contains an
acceptance whose record expired while a verifier holds a check.

## Raise by one

Rule 4 of [FP Design Models]: a bound whose sufficiency the model argues but does not prove gets one complete check with
that bound raised by one. `IndInv` implies every authority property, so the two raised proofs are that check. A raised
element starts inert, except the first anchor of a third account, which is live as `a2p` is.

| Bound | Declared | Raised | Check |
| --- | --- | --- | --- |
| Accounts | 2 | 3 (`a3p` live, `a3q` absent) | `AuthorityIndAnchors` |
| Anchor slots of `a1` | 3 | 4 (`a1s` absent) | `AuthorityIndAnchors` |
| Anchor slots of `a2` | 2 | 3 (`a2r` absent) | `AuthorityIndAnchors` |
| Recovery-value slots of each original account | 1 | 2 (`a1d` and `a2d` absent) | `AuthorityIndAnchors` |
| Administrator slots | 2 | 3 (`adm3`) | `AuthorityIndAnchors` |
| Operations | 3 | 4 (`o4` idle) | `AuthorityIndProcess` |
| Snapshots | 2 | 3 | `AuthorityIndProcess` |
| Bootstrap identities | 4 | 5 | `AuthorityIndProcess` |
| Clocks, driver identities, and journal sequences | No bound | No bound | Both proofs |
| Owner re-bootstraps | No bound | No bound | Both proofs |

A grouped raise covers each single raise of its group. A state of a model that raises one bound is a state of the
grouped model with the other extra elements inert. Each clause of `IndInv` ranges over the domains in the same way, and
each step of the smaller model is a step of the grouped one. The witnesses `AccountsUsed_reach`, `AdminUsed_reach`, and
`ProcessUsed_reach` show that the raised elements are in use. Each new anchor needs its own committed maker, so three
operations need two witnesses in the anchor raise.

The full TLC searches keep the declared bounds. They do not depend on the invariant. Their bounds on stamps and on
re-bootstraps are state constraints of the search only.

## Evidence record

Each of the 129 profiles passed on 2026-12-23 or 2026-12-24 UTC (A735). For the current files, the model command prints
`sha256:0e005b6b9a2ba3b52e1f0d5cf3c4f20c9f1299719bd708deebf47299327de030 (150 files)`.

- Hosts: two EC2 r8g.4xlarge (16 vCPUs, 128 GiB, Linux aarch64), one after the other, each deleted after its run.
- Checkers: temurin-jre 21.0.13.1+2, tla2tools 1.8.0+7c00e6c4f31e, and apalache 0.63.0.
- Command: `cargo xtask model`, under a cap of 3600 seconds for each profile.
- Each profile passed on the files that it reads now. 61 profiles ran at `sha256:e56edc70f48c…`, before the last change
  of `AuthorityPreservation.tla` and `preservation.matrix`, which only the Steps read. 64 profiles ran at
  `sha256:25f510414f4b…`, before `AuthoritySafety.tla`, which only the `Safety` proofs read. The three `Safety` proofs
  ran at `sha256:45695e2331b2…`, before `AuthorityIndAnchorsDoubt.tla`, which only its witness reads. That witness ran
  at the current digest.

| Profiles | Count | Result | Time of one profile |
| --- | --- | --- | --- |
| `Authority.*.cfg`, `AuthorityRecovery*.cfg`, `AuthorityCached.CountRecovery_bad.cfg` | 45 | 4 complete searches, 23 violations, and 18 targets | 0.8 s to 550 s |
| `AuthorityCached.cfg` | 1 | A complete search: 250,053,455 distinct states | 51 minutes |
| `AuthorityCached.Erasure.cfg` | 1 | A complete search: 133,320,514 distinct states | 34 minutes |
| `AuthorityCached.Bootstrapped.cfg` | 1 | A complete search: 114,182,116 distinct states | 24 minutes |
| `AuthorityInd.Step.apalache` | 1 | Each of the 61 jobs reports `NoError` | 8 minutes |
| `AuthorityIndAnchors.Step.apalache` | 1 | Each of the 61 jobs reports `NoError` | 36 minutes |
| `AuthorityIndProcess.Step.apalache` | 1 | Each of the 61 jobs reports `NoError` | 29 minutes |
| `Init`, `Safety`, `RecoveryRank`, and `RecoveryReady` of the three proof modules | 12 | `NoError` | 25 s to 23 minutes |
| The `_reach` witnesses of the three proof domains | 52 | Each target is reached | 199 s to 52 minutes |
| `AuthorityIndOwnMark.SnapshotOwnMark_bad.apalache` | 1 | `ownMark` violates `SnapshotEnds` | 100 s |
| `Fencing*.cfg` | 4 | 2 complete searches, 1 violation, and 1 target | Under 1 second |
| `Replay*.apalache` | 9 | 3 proofs, 5 violations, and 1 target | 2.1 s to 3.5 s |

## Limits

- The proofs cover the domains of rule 4: any number of crashes, restarts, restores, and reconciliation steps, over at
  most three operations and two snapshots in a run, or four and three raised. The TLC searches cover their bounds.
- The proofs check the turn of the design (`Turn = "creation"`). `Turn = "entry"` has the TLC search
  `Authority.Race.cfg` and its known-bad variant `RaceNoVoid_bad`, and no proof.
- The models check the design, not the code. The correspondence tables and the conformance suite connect the two.
- Not modeled: time, thus the expiry of values and of outcome records. The authentication of the local owner. The chain
  of the journal, and the refusal of a missing or gapped journal. The loss of the newest journal entries, which is
  outside the declared failure domain. The capacity of the replay store. The signature counter and the keys of a
  passkey. The isolation failure "write skew on absence", which a broken binding of the suite has. CLI credentials of
  accounts, agent identities, and the ceremonies that pay for no anchor.
- An erasure in the model has no name, session, or agent, and no later deletion of records without authority. The
  [account directory model](../account-directory/README.md) covers the name.
- A restore checks dependencies against the restored state. A policy change after the snapshot that is not an
  invalidation is lost at a restore for every request, and a completion uses the older policy.
- A party that can append valid entries to the journal can add an in-doubt consumption, as it can add a creation entry.
  The chain detects a change inside the history, not a new entry at its end.
- Recovery progress needs crashes to stop, and enabled recovery work to be weakly fair. No liveness claim applies while
  crashes continue or the store cannot complete durable work.

[AUTH Authority Transitions]: ../../docs/specs/authentication.md#authority-transitions
[AUTH Storage Contract and Bindings]: ../../docs/specs/authentication.md#storage-contract-and-bindings
[AUTH HTTP-Signature Replay]: ../../docs/specs/authentication.md#http-signature-replay
[AUTH Initial Profiles]: ../../docs/specs/authentication.md#initial-human-workload-and-agent-profiles
[AUTH Passkey Profile]: ../../docs/specs/authentication.md#passkey-profile
[FP Design Models]: ../../../rsasync/docs/specs/family-policy.md#design-models
