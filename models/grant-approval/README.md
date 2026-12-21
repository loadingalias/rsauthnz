# grant-approval: design model of task A400

These models check the authority of agent grants, revocation, and one-use operation approval with
the operation commit. They gate agent revocation and the grant checks (A404–A406), and then
operation approval (A501–A503). Task A443 adds the budget of a permission and the approval
threshold of a budget, which gate budgets in grants (A444) and the threshold of typed operations
(A507). Task A739 adds the approval of a set of operations with one assertion, and task A740 adds
the child grants of a parent agent. Each gates its code. They check the design, not the Rust code.

| Module | Concern |
| --- | --- |
| `GrantAccess.tla` | Owner authority, policy changes, agent revocation, grant issuance, change, and revocation, the deadline, and the request check and commit. The budget of each permission: the charge in the commit, the windows of the binding's clock, and a restore with its budget floor. The holds of a budget, and the acknowledgement of a change that waits for the open holds. The child grants of a parent agent (A740): the chain that each check reads, the budget of each grant of the chain, and the acknowledgement that waits for the holds below an ended grant |
| `Approval.tla` | Approval instances, the passkey approval of one instance or of a set of instances (A739), atomic consumption with the operation commit, cancellation, lost responses and requests, restore, and the threshold of a budget |
| `ApprovalSnapshotNumber.tla` | A known-bad variant of `Approval.tla`: a restore raises the store instance number of its snapshot ([Bounds](#bounds), restores) |

## Promise

- **Access** (`GrantAccess.tla`). An operation commits only while its agent is live, within its
  grant and before the grant deadline, and within the current authority of the human owner under
  the policy version that the grant binds. A concrete failure: an agent revocation lands between
  the request check and the commit, and the operation still commits.
- **Approval** (`Approval.tla`). One human assertion pays for at most one effect for each
  instance that its card lists (the user, 2026-12-19, A739): of the exact approved request of that
  instance, through that instance, under the current grant revision. A lost response, a lost
  request, a retry, or a restore gives no second effect, and a restore leaves no old approval
  pending. A concrete failure: one passkey assertion approves an operation that its card did not
  list, or one listed operation twice.
- **Chain** (`GrantAccess.tla`, A740). An operation of a child grant commits only while each agent
  and each grant above it is live, within each grant above it, before each deadline above it, and
  under the current policy version. Each effect of a child counts in the budget of each grant
  above it. The acknowledgement of the end of a grant waits for the open holds of each agent below
  it. A concrete failure: a grandparent ends, and a grandchild whose check reads only its parent
  still acts.
- **One stop** (`GrantAccess.tla`, A447). After the stop of the owner, no operation of any of its agents
  commits. A concrete failure: an agent check that does not read the stop record lets an operation
  that it checked before the stop commit after it.
- **Budget** (`GrantAccess.tla`). In each window of a budget, the committed charges never pass its
  limit, also with concurrent operations of one agent and a restore from an older snapshot. No
  commit charges a window that the binding's clock passed. A concrete failure: two concurrent
  operations each see room in one window, and both commit past its limit.
- **Holds** (`GrantAccess.tla`, A726). An operation whose effect commits in a store of the
  application takes a hold of its budget in place of a charge. In each window, the effects of the
  holds and the charges never pass the limit, also with concurrent holds, voids, and a restore. Each
  effect commits before the end of its window and before the grant deadline. A capture makes a
  charge only of an operation that the application did not refuse. A concrete failure: a void
  returns the amount of a hold whose operation still commits, and a second hold spends it.
- **Acknowledgement** (`GrantAccess.tla`, A727). After rsauthnz acknowledges a revocation, a grant
  change, or a relevant policy change, no hold that the change covers opens, and the application
  commits the effect of none. The acknowledgement waits until each such hold settled or passed its
  deadline. A concrete failure: the human sees a revocation acknowledged, and the application then
  commits the effect of a hold that the revoked grant took.
- **Threshold** (`Approval.tla`). An operation whose cost is over the threshold of its budget
  commits only with a consumed approval of that exact operation. A concrete failure: an agent
  states a low cost for an operation over the threshold, and the operation commits with no
  approval.
- **Denial** (`Approval.tla`, A514). No instance that its owner denied is approved, and its
  assertion pays for no effect. A concrete failure: an approval that does not read the state of its
  instance approves an instance that its owner denied.

## Run it

```sh
cargo xtask model grant-approval/GrantAccess.cfg grant-approval/GrantAccess.Budget.cfg grant-approval/Approval.cfg   # the declared profiles
cargo xtask model grant-approval/GrantAccess.Chain.cfg                                                               # the declared chain profile
cargo xtask model grant-approval                                                                                     # every profile
```

The output and each trace go to `target/model/grant-approval/<file>/`. [Check the design
models](../../docs/content/design-models.md) tells how to install the checkers and what a failure
means.

## Split by concern

Each model treats the other concern as an environment that can do each thing that the other
concern can do. This over-approximation keeps a pass sound: each behavior of the design is a
behavior of the model, and a property of the model holds for the design.

- `GrantAccess.tla` has no approval and no lost request. Its restore changes only the budget
  records and the budget floor. An approval adds a check to a commit and so removes commits. A
  lost request, or a restore of the access state, makes the commit refuse, or it ends a request.
  None of these adds a commit, and each property of the module is a fact of each commit.
- The budget profiles (`GrantAccess.Budget*.cfg`, `CheckRead_bad`, `NoFloor_bad`, and
  `LastUnit_reach`) have one agent, no child grant, one audience, one policy version, no owner
  change, and two permissions (two resources and one action). Take a behavior with no child grant
  that violates `BudgetHolds` at the record of one permission and window.
  1. A second agent, another audience, a policy change, and an owner change each only refuse a
     request check or a commit, and none writes a budget record. A grant to the other agent is the
     same grant under symmetry. Remove each step that only such a value enables or refuses. No step
     reads an operation other than its own, so a refused commit can stay a checked operation with
     no further step.
  2. Only a commit of its own permission reads or writes a budget record. Keep the violating
     permission and one other, which a grant change can name in place of it. Map each other
     permission to that one.

  The result is a behavior of the budget profile with the same charges of the violating record,
  and it violates the same property.
- A740: a child charges the budget record of each grant of its chain in one commit. The chain
  budget and chain hold profiles (`GrantAccess.ChainBudget.cfg`, `GrantAccess.ChainHolds.cfg`,
  `ChildCharge_bad`, and `AckChild_bad`) have one parent and one child, with the other bounds of
  the budget profile. `GrantAccess.Chain.cfg` checks the access properties with three agents and
  two levels of child grants, and no budget. A deeper chain adds records to a commit, and each
  other record only refuses it ([Reductions](#reductions), the windows of a chain). So one parent
  and one child show each failure of one budget record.
- A budget only adds a check to a commit. `Tick` and `Restore` change no variable that an access
  guard or an access property reads. So each access property holds with budgets when it holds
  with no budget, and the profiles with `Budget = FALSE` check it at every access bound.
- An acknowledgement (A727) changes only `ackRev` and `ackPol`. No guard of another action reads an
  acknowledgement variable (`ended`, `ackRev`, `ackPol`, and `fence`) or the fields `rev` and `pol`
  of an operation. Only `AckHolds` and the witness `NotAckLate` read them. So each other property
  holds with acknowledgements when it holds with none. `GrantAccess.HoldsOps3.cfg` replaces `Acks`
  with `NoAcks`, and it checks each other property with three operations. It also checks
  `NoAcksState`: each acknowledgement variable keeps its first value, so the profile fails when the
  checker does not apply the replacement. Its known-bad variant
  `GrantAccess.HoldsOps3Void_bad.cfg` still fails. With `Holds = FALSE`, `Acks` is `FALSE`, so each
  profile with no hold keeps its states: each main profile with no hold has the state count of the
  record of 2026-12-08.
- The threshold only refuses commits. A commit over the threshold with no approval refuses with
  view `no`, and `CancelOp` makes the same state. In the correct model, `claim` is always `FALSE`
  and `held.threshold` is always `TRUE`. So each state of a profile with `Over = {d2}` is a state
  of the same profile with `Over = {}`, and the profiles with `Over = {}` check each other
  property. With `Over = {}`, the symmetry over descriptions stays, so those profiles keep their
  state counts. `Approval.Threshold.cfg` checks `ThresholdHolds` at the declared constants, with
  sets of one (`MaxSet` = 1). The fact of `ThresholdHolds` is the threshold check of one commit and
  the fact of `ApprovalBinding`. The declared profile checks that fact with sets, and the threshold
  check reads no set (A739).
- `Approval.tla` takes the access check as an environment choice. Each approval and each commit
  can pass the check, and the environment can refuse each one (`CancelOp`, `EndInst`). The grant
  revision is an input that can change at each step (`GrantChange`). A submission names an
  approved instance, or no instance when its permission needs no approval. Agent revocation, the
  policy version, and the owner's authority have no variable, because they change only the result
  of the check.
- A property that needs both concerns, "an approval applies only to the current grant", is in
  `Approval.tla`, with the grant revision as its input.

## Properties

| Module | Property | Acceptance item of A400 or A443 |
| --- | --- | --- |
| `GrantAccess` | `RevokedNoAccess` | A revoked agent has no access: at each commit, the agent and each agent above it (A740) are active |
| `GrantAccess` | `EffectiveAccess` | At each commit, the owner holds the permission now, and each grant of the chain binds the current policy version |
| `GrantAccess` | `WithinGrant` | At each commit, each grant of the chain is active and before its deadline, and it names the audience, resource, and action |
| `Approval` | `ApprovalBinding` | Each consumed approval has an assertion whose card lists its own instance (identity, nonce, and request), its own request (agent and digest), and the current grant revision |
| `Approval` | `ApprovalOnce` | Consumption and the operation commit together, at most once: one assertion pays for at most one effect through each instance that it lists (A739) |
| `Approval` | `RestoreRejects` | Restore rejects old pending approvals: no instance of an earlier store instance is pending or approved |
| `Approval` | `OutcomeOnce` | A lost response permits an outcome lookup without a second effect: each identity has at most one effect, and an `ok` answer has one |
| `GrantAccess` | `BudgetHolds` | A443: at each commit, the committed charges of its window plus its cost are within the limit, and the binding's clock has not passed the end of that window. A726: the same at each effect of a hold, when the application commits it. A740: the same in the budget of each grant of the chain |
| `GrantAccess` | `CaptureHasEffect` | A726: no captured hold is of an operation that the application refused |
| `GrantAccess` | `AckHolds` | A727: after rsauthnz acknowledges the end of a grant revision or a policy change, no hold whose check read that revision or an earlier policy version opens, and the application commits the effect of none. A740: the same for the end of a child grant, and for each hold whose chain holds the ended grant |
| `Approval` | `ThresholdHolds` | A443: each commit of an operation over the threshold consumed an approval whose request binds that operation, and so its cost |
| `Approval` | `DenialFinal` | A514: no approval approves an instance that its owner denied, so a denied instance pays for no effect |

Each property of an effect reads the history variable `held`. Each commit records there whether
the property held, from the facts of the current state. The commit's own check uses what the
request check read. A known-bad variant changes the check, not the recorded facts. In
`Approval.tla`, each approval also records in `held` whether its instance was denied: the fact of
`DenialFinal`. `signed` holds each set as its card listed it, so `ApprovalBinding` compares what
the human saw (A739). `done` (the identities that have an effect) and `paid` (each assertion with
the listed instance through which it paid for an effect) are the history of `OutcomeOnce` and
`ApprovalOnce`. A restore does not change them. In `GrantAccess.tla`, `charged` (the committed
charges of each window of each grant) is the history of `BudgetHolds`, and a restore does not
change it either.

## Correspondence

| Model action | Design transition ([AUTH Authority Transitions], [AUTH Grants], [AUTH Operation Approval], [AUTH Budgets]) | Task |
| --- | --- | --- |
| `GrantAccess!OwnerChange` | A change of the owner's resource authority (an application input) | A405, A406 |
| `GrantAccess!PolicyChange` | A relevant new policy version (an application input) | A405, A406 |
| `GrantAccess!AgentRevoke` | Revocation of an agent. It ends each grant below the agent | A404, A740 |
| `GrantAccess!OwnerStop` | The one stop: one commit revokes each agent and each grant of the owner, also each child grant, and each agent check reads the stop record | A447, A740 |
| `GrantAccess!GrantIssue`, `GrantChange` | Agent grant issuance or change: a new revision within the owner's current authority, with a finite deadline and the current policy version. The approval of a bridge client, a grant request, and the finish of an enrollment or a pairing issue through it: each commit reads the policy version and each record that the decision read. A change ends each child grant below it (A740, decision 14) | A405, A410, A738, A745, A740 |
| `GrantAccess!GrantRevoke` | Revocation of a grant | A405 |
| `GrantAccess!Deadline` | Time passes the grant deadline, and so the deadline of each child grant, which is no later | A405, A406, A740 |
| `GrantAccess!KidIssue` | The enrollment of a child by its parent, signed by the parent: a new identity with its own key, and a grant within the grant of the parent, under the current policy version. The owner comes from the record of the parent. The enrollment reads the chain of the parent, and a chain past its depth refuses | A740 |
| `GrantAccess!KidRevoke` | The revocation of one child grant: the child ends alone, with each grant below it | A740 |
| `GrantAccess!KidDeadline` | Time passes the deadline of a child grant, and so of each grant below it | A740 |
| `GrantAccess!Submit` | The agent request check, which reads its dependencies: each agent and each grant of its chain (A740). With a budget, it reads the record of the window that holds the earliest time of its reading in each budget of its chain, and a cost over the rest of one refuses before any effect | A406, A444, A740 |
| `GrantAccess!Commit` | The operation's transition: the atomic comparison of each dependency that the check read, and the deadline. With a budget: the binding's clock against the end of the window, the budget floor, the version or absence of each budget record of the chain, and the write of each new sum | A406, A444, A740 |
| `GrantAccess!Tick` | The binding's clock passes the end of a window, and the expiry pass removes the budget records of that window | A444 |
| `GrantAccess!Restore` | A restore from an older snapshot: lower budget sums, an earlier state of each hold record, and the budget floor at the time of its reading plus twice its bound. Each hold that was taken and live joins `fence`: the restore can have lost its record | A444, A726, A727 (restore: A007) |
| `GrantAccess!Commit` of a hold | The hold: the checks and the sum of a charge, and the write of the hold record, with no effect | A726 |
| `GrantAccess!AppCommit`, `AppRefuse` | The application commits the effect in its own store before the deadline of the hold, or commits a refusal | A726 (the application) |
| `GrantAccess!HoldLate` | The deadline that the application set passes. `Tick` and `Deadline` also pass it: it is at most the end of the window and the grant deadline | A726 |
| `GrantAccess!Capture`, `Void` | The settlement of the application: a capture after its commit, or a void with its refusal, which returns the amount, also after the deadline, while the window record lives | A726 |
| `GrantAccess!AckEnd` | The acknowledgement of a revocation of a grant or of its agent, of the one stop, or of a grant change: the reply `Done`. It comes after each hold of an ended revision settled or passed its deadline, also each hold of an agent below it (A740). Until then, the reply is `Pending` with each open hold | A727, A740 |
| `GrantAccess!AckKid` | The acknowledgement of the revocation of a child grant or of its agent, after each hold of the child and of each agent below it settled or passed its deadline | A740 |
| `GrantAccess!AckPolicy` | The acknowledgement of a relevant policy change, after each hold whose check read an earlier policy version settled or passed its deadline | A727 |
| `Approval!GrantChange` | A human-approved grant change (environment) | A405 |
| `Approval!Request` | The approval request: a pending instance with a fresh nonce | A501 |
| `Approval!Sign` | The human's passkey assertion with user verification over the challenge of a set of pending instances of one agent, after the card lists each operation. A set of one instance is the approval of one operation | A502, A739 |
| `Approval!Approve` | The approval transition: it consumes each instance of the set that is still pending and records its one-use approval under the current revision. An instance that ended or was denied gets none, and the others still do | A502, A739 |
| `Approval!Deny` | The denial by the owner: one commit ends the pending instance and frees its slots. The cool-down of its agent is flood control, not authority, so the model leaves it out | A514 |
| `Approval!EndInst` | Cancellation, the short expiry of an instance, or a refused approval | A501, A502 |
| `Approval!Submit` | A submission under a new stable identity, with its approval | A503 |
| `Approval!Commit` | The operation's transition: the identity check, the threshold check of the cost of the executed operation, and the approval consumption in one commit | A503, A507 |
| `Approval!Retry` | A second submission of the same identity, answered from its outcome record | A503 |
| `Approval!CancelOp` | The agent withdraws a checked operation, or the access check refuses it | A503 |
| `Approval!LoseRequest` | A crash of the store process or a failed connection loses a checked request and its response | A503 |
| `Approval!Restore` | The storage binding: a restore with the restore journal | A007 (model: `authority-restore`) |

## Assumptions

- Cryptographic verification is correct. The digest of an instance is the tuple of its identity,
  its nonce, and its request. The challenge of a set is the set of the digests of its instances, in
  a canonical order, so two different sets never collide (A739). A description stands for its
  digest. An assertion verifies only for the challenge that the human signed.
- The model gives one instance the challenge of a set of one. The code can keep a separate
  challenge of one instance in another domain. The model then merges two challenges into one, so
  it has each behavior of the code, and more.
- A nonce is fresh: no two instances in the history get the same nonce. A restore does not undo
  this, because the nonce comes from rscrypto randomness, not from the store.
- An attacker can replay each assertion that the human made.
- The human owner is authenticated with fresh user verification at each grant transition and each
  approval. The models do not model that ceremony.
- The restore journal keeps agent revocations and dead grant revisions, as `authority-restore`
  checks for each ending. Restore ends each pending instance and each unconsumed approval of its
  snapshot ([AUTH Storage Contract and Bindings], restore). After a restore, a missing outcome
  record of an identity from an earlier store instance is unknown, as `authority-restore` checks
  with `MissingOutcomeUnknown`.
- The policy version and the owner's authority are inputs of the model. With a compiled policy, a
  restore of the auth store does not change them. With a stored policy, both are records of the auth
  store. The policy record is an anchor of the authority, so a restore keeps the policy version. A
  restore brings back no removed tuple. It can lose a tuple from after its snapshot, which is an
  `OwnerChange`.
- The binding's clock never goes back, and an honest reading holds the true time within its bound.
  `store-clock` checks the clock record of a store with conditional writes. A restore reads a clock,
  so its budget floor is at or after the true time of the restore.

## Bounds

| Module | Constant | Declared | Kind | Evidence |
| --- | --- | --- | --- | --- |
| `GrantAccess` | `Agents` | 2 | Symbols | Raise: `GrantAccess.Agents3.cfg` |
| `GrantAccess` | `Ops` | 2 | Count | Raise: `GrantAccess.Ops3.cfg` |
| `GrantAccess` | `Auds`, `Ress`, `Acts` | 2 each | Symbols | Raises: `GrantAccess.Auds3.cfg`, `GrantAccess.Ress3.cfg`, `GrantAccess.Acts3.cfg` |
| `GrantAccess` | `NPol` | 2 (one relevant change) | Count | Raise: `GrantAccess.Pol3.cfg` |
| `GrantAccess` | `MaxRev` | 2 (issuance and one change) | Count | Raise: `GrantAccess.Rev3.cfg` |
| `GrantAccess` | `MaxPerms` | 1 | Count | Raise: `GrantAccess.Perms2.cfg` |
| `GrantAccess` | `MaxOwn` | 1 | Count | Raise: `GrantAccess.Own2.cfg` |
| `Approval` | `Agents`, `Descs` | 1 and 2 with sets (`MaxSet` = 2); 2 each with sets of one | Symbols | Data independence, below: two requests are enough |
| `Approval` | `Insts` | 2 | Symbols | Proved in writing (lead review 2026-11-15): projection, below. Sets of each size (A739): projection of sets, below (2026-12-20, not reviewed yet) |
| `Approval` | `Ops` | 2 | Count | Proved in writing (lead review 2026-11-15): projection, below |
| `Approval` | `Nonces` | 4 | Count | Proved: one for each request, below |
| `Approval` | `MaxRev` | 2 (one change) | Count | Data independence, below; raise: `Approval.Rev3.cfg` |
| `Approval` | `MaxRestore` | 1 | Count | Proved in writing (lead review 2026-11-15): restores, below; `ApprovalSnapshotNumber.Restore2_bad` breaks its premise and fails |
| `Approval` | `Over` | `{}`; `{d2}` in `Approval.Threshold.cfg` and `Approval.ClaimCost_bad.cfg` | Symbols | One description under the threshold and one over it; [Split by concern](#split-by-concern) |
| `Approval` | `MaxSet` | 2: each set of the two instances (A739); 1 in `Approval.Threshold.cfg`, `Approval.Rev3.cfg`, and `ApprovalSnapshotNumber.cfg` | Count | Projection of sets, below. With 1, the model is the model of one instance for each assertion, so those three profiles must give the state counts of the record of 2026-12-08 |
| `GrantAccess` budget | `Ops` | 2 (two concurrent operations of one agent) | Count | Raise: `GrantAccess.BudgetOps3.cfg` |
| `GrantAccess` budget | `NWin` | 2 | Count | Raise: `GrantAccess.BudgetWin3.cfg` |
| `GrantAccess` budget | `Limit`, `MaxCost` | 2 each | Count | Raise: `GrantAccess.BudgetLimit3.cfg` |
| `GrantAccess` budget | `MaxRestore` | 1 | Count | Raise: `GrantAccess.BudgetRestore2.cfg` |
| `GrantAccess` budget | `MaxRev` | 2 (issuance and one change) | Count | Raise: `GrantAccess.BudgetRev3.cfg` |
| `GrantAccess` budget | `Ress`, `MaxPerms` | 2 permissions, 1 in a revision | Count | Raise: `GrantAccess.BudgetPerms2.cfg` |
| `GrantAccess` budget | `Agents`, `Auds`, `Acts`, `NPol`, `MaxOwn` | 1, 1, 1, 1, 0 | — | [Split by concern](#split-by-concern) |
| `GrantAccess` holds | The bounds of the budget profile, with `Holds = TRUE` and `NPol` = 2 (one relevant change, A727) | As the budget row | Count | `GrantAccess.Holds.cfg`. Raises: `GrantAccess.HoldsWin3.cfg`, `GrantAccess.HoldsLimit3.cfg`, and `GrantAccess.HoldsRestore2.cfg` |
| `GrantAccess` holds | `Ops` | 2 | Count | `AckHolds`: proved in writing (2026-12-13, not reviewed yet): projection of operations, below. Each other property: raise `GrantAccess.HoldsOps3.cfg`, with no acknowledgement ([Split by concern](#split-by-concern)) |
| `GrantAccess` chain | `Agents`, `MaxDepth` | 3, 2: the agent of the grant of the owner, a child, and a grandchild | Count | Raise: `GrantAccess.Chain4.cfg` (four agents, three levels), with no owner change. A check reads the owner's authority once for each request, not at each link, and the chain profile checks its change |
| `GrantAccess` chain | `Ops` | 1 | Count | Proved in writing (2026-12-20, not reviewed yet): projection of operations for access, below. Raise: `GrantAccess.ChainOps2.cfg` |
| `GrantAccess` chain | `Auds`, `Ress`, `Acts` | 2, 2, 1 | Symbols | Raises: `GrantAccess.ChainAuds3.cfg`, `GrantAccess.ChainRess3.cfg`, `GrantAccess.ChainActs2.cfg` |
| `GrantAccess` chain | `NPol`, `MaxRev`, `MaxPerms`, `MaxOwn` | 2, 2, 1, 1 | Count | Raises: `GrantAccess.ChainPol3.cfg`, `GrantAccess.ChainRev3.cfg`, `GrantAccess.ChainPerms2.cfg`, `GrantAccess.ChainOwn2.cfg` |
| `GrantAccess` chain budget | The bounds of the budget profile, with `Agents` = 2 and `MaxDepth` = 1: one parent and one child | As the budget row | Count | `GrantAccess.ChainBudget.cfg`. A deeper chain adds a record to a commit ([Reductions](#reductions), the windows of a chain) |
| `GrantAccess` chain holds | The chain budget bounds, with `Holds = TRUE` and `Ops` = 1 | As the budget row | Count | `GrantAccess.ChainHolds.cfg`. `AckHolds`: projection of operations, below. One policy version: the acknowledgement of a policy change waits for each hold whose check read an earlier version, of each agent, and `GrantAccess.Holds.cfg` checks it. Each other property is a fact of one budget record, and the hold profiles check two and three operations at one record ([Reductions](#reductions), the windows of a chain) |

`GrantAccess.tla` is small, so each of its bounds gets a raise by one, also the symbol bounds. A
data-independence argument there has a gap: `OwnerChange` removes one pair from a set, and a
renaming that merges two pairs does not keep that step.

**Three operations with holds.** With acknowledgements, the hold profile with three operations has
no result within the one-hour cap. On EC2 c8g.4xlarge, a run of 10 minutes found 107,615,141
distinct states, and its queue still grew. Two parts replace that raise (the user, 2026-12-13).
`GrantAccess.HoldsOps3.cfg` checks each property other than `AckHolds` with three operations and
no acknowledgement ([Split by concern](#split-by-concern)). The projection below gives the bound
of `Ops` for `AckHolds`.

**Projection of operations for `AckHolds` (`GrantAccess`).** A violation involves one operation
`o`: its hold opens, or the application commits its effect, after an acknowledgement that covers
it. Take the behavior up to the first such step, and remove every step of every other operation.

1. No guard of another step reads an operation: the steps of the owner, the policy, an agent, the
   grant, the clock, and a restore. Each such step stays with its choices. A restore keeps its
   choice for the hold record of `o`, and it takes each sum that is at most the present sum.
2. Before its commit, `o` adds nothing to a budget record, so each record that it reads is now 0.
   Its cost fitted in the limit with a sum that was not smaller, so its request check and its
   commit still pass. Each other guard of a step of `o` reads only `o`, the hold record of `o`,
   and variables that no step of an operation changes.
3. The guard of an acknowledgement requires a condition of each operation and of each member of
   `fence`. With fewer operations, it requires less. `o` joins `fence` at the same restores.

So the result is a behavior with one operation. It has the same acknowledgements and the same
record of `o`, and its last step violates `AckHolds`. One operation is therefore enough, and each
profile with acknowledgements has two, except `GrantAccess.ChainHolds.cfg`, which has one. With
child grants (A740), the same steps hold: no step of a child grant reads an operation, and the
guard of `AckKid` requires a condition of each operation and of each member of `fence`, as the
guard of `AckEnd` does.

**Projection of operations for access (`GrantAccess`, A740).** The chain profiles have no budget,
so a step of an operation changes only the record of that operation. A violation of
`RevokedNoAccess`, `EffectiveAccess`, or `WithinGrant` is a fact of one commit of one operation
`o`. Remove every step of every other operation. Each other step keeps its guard, because no guard
reads another operation, and a change of a dependency makes each checked operation stale on its
own. The commit of `o` reads the same state, so it records the same facts. One operation is
therefore enough for each access property of a chain.

**Nonces.** An instance slot is free again only after a restore. So each slot takes at most one
request in each store instance, and a behavior has at most `|Insts| * (MaxRestore + 1)` requests.
That many nonces let each request take a fresh nonce, so the bound blocks no request.

**Data independence of the request symbols (`Approval`).** The model compares an agent or a
description only for equality, as a part of a request or a challenge. No action makes a new
value from them, and each choice ranges over the whole set. Take a behavior that violates a
property at one commit. Its violation is an inequality between at most two requests (the
operation's and the instance's), in its agent or in its description. Rename each value of each
set to `v1` when it is the value of the operation's request, and to `v2` otherwise. Each
equality in a guard stays true. A step whose guard was false and becomes true is a refusal of a
commit, and `CancelOp` makes the same state. A `Sign` whose challenge is already in `signed`
becomes a stutter. So the renamed behavior is a behavior of the two-value model, and it keeps the
violating inequality. Two values for each set are therefore enough.

With sets (A739), the guard of one agent compares agents on their own, so rename requests, not
their parts. Map the request of the operation to the request of agent `g1` and description `d1`,
and each other request to the request of `g1` and `d2`. A set of one agent stays a set of one
agent. Each equality of requests in a guard stays true, and the violating inequality stays. A
digest of an instance holds its nonce, which names one request, so no membership of a digest
changes. So one agent with two descriptions is enough, and each profile with sets of two has one
agent. The profiles with sets of one keep two agents, so they keep their state counts.

**Data independence of the grant revision (`Approval`).** A revision is compared only for
equality (`inst.rev = grev`), and each change makes a value that no earlier step had. Rename each
revision to 1 when it is the revision of the violating approval, and to 2 otherwise. A
`GrantChange` from 2 to 2 becomes a stutter, and a refusal that becomes a pass is `CancelOp` as
above. So one change is enough for the declared profile. An approval of a set writes the current
revision for each instance, so the argument holds with sets, and `Approval.Rev3.cfg` raises the
bound with sets of one (A739).

**Projection of instances and operations (`Approval`).** A violation involves at most two
instances (the consumed instance and the instance whose assertion it carries) and at most two
operations (two effects of one assertion, or one identity twice). The guard of a step of an
instance or an operation reads no other instance and no other operation, except `Submit`, which
reads only the instance that it names, and `Request`, which needs a nonce outside `used`. `Deny` reads and writes
only its own instance. Remove
every step of every other instance and operation. A step that is left keeps its guard, and fewer
requests leave more nonces free. So the projection is a behavior of the model with two instances
and two operations, and it keeps the violation.

**Projection of sets (`Approval`, A739).** A set lists at most `PENDING_MAX` (8) instances, and
the declared profile has two. Take a behavior of the correct model that violates a property, and
the set K of at most two instances that the projection above keeps. Map each set S to the set of
its instances in K, and each challenge to the digests of the instances in K that it lists.

1. A `Sign` of S becomes a `Sign` of its instances in K. It becomes a stutter when none is in K,
   or when their set is already signed. Its guard reads only those instances, and they have the one
   agent of S.
2. An `Approve` of S compares its challenge with the digests of S, which do not change after the
   `Sign`. So the mapped challenge is the digests of the instances of S in K, which step 1 signed.
   The approval writes only the instances that are still pending. It writes the same instances of
   K, or none of them, which is a stutter.
3. A fact compares the digest of one instance a of K with the challenge of its approval. The mapped
   challenge holds that digest exactly when the challenge does. Two pairs of `paid` can merge into
   one, which only adds a violation of `ApprovalOnce`.

So the projection is a behavior of the declared profile, and it keeps the violation. Two instances
therefore check sets of each size.

**Restores (`Approval`).** One restore shows each violation that two restores show, if a store
instance number never repeats. The argument is about the correct model (`Bad = "none"`), and it
uses each read of the number:

- `Commit`, `Retry`, and `RestoreRejects` compare a stored number with the current number `ep`,
  for equality only.
- `Request` and `Submit` write the current number. `LoseRequest`, the lost branch of `Commit`,
  and a `Retry` that checks again keep the stored number. `Deny` keeps the number of its instance,
  and `DenialFinal` reads no number (A514).
- `FreeInst`, `IdleOp`, and `Final` write 0 as a placeholder. No comparison reads it: each one
  reads a pending or approved instance, or a checked or lost operation.
- `Restore` counts the restores with `ep < MaxRestore`, and it writes `ep + 1`. So the new number
  differs from each stored number. `TypeOK` checks only the range.

Two facts follow. An operation is submitted once, it keeps the number of its submission, and only
a commit under the current number has an effect. So each effect of an operation is in the store
instance of its submission. A restore ends each pending and approved instance (`Earlier`), and
each request takes a fresh nonce. So each approval is requested, approved, and consumed in one
store instance, and its nonce names its request.

Take a behavior with two restores that violates a property. If the violation comes before the
second restore, the behavior to it has at most one restore. Its at most four requests can take
the four nonces of the declared profile. Otherwise, change the behavior in four steps:

1. Give a new instance identity to each request of an instance that a restore freed. Each
   challenge holds the nonce of each instance that it lists, so each digest gets the identity of
   its request. After the submission, only
   `Commit` reads the instance that an operation names. A restore between the submission and the
   commit makes the commit refuse, whatever the instance holds. So no step relates two requests of
   one instance. Until step 4, the behavior has more instance identities than the declared profile.
2. Remove the first restore. In its place, `EndInst` ends each pending and approved instance. Then
   each requested instance of the first store instance is ended or consumed, and the removed
   restore left it free, ended, or consumed. Step 1 gives it no later request, so no guard or
   property tells these states apart. The second restore can install the same state from each.
   The second restore also removes the outcome records that the first restore removed, which are
   of operations of the first store instance (the first fact).
3. Give the number 0 to the first two store instances, and 1 to the third. Each comparison keeps
   its result, except for an operation of the first store instance between the two restores. Its
   refused commit becomes `CancelOp`. Its retry that answered `unknown` becomes a `Retry` that
   answers `ok` from a record that step 2 keeps, or a `Retry` and a `CancelOp`. No guard or
   property tells `unknown` from `no`. An `ok` keeps `OutcomeOnce`, because each identity with a
   record has an effect.
4. Project the behavior onto the instances and the operations of the violation, as above. A
   restore keeps its choices for these instances and operations. Each instance has one request,
   so two of the four nonces are enough.

The commits do not change, and each reads the same facts, so `held`, `done`, and `paid` do not
change. After the second restore, the instances, the outcome records, and each comparison are as
before. So the result is a behavior of the declared profile, and it violates the same property.
The same steps remove each further restore.

The premise is that a number never repeats, as Decision 3 requires. `ApprovalSnapshotNumber.tla`
breaks it: the store keeps the number in its snapshot, so a restore raises the number of the
snapshot. With two restores, a number repeats, and `ApprovalSnapshotNumber.Restore2_bad` fails
`OutcomeOnce`. With one restore, the same variant passes (`ApprovalSnapshotNumber.cfg`). So no
declared profile can show this defect, and only the premise excludes it.

## Reductions

Each reduction names the failure that it could hide. Each known-bad variant still fails under
every reduction, because each profile uses all of them.

- **Symmetry.** `Symmetry` permutes each set of model values, in every profile, except the
  descriptions of `Approval.tla` when `Over` holds some of them. `Init`, `Next`,
  each property, and each witness target treat the members of each set alike: the owner's first
  authority is all of `Ress \X Acts`, each choice ranges over a whole set, and no property or
  target names a model value (`NotRevocationRace` quantifies over all of `Ops`, `NotNarrowGrant`
  compares only `grant`, `auth`, and the views, and `NotApprovedWork` tests `paid = {}`). An
  approval instance has its role (an equal or a different request) in its state, not in its
  identity, and `Init` gives each instance the same state. Symmetry could hide a failure that only
  one named value shows. No such value exists.
- **A window is the unit of time** (`GrantAccess`). `clk` is the window of the binding's clock. A
  proposal charges the window that holds the earliest time of its reading: the window of the
  clock, or the window before it for a reading with a large bound. A reading whose bound reaches
  further charges an earlier window still, and its commit refuses as the commit of the window
  before does, because the clock passed its end. A restore floors the window of the clock, or also
  the next one, because the margin of twice the bound can pass the end of the window. A binding
  clock ahead of the true time only refuses more commits. This could hide a failure that needs two
  times inside one window. No guard reads a time inside a window.
- **The expiry pass runs with the tick** (`GrantAccess`). The record of a window goes when the
  clock passes its end. After that, only a commit reads it, and the clock refuses that commit
  first. A restore leaves it at 0. This could hide a removal that lands while its window is open.
  The design removes a record only after its window ends.
- **The sum in place of the version of a budget record** (`GrantAccess`). Each charge adds a
  positive cost, so in one store instance the sum of a record only goes up, and an equal sum is
  the same version. A restore can return a record to a sum that a check read in another branch of
  its history. Then the model lets a commit pass that a version comparison refuses. So the model
  has more behaviors than the design, and it hides none.
- **A restore lowers each open budget record to any smaller sum** (`GrantAccess`). Each real
  snapshot gives one such choice, so the model covers each real restore, and more.
- **A refused submission changes no state** (`GrantAccess`). A refusal reads the current state and
  writes nothing. It could hide a failure that follows a refusal. None exists, because a refusal
  leaves nothing that a later step reads.
- **A submission names only an approved instance** (`Approval`). `Approve` writes only its
  instance, and a submission reads no instance. So a submission before an approval has the same
  outcome as the same submission after it. It could hide an operation that names a pending
  instance and commits after the approval. The commit reads the instance at the commit, so that
  behavior is in the search.
- **Freshness flags in place of the values that a check read** (`GrantAccess`). The agent
  lifecycle, the grant (state and revision), each child grant (A740), the policy version, and the
  owner's authority each change in one direction only. So a value equals the value that a check read exactly when no
  change came between, and the commit compares one flag for each group. It could hide a change
  that returns a value to the value that the check read. No action makes such a change.
- **An agent with no grant is revoked only while no grant exists** (`GrantAccess`). Only an
  issue (`GrantIssue`, or `KidIssue` for a child) reads the lifecycle of an agent that holds no
  grant: each check needs the grant of its agent. So such a revocation commutes with each other
  action, and it can come first, while no grant exists. It could hide a failure that needs that
  revocation while a grant exists. No property reads it.
- **A child issue is one step** (`GrantAccess`, A740). `KidIssue` reads the chain of the parent and
  writes the child grant in one step. An issue that commits after a change of that chain only adds
  a child whose every check refuses, because each check reads the whole chain. It could hide a
  failure that needs a live child below an ended chain. No property reads a child that no check
  passes.
- **The windows of a chain** (`GrantAccess`, A740). Each budget of a chain has its own window
  (the user, 2026-12-20), and the model gives each budget the windows of one clock. `BudgetHolds`
  is a fact of one budget record. Only a commit that charges that record changes it, and the guard
  of that commit checks the record with its own window, floor, and clock. The other records of the
  commit only refuse it. So for one record, the charge of a child is one more charge of that
  budget, as a second operation of its own agent is, and the budget profiles check each such
  interleaving. It could hide a failure that needs two budgets of one commit to interact. None
  exists, because the commit checks each record on its own.
- **The allowance of a grant is a check of one step** (`GrantAccess`, A740). The model has one
  depth bound for every grant, and no bound of children. The depth of a grant and the allowance that
  it names never change, so the check of a child against its parent reads values that no step
  changes. The most children is a bound of the identities that exist, and no property of an effect
  reads it. Approval inheritance is a mark of the grant, as the approval-required mark is (below).
  The A740 tests own each of these checks, also two concurrent enrollments at one free place.
- **The bound of a set is a check of one step** (`Approval`, A739). A set holds pending instances
  of one agent, so `PENDING_MAX` (8), the bound of the pending instances of one agent, bounds it.
  The model takes each such set. The refusal of a longer list reads only the list, before the
  ceremony. It could hide a list that passes the bound. The A739 test owns that check.
- **Request loss for each operation, with no bound** (`Approval`). A crash loses each checked
  request at once. A sequence of `LoseRequest` steps makes the same state, so the model has more
  behaviors than one with a bounded number of crashes.
- **A lost response of a committed operation keeps only the store instance of its identity**
  (`Approval`). In the correct model, a retry of such an identity finds its outcome record, or it
  finds a later store instance and answers `unknown`. It never reads the request again.
  `NoIdentity_bad` and `Separate_bad` keep the request and the instance, because their retry or
  their late consumption reads them.
- **Restore chooses an earlier state of each part on its own** (`Approval`). The model keeps no
  snapshot. A restore installs, for each instance, its free state, an earlier pending or approved
  state (which restore ends), or its consumed or ended state, and a subset of the outcome
  records. Each real snapshot gives one such choice, so the model has every behavior of a real
  restore, and more. It could show a failure that no real snapshot gives. Each such trace would be
  read against the design before any change.
- **The history keeps no commit order.** `held`, `done`, and `paid` keep what the properties
  read, and no property reads the order of the effects. No variable can leave the state through a
  `VIEW`, because a property or an action reads each history variable (`signed` by `Approve`,
  `used` by `Request`). It could hide a second effect of one identity or one assertion.
  `held.outcome` and `held.once` record each such effect at its commit.

- **The approval-required mark is a check of one step** (`GrantAccess`, `Approval`). No module
  has the mark. Four facts of the design and the guards reduce the rule "a commit of a marked
  permission names an approval" to the request check:
  1. The design puts the marks in the grant ([AUTH Grants]: "A grant binds ... optional
     approval-required marks on permissions"). A grant changes only through a new human-approved
     transition, which ends the revision that it replaces (decision 4). So a change of a mark
     advances the grant revision. `GrantAccess!Commit` commits only when the grant did not
     change after the request check: each grant change and each revocation clears the `gr` flag
     of each checked operation (`Stale("gr", None)`), and `Same` reads that flag. So when a
     change sets a mark after a check that passed with no approval, the commit refuses.
     `NoRevision_bad` removes that comparison and fails `WithinGrant`: its commit lands after a
     grant change that its check did not see, which is the state of this race.
  2. `Approval!Commit` with a named approval needs `ApprovalOK`, so the approval is of the current
     grant revision. `StaleApproval_bad` removes that rule, and it fails `ApprovalBinding`.
  3. `Approval!Submit` can name no instance for each request. So the model has each behavior in
     which only a submission that names an approval passes the check of a marked permission, and
     more. Each approval property holds for those behaviors.
  4. `Restore` keeps `grev`, and the restore journal keeps each ended revision dead (decision 4).
     So no restore brings back a revision without the mark.

  The rest is the predicate of the check: a marked permission with no named approval refuses.
  It reads the grant revision and the submission in one step, and by facts 1 and 4 no other step
  changes them before the commit. So a test of that one check finds each defect of the rule, and
  no interleaving adds one. A405 (the marks of each revision) and A503 (the consumption check)
  own that test. The failure that this reduction could hide is a check that ignores the mark, and
  only that test shows it.

  The threshold of a budget is not such a mark: its need of an approval depends on the cost of the
  executed operation, so `Approval!Commit` checks it (A443).

Faults: the loss of a checked request (a crash or a failed connection), a restore, a lost
response, the cancellation or expiry of an instance, and the withdrawal or refusal of a checked
operation. An attacker can replay each assertion. The models check safety only, so they have no
fairness, and a terminal state is no failure (`CHECK_DEADLOCK FALSE`).

Time is symbolic. `Deadline` marks the grant deadline as passed, and a grant change sets a new
deadline. `EndInst` stands for the short expiry of an instance.

The policy version counts only relevant policy changes. A policy change that is not relevant
raises no version, so it is outside the model. A relevant change ends the access of each grant
that binds an earlier version, until a human-approved grant change binds the new version.

## Decisions

These readings of the design are recorded for the design owner.

1. A grant binds the policy version of its issuance or last change. Access needs that version to
   equal the current version (the lead's ruling of 2026-11-14). The owner's authority is a separate
   input, read at the time of each check, so a change of it needs no new policy version.
2. An approval binds the grant revision of its approval. The commit consumes it only under that
   revision. A grant change therefore needs a new approval.
3. After a restore, a missing outcome record of an identity from an earlier store instance is
   unknown. The store instance number is outside the snapshot. This is the `MissingOutcomeUnknown`
   rule of `authority-restore`. `ApprovalSnapshotNumber.Restore2_bad` keeps the number in the
   snapshot, and it fails `OutcomeOnce`.
4. The restore journal keeps each grant revision that a later change or revocation ended dead
   ([AUTH Storage Contract and Bindings]: "A grant change is recorded as the death of the revision
   that it replaces").
5. Whether a permission needs approval is a grant fact: each grant revision binds its
   approval-required marks. The rule that a commit of a marked permission names an approval is a
   check of one step ([Reductions](#reductions), the approval-required mark).
6. A proposal charges the window that holds the earliest time of its reading (founder,
   2026-12-02). The model first checked the latest time. Its declared budget profile failed
   `BudgetHolds`: at the clock of window 1, a reading with a large bound charged one unit to window
   2. A restore lowered that record and floored only window 1. A second operation charged two
   units, so window 2 held three units under a limit of two. With the earliest time, each charged
   window started before its commit, so the floor of a later restore covers it.
7. A grant change can change the limit of a budget, and it keeps what each window spent. The change
   ends the revision that each checked operation read, so each later commit checks the new limit.
   The model keeps one limit, because no commit reads an earlier one.
8. The route states the cost from the operation that it executes. The digest of an approval binds
   that cost, so an approval of one cost does not pay for another.
9. The deadline of a hold is at most the end of its window and the grant deadline (A726). Else an
   effect commits after its window ended, or after the grant ended: `ClampWindow_bad` and
   `ClampGrant_bad` fail.
10. A capture or a void settles a hold also after its deadline, while its window record lives (the
   user, 2026-12-12). The deadline fences only the commit of the application. So a settlement after
   a crash captures the hold of an effect that committed before the deadline
   (`LateCapture_reach`). A restore can return a hold record to an earlier state, and a void then
   returns its amount again. The budget floor refuses each new charge of that window, so the
   amount gives no room.
11. An acknowledgement waits only for the commit of the application, which the deadline of a hold
   fences (A727). A hold that is open after its deadline does not delay the acknowledgement, and a
   late capture still settles it (`AckLate_reach`). A restore can lose the record of an open hold,
   so rsauthnz cannot name that hold. After a restore, each acknowledgement also waits until each
   hold that the restore can have lost passed its deadline. `RestoreWait_bad` has no such wait, and
   it fails. [AUTH Budgets] states this wait as 300 s after the replay floor (the user,
   2026-12-13).
12. The approval of a set approves each instance of the set that is still pending, and refuses only
   when none is (A739): an instance that ended or changed refuses its own operation and no other.
   `SetPartial_reach` reaches such an approval.
13. The wrong implementation of A739 is a challenge over the requests of a set alone, without the
   identity and the nonce of each instance (the user, 2026-12-20). An identity is 16 random bytes,
   so a challenge without only the nonce stays fresh, and no test can fail on it. `OtherInst_bad`
   is that variant: it accepts the assertion of other instances whose requests are equal.
14. A child of the agent that holds the grant of the owner binds the revision of that grant. So a
   change of that grant ends each descendant, as a revocation does (the user, 2026-12-20).
   `KidRevision_bad` has no such binding: a change that narrows the grant leaves the child beyond
   it, and it fails `WithinGrant`.
15. A child grant never changes. A parent ends a child and enrolls a new one (the user,
   2026-12-20). So a child grant has no revision, and a grandchild binds only the life of its
   parent.
16. Each budget of a chain has its own window, in the unit of the budget of its parent (the user,
   2026-12-20). The model holds for that choice and for the windows of the parent
   ([Reductions](#reductions), the windows of a chain).

## Known-bad variants

Each variant changes one rule of the correct model and must violate its one property.

| Profile | Change | Property |
| --- | --- | --- |
| `GrantAccess.IssuedAuth_bad` | The check uses the owner authority of issuance, not the current one | `EffectiveAccess` |
| `GrantAccess.IssuedPolicy_bad` | The check uses the policy version of issuance, not the current one | `EffectiveAccess` |
| `GrantAccess.NoRestrict_bad` | The check ignores the grant's permission restriction | `WithinGrant` |
| `GrantAccess.NoLifecycle_bad` | The commit does not compare the agent lifecycle | `RevokedNoAccess` |
| `GrantAccess.NoRevision_bad` | The commit does not compare the grant revision | `WithinGrant` |
| `GrantAccess.StopUnread_bad` | The agent check does not read the stop record of the owner | `RevokedNoAccess` |
| `Approval.OtherInst_bad` | The approval compares the requests of a challenge alone, without the identity and the nonce of each instance (the wrong implementation of A739), so it accepts the assertion of other instances whose requests are equal | `ApprovalBinding` |
| `Approval.SetMember_bad` | The consumption compares the operation with the request of any instance that the assertion lists, not of its own instance (A739) | `ApprovalBinding` |
| `Approval.StaleApproval_bad` | The commit does not compare the approval's grant revision | `ApprovalBinding` |
| `Approval.Separate_bad` | A second commit, after the operation commit, consumes the approval | `ApprovalOnce` |
| `Approval.RestoreKeeps_bad` | Restore keeps the pending instances and approvals of its snapshot | `RestoreRejects` |
| `Approval.NoIdentity_bad` | The commit does not check the outcome record of the operation identity | `OutcomeOnce` |
| `ApprovalSnapshotNumber.Restore2_bad` | A restore raises the store instance number of its snapshot, not the current number, with two restores | `OutcomeOnce` |
| `GrantAccess.CheckRead_bad` | The commit checks the room of the budget against the read of the request check, with no comparison of the budget record, and adds its cost to the record that it finds | `BudgetHolds` |
| `GrantAccess.NoFloor_bad` | A restore records no budget floor | `BudgetHolds` |
| `Approval.ClaimCost_bad` | The threshold compares the cost that the agent states, not the cost of the executed operation | `ThresholdHolds` |
| `Approval.ApproveDenied_bad` | The approval does not read the state of its instance, so it approves a denied one | `DenialFinal` |
| `GrantAccess.Allowance_bad` | The commit of a hold writes no sum, and only its capture counts it | `BudgetHolds` |
| `GrantAccess.Void_bad` | A void returns the amount before the application refuses | `BudgetHolds` |
| `GrantAccess.Capture_bad` | A capture before the application commits | `CaptureHasEffect` |
| `GrantAccess.ClampWindow_bad` | A hold keeps the deadline that the application asked for, past the end of its window | `BudgetHolds` |
| `GrantAccess.ClampGrant_bad` | A hold keeps the deadline that the application asked for, past the grant deadline | `WithinGrant` |
| `GrantAccess.Ack_bad` | The acknowledgement of the end of a grant revision ignores the open holds | `AckHolds` |
| `GrantAccess.Policy_bad` | The acknowledgement of a policy change ignores the open holds | `AckHolds` |
| `GrantAccess.RestoreWait_bad` | After a restore, an acknowledgement does not wait for the holds that the restore can have lost | `AckHolds` |
| `GrantAccess.HoldsOps3Void_bad` | The change of `Void_bad`, with three operations and no acknowledgement: the known-bad variant under the replacement of `GrantAccess.HoldsOps3.cfg` | `BudgetHolds` |
| `GrantAccess.ParentOnly_bad` | The check of a request reads only the grant of its agent and of its parent (the wrong implementation of A740), so a grandchild acts after its grandparent ends | `WithinGrant` |
| `GrantAccess.KidRevision_bad` | A child does not bind the revision of the grant of its parent, so it acts beyond a narrower change of that grant | `WithinGrant` |
| `GrantAccess.ChildCharge_bad` | The charge of a child reads and writes only the budget of its own grant, not the budget of its parent | `BudgetHolds` |
| `GrantAccess.AckChild_bad` | The acknowledgement of the end of a grant waits only for the holds of its own agent, not of its child | `AckHolds` |

The module `ApprovalSnapshotNumber.tla` replaces `Restore` with `SnapshotRestore`, and each of
its profiles names that replacement. `ApprovalSnapshotNumber.cfg` checks the same variant at the
constants of `Approval.cfg` with sets of one, and it must pass with the state count of
`Approval.cfg` with sets of one: the count of the record of 2026-12-08. One restore cannot repeat
a number, so that profile shows that only the restore argument of [Bounds](#bounds) excludes the
defect. A set changes no restore: the argument holds with sets, because each challenge holds the
nonce of each instance that it lists (A739).

## Reachability

| Profile | Witness state |
| --- | --- |
| `GrantAccess.RevocationRace_reach` | A revocation of the agent or the grant lands between the check and the commit, and the commit refuses |
| `GrantAccess.NarrowGrant_reach` | An operation commits under an active grant that is narrower than the owner's authority |
| `Approval.ApprovedWork_reach` | An operation commits with the human's approval |
| `Approval.Denied_reach` | The owner denies an instance (A514) |
| `GrantAccess.LastUnit_reach` | A commit spends the last unit of a window |
| `GrantAccess.LateCapture_reach` | A capture after the deadline of its hold settles it (A726) |
| `GrantAccess.VoidRoom_reach` | A void returns the amount of a hold, and a second hold of the same window takes it (A726) |
| `Approval.SetWork_reach` | One assertion pays for the effects of two listed instances (A739) |
| `Approval.SetPartial_reach` | An instance of a set is denied before the approval of the set, and another instance of the set pays for an effect (A739) |
| `GrantAccess.GrandChild_reach` | An operation of a grandchild passes its check, and its commit would pass (A740) |
| `GrantAccess.AckLate_reach` | rsauthnz acknowledges a revocation while a hold that it covers is open after its deadline, so a late capture can still settle it (A727) |

## Evidence record

A739 and A740 (2026-12-20): one run checked each of the 79 profiles one time, with `cargo xtask model` and each
profile file named: the 17 `Approval` profiles on one host and the 62 `GrantAccess` profiles on another, at the same
files. Each gave its required verdict: the 38 main profiles passed, the 30 `_bad` profiles violated their property,
and the 11 `_reach` profiles reached their target. Each profile printed
`sha256:d8973add1805c15146a58be7b62d836759236ef2adeee50f2e40d815a67e2491 (82 files)`. The checkers were temurin-jre
21.0.13.1+2 (Linux aarch64), tla2tools 1.8.0+7c00e6c4f31e (the v1.8.0 release jar of 2026-12-16, rev 7c00e6c), and
apalache 0.63.0 (not used), each checked against its published SHA-256. The `GrantAccess` profiles ran on EC2
c8g.4xlarge (16 vCPUs, 32 GiB), and the `Approval` profiles on EC2 m8g.4xlarge (16 vCPUs, 64 GiB), both Graviton4 with
Ubuntu 26.04, in us-east-2, through `dev-machine`. TLC ran with one worker for each core.

The extensions change no earlier state. Each of the 22 main `GrantAccess` profiles of the A727 record has its
distinct states and its depth: with `MaxDepth` = 0, no child grant exists. Each `Approval` profile with sets of one
(`Approval.Rev3.cfg`, `Approval.Threshold.cfg`, and `ApprovalSnapshotNumber.cfg`) has the distinct states and the
depth of the record of 2026-12-08. Each state of `Approval.tla` now costs more time, because each step quantifies over
each set of instances, so those three profiles took 14 to 27 minutes, against 8 to 17 minutes before.

Three earlier sizes were too large, and the runs were stopped. `Approval.cfg` with two agents and sets of two had 34.2
million distinct states after 23 minutes, with 12.9 million on its queue. So each profile with sets has one agent
([Bounds](#bounds), data independence). `GrantAccess.ChainHolds.cfg` with two operations had 23.6 million after 10
minutes, and its queue grew. So it has one operation ([Bounds](#bounds), projection of operations). `GrantAccess.Chain4.cfg`
with an owner change had 24.0 million after 13 minutes, and its queue grew. So it has none. Before each final profile
was fixed, `GrantAccess.Chain.cfg` with two operations passed with 14,756,584 states, the count of the final
`GrantAccess.ChainOps2.cfg`.

Each trace of a new known-bad variant or witness was read against the task text. In `Approval.OtherInst_bad`, the
human signs the card of `i1`, and the approval of `i2`, whose request is equal, accepts that assertion. In
`Approval.SetMember_bad`, one assertion approves the set of `i1` and `i2`, and an operation with the request of `i2`
consumes the approval of `i1`. In `Approval.SetWork_reach`, one assertion approves the set of `i1` and `i2`, and two
operations commit. In `Approval.SetPartial_reach`, `i1` ends after the signature of the set, the approval approves
`i2` alone, and its operation commits. In `GrantAccess.ParentOnly_bad`, the owner grants `g1`, `g1` enrolls `g2`, `g2`
enrolls `g3`, the grant of the owner is revoked, and an operation of `g3` commits. In `GrantAccess.KidRevision_bad`,
`g2` enrolls `g3`, a change of the grant of `g2` no longer holds the request of `g3`, and the operation of `g3`
commits. In `GrantAccess.ChildCharge_bad`, the child charges one unit to its own budget alone, the parent charges two,
and the window of the parent holds three units under a limit of two. In `GrantAccess.AckChild_bad`, a hold of the
child opens, the owner stops each agent, rsauthnz acknowledges the stop, and the application commits the effect of
the hold. In `GrantAccess.GrandChild_reach`, an operation of `g3` passes its check under the chain of `g1`, `g2`, and
`g3`. A `_bad` or `_reach` profile stops at its violation, so its count changes with the order of the workers.

| Profile | Result | Distinct states | Depth | Time |
| --- | --- | --- | --- | --- |
| `Approval.ApproveDenied_bad.cfg` | `DenialFinal` violated | 1,163 | 9 | 1 s |
| `Approval.ApprovedWork_reach.cfg` | target reached | 3,959 | 11 | 1 s |
| `Approval.ClaimCost_bad.cfg` | `ThresholdHolds` violated | 746 | 9 | 1 s |
| `Approval.Denied_reach.cfg` | target reached | 56 | 6 | 1 s |
| `Approval.NoIdentity_bad.cfg` | `OutcomeOnce` violated | 1,466 | 10 | 1 s |
| `Approval.OtherInst_bad.cfg` | `ApprovalBinding` violated | 5,096 | 11 | 1 s |
| `Approval.RestoreKeeps_bad.cfg` | `RestoreRejects` violated | 136 | 8 | 1 s |
| `Approval.Rev3.cfg` | ok | 33,810,105 | 24 | 27 min 8 s |
| `Approval.Separate_bad.cfg` | `ApprovalOnce` violated | 27,723 | 13 | 1 s |
| `Approval.SetMember_bad.cfg` | `ApprovalBinding` violated | 8,051 | 10 | 1 s |
| `Approval.SetPartial_reach.cfg` | target reached | 15,788 | 11 | 1 s |
| `Approval.SetWork_reach.cfg` | target reached | 36,089 | 13 | 2 s |
| `Approval.StaleApproval_bad.cfg` | `ApprovalBinding` violated | 9,834 | 11 | 1 s |
| `Approval.Threshold.cfg` | ok | 34,427,864 | 23 | 14 min 10 s |
| `Approval.cfg` | ok | 13,720,168 | 25 | 5 min 54 s |
| `ApprovalSnapshotNumber.Restore2_bad.cfg` | `OutcomeOnce` violated | 81,672 | 12 | 2 s |
| `ApprovalSnapshotNumber.cfg` | ok | 17,223,996 | 23 | 13 min 25 s |
| `GrantAccess.AckChild_bad.cfg` | `AckHolds` violated | 57,672 | 10 | 6 s |
| `GrantAccess.AckLate_reach.cfg` | target reached | 20,148 | 9 | 1 s |
| `GrantAccess.Ack_bad.cfg` | `AckHolds` violated | 21,235 | 9 | 1 s |
| `GrantAccess.Acts3.cfg` | ok | 59,672 | 12 | 3 s |
| `GrantAccess.Agents3.cfg` | ok | 76,426 | 13 | 4 s |
| `GrantAccess.Allowance_bad.cfg` | `BudgetHolds` violated | 12,621 | 9 | 1 s |
| `GrantAccess.Auds3.cfg` | ok | 85,486 | 12 | 4 s |
| `GrantAccess.Budget.cfg` | ok | 19,403 | 12 | 1 s |
| `GrantAccess.BudgetLimit3.cfg` | ok | 40,259 | 12 | 1 s |
| `GrantAccess.BudgetOps3.cfg` | ok | 118,591 | 14 | 2 s |
| `GrantAccess.BudgetPerms2.cfg` | ok | 38,134 | 12 | 1 s |
| `GrantAccess.BudgetRestore2.cfg` | ok | 33,445 | 13 | 1 s |
| `GrantAccess.BudgetRev3.cfg` | ok | 35,799 | 13 | 1 s |
| `GrantAccess.BudgetWin3.cfg` | ok | 52,271 | 13 | 2 s |
| `GrantAccess.Capture_bad.cfg` | `CaptureHasEffect` violated | 8,915 | 8 | 1 s |
| `GrantAccess.Chain.cfg` | ok | 2,385,288 | 16 | 28 s |
| `GrantAccess.Chain4.cfg` | ok | 20,984,150 | 19 | 17 min 17 s |
| `GrantAccess.ChainActs2.cfg` | ok | 8,031,448 | 16 | 2 min 57 s |
| `GrantAccess.ChainAuds3.cfg` | ok | 10,160,970 | 16 | 3 min 39 s |
| `GrantAccess.ChainBudget.cfg` | ok | 623,218 | 15 | 27 s |
| `GrantAccess.ChainHolds.cfg` | ok | 2,020,114 | 18 | 52 s |
| `GrantAccess.ChainOps2.cfg` | ok | 14,756,584 | 18 | 4 min 55 s |
| `GrantAccess.ChainOwn2.cfg` | ok | 3,121,744 | 17 | 40 s |
| `GrantAccess.ChainPerms2.cfg` | ok | 13,473,944 | 16 | 2 min 43 s |
| `GrantAccess.ChainPol3.cfg` | ok | 5,627,040 | 17 | 1 min 7 s |
| `GrantAccess.ChainRess3.cfg` | ok | 2,810,976 | 16 | 1 min 19 s |
| `GrantAccess.ChainRev3.cfg` | ok | 10,397,800 | 17 | 2 min 1 s |
| `GrantAccess.CheckRead_bad.cfg` | `BudgetHolds` violated | 3,222 | 9 | 1 s |
| `GrantAccess.ChildCharge_bad.cfg` | `BudgetHolds` violated | 12,412 | 9 | 2 s |
| `GrantAccess.ClampGrant_bad.cfg` | `WithinGrant` violated | 7,194 | 9 | 1 s |
| `GrantAccess.ClampWindow_bad.cfg` | `BudgetHolds` violated | 10,752 | 9 | 1 s |
| `GrantAccess.GrandChild_reach.cfg` | target reached | 3,185 | 9 | 1 s |
| `GrantAccess.Holds.cfg` | ok | 19,698,040 | 20 | 1 min 34 s |
| `GrantAccess.HoldsLimit3.cfg` | ok | 53,810,305 | 20 | 4 min 24 s |
| `GrantAccess.HoldsOps3.cfg` | ok | 14,529,309 | 21 | 2 min 37 s |
| `GrantAccess.HoldsOps3Void_bad.cfg` | `BudgetHolds` violated | 93,797 | 10 | 2 s |
| `GrantAccess.HoldsRestore2.cfg` | ok | 39,743,324 | 21 | 5 min 13 s |
| `GrantAccess.HoldsWin3.cfg` | ok | 47,641,448 | 21 | 4 min 45 s |
| `GrantAccess.IssuedAuth_bad.cfg` | `EffectiveAccess` violated | 3,291 | 9 | 1 s |
| `GrantAccess.IssuedPolicy_bad.cfg` | `EffectiveAccess` violated | 1,273 | 8 | 1 s |
| `GrantAccess.KidRevision_bad.cfg` | `WithinGrant` violated | 8,001 | 9 | 1 s |
| `GrantAccess.LastUnit_reach.cfg` | target reached | 971 | 7 | 1 s |
| `GrantAccess.LateCapture_reach.cfg` | target reached | 24,693 | 9 | 1 s |
| `GrantAccess.NarrowGrant_reach.cfg` | target reached | 598 | 8 | 1 s |
| `GrantAccess.NoFloor_bad.cfg` | `BudgetHolds` violated | 5,838 | 10 | 1 s |
| `GrantAccess.NoLifecycle_bad.cfg` | `RevokedNoAccess` violated | 2,094 | 8 | 1 s |
| `GrantAccess.NoRestrict_bad.cfg` | `WithinGrant` violated | 987 | 8 | 1 s |
| `GrantAccess.NoRevision_bad.cfg` | `WithinGrant` violated | 1,174 | 8 | 1 s |
| `GrantAccess.Ops3.cfg` | ok | 203,212 | 14 | 7 s |
| `GrantAccess.Own2.cfg` | ok | 105,570 | 13 | 3 s |
| `GrantAccess.ParentOnly_bad.cfg` | `WithinGrant` violated | 28,256 | 10 | 1 s |
| `GrantAccess.Perms2.cfg` | ok | 177,708 | 12 | 4 s |
| `GrantAccess.Pol3.cfg` | ok | 96,222 | 13 | 3 s |
| `GrantAccess.Policy_bad.cfg` | `AckHolds` violated | 34,177 | 9 | 1 s |
| `GrantAccess.Ress3.cfg` | ok | 59,672 | 12 | 3 s |
| `GrantAccess.RestoreWait_bad.cfg` | `AckHolds` violated | 68,443 | 10 | 2 s |
| `GrantAccess.Rev3.cfg` | ok | 107,752 | 13 | 3 s |
| `GrantAccess.RevocationRace_reach.cfg` | target reached | 1,693 | 8 | 1 s |
| `GrantAccess.StopUnread_bad.cfg` | `RevokedNoAccess` violated | 2,240 | 8 | 1 s |
| `GrantAccess.VoidRoom_reach.cfg` | target reached | 58,462 | 9 | 1 s |
| `GrantAccess.Void_bad.cfg` | `BudgetHolds` violated | 58,736 | 10 | 1 s |
| `GrantAccess.cfg` | ok | 50,952 | 12 | 2 s |

The A739 and A740 run replaces the `GrantAccess` record of A727 and the `Approval` record of 2026-12-08 below.

A727 (2026-12-13): one run checked each of the 45 `GrantAccess` profiles one time on a remote host, with `cargo
xtask model` and each profile file named. Each gave its required verdict: the 22 main profiles passed, the 17 `_bad`
profiles violated their property, and the 6 `_reach` profiles reached their target. Each profile printed
`sha256:3887706ec39a83e7907fcd2e251b13a58330fe39495158c7c7009e0bac30999f (62 files)`. The checkers were temurin-jre
21.0.13.1+2 (Linux aarch64), tla2tools 1.8.0+3ebc60cede06, and apalache 0.63.0 (not used), on EC2 c8g.4xlarge
(16 vCPUs, 32 GiB), Ubuntu 26.04, through `dev-machine`. TLC ran with one worker for each core. `Approval.tla` did
not change, and its profiles did not run.

Each of the 17 main profiles with no hold has the distinct states and the depth of the record of 2026-12-08. A
`_bad` or `_reach` profile stops at its violation, so its count changes with the order of the workers. The time is
the time of the checker process.

An earlier run of the same day checked the 43 profiles before the `Acks` replacement, with tla2tools
1.8.0+308bdb6df1b3. Each of its 21 main profiles had the distinct states and the depth of this run.

This run replaces the record of A726 (2026-12-12), whose files printed
`sha256:24d668ebb8b84825e0b88faa791eae014490906c9671f3862cd0b95e11478d5a (53 files)`. That record kept no state
counts, and its count of 35 `GrantAccess` profiles does not agree with the 36 profiles of its files.

| Profile | Result | Distinct states | Depth | Time |
| --- | --- | --- | --- | --- |
| `GrantAccess.AckLate_reach.cfg` | target reached | 16,083 | 9 | 1 s |
| `GrantAccess.Ack_bad.cfg` | `AckHolds` violated | 15,912 | 9 | 1 s |
| `GrantAccess.Acts3.cfg` | ok | 59,672 | 12 | 2 s |
| `GrantAccess.Agents3.cfg` | ok | 76,426 | 13 | 2 s |
| `GrantAccess.Allowance_bad.cfg` | `BudgetHolds` violated | 12,472 | 9 | 1 s |
| `GrantAccess.Auds3.cfg` | ok | 85,486 | 12 | 3 s |
| `GrantAccess.Budget.cfg` | ok | 19,403 | 12 | 1 s |
| `GrantAccess.BudgetLimit3.cfg` | ok | 40,259 | 12 | 1 s |
| `GrantAccess.BudgetOps3.cfg` | ok | 118,591 | 14 | 2 s |
| `GrantAccess.BudgetPerms2.cfg` | ok | 38,134 | 12 | 1 s |
| `GrantAccess.BudgetRestore2.cfg` | ok | 33,445 | 13 | 1 s |
| `GrantAccess.BudgetRev3.cfg` | ok | 35,799 | 13 | 1 s |
| `GrantAccess.BudgetWin3.cfg` | ok | 52,271 | 13 | 1 s |
| `GrantAccess.Capture_bad.cfg` | `CaptureHasEffect` violated | 9,298 | 9 | 1 s |
| `GrantAccess.CheckRead_bad.cfg` | `BudgetHolds` violated | 2,906 | 8 | 1 s |
| `GrantAccess.ClampGrant_bad.cfg` | `WithinGrant` violated | 7,418 | 9 | 1 s |
| `GrantAccess.ClampWindow_bad.cfg` | `BudgetHolds` violated | 7,400 | 8 | 1 s |
| `GrantAccess.Holds.cfg` | ok | 19,698,040 | 20 | 1 min 17 s |
| `GrantAccess.HoldsLimit3.cfg` | ok | 53,810,305 | 20 | 3 min 41 s |
| `GrantAccess.HoldsOps3.cfg` | ok | 14,529,309 | 21 | 2 min 8 s |
| `GrantAccess.HoldsOps3Void_bad.cfg` | `BudgetHolds` violated | 109,797 | 9 | 2 s |
| `GrantAccess.HoldsRestore2.cfg` | ok | 39,743,324 | 21 | 4 min 29 s |
| `GrantAccess.HoldsWin3.cfg` | ok | 47,641,448 | 21 | 3 min 59 s |
| `GrantAccess.IssuedAuth_bad.cfg` | `EffectiveAccess` violated | 2,864 | 9 | 1 s |
| `GrantAccess.IssuedPolicy_bad.cfg` | `EffectiveAccess` violated | 1,674 | 8 | 1 s |
| `GrantAccess.LastUnit_reach.cfg` | target reached | 1,118 | 8 | 1 s |
| `GrantAccess.LateCapture_reach.cfg` | target reached | 25,463 | 9 | 1 s |
| `GrantAccess.NarrowGrant_reach.cfg` | target reached | 690 | 8 | 1 s |
| `GrantAccess.NoFloor_bad.cfg` | `BudgetHolds` violated | 5,172 | 9 | 1 s |
| `GrantAccess.NoLifecycle_bad.cfg` | `RevokedNoAccess` violated | 2,038 | 8 | 1 s |
| `GrantAccess.NoRestrict_bad.cfg` | `WithinGrant` violated | 1,195 | 7 | 1 s |
| `GrantAccess.NoRevision_bad.cfg` | `WithinGrant` violated | 1,380 | 8 | 1 s |
| `GrantAccess.Ops3.cfg` | ok | 203,212 | 14 | 5 s |
| `GrantAccess.Own2.cfg` | ok | 105,570 | 13 | 2 s |
| `GrantAccess.Perms2.cfg` | ok | 177,708 | 12 | 3 s |
| `GrantAccess.Pol3.cfg` | ok | 96,222 | 13 | 2 s |
| `GrantAccess.Policy_bad.cfg` | `AckHolds` violated | 42,819 | 9 | 1 s |
| `GrantAccess.Ress3.cfg` | ok | 59,672 | 12 | 2 s |
| `GrantAccess.RestoreWait_bad.cfg` | `AckHolds` violated | 40,970 | 9 | 1 s |
| `GrantAccess.Rev3.cfg` | ok | 107,752 | 13 | 2 s |
| `GrantAccess.RevocationRace_reach.cfg` | target reached | 1,522 | 8 | 1 s |
| `GrantAccess.StopUnread_bad.cfg` | `RevokedNoAccess` violated | 2,198 | 9 | 1 s |
| `GrantAccess.VoidRoom_reach.cfg` | target reached | 68,103 | 10 | 1 s |
| `GrantAccess.Void_bad.cfg` | `BudgetHolds` violated | 65,490 | 9 | 1 s |
| `GrantAccess.cfg` | ok | 50,952 | 12 | 1 s |

One run checked each of the 42 profiles one time, with `cargo xtask model grant-approval` on a remote host, on
2026-12-08 (A514 and A447). Each profile had a cap of 3,600 seconds. A first run of `Approval.cfg` on the maintainer Mac,
with a set of denied challenges as a history variable, passed that cap with more than 15 million states. The model now
records the denial as one fact of `held`, as the other properties do.

- Source: the current 45 model files. Each profile printed
  `sha256:be386c80953a533c8cf8db50e0c5441c66f35e852c0953758a888b16b5716a68 (45 files)`.
- Checkers: temurin-jre 21.0.13.1+2 (Linux aarch64), tla2tools 1.8.0+ee917f66ce5c (TLC2 Version 2026.12.06.053005,
  rev ee917f6), and apalache 0.63.0 (not used by these profiles). TLC ran with one worker for each core.
- Host: EC2 c8g.4xlarge (16 vCPUs, 32 GiB), Ubuntu 26.04 (aarch64), in us-east-2, through `dev-machine`.

| Profile | Result | Distinct states | Depth | Time |
| --- | --- | --- | --- | --- |
| `Approval.ApproveDenied_bad.cfg` | `DenialFinal` violated | 343 | 7 | 1 s |
| `Approval.ApprovedWork_reach.cfg` | target reached | 1,912 | 10 | 1 s |
| `Approval.ClaimCost_bad.cfg` | `ThresholdHolds` violated | 1,406 | 8 | 1 s |
| `Approval.Denied_reach.cfg` | target reached | 99 | 8 | 1 s |
| `Approval.NoIdentity_bad.cfg` | `OutcomeOnce` violated | 15,783 | 10 | 1 s |
| `Approval.OtherInst_bad.cfg` | `ApprovalBinding` violated | 3,488 | 9 | 1 s |
| `Approval.RestoreKeeps_bad.cfg` | `RestoreRejects` violated | 234 | 7 | 1 s |
| `Approval.Rev3.cfg` | ok | 33,810,105 | 24 | 16 min 45 s |
| `Approval.Separate_bad.cfg` | `ApprovalOnce` violated | 19,945 | 10 | 1 s |
| `Approval.StaleApproval_bad.cfg` | `ApprovalBinding` violated | 2,822 | 9 | 1 s |
| `Approval.Threshold.cfg` | ok | 34,427,864 | 23 | 9 min 2 s |
| `Approval.cfg` | ok | 17,223,996 | 23 | 8 min 17 s |
| `ApprovalSnapshotNumber.Restore2_bad.cfg` | `OutcomeOnce` violated | 601,511 | 12 | 10 s |
| `ApprovalSnapshotNumber.cfg` | ok | 17,223,996 | 23 | 8 min 16 s |
| `GrantAccess.Acts3.cfg` | ok | 59,672 | 12 | 2 s |
| `GrantAccess.Agents3.cfg` | ok | 76,426 | 13 | 2 s |
| `GrantAccess.Auds3.cfg` | ok | 85,486 | 12 | 2 s |
| `GrantAccess.Budget.cfg` | ok | 19,403 | 12 | 1 s |
| `GrantAccess.BudgetLimit3.cfg` | ok | 40,259 | 12 | 1 s |
| `GrantAccess.BudgetOps3.cfg` | ok | 118,591 | 14 | 2 s |
| `GrantAccess.BudgetPerms2.cfg` | ok | 38,134 | 12 | 1 s |
| `GrantAccess.BudgetRestore2.cfg` | ok | 33,445 | 13 | 1 s |
| `GrantAccess.BudgetRev3.cfg` | ok | 35,799 | 13 | 1 s |
| `GrantAccess.BudgetWin3.cfg` | ok | 52,271 | 13 | 1 s |
| `GrantAccess.CheckRead_bad.cfg` | `BudgetHolds` violated | 3,871 | 9 | 1 s |
| `GrantAccess.IssuedAuth_bad.cfg` | `EffectiveAccess` violated | 2,991 | 9 | 1 s |
| `GrantAccess.IssuedPolicy_bad.cfg` | `EffectiveAccess` violated | 1,744 | 8 | 1 s |
| `GrantAccess.LastUnit_reach.cfg` | target reached | 1,308 | 8 | 1 s |
| `GrantAccess.NarrowGrant_reach.cfg` | target reached | 715 | 7 | 1 s |
| `GrantAccess.NoFloor_bad.cfg` | `BudgetHolds` violated | 5,324 | 9 | 1 s |
| `GrantAccess.NoLifecycle_bad.cfg` | `RevokedNoAccess` violated | 1,984 | 8 | 1 s |
| `GrantAccess.NoRestrict_bad.cfg` | `WithinGrant` violated | 1,083 | 7 | 1 s |
| `GrantAccess.NoRevision_bad.cfg` | `WithinGrant` violated | 1,455 | 8 | 1 s |
| `GrantAccess.Ops3.cfg` | ok | 203,212 | 14 | 4 s |
| `GrantAccess.Own2.cfg` | ok | 105,570 | 13 | 2 s |
| `GrantAccess.Perms2.cfg` | ok | 177,708 | 12 | 3 s |
| `GrantAccess.Pol3.cfg` | ok | 96,222 | 13 | 2 s |
| `GrantAccess.Ress3.cfg` | ok | 59,672 | 12 | 2 s |
| `GrantAccess.Rev3.cfg` | ok | 107,752 | 13 | 2 s |
| `GrantAccess.RevocationRace_reach.cfg` | target reached | 1,599 | 8 | 1 s |
| `GrantAccess.StopUnread_bad.cfg` | `RevokedNoAccess` violated | 2,629 | 9 | 1 s |
| `GrantAccess.cfg` | ok | 50,952 | 12 | 1 s |

Each positive search completed with 0 states left on the queue. `ApprovalSnapshotNumber.cfg` gives the state count of
`Approval.cfg`, as [Known-bad variants](#known-bad-variants) requires. The denial raises each state count of
`Approval.tla`: the declared profile has 17,223,996 states, against 11,210,056 in the A443 evidence. Each regular
profile of `GrantAccess.tla` gives the state count of the A443 evidence: the end state of a stop is a state that single
revocations reach, so the stop adds steps and no state, and some searches end one step earlier. The state count of
a violation depends on the order of the workers, so it can differ between runs. The output and each trace of the run
are under `target/model/grant-approval/<profile>/` of the checkout that ran it.

Each trace of a known-bad variant or a witness was read against the task text. Each shows its named failure or target.
For example, `StaleApproval_bad` approves under revision 1, changes the grant, and then commits with the stale approval.
`IssuedAuth_bad` issues the grant, removes the granted permission from the owner, and commits. In `CheckRead_bad`, two
operations each read an empty window, and they commit one and two units under a limit of two. In `NoFloor_bad`, a
restore lowers a window that a commit charged and records no floor, so a second commit brings the window to three units.
In `ClaimCost_bad`, the agent states a low cost for the operation over the threshold, names no approval, and commits. In
`LastUnit_reach`, one commit spends both units of a window. In the trace of `ApprovalSnapshotNumber.Restore2_bad`, a
restore gives the number 1, and an operation of that store instance commits with a lost response. A second restore from
a snapshot of the first store instance gives the number 1 again and removes the outcome record. The retry finds no
record under the current number, so the operation commits a second time.

The traces of the three profiles of A514 and A447 show their failure or target. In `Approval.ApproveDenied_bad`, the
owner signs, then denies, and the approval approves the denied instance. In `GrantAccess.StopUnread_bad`, an operation
of the agent is checked, the owner stops each agent, and the operation still commits. In `Approval.Denied_reach`, an
instance is requested and denied.
