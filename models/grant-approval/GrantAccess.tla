----------------------------- MODULE GrantAccess -----------------------------
(***************************************************************************)
(* Design model of task A400, part 1: the current authority of an agent    *)
(* grant. Task A443 adds the budget of a permission. Task A447 adds the    *)
(* one stop: one owner action revokes each agent and the grant at once.    *)
(* Task A726 adds the hold of a budget, for an effect that commits in a    *)
(* store of the application: the hold counts against the budget, the       *)
(* application commits the effect or a refusal, and then captures or voids *)
(* the hold. Task A727 adds the acknowledgement of a change that ends what *)
(* a hold checked. Task A751 lets it come only after each such hold        *)
(* settled: the application checks the deadline of the hold in the         *)
(* transaction of the effect, but that transaction can commit later. Task  *)
(* A740 adds child grants: a parent agent enrolls a child with a grant     *)
(* within its own, and each check reads each grant of the chain up to the  *)
(* grant of the owner.                                                     *)
(*                                                                         *)
(* Promise: an operation commits only while its agent is live, within its  *)
(* grant and before the grant deadline, and within the current authority   *)
(* of the human owner under the policy version that the grant binds, and   *)
(* so within each grant above it and before each deadline above it. In     *)
(* each window of a budget, the committed charges never pass its limit,    *)
(* also with concurrent operations and a restore, and no commit charges a  *)
(* window that ended. After rsauthnz acknowledges a revocation, a change   *)
(* of the grant, or a policy change, no effect of a hold that the change   *)
(* affects commits.                                                        *)
(*                                                                         *)
(* Failure: a revocation or an authority change lands between the request  *)
(* check and the commit, and the operation still commits. Two concurrent   *)
(* operations each see room in one window, and both commit past its limit. *)
(* A void returns the amount of a hold whose operation still commits, and  *)
(* a second operation spends it. The human sees the revocation             *)
(* acknowledged, and the application then commits the effect of a hold     *)
(* that the revoked grant took, also after a pause past the deadline of    *)
(* the hold. A grandparent ends, and a grandchild whose check reads only   *)
(* its parent still acts.                                                  *)
(*                                                                         *)
(* Approval, request loss, and the restore of approvals are in             *)
(* Approval.tla.                                                           *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
  Agents,      \* agent identities, each bound to the one human owner
  Ops,         \* operations of the agents
  Auds,        \* audience symbols
  Ress,        \* resource symbols
  Acts,        \* action symbols
  NPol,        \* policy versions 1..NPol; a relevant policy change raises it
  MaxRev,      \* grant revisions 1..MaxRev; issuance and each change take one
  MaxPerms,    \* resource permissions in one grant revision
  MaxOwn,      \* changes of the owner's authority
  Budget,      \* TRUE: each permission carries a budget; FALSE: none does
  NWin,        \* the windows 1..NWin of each budget
  Limit,       \* the limit of each budget, in the smallest step of its unit
  MaxCost,     \* the costs 1..MaxCost of an operation
  MaxRestore,  \* restores of the store
  Holds,       \* TRUE: an operation can take a hold of its budget (A726)
  MaxDepth,    \* the deepest chain of child grants below the grant of the owner (A740)
  Bad,         \* the known-bad variant, or "none"
  None         \* a model value that differs from every other value

Pairs == Ress \X Acts                                   \* resource permissions
Req   == [ag : Agents, aud : Auds, res : Ress, act : Acts]
Wins  == 1..NWin
Keys  == Agents \X Pairs \X Wins  \* a budget record: one grant, permission, and window

GrantSt == {"none", "active", "revoked"}
Grants  == [st : GrantSt, ag : Agents \cup {None}, auds : SUBSET Auds,
            perms : SUBSET Pairs, late : BOOLEAN, rev : 0..MaxRev,
            pol : 0..NPol]

\* A740: the child grant of an agent, which its parent agent issued. A child
\* of the agent that holds the grant of the owner binds the revision of that
\* grant. A child grant never changes: a parent ends a child and enrolls a
\* new one (the user, 2026-12-20).
Kids == [st : GrantSt, par : Agents \cup {None}, prev : 0..MaxRev,
         auds : SUBSET Auds, perms : SUBSET Pairs, late : BOOLEAN, pol : 0..NPol]

\* For each group of dependencies that a request check reads, whether it is
\* unchanged since the check: the agent lifecycle, the grant (its state and
\* revision), and the policy version with the owner's authority. Each of these
\* changes only in one direction, so "unchanged" equals "equal to the value
\* that the check read" (design: atomic dependency comparison and commit).
Fresh    == [ag : BOOLEAN, gr : BOOLEAN, pol : BOOLEAN]
AllFresh == [ag |-> TRUE, gr |-> TRUE, pol |-> TRUE]

\* The budget part of an operation: the window that it charges, its cost, and
\* the sum of each budget record that its check read, by the agent of its
\* grant. With no budget, these are None, 0, and 0. A hold (A726) also has:
\* whether its commit took the hold, the state of the operation in the store
\* of the application, and whether the deadline of the hold passed, and the
\* grant revision and the policy version that its check read (A727). These
\* two are 0 with no hold and with no acknowledgement. In the state
\* "checked", the transaction of the application passed its check of the
\* deadline and did not commit yet (A751).
OpSt  == {"idle", "checked", "closed"}
Views == {"none", "ok", "no", "conflict", "revoked", "held"}
AppSt == {"none", "checked", "committed", "refused"}
OpRec == [st : OpSt, req : Req \cup {None}, fresh : Fresh \cup {None},
          view : Views, w : Wins \cup {None}, cost : 0..MaxCost, read : [Agents -> Nat],
          hold : BOOLEAN, taken : BOOLEAN, app : AppSt, late : BOOLEAN,
          rev : 0..MaxRev, pol : 0..NPol]
HoldSt == {"none", "open", "captured", "voided"}

\* For each property, whether it held at every commit so far.
Facts == [live : BOOLEAN, owner : BOOLEAN, inGrant : BOOLEAN, budget : BOOLEAN,
          acked : BOOLEAN]

VARIABLES
  pol,      \* the current policy version (an application input)
  auth,     \* the current resource authority of the owner (an application input)
  ownN,     \* owner authority changes so far
  agent,    \* agent lifecycle
  grant,    \* the one grant
  op,       \* each operation
  held,     \* the facts of Facts, over every commit so far (history)
  clk,      \* the window of the binding's clock; NWin + 1 is after the last
  spent,    \* the sum of each budget record in the store; 0 is no record
  charged,  \* the committed charges of each window; a restore keeps them (history)
  floor,    \* the budget floor: each window up to it started before the floor
  rN,       \* restores so far
  hrec,     \* the hold record of each operation in the store (A726)
  ended,    \* the last grant revision that a revocation or a change ended; 0 is none (A727)
  ackRev,   \* the last ended revision whose end rsauthnz acknowledged
  ackPol,   \* the last policy version whose change rsauthnz acknowledged
  fence,    \* the holds that a restore can have lost: CanLand at a restore
  kid,      \* the child grant of each agent (A740)
  kidEnd,   \* the child grants that a revocation ended
  kidAck    \* the ended child grants whose end rsauthnz acknowledged

budgetVars == <<clk, spent, charged, floor, rN, hrec>>
ackVars == <<ended, ackRev, ackPol, fence, kidEnd, kidAck>>
vars == <<pol, auth, ownN, agent, grant, op, held, clk, spent, charged, floor, rN, hrec,
          ended, ackRev, ackPol, fence, kid, kidEnd, kidAck>>

NoGrant == [st |-> "none", ag |-> None, auds |-> {}, perms |-> {},
            late |-> FALSE, rev |-> 0, pol |-> 0]
NoKid   == [st |-> "none", par |-> None, prev |-> 0, auds |-> {}, perms |-> {},
            late |-> FALSE, pol |-> 0]
IdleOp  == [st |-> "idle", req |-> None, fresh |-> None, view |-> "none",
            w |-> None, cost |-> 0, read |-> [g \in Agents |-> 0],
            hold |-> FALSE, taken |-> FALSE, app |-> "none", late |-> FALSE,
            rev |-> 0, pol |-> 0]
Final(v) == [IdleOp EXCEPT !.st = "closed", !.view = v]
Max(a, b) == IF a >= b THEN a ELSE b

TypeOK ==
  /\ pol \in 1..NPol
  /\ auth \in SUBSET Pairs
  /\ ownN \in 0..MaxOwn
  /\ agent \in [Agents -> {"active", "revoked"}]
  /\ grant \in Grants
  /\ op \in [Ops -> OpRec]
  /\ held \in Facts
  /\ clk \in 1..NWin + 1
  /\ spent \in [Keys -> Nat]
  /\ charged \in [Keys -> Nat]
  /\ floor \in 0..NWin
  /\ rN \in 0..MaxRestore
  /\ hrec \in [Ops -> HoldSt]
  /\ ended \in 0..MaxRev /\ ackRev \in 0..MaxRev
  /\ ackPol \in 1..NPol
  /\ fence \in SUBSET Ops
  /\ kid \in [Agents -> Kids]
  /\ kidEnd \in SUBSET Agents /\ kidAck \in SUBSET Agents

\* Each agent is enrolled. The owner holds every resource permission under
\* the first policy version, and no grant exists yet. The clock of the binding
\* is in the first window of each budget.
Init ==
  /\ pol = 1
  /\ auth = Pairs
  /\ ownN = 0
  /\ agent = [g \in Agents |-> "active"]
  /\ grant = NoGrant
  /\ op = [o \in Ops |-> IdleOp]
  /\ held = [live |-> TRUE, owner |-> TRUE, inGrant |-> TRUE, budget |-> TRUE,
             acked |-> TRUE]
  /\ clk = 1
  /\ spent = [k \in Keys |-> 0]
  /\ charged = [k \in Keys |-> 0]
  /\ floor = 0
  /\ rN = 0
  /\ hrec = [o \in Ops |-> "none"]
  /\ ended = 0 /\ ackRev = 0
  /\ ackPol = 1
  /\ fence = {}
  /\ kid = [g \in Agents |-> NoKid]
  /\ kidEnd = {} /\ kidAck = {}

-----------------------------------------------------------------------------
(* Checks of the design.                                                   *)

Pair(r) == <<r.res, r.act>>

\* A740: the chain of agent g: g and each agent above it, up to the agent
\* that holds the grant of the owner. A child grant names its parent, whose
\* chain was live at the issue, so a chain has no cycle.
RECURSIVE Above(_)
Above(g) == IF kid[g].st = "none" THEN {} ELSE {kid[g].par} \cup Above(kid[g].par)
Chain(g) == {g} \cup Above(g)

RECURSIVE Depth(_)
Depth(g) == IF kid[g].st = "none" THEN 0 ELSE 1 + Depth(kid[g].par)

\* The grant of agent g: its child grant, or else the grant of the owner.
Own(g) == IF kid[g].st = "none" THEN grant ELSE kid[g]

\* The links of the chain of agent g that a check reads, and that its commit
\* compares. Known-bad "parentOnly": only the grant of g and of its parent.
Reads(g) == IF Bad = "parentOnly"
            THEN {g} \cup (IF kid[g].st = "none" THEN {} ELSE {kid[g].par})
            ELSE Chain(g)

\* One link of a chain is live: its agent, and its grant before its deadline
\* under the current policy version. A child of the agent that holds the
\* grant of the owner binds the revision of that grant, so a change of it
\* ends each descendant (the user, 2026-12-20). Known-bad "kidRevision": a
\* child does not bind it.
LinkOK(g) ==
  /\ agent[g] = "active"
  /\ IF kid[g].st = "none"
     THEN grant.st = "active" /\ grant.ag = g /\ ~grant.late
     ELSE /\ kid[g].st = "active" /\ ~kid[g].late
          /\ Bad = "kidRevision" \/ kid[kid[g].par].st # "none" \/ kid[g].prev = grant.rev
  /\ Bad = "issuedPolicy" \/ Own(g).pol = pol

\* The request check of the resource (A406): each link of the chain that it
\* reads is live, and the audience and the permission are in the grant of the
\* agent and in the owner's current authority. Known-bad variants weaken it.
Check(r) ==
  /\ \A g \in Reads(r.ag) : LinkOK(g)
  /\ r.aud \in Own(r.ag).auds
  /\ Bad = "noRestrict" \/ Pair(r) \in Own(r.ag).perms
  /\ Bad = "issuedAuth" \/ Pair(r) \in auth

\* The atomic dependency comparison of the commit.
Same(fr) ==
  /\ Bad = "noLifecycle" \/ fr.ag
  /\ Bad = "noRevision" \/ fr.gr
  /\ fr.pol

\* The window that a proposal charges: the window that holds the earliest
\* time of its reading. That time is in the window of the binding's clock, or,
\* for a reading with a large bound, in the window before it. A time before
\* the first window charges the first window. With no budget, None.
Charges == IF Budget THEN {v \in Wins : v = clk \/ v = clk - 1} ELSE {None}
Costs   == IF Budget THEN 1..MaxCost ELSE {0}

\* Whether an operation takes a hold in place of a charge: only with holds of
\* a budget.
HoldChoices == IF Holds /\ Budget THEN BOOLEAN ELSE {FALSE}

\* A740: the budgets that a charge of agent g reads and writes: the budget of
\* each grant of its chain. Known-bad "childCharge": only the budget of its
\* own grant.
Bills(g) == IF Bad = "childCharge" THEN {g} ELSE Chain(g)

\* The key of the budget record of the operation o in its own grant, and the
\* keys of its budget records in the grants of the agents S.
Key(o)       == <<op[o].req.ag, Pair(op[o].req), op[o].w>>
KeysOf(o, S) == {<<g, Pair(op[o].req), op[o].w>> : g \in S}

\* The budget part of the commit: the binding's clock has not passed the end
\* of the window, the window is above the budget floor, and for each budget
\* that the charge reads, the budget record is the one that the check read
\* (its version, or its absence), and the cost fits in the rest. Known-bad
\* "checkRead" checks the room only against the read of the request check,
\* and adds the cost to the record that it finds. The commit of a hold makes
\* the same checks.
Charge(o) ==
  \/ ~Budget
  \/ /\ clk <= op[o].w
     /\ op[o].w > floor
     /\ \A k \in KeysOf(o, Bills(op[o].req.ag)) :
          /\ Bad = "checkRead" \/ spent[k] = op[o].read[k[1]]
          /\ op[o].read[k[1]] + op[o].cost <= Limit

\* The operations after a change of dependency group f of agent g: each
\* checked operation whose check read a link of g (each one when g is None)
\* is no longer fresh in f.
Stale(f, g) ==
  [o \in Ops |-> IF op[o].st = "checked" /\ (g = None \/ g \in Reads(op[o].req.ag))
                 THEN [op[o] EXCEPT !.fresh[f] = FALSE]
                 ELSE op[o]]

\* The facts that a property compares at a commit, from the current state:
\* each link of the chain of the agent.
LiveNow(r) == \A g \in Chain(r.ag) : agent[g] = "active"
InGrantNow(r) ==
  \A g \in Chain(r.ag) :
    /\ IF kid[g].st = "none" THEN grant.st = "active" /\ grant.ag = g ELSE kid[g].st = "active"
    /\ ~Own(g).late /\ r.aud \in Own(g).auds /\ Pair(r) \in Own(g).perms
OwnerNow(r) == Pair(r) \in auth /\ \A g \in Chain(r.ag) : Own(g).pol = pol

\* Whether rsauthnz acknowledges each change after the open holds (A727): in
\* each profile with holds. Without it, nothing waits: the acknowledgement
\* variables and the fields `rev` and `pol` of each operation stay constant,
\* so each profile with no hold keeps its states. No guard of another action
\* reads one of them, so `GrantAccess.HoldsOps3.cfg` replaces Acks with
\* NoAcks to check each other property with three operations.
Acks   == Holds
NoAcks == FALSE

\* The revision that a revocation or a change of the grant ends: the revision
\* of an active grant. Each other change ends none.
Ends == IF Acks /\ grant.st = "active" THEN grant.rev ELSE ended

\* Whether an acknowledged change covers the operation o: it ended the grant
\* revision or the policy version that the check of o read, or a child grant
\* of its chain.
Acked(o) == Acks /\ (op[o].rev <= ackRev \/ op[o].pol < ackPol
                     \/ Chain(op[o].req.ag) \cap kidAck # {})

-----------------------------------------------------------------------------
(* Owner, policy, and agent lifecycle.                                     *)

\* The owner loses one resource permission, for example through a role change.
OwnerChange ==
  /\ ownN < MaxOwn
  /\ \E p \in auth : auth' = auth \ {p}
  /\ ownN' = ownN + 1
  /\ op' = Stale("pol", None)
  /\ UNCHANGED <<pol, agent, grant, held, kid>>
  /\ UNCHANGED budgetVars /\ UNCHANGED ackVars

\* A relevant policy change. A change that is not relevant raises no version.
PolicyChange ==
  /\ pol < NPol
  /\ pol' = pol + 1
  /\ op' = Stale("pol", None)
  /\ UNCHANGED <<auth, ownN, agent, grant, held, kid>>
  /\ UNCHANGED budgetVars /\ UNCHANGED ackVars

\* Only an issue reads the lifecycle of an agent that holds no grant, so its
\* revocation waits until no grant exists. The revocation ends the grant of
\* the agent, and each grant below it.
AgentRevoke(g) ==
  /\ agent[g] = "active"
  /\ grant.st = "none" \/ grant.ag = g \/ kid[g].st # "none"
  /\ agent' = [agent EXCEPT ![g] = "revoked"]
  /\ op' = Stale("ag", g)
  /\ ended' = IF grant.ag = g THEN Ends ELSE ended
  /\ kidEnd' = IF Acks /\ kid[g].st = "active" THEN kidEnd \cup {g} ELSE kidEnd
  /\ UNCHANGED <<pol, auth, ownN, grant, held, kid>>
  /\ UNCHANGED budgetVars /\ UNCHANGED <<ackRev, ackPol, fence, kidAck>>

\* A447: the one stop. One commit of the owner revokes each agent and each
\* grant. Each agent check reads the stop record, so each checked operation is
\* no longer fresh in its agent and its grant. Known-bad "stopUnread": the
\* check does not read the stop record.
OwnerStop ==
  /\ \/ \E g \in Agents : agent[g] = "active" \/ kid[g].st = "active"
     \/ grant.st = "active"
  /\ agent' = [g \in Agents |-> "revoked"]
  /\ grant' = IF grant.st = "active" THEN [grant EXCEPT !.st = "revoked"] ELSE grant
  /\ kid' = [g \in Agents |-> IF kid[g].st = "active" THEN [kid[g] EXCEPT !.st = "revoked"]
                              ELSE kid[g]]
  /\ op' = IF Bad = "stopUnread" THEN op
           ELSE [o \in Ops |-> IF op[o].st = "checked"
                               THEN [op[o] EXCEPT !.fresh.ag = FALSE, !.fresh.gr = FALSE]
                               ELSE op[o]]
  /\ ended' = Ends
  /\ kidEnd' = IF Acks THEN kidEnd \cup {g \in Agents : kid[g].st = "active"} ELSE kidEnd
  /\ UNCHANGED <<pol, auth, ownN, held>>
  /\ UNCHANGED budgetVars /\ UNCHANGED <<ackRev, ackPol, fence, kidAck>>

-----------------------------------------------------------------------------
(* Grants. The authenticated owner approves each transition. A change      *)
(* kills the revision that it replaces, and so each child grant below it.  *)
(* A change keeps the windows of each budget and what each one spent: it   *)
(* writes no budget record.                                                *)

\* A new revision for agent g: audiences, permissions within the owner's
\* current authority, a new finite deadline, and the current policy version.
\* A change ends the revision that it replaces.
NewRevision(g) ==
  /\ grant.rev < MaxRev
  /\ agent[g] = "active"
  /\ \E A \in (SUBSET Auds) \ {{}},
        P \in {Q \in SUBSET auth : Q # {} /\ Cardinality(Q) <= MaxPerms} :
       grant' = [st |-> "active", ag |-> g, auds |-> A, perms |-> P,
                 late |-> FALSE, rev |-> grant.rev + 1, pol |-> pol]
  /\ op' = Stale("gr", None)
  /\ ended' = Ends
  /\ UNCHANGED <<pol, auth, ownN, agent, held, kid>>
  /\ UNCHANGED budgetVars /\ UNCHANGED <<ackRev, ackPol, fence, kidEnd, kidAck>>

GrantIssue == grant.st = "none" /\ \E g \in Agents : NewRevision(g)

GrantChange == grant.st = "active" /\ NewRevision(grant.ag)

GrantRevoke ==
  /\ grant.st = "active"
  /\ grant' = [grant EXCEPT !.st = "revoked"]
  /\ op' = Stale("gr", None)
  /\ ended' = Ends
  /\ UNCHANGED <<pol, auth, ownN, agent, held, kid>>
  /\ UNCHANGED budgetVars /\ UNCHANGED <<ackRev, ackPol, fence, kidEnd, kidAck>>

\* Time can pass the deadline of the hold of o while the application can start
\* the effect, or while the hold is open. After that, no step of the design
\* reads the deadline, so `late` keeps its value: a hold that is captured and
\* late was captured after its deadline.
HasDeadline(o) == op[o].taken /\ (op[o].app = "none" \/ hrec[o] = "open")

\* The application can still commit the effect of the hold of o: its
\* transaction checked the deadline and did not commit yet, or it can still
\* pass that check.
CanLand(o) == \/ op[o].app = "checked"
              \/ op[o].taken /\ op[o].app = "none" /\ ~op[o].late

\* The deadline of a hold is at most the grant deadline and the end of its
\* window, so each of them is past the deadline of the hold. Known-bad
\* "unclampedGrant" and "unclampedWindow": a hold keeps the deadline that the
\* application asked for, past the grant deadline or past the end of its window.
LateHolds(passed(_), unclamped) ==
  [o \in Ops |-> IF HasDeadline(o) /\ passed(o) /\ Bad # unclamped
                 THEN [op[o] EXCEPT !.late = TRUE]
                 ELSE op[o]]

\* Time passes the grant deadline, and so the deadline of each child grant,
\* which is no later. Time is symbolic: only this order matters.
Deadline ==
  /\ grant.st = "active" /\ ~grant.late
  /\ grant' = [grant EXCEPT !.late = TRUE]
  /\ kid' = [g \in Agents |-> IF kid[g].st = "none" THEN kid[g]
                              ELSE [kid[g] EXCEPT !.late = TRUE]]
  /\ op' = LateHolds(LAMBDA o : TRUE, "unclampedGrant")
  /\ UNCHANGED <<pol, auth, ownN, agent, held>>
  /\ UNCHANGED budgetVars /\ UNCHANGED ackVars

-----------------------------------------------------------------------------
(* Child grants (A740). A parent agent signs the enrollment of a child, in *)
(* place of a passkey of the owner. The owner of the child is the owner of *)
(* its parent. Each check of the child reads each grant of its chain, so a *)
(* revocation, a stop, or a policy change above it ends it.                *)

\* The parent p enrolls the child c, a new identity, with a grant within its
\* own: a subset of its audiences and permissions, within the owner's current
\* authority, a deadline no later, and the current policy version. The issue
\* reads the chain of p as a check does. A chain deeper than MaxDepth refuses.
KidIssue(p, c) ==
  /\ p # c /\ Depth(p) < MaxDepth
  /\ kid[c].st = "none" /\ agent[c] = "active" /\ grant.ag # c
  /\ \A g \in Reads(p) : LinkOK(g)
  /\ \E A \in (SUBSET Own(p).auds) \ {{}},
        P \in (SUBSET (Own(p).perms \cap auth)) \ {{}} :
       kid' = [kid EXCEPT ![c] = [st |-> "active", par |-> p,
                                   prev |-> IF kid[p].st = "none" THEN grant.rev ELSE 0,
                                   auds |-> A, perms |-> P, late |-> FALSE, pol |-> pol]]
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, op, held>>
  /\ UNCHANGED budgetVars /\ UNCHANGED ackVars

\* A revocation of one child grant: the child ends alone, with each grant
\* below it.
KidRevoke(c) ==
  /\ kid[c].st = "active"
  /\ kid' = [kid EXCEPT ![c].st = "revoked"]
  /\ op' = Stale("gr", c)
  /\ kidEnd' = IF Acks THEN kidEnd \cup {c} ELSE kidEnd
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, held>>
  /\ UNCHANGED budgetVars /\ UNCHANGED <<ended, ackRev, ackPol, fence, kidAck>>

\* Time passes the deadline of the child grant c, and so the deadline of each
\* grant below it, which is no later.
KidDeadline(c) ==
  /\ kid[c].st = "active" /\ ~kid[c].late
  /\ kid' = [g \in Agents |-> IF kid[g].st # "none" /\ c \in Chain(g)
                              THEN [kid[g] EXCEPT !.late = TRUE] ELSE kid[g]]
  /\ op' = LateHolds(LAMBDA o : c \in Chain(op[o].req.ag), "unclampedGrant")
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, held>>
  /\ UNCHANGED budgetVars /\ UNCHANGED ackVars

-----------------------------------------------------------------------------
(* Budget time and restore.                                                *)

\* The binding's clock passes the end of its window. The expiry pass removes
\* the record of each window that ended.
\* The deadline of a hold is at most the end of its window, so a hold of a
\* window that ended is past its deadline. Its record stays until its
\* settlement (A751).
Tick ==
  /\ Budget /\ clk <= NWin
  /\ clk' = clk + 1
  /\ spent' = [k \in Keys |-> IF k[3] < clk' THEN 0 ELSE spent[k]]
  /\ op' = LateHolds(LAMBDA o : op[o].w < clk', "unclampedWindow")
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, held, charged, floor, rN, hrec, kid>>
  /\ UNCHANGED ackVars

\* A restore from an older snapshot. Each budget record of a window that has
\* not ended can hold a lower sum, while the effects of the lost charges stay
\* (`charged`). The restore records the budget floor at the time of its
\* reading plus twice its bound, as it records the replay floor. That time is
\* in the window of the binding's clock, or in the next one. Known-bad
\* "noFloor" records no floor. A hold record of the snapshot is the record
\* or an earlier state of it: a hold that the snapshot has not, or a capture
\* or a void that it has not. The application keeps its own store. A727: each
\* hold whose effect can still commit joins the fence, because the store can
\* have lost its record.
Earlier(h) == CASE h = "none" -> {"none"}
                [] h = "open" -> {"open", "none"}
                [] OTHER      -> {h, "open", "none"}

Restore ==
  /\ Budget /\ rN < MaxRestore /\ clk <= NWin
  /\ \E s \in [Keys -> 0..Limit] :
       /\ \A k \in Keys : s[k] <= spent[k]
       /\ spent' = s
  /\ \E f \in {v \in Wins : v = clk \/ v = clk + 1} :
       floor' = IF Bad = "noFloor" THEN floor ELSE Max(floor, f)
  /\ \E r \in [Ops -> HoldSt] :
       /\ \A o \in Ops : r[o] \in Earlier(hrec[o])
       /\ hrec' = r
  /\ rN' = rN + 1
  /\ fence' = IF Acks THEN fence \cup {o \in Ops : CanLand(o)} ELSE fence
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, op, held, charged, clk, kid>>
  /\ UNCHANGED <<ended, ackRev, ackPol, kidEnd, kidAck>>

-----------------------------------------------------------------------------
(* Operations.                                                             *)

\* The agent submits an operation, and the resource checks it. The route
\* states the cost of the operation that it executes. With a budget, the
\* check reads the record of the window that the proposal charges in each
\* budget that the charge pays, and a cost over the rest of one refuses
\* before any effect. A refused submission changes no state.
Submit(o) ==
  /\ op[o].st = "idle"
  /\ \E r \in Req, w \in Charges, c \in Costs, h \in HoldChoices :
       /\ Check(r)
       /\ Budget => \A g \in Bills(r.ag) : spent[<<g, Pair(r), w>>] + c <= Limit
       /\ op' = [op EXCEPT ![o] =
                   [st |-> "checked", req |-> r, fresh |-> AllFresh,
                    view |-> "none", w |-> w, cost |-> c,
                    read |-> [g \in Agents |-> IF Budget /\ g \in Bills(r.ag)
                                               THEN spent[<<g, Pair(r), w>>] ELSE 0],
                    hold |-> h, taken |-> FALSE, app |-> "none", late |-> FALSE,
                    rev |-> IF h /\ Acks THEN grant.rev ELSE 0,
                    pol |-> IF h /\ Acks THEN grant.pol ELSE 0]]
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, held, kid>>
  /\ UNCHANGED budgetVars /\ UNCHANGED ackVars

\* The operation's own transition: one commit compares every dependency that
\* the check read, checks each deadline that it read, and charges each budget
\* that the charge pays. The effect counts in the budget of each grant of the
\* chain (`charged`). The commit of a hold (A726) makes the same checks and
\* writes the same sums: an open hold counts against the budget. It writes the
\* hold record, and the effect comes later, in the store of the application.
\* Known-bad "chargeAtCapture": the commit of a hold writes no sum, and only
\* its capture does.
Commit(o) ==
  /\ op[o].st = "checked"
  /\ LET r  == op[o].req
         c  == op[o].cost
         h  == op[o].hold
         bk == KeysOf(o, Bills(r.ag))
         ck == KeysOf(o, Chain(r.ag))
     IN IF Same(op[o].fresh) /\ (\A g \in Reads(r.ag) : ~Own(g).late) /\ Charge(o)
        THEN /\ held' = [live    |-> held.live /\ LiveNow(r),
                         owner   |-> held.owner /\ OwnerNow(r),
                         inGrant |-> held.inGrant /\ InGrantNow(r),
                         budget  |-> held.budget /\
                                       (Budget /\ ~h => /\ \A k \in ck : charged[k] + c <= Limit
                                                       /\ clk <= op[o].w),
                         acked   |-> held.acked /\ (h => ~Acked(o))]
             /\ op' = [op EXCEPT ![o] = IF h THEN [@ EXCEPT !.st = "closed",
                                                          !.view = "held",
                                                          !.taken = TRUE]
                                         ELSE Final("ok")]
             /\ spent' = IF Budget /\ ~(h /\ Bad = "chargeAtCapture")
                         THEN [k \in Keys |-> IF k \notin bk THEN spent[k]
                                              ELSE IF Bad = "checkRead" THEN spent[k] + c
                                              ELSE op[o].read[k[1]] + c]
                         ELSE spent
             /\ charged' = IF Budget /\ ~h
                           THEN [k \in Keys |-> IF k \in ck THEN charged[k] + c ELSE charged[k]]
                           ELSE charged
             /\ hrec' = IF h THEN [hrec EXCEPT ![o] = "open"] ELSE hrec
        ELSE /\ op' = [op EXCEPT ![o] =
                         IF ~op[o].fresh.ag \/ grant.st = "revoked"
                         THEN Final("revoked")
                         ELSE IF ~Same(op[o].fresh) THEN Final("conflict")
                         ELSE IF Budget /\ \E k \in bk : spent[k] # op[o].read[k[1]]
                         THEN Final("conflict")
                         ELSE Final("no")]
             /\ UNCHANGED <<held, spent, charged, hrec>>
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, clk, floor, rN, kid>>
  /\ UNCHANGED ackVars

-----------------------------------------------------------------------------
(* Holds (A726). The application owns the effect and its store. One        *)
(* transaction of that store checks the deadline of the hold and commits   *)
(* the effect, or the application refuses the operation so that it can     *)
(* never commit. No store bounds the time between the check and the        *)
(* commit, so they are two steps (A751). Then the application settles the  *)
(* hold: a capture after its commit, or a void after its refusal, at any   *)
(* time. Only the application settles.                                     *)

\* The transaction of the application checks the deadline of the hold. It
\* knows only that deadline: it reads no change of the store of the
\* authority.
AppCheck(o) ==
  /\ op[o].taken /\ op[o].app = "none" /\ ~op[o].late
  /\ held' = [held EXCEPT !.inGrant = @ /\ \A g \in Chain(op[o].req.ag) : ~Own(g).late,
                          !.budget = @ /\ clk <= op[o].w]
  /\ op' = [op EXCEPT ![o].app = "checked"]
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, kid>>
  /\ UNCHANGED budgetVars /\ UNCHANGED ackVars

\* That transaction commits, also after the deadline: the effect of the
\* operation in the world, which counts in the budget of each grant of the
\* chain.
AppCommit(o) ==
  /\ op[o].app = "checked"
  /\ LET c  == op[o].cost
         ck == KeysOf(o, Chain(op[o].req.ag))
     IN /\ held' = [held EXCEPT !.budget = @ /\ (\A k \in ck : charged[k] + c <= Limit),
                                !.acked = @ /\ ~Acked(o)]
        /\ charged' = [k \in Keys |-> IF k \in ck THEN charged[k] + c ELSE charged[k]]
  /\ op' = [op EXCEPT ![o].app = "committed"]
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, spent, clk, floor, rN, hrec, kid>>
  /\ UNCHANGED ackVars

\* The application commits a refusal, so the operation can never commit: the
\* effect and the refusal write one record of its store, so a transaction in
\* flight then aborts.
AppRefuse(o) ==
  /\ op[o].taken /\ op[o].app \in {"none", "checked"}
  /\ op' = [op EXCEPT ![o].app = "refused"]
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, held, kid>>
  /\ UNCHANGED budgetVars /\ UNCHANGED ackVars

\* The deadline that the application set passes before the end of the window
\* and the grant deadline.
HoldLate(o) ==
  /\ HasDeadline(o) /\ ~op[o].late
  /\ op' = [op EXCEPT ![o].late = TRUE]
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, held, kid>>
  /\ UNCHANGED budgetVars /\ UNCHANGED ackVars

\* A capture makes the hold a charge: the sum already counts it. Known-bad
\* "captureUnfenced": a capture before the application commits.
Capture(o) ==
  /\ hrec[o] = "open"
  /\ Bad = "captureUnfenced" \/ op[o].app = "committed"
  /\ hrec' = [hrec EXCEPT ![o] = "captured"]
  /\ spent' = IF Bad = "chargeAtCapture"
              THEN [k \in Keys |-> IF k \in KeysOf(o, Bills(op[o].req.ag))
                                   THEN spent[k] + op[o].cost ELSE spent[k]]
              ELSE spent
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, op, held, clk, charged, floor, rN, kid>>
  /\ UNCHANGED ackVars

\* A void returns the amount of the hold, with the application's refusal as
\* its evidence. After the end of the window, its budget record is gone, so
\* the void returns nothing. Known-bad "voidUnfenced": a void before the
\* refusal.
Void(o) ==
  /\ hrec[o] = "open"
  /\ Bad = "voidUnfenced" \/ op[o].app = "refused"
  /\ hrec' = [hrec EXCEPT ![o] = "voided"]
  /\ spent' = IF Bad = "chargeAtCapture" THEN spent
              ELSE [k \in Keys |-> IF k \notin KeysOf(o, Bills(op[o].req.ag)) THEN spent[k]
                                   ELSE IF spent[k] >= op[o].cost THEN spent[k] - op[o].cost
                                   ELSE 0]
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, op, held, clk, charged, floor, rN, kid>>
  /\ UNCHANGED ackVars

-----------------------------------------------------------------------------
(* Acknowledgements (A727). A revocation of a grant or of its agent, the   *)
(* one stop, a change of the grant, and a relevant policy change each      *)
(* commit at once. rsauthnz acknowledges each one later, when each hold    *)
(* that it affects settled (A751). Until then, its reply names each such   *)
(* hold. A740: a change of a grant affects each hold of each agent below   *)
(* it.                                                                     *)

\* rsauthnz sees the hold of o as open until its settlement. Known-bad
\* "ackAtDeadline": a hold that passed its deadline is no longer open.
Open(o) == hrec[o] = "open" /\ (Bad = "ackAtDeadline" => ~op[o].late)

\* A restore can lose the record of a hold, so rsauthnz cannot name it. It
\* waits until each hold that a restore can have lost passed its deadline.
\* The application excludes a commit of such a hold that is still in flight
\* then: after a restore, it first commits an outcome for each operation that
\* has none (README, Assumptions). Known-bad "noRestoreWait": the
\* acknowledgement ignores the restore.
Fenced == Bad = "noRestoreWait" \/ \A o \in fence : ~CanLand(o)

\* The acknowledgement of the end of each revision up to `ended`. Known-bad
\* "ackEarly": it ignores the open holds. Known-bad "ackChild": it waits only
\* for the holds of the agent of the grant, not of the agents below it.
AckEnd ==
  /\ ended > ackRev
  /\ \/ Bad = "ackEarly"
     \/ \A o \in Ops : (op[o].taken /\ op[o].rev <= ended
                       /\ (Bad = "ackChild" => op[o].req.ag = grant.ag)) => ~Open(o)
  /\ Fenced
  /\ ackRev' = ended
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, op, held, kid>>
  /\ UNCHANGED budgetVars /\ UNCHANGED <<ended, ackPol, fence, kidEnd, kidAck>>

\* A740: the acknowledgement of the end of the child grant c, after each hold
\* whose check read it settled: each hold of c and of each agent below it.
\* Known-bad "ackChild": only the holds of c.
AckKid(c) ==
  /\ c \in kidEnd \ kidAck
  /\ \A o \in Ops : (op[o].taken /\ IF Bad = "ackChild" THEN op[o].req.ag = c
                                    ELSE c \in Chain(op[o].req.ag)) => ~Open(o)
  /\ Fenced
  /\ kidAck' = kidAck \cup {c}
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, op, held, kid>>
  /\ UNCHANGED budgetVars /\ UNCHANGED <<ended, ackRev, ackPol, fence, kidEnd>>

\* The acknowledgement of the current policy version. Known-bad
\* "policyAckEarly": it ignores the open holds.
AckPolicy ==
  /\ Acks /\ pol > ackPol
  /\ Bad = "policyAckEarly" \/ \A o \in Ops : op[o].taken /\ op[o].pol < pol => ~Open(o)
  /\ Fenced
  /\ ackPol' = pol
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, op, held, kid>>
  /\ UNCHANGED budgetVars /\ UNCHANGED <<ended, ackRev, fence, kidEnd, kidAck>>

-----------------------------------------------------------------------------

Next ==
  \/ OwnerChange \/ PolicyChange \/ OwnerStop \/ \E g \in Agents : AgentRevoke(g)
  \/ GrantIssue \/ GrantChange \/ GrantRevoke \/ Deadline
  \/ \E p, c \in Agents : KidIssue(p, c)
  \/ \E c \in Agents : KidRevoke(c) \/ KidDeadline(c) \/ AckKid(c)
  \/ Tick \/ Restore
  \/ \E o \in Ops : Submit(o) \/ Commit(o)
  \/ \E o \in Ops : AppCheck(o) \/ AppCommit(o) \/ AppRefuse(o)
  \/ \E o \in Ops : HoldLate(o) \/ Capture(o) \/ Void(o)
  \/ AckEnd \/ AckPolicy

Spec == Init /\ [][Next]_vars

\* Each set of identical symbols. Init, Next, each property, and each witness
\* target treat the members of each set alike.
Symmetry ==
  Permutations(Agents) \cup Permutations(Ops) \cup Permutations(Auds)
  \cup Permutations(Ress) \cup Permutations(Acts)

-----------------------------------------------------------------------------
(* Properties. Each reads `held`: each commit records there whether the    *)
(* property held, from the facts of the current state.                     *)

\* A revoked agent has no access.
RevokedNoAccess == held.live

\* Effective access is the grant intersected with the owner's current
\* authority, under the current policy version.
EffectiveAccess == held.owner

\* Each accepted operation is within the grant's audiences, resources,
\* actions, and deadline. For a hold, the application checks the deadline of
\* the hold before the grant deadline.
WithinGrant == held.inGrant

\* In each window of a budget, the committed charges never pass its limit, and
\* no commit charges a window that the binding's clock passed. The effect of a
\* hold is a charge of its window when the application commits it, and the
\* application checks the deadline of the hold in that window.
BudgetHolds == held.budget

\* A capture makes a charge only of an operation that the application did not
\* refuse.
CaptureHasEffect == \A o \in Ops : hrec[o] = "captured" => op[o].app # "refused"

\* After rsauthnz acknowledges a change, no hold that the change covers opens,
\* and the application commits the effect of none (A727).
AckHolds == held.acked

\* With no acknowledgement, each acknowledgement variable keeps its first
\* value, and no operation records a revision or a policy version. A profile
\* that replaces Acks with NoAcks checks this, so it fails when the checker
\* does not apply the replacement.
NoAcksState ==
  /\ ended = 0 /\ ackRev = 0 /\ ackPol = 1 /\ fence = {} /\ kidEnd = {} /\ kidAck = {}
  /\ \A o \in Ops : op[o].rev = 0 /\ op[o].pol = 0

-----------------------------------------------------------------------------
(* Reachability witnesses. A `_reach` profile passes when the checker      *)
(* reaches a state that violates one of these.                             *)

\* A revocation of the agent or the grant lands between the check and the
\* commit, and the commit refuses.
NotRevocationRace == ~\E o \in Ops : op[o].view = "revoked"

\* An operation commits under an active grant that is narrower than the
\* owner's authority.
NotNarrowGrant ==
  ~(/\ grant.st = "active" /\ grant.perms # auth /\ grant.perms \subseteq auth
    /\ \E o \in Ops : op[o].view = "ok")

\* A commit spends the last unit of a window.
NotLastUnit == \A k \in Keys : charged[k] < Limit

\* A740: an operation of a grandchild passed its check, and its commit would
\* pass now.
NotGrandChild ==
  ~\E o \in Ops : /\ op[o].st = "checked" /\ Depth(op[o].req.ag) = 2
                  /\ Same(op[o].fresh) /\ \A g \in Chain(op[o].req.ag) : ~Own(g).late

\* A capture after the deadline of its hold settles it: the settlement of an
\* application after a crash.
NotLateCapture == ~\E o \in Ops : hrec[o] = "captured" /\ op[o].late

\* A void returns the amount of a hold, and a second hold of the same window
\* takes it: the two do not fit in the limit together.
NotVoidRoom ==
  ~\E o1, o2 \in Ops :
     /\ o1 # o2 /\ hrec[o1] = "voided" /\ op[o2].taken
     /\ Key(o1) = Key(o2) /\ op[o1].cost + op[o2].cost > Limit

\* rsauthnz acknowledges a revocation after a late capture of a hold that it
\* covers: the settlement of an application after a crash (A751).
NotAckLate == ~\E o \in Ops : hrec[o] = "captured" /\ op[o].late /\ op[o].rev <= ackRev

=============================================================================
