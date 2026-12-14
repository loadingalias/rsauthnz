----------------------------- MODULE GrantAccess -----------------------------
(***************************************************************************)
(* Design model of task A400, part 1: the current authority of an agent    *)
(* grant. Task A443 adds the budget of a permission. Task A447 adds the    *)
(* one stop: one owner action revokes each agent and the grant at once.    *)
(* Task A726 adds the hold of a budget, for an effect that commits in a    *)
(* store of the application: the hold counts against the budget, the       *)
(* application commits or refuses before its deadline, and then captures   *)
(* or voids the hold. Task A727 adds the acknowledgement of a change that  *)
(* ends what a hold checked: it comes only after each such hold settled or *)
(* passed its deadline.                                                    *)
(*                                                                         *)
(* Promise: an operation commits only while its agent is live, within its  *)
(* grant and before the grant deadline, and within the current authority   *)
(* of the human owner under the policy version that the grant binds. In    *)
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
(* that the revoked grant took.                                            *)
(*                                                                         *)
(* Approval, request loss, and the restore of approvals are in             *)
(* Approval.tla.                                                           *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
  Agents,      \* agent identities, enrolled and bound to the one human owner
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
  Bad,         \* the known-bad variant, or "none"
  None         \* a model value that differs from every other value

Pairs == Ress \X Acts                                   \* resource permissions
Req   == [ag : Agents, aud : Auds, res : Ress, act : Acts]
Wins  == 1..NWin
Keys  == Pairs \X Wins          \* a budget record: one permission and window

GrantSt == {"none", "active", "revoked"}
Grants  == [st : GrantSt, ag : Agents \cup {None}, auds : SUBSET Auds,
            perms : SUBSET Pairs, late : BOOLEAN, rev : 0..MaxRev,
            pol : 0..NPol]

\* For each group of dependencies that a request check reads, whether it is
\* unchanged since the check: the agent lifecycle, the grant (its state and
\* revision), and the policy version with the owner's authority. Each of these
\* changes only in one direction, so "unchanged" equals "equal to the value
\* that the check read" (design: atomic dependency comparison and commit).
Fresh    == [ag : BOOLEAN, gr : BOOLEAN, pol : BOOLEAN]
AllFresh == [ag |-> TRUE, gr |-> TRUE, pol |-> TRUE]

\* The budget part of an operation: the window that it charges, its cost, and
\* the sum of the budget record that its check read. With no budget, these
\* are None, 0, and 0. A hold (A726) also has: whether its commit took the
\* hold, the state of the operation in the store of the application, and
\* whether the deadline of the hold passed, and the grant revision and the
\* policy version that its check read (A727). These two are 0 with no hold
\* and with no acknowledgement.
OpSt  == {"idle", "checked", "closed"}
Views == {"none", "ok", "no", "conflict", "revoked", "held"}
AppSt == {"none", "committed", "refused"}
OpRec == [st : OpSt, req : Req \cup {None}, fresh : Fresh \cup {None},
          view : Views, w : Wins \cup {None}, cost : 0..MaxCost, read : Nat,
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
  fence     \* the holds that a restore can have lost: taken and live at a restore

budgetVars == <<clk, spent, charged, floor, rN, hrec>>
ackVars == <<ended, ackRev, ackPol, fence>>
vars == <<pol, auth, ownN, agent, grant, op, held, clk, spent, charged, floor, rN, hrec,
          ended, ackRev, ackPol, fence>>

NoGrant == [st |-> "none", ag |-> None, auds |-> {}, perms |-> {},
            late |-> FALSE, rev |-> 0, pol |-> 0]
IdleOp  == [st |-> "idle", req |-> None, fresh |-> None, view |-> "none",
            w |-> None, cost |-> 0, read |-> 0,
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

\* Both agents are enrolled. The owner holds every resource permission under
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

-----------------------------------------------------------------------------
(* Checks of the design.                                                   *)

Pair(r) == <<r.res, r.act>>

\* The request check of the resource (A406): a live agent, its own active grant
\* before the deadline, the audience, and the permission in both the grant and
\* the owner's current authority, under the policy version that the grant
\* binds. Known-bad variants weaken it.
Check(r) ==
  /\ agent[r.ag] = "active"
  /\ grant.st = "active" /\ grant.ag = r.ag /\ ~grant.late
  /\ r.aud \in grant.auds
  /\ Bad = "noRestrict" \/ Pair(r) \in grant.perms
  /\ Bad = "issuedAuth" \/ Pair(r) \in auth
  /\ Bad = "issuedPolicy" \/ grant.pol = pol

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

\* The key of the budget record of the operation o.
Key(o) == <<Pair(op[o].req), op[o].w>>

\* The budget part of the commit: the binding's clock has not passed the end
\* of the window, the window is above the budget floor, the budget record is
\* the one that the check read (its version, or its absence), and the cost
\* fits in the rest. Known-bad "checkRead" checks the room only against the
\* read of the request check, and adds the cost to the record that it finds.
\* The commit of a hold makes the same checks.
Charge(o) ==
  LET k == <<Pair(op[o].req), op[o].w>> IN
  \/ ~Budget
  \/ /\ clk <= op[o].w
     /\ op[o].w > floor
     /\ Bad = "checkRead" \/ spent[k] = op[o].read
     /\ op[o].read + op[o].cost <= Limit

\* The operations after a change of dependency group f: each checked operation
\* of agent g (of every agent when g is None) is no longer fresh in f.
Stale(f, g) ==
  [o \in Ops |-> IF op[o].st = "checked" /\ (g = None \/ op[o].req.ag = g)
                 THEN [op[o] EXCEPT !.fresh[f] = FALSE]
                 ELSE op[o]]

\* The facts that a property compares at a commit, from the current state.
InGrantNow(r) ==
  /\ grant.st = "active" /\ grant.ag = r.ag /\ ~grant.late
  /\ r.aud \in grant.auds /\ Pair(r) \in grant.perms
OwnerNow(r) == Pair(r) \in auth /\ grant.pol = pol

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
\* revision or the policy version that the check of o read.
Acked(o) == Acks /\ (op[o].rev <= ackRev \/ op[o].pol < ackPol)

-----------------------------------------------------------------------------
(* Owner, policy, and agent lifecycle.                                     *)

\* The owner loses one resource permission, for example through a role change.
OwnerChange ==
  /\ ownN < MaxOwn
  /\ \E p \in auth : auth' = auth \ {p}
  /\ ownN' = ownN + 1
  /\ op' = Stale("pol", None)
  /\ UNCHANGED <<pol, agent, grant, held>>
  /\ UNCHANGED budgetVars /\ UNCHANGED ackVars

\* A relevant policy change. A change that is not relevant raises no version.
PolicyChange ==
  /\ pol < NPol
  /\ pol' = pol + 1
  /\ op' = Stale("pol", None)
  /\ UNCHANGED <<auth, ownN, agent, grant, held>>
  /\ UNCHANGED budgetVars /\ UNCHANGED ackVars

\* Only GrantIssue reads the lifecycle of an agent that does not hold the grant,
\* so its revocation waits until no grant exists. The revocation ends the
\* grant of the agent.
AgentRevoke(g) ==
  /\ agent[g] = "active"
  /\ grant.st = "none" \/ grant.ag = g
  /\ agent' = [agent EXCEPT ![g] = "revoked"]
  /\ op' = Stale("ag", g)
  /\ ended' = Ends
  /\ UNCHANGED <<pol, auth, ownN, grant, held>>
  /\ UNCHANGED budgetVars /\ UNCHANGED <<ackRev, ackPol, fence>>

\* A447: the one stop. One commit of the owner revokes each agent and the
\* grant. Each agent check reads the stop record, so each checked operation is
\* no longer fresh in its agent and its grant. Known-bad "stopUnread": the
\* check does not read the stop record.
OwnerStop ==
  /\ (\E g \in Agents : agent[g] = "active") \/ grant.st = "active"
  /\ agent' = [g \in Agents |-> "revoked"]
  /\ grant' = IF grant.st = "active" THEN [grant EXCEPT !.st = "revoked"] ELSE grant
  /\ op' = IF Bad = "stopUnread" THEN op
           ELSE [o \in Ops |-> IF op[o].st = "checked"
                               THEN [op[o] EXCEPT !.fresh.ag = FALSE, !.fresh.gr = FALSE]
                               ELSE op[o]]
  /\ ended' = Ends
  /\ UNCHANGED <<pol, auth, ownN, held>>
  /\ UNCHANGED budgetVars /\ UNCHANGED <<ackRev, ackPol, fence>>

-----------------------------------------------------------------------------
(* Grants. The authenticated owner approves each transition. A change kills *)
(* the revision that it replaces. A change keeps the windows of each budget *)
(* and what each one spent: it writes no budget record.                    *)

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
  /\ UNCHANGED <<pol, auth, ownN, agent, held>>
  /\ UNCHANGED budgetVars /\ UNCHANGED <<ackRev, ackPol, fence>>

GrantIssue == grant.st = "none" /\ \E g \in Agents : NewRevision(g)

GrantChange == grant.st = "active" /\ NewRevision(grant.ag)

GrantRevoke ==
  /\ grant.st = "active"
  /\ grant' = [grant EXCEPT !.st = "revoked"]
  /\ op' = Stale("gr", None)
  /\ ended' = Ends
  /\ UNCHANGED <<pol, auth, ownN, agent, held>>
  /\ UNCHANGED budgetVars /\ UNCHANGED <<ackRev, ackPol, fence>>

\* The deadline of a hold is at most the grant deadline and the end of its
\* window, so each of them is past the deadline of the hold. Known-bad
\* "unclampedGrant" and "unclampedWindow": a hold keeps the deadline that the
\* application asked for, past the grant deadline or past the end of its window.
LateHolds(passed(_), unclamped) ==
  [o \in Ops |-> IF op[o].taken /\ passed(o) /\ Bad # unclamped
                 THEN [op[o] EXCEPT !.late = TRUE]
                 ELSE op[o]]

\* Time passes the grant deadline. Time is symbolic: only this order matters.
Deadline ==
  /\ grant.st = "active" /\ ~grant.late
  /\ grant' = [grant EXCEPT !.late = TRUE]
  /\ op' = LateHolds(LAMBDA o : TRUE, "unclampedGrant")
  /\ UNCHANGED <<pol, auth, ownN, agent, held>>
  /\ UNCHANGED budgetVars /\ UNCHANGED ackVars

-----------------------------------------------------------------------------
(* Budget time and restore.                                                *)

\* The binding's clock passes the end of its window. The expiry pass removes
\* the record of each window that ended.
\* The deadline of a hold is at most the end of its window, so a hold of a
\* window that ended is past its deadline. The hold records of the window end
\* with it.
Tick ==
  /\ Budget /\ clk <= NWin
  /\ clk' = clk + 1
  /\ spent' = [k \in Keys |-> IF k[2] < clk' THEN 0 ELSE spent[k]]
  /\ op' = LateHolds(LAMBDA o : op[o].w < clk', "unclampedWindow")
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, held, charged, floor, rN, hrec>>
  /\ UNCHANGED ackVars

\* A restore from an older snapshot. Each budget record of a window that has
\* not ended can hold a lower sum, while the effects of the lost charges stay
\* (`charged`). The restore records the budget floor at the time of its
\* reading plus twice its bound, as it records the replay floor. That time is
\* in the window of the binding's clock, or in the next one. Known-bad
\* "noFloor" records no floor. A hold record of the snapshot is the record
\* or an earlier state of it: a hold that the snapshot has not, or a capture
\* or a void that it has not. The application keeps its own store. A727: each
\* hold that was taken and live at the restore joins the fence, because the
\* store can have lost its record.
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
  /\ fence' = IF Acks THEN fence \cup {o \in Ops : op[o].taken /\ ~op[o].late} ELSE fence
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, op, held, charged, clk>>
  /\ UNCHANGED <<ended, ackRev, ackPol>>

-----------------------------------------------------------------------------
(* Operations.                                                             *)

\* The agent submits an operation, and the resource checks it. The route
\* states the cost of the operation that it executes. With a budget, the
\* check reads the record of the window that the proposal charges, and a cost
\* over the rest refuses before any effect. A refused submission changes no
\* state.
Submit(o) ==
  /\ op[o].st = "idle"
  /\ \E r \in Req, w \in Charges, c \in Costs, h \in HoldChoices :
       /\ Check(r)
       /\ Budget => spent[<<Pair(r), w>>] + c <= Limit
       /\ op' = [op EXCEPT ![o] =
                   [st |-> "checked", req |-> r, fresh |-> AllFresh,
                    view |-> "none", w |-> w, cost |-> c,
                    read |-> IF Budget THEN spent[<<Pair(r), w>>] ELSE 0,
                    hold |-> h, taken |-> FALSE, app |-> "none", late |-> FALSE,
                    rev |-> IF h /\ Acks THEN grant.rev ELSE 0,
                    pol |-> IF h /\ Acks THEN grant.pol ELSE 0]]
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, held>>
  /\ UNCHANGED budgetVars /\ UNCHANGED ackVars

\* The operation's own transition: one commit compares every dependency that
\* the check read, checks the deadline, and charges the budget. The commit of
\* a hold (A726) makes the same checks and writes the same sum: an open hold
\* counts against the budget. It writes the hold record, and the effect comes
\* later, in the store of the application. Known-bad "chargeAtCapture": the
\* commit of a hold writes no sum, and only its capture does.
Commit(o) ==
  /\ op[o].st = "checked"
  /\ LET r == op[o].req
         k == <<Pair(r), op[o].w>>
         c == op[o].cost
         h == op[o].hold
     IN IF Same(op[o].fresh) /\ ~grant.late /\ Charge(o)
        THEN /\ held' = [live    |-> held.live /\ agent[r.ag] = "active",
                         owner   |-> held.owner /\ OwnerNow(r),
                         inGrant |-> held.inGrant /\ InGrantNow(r),
                         budget  |-> held.budget /\
                                       (Budget /\ ~h => /\ charged[k] + c <= Limit
                                                       /\ clk <= op[o].w),
                         acked   |-> held.acked /\ (h => ~Acked(o))]
             /\ op' = [op EXCEPT ![o] = IF h THEN [@ EXCEPT !.st = "closed",
                                                          !.view = "held",
                                                          !.taken = TRUE]
                                         ELSE Final("ok")]
             /\ spent' = IF Budget /\ ~(h /\ Bad = "chargeAtCapture")
                         THEN [spent EXCEPT ![k] = IF Bad = "checkRead"
                                                    THEN @ + c
                                                    ELSE op[o].read + c]
                         ELSE spent
             /\ charged' = IF Budget /\ ~h THEN [charged EXCEPT ![k] = @ + c]
                           ELSE charged
             /\ hrec' = IF h THEN [hrec EXCEPT ![o] = "open"] ELSE hrec
        ELSE /\ op' = [op EXCEPT ![o] =
                         IF ~op[o].fresh.ag \/ grant.st = "revoked"
                         THEN Final("revoked")
                         ELSE IF ~Same(op[o].fresh) THEN Final("conflict")
                         ELSE IF Budget /\ spent[k] # op[o].read
                         THEN Final("conflict")
                         ELSE Final("no")]
             /\ UNCHANGED <<held, spent, charged, hrec>>
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, clk, floor, rN>>
  /\ UNCHANGED ackVars

-----------------------------------------------------------------------------
(* Holds (A726). The application owns the effect and its store. It commits *)
(* the effect before the deadline of the hold, or it refuses the operation *)
(* so that it can never commit. Then it settles the hold: a capture after  *)
(* its commit, or a void after its refusal, also after the deadline. Only   *)
(* the application settles, and the window record of the hold must live.   *)

\* The application commits the effect in its own store, before the deadline
\* of the hold: the effect of the operation in the world. The application
\* knows only the deadline: it reads no change of the store of the authority.
AppCommit(o) ==
  /\ op[o].taken /\ op[o].app = "none" /\ ~op[o].late
  /\ LET c == op[o].cost IN
       /\ held' = [held EXCEPT !.inGrant = @ /\ ~grant.late,
                               !.budget = @ /\ charged[Key(o)] + c <= Limit
                                            /\ clk <= op[o].w,
                               !.acked = @ /\ ~Acked(o)]
       /\ charged' = [charged EXCEPT ![Key(o)] = @ + c]
  /\ op' = [op EXCEPT ![o].app = "committed"]
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, spent, clk, floor, rN, hrec>>
  /\ UNCHANGED ackVars

\* The application commits a refusal, so the operation can never commit.
AppRefuse(o) ==
  /\ op[o].taken /\ op[o].app = "none"
  /\ op' = [op EXCEPT ![o].app = "refused"]
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, held>>
  /\ UNCHANGED budgetVars /\ UNCHANGED ackVars

\* The deadline that the application set passes before the end of the window
\* and the grant deadline.
HoldLate(o) ==
  /\ op[o].taken /\ ~op[o].late
  /\ op' = [op EXCEPT ![o].late = TRUE]
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, held>>
  /\ UNCHANGED budgetVars /\ UNCHANGED ackVars

\* A capture makes the hold a charge: the sum already counts it. Known-bad
\* "captureUnfenced": a capture before the application commits.
Capture(o) ==
  /\ hrec[o] = "open" /\ clk <= op[o].w
  /\ Bad = "captureUnfenced" \/ op[o].app = "committed"
  /\ hrec' = [hrec EXCEPT ![o] = "captured"]
  /\ spent' = IF Bad = "chargeAtCapture"
              THEN [spent EXCEPT ![Key(o)] = @ + op[o].cost]
              ELSE spent
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, op, held, clk, charged, floor, rN>>
  /\ UNCHANGED ackVars

\* A void returns the amount of the hold, with the application's refusal as
\* its evidence. Known-bad "voidUnfenced": a void before the refusal.
Void(o) ==
  /\ hrec[o] = "open" /\ clk <= op[o].w
  /\ Bad = "voidUnfenced" \/ op[o].app = "refused"
  /\ hrec' = [hrec EXCEPT ![o] = "voided"]
  /\ spent' = IF Bad = "chargeAtCapture" THEN spent
              ELSE [spent EXCEPT ![Key(o)] = IF @ >= op[o].cost THEN @ - op[o].cost ELSE 0]
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, op, held, clk, charged, floor, rN>>
  /\ UNCHANGED ackVars

-----------------------------------------------------------------------------
(* Acknowledgements (A727). A revocation of the grant or of its agent, the *)
(* one stop, a change of the grant, and a relevant policy change each      *)
(* commit at once. rsauthnz acknowledges each one later, when no hold that *)
(* it affects can still commit: each such hold settled or passed its       *)
(* deadline. Until then, its reply names each such hold.                   *)

\* rsauthnz sees the hold of o as open: its record is open, and its deadline
\* has not passed by the clock of the binding with its bound.
Open(o) == hrec[o] = "open" /\ ~op[o].late

\* A restore can lose the record of a hold, so rsauthnz cannot name it. It
\* waits until each hold that a restore can have lost passed its deadline.
\* Known-bad "noRestoreWait": the acknowledgement ignores the restore.
Fenced == Bad = "noRestoreWait" \/ \A o \in fence : op[o].late

\* The acknowledgement of the end of each revision up to `ended`. Known-bad
\* "ackEarly": it ignores the open holds.
AckEnd ==
  /\ ended > ackRev
  /\ Bad = "ackEarly" \/ \A o \in Ops : op[o].taken /\ op[o].rev <= ended => ~Open(o)
  /\ Fenced
  /\ ackRev' = ended
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, op, held>>
  /\ UNCHANGED budgetVars /\ UNCHANGED <<ended, ackPol, fence>>

\* The acknowledgement of the current policy version. Known-bad
\* "policyAckEarly": it ignores the open holds.
AckPolicy ==
  /\ Acks /\ pol > ackPol
  /\ Bad = "policyAckEarly" \/ \A o \in Ops : op[o].taken /\ op[o].pol < pol => ~Open(o)
  /\ Fenced
  /\ ackPol' = pol
  /\ UNCHANGED <<pol, auth, ownN, agent, grant, op, held>>
  /\ UNCHANGED budgetVars /\ UNCHANGED <<ended, ackRev, fence>>

-----------------------------------------------------------------------------

Next ==
  \/ OwnerChange \/ PolicyChange \/ OwnerStop \/ \E g \in Agents : AgentRevoke(g)
  \/ GrantIssue \/ GrantChange \/ GrantRevoke \/ Deadline
  \/ Tick \/ Restore
  \/ \E o \in Ops : Submit(o) \/ Commit(o)
  \/ \E o \in Ops : AppCommit(o) \/ AppRefuse(o) \/ HoldLate(o) \/ Capture(o) \/ Void(o)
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
\* actions, and deadline.
WithinGrant == held.inGrant

\* In each window of a budget, the committed charges never pass its limit, and
\* no commit charges a window that the binding's clock passed. The effect of a
\* hold is a charge of its window when the application commits it.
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
  /\ ended = 0 /\ ackRev = 0 /\ ackPol = 1 /\ fence = {}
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

\* A capture after the deadline of its hold settles it: the settlement of an
\* application after a crash.
NotLateCapture == ~\E o \in Ops : hrec[o] = "captured" /\ op[o].late

\* A void returns the amount of a hold, and a second hold of the same window
\* takes it: the two do not fit in the limit together.
NotVoidRoom ==
  ~\E o1, o2 \in Ops :
     /\ o1 # o2 /\ hrec[o1] = "voided" /\ op[o2].taken
     /\ Key(o1) = Key(o2) /\ op[o1].cost + op[o2].cost > Limit

\* rsauthnz acknowledges a revocation while a hold that it covers is still
\* open after its deadline: a late capture can still settle it (A727).
NotAckLate == ~\E o \in Ops : hrec[o] = "open" /\ op[o].late /\ op[o].rev <= ackRev

=============================================================================
