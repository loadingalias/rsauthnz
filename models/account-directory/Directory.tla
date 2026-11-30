----------------------------- MODULE Directory -----------------------------
EXTENDS Naturals, FiniteSets, TLC

\* The account directory: one name record for each account, at a key that
\* repeats across owners. A claim (a sign-up finish or an invitation
\* activation) consumes its ceremony, and pays for its passkey and its name.
\* Each account claims once. A rename consumes the earlier name, and pays for
\* the new one. Each consumption entry is durable before its commit, and it records the
\* anchors of its transition. A creation entry follows each commit, before its
\* acknowledgement. A restore installs a snapshot, applies the facts and the
\* creation entries of the journal, and writes the missing creation entry of
\* each commit that the snapshot holds. Then it completes each in-doubt
\* consumption whose name is absent and whose owner holds no name. A completion
\* that does not commit leaves its value consumed. Each name is an owner of
\* turns, as each account is: an operation holds the turn of its account and of
\* each name that it claims or consumes, from before its entry through its
\* creation entry. Under its turns and before its entry, an operation reads its
\* new name, and a present one makes it conflict with no entry. The passkey is an anchor of one owner, which the authority-restore
\* model checks, so this model holds only the name.
\*
\* Bad = "noAbsent": a completion does not check the absence of its name.
\* Bad = "noOwner": a completion does not check that its owner holds no name.
\* Bad = "noJournal": the name is no anchor: no creation entry, no fact, and no
\* completion. Bad = "noEnd": a rename writes no fact for the earlier name.
\* Bad = "noNameTurn": a name is no owner of turns, so two accounts claim one
\* name at one time. Bad = "noRead": an operation does not read its new name
\* before its entry.
\*
\* Each operation takes its version from one counter, in the order of the
\* operations, so the version of operation i is i. The authority-restore model
\* checks that no restore gives a counter value twice (NoCounterReuse), and the
\* repeated-key model checks that a new version is above each dead version
\* (Kept). A crash stops each commit in flight (Fencing).
CONSTANTS Owners, Keys, NOps, MaxStarts, MaxSnaps, Bad

None == "none"
Ops == 1..NOps
Versions == 0..NOps
Absent == [owner |-> None, ver |-> 0]
Record == [owner : Owners \cup {None}, ver : Versions]
Phases == {"idle", "journaled", "committed", "created", "acked", "refused", "lost"}
Kinds == {"none", "claim", "rename"}
Op == [kind : Kinds, owner : Owners \cup {None}, from : Keys \cup {None}, fromVer : Versions,
       key : Keys \cup {None}, phase : Phases]
Idle == [kind |-> "none", owner |-> None, from |-> None, fromVer |-> 0, key |-> None, phase |-> "idle"]
Max(a, b) == IF a > b THEN a ELSE b
Events == {"none", "reclaimed", "doubtRefused", "doubtCompleted", "zeroName"}
\* The owners and the keys are interchangeable: no action names one of them.
Symmetry == Permutations(Owners) \cup Permutations(Keys)

VARIABLES phase, store, dead, outcome, ops, voided, created, settled, snaps, starts, ever, event
vars == <<phase, store, dead, outcome, ops, voided, created, settled, snaps, starts, ever, event>>

Init ==
  /\ phase = "up" /\ store = [k \in Keys |-> Absent] /\ dead = [k \in Keys |-> 0]
  /\ outcome = {} /\ ops = [i \in Ops |-> Idle] /\ voided = {} /\ created = {}
  /\ settled = {} /\ snaps = {} /\ starts = 0 /\ ever = {} /\ event = "none"

HoldsIn(st, o) == \E k \in Keys : st[k].owner = o
Holds(o) == HoldsIn(store, o)
Claimed(o) == \E i \in Ops : ops[i].kind = "claim" /\ ops[i].owner = o
\* Each operation is a consumption, with an entry that is durable before its commit.
Consumes(i) == ops[i].kind \in {"claim", "rename"}
\* The consumptions whose entry applies at a restore.
Live == {i \in Ops : Consumes(i)} \ voided
\* The turns: one operation of an account at a time, and one of a name. An
\* operation keeps its turns through its creation entry, or through its void.
InFlight == {"journaled", "committed"}
Busy(o) == \E i \in Ops : ops[i].owner = o /\ ops[i].phase \in InFlight
NamesOf(i) == IF ops[i].kind = "rename" THEN {ops[i].from, ops[i].key} ELSE {ops[i].key}
Held(k) == Bad /= "noNameTurn" /\ \E i \in Ops : ops[i].phase \in InFlight /\ k \in NamesOf(i)
\* The next operation takes the least idle identity, so its version is above each earlier one.
Free == \E i \in Ops : ops[i].phase = "idle"
Next1 == CHOOSE i \in Ops : ops[i].phase = "idle" /\ \A j \in Ops : j < i => ops[j].phase /= "idle"

\* An operation takes its turns, then reads its new name, and only then writes
\* its entry. A present name makes it conflict with no entry.
Begin(kind, o, f, v, k) ==
  /\ phase = "up" /\ Free /\ ~Busy(o) /\ ~Held(k) /\ (f /= None => ~Held(f))
  /\ (Bad = "noRead" \/ store[k].owner = None)
  /\ ops' = [ops EXCEPT ![Next1] = [kind |-> kind, owner |-> o, from |-> f, fromVer |-> v,
                                    key |-> k, phase |-> "journaled"]]
  /\ event' = "none"
  /\ UNCHANGED <<phase, store, dead, outcome, voided, created, settled, snaps, starts, ever>>

\* A claim of a new account. Its consumption entry is durable first.
Claim(o, k) == ~Claimed(o) /\ Begin("claim", o, None, 0, k)
\* A rename of the name that the owner holds, at the version that it read.
Rename(o, f, k) == f /= k /\ store[f].owner = o /\ Begin("rename", o, f, store[f].ver, k)

\* One conditional commit: the absence of the new name, its version above the
\* dead version, for a rename the earlier name at the version read, and for a
\* claim an owner that holds no name. The outcome record is part of
\* the commit. A refusal writes its void first.
Commit(i) ==
  /\ phase = "up" /\ ops[i].phase = "journaled"
  /\ LET o == ops[i]
         ok == /\ store[o.key].owner = None /\ dead[o.key] < i
               /\ IF o.kind = "rename" THEN store[o.from] = [owner |-> o.owner, ver |-> o.fromVer]
                  ELSE ~Holds(o.owner)
         ended == IF o.kind = "rename" THEN [store EXCEPT ![o.from] = Absent] ELSE store
     IN IF ok
        THEN /\ store' = [ended EXCEPT ![o.key] = [owner |-> o.owner, ver |-> i]]
             /\ dead' = IF o.kind = "rename" THEN [dead EXCEPT ![o.from] = Max(@, o.fromVer)] ELSE dead
             /\ outcome' = outcome \cup {i} /\ ever' = ever \cup {i}
             /\ ops' = [ops EXCEPT ![i].phase = "committed"]
             /\ event' = IF \E j \in ever : ops[j].kind = "rename" /\ ops[j].from = o.key /\ ops[j].owner /= o.owner
                         THEN "reclaimed" ELSE "none"
             /\ UNCHANGED voided
        ELSE /\ voided' = voided \cup {i} /\ ops' = [ops EXCEPT ![i].phase = "refused"]
             /\ event' = "none"
             /\ UNCHANGED <<store, dead, outcome, ever>>
  /\ UNCHANGED <<phase, created, settled, snaps, starts>>

\* The creation entry, after the commit and before the acknowledgement.
Create(i) ==
  /\ phase = "up" /\ ops[i].phase = "committed"
  /\ created' = IF Bad = "noJournal" THEN created ELSE created \cup {i}
  /\ ops' = [ops EXCEPT ![i].phase = "created"]
  /\ event' = "none"
  /\ UNCHANGED <<phase, store, dead, outcome, voided, settled, snaps, starts, ever>>

Ack(i) ==
  /\ phase = "up" /\ ops[i].phase = "created"
  /\ ops' = [ops EXCEPT ![i].phase = "acked"]
  /\ event' = "none"
  /\ UNCHANGED <<phase, store, dead, outcome, voided, created, settled, snaps, starts, ever>>

Snapshot ==
  /\ phase = "up" /\ Cardinality(snaps) < MaxSnaps
  /\ snaps' = snaps \cup {[store |-> store, dead |-> dead, outcome |-> outcome]}
  /\ event' = "none"
  /\ UNCHANGED <<phase, store, dead, outcome, ops, voided, created, settled, starts, ever>>

\* A crash stops each operation in flight. Its client does not learn the outcome.
Crash ==
  /\ phase = "up" /\ starts < MaxStarts
  /\ phase' = "down"
  /\ ops' = [i \in Ops |-> IF ops[i].phase \in {"journaled", "committed", "created"}
                           THEN [ops[i] EXCEPT !.phase = "lost"] ELSE ops[i]]
  /\ event' = "none"
  /\ UNCHANGED <<store, dead, outcome, voided, created, settled, snaps, starts, ever>>

\* A start with no restore. Reconciliation writes the missing creation entry of
\* each commit, and voids the entry of each consumption that did not commit. It
\* voids no entry that a restore applied.
Start ==
  /\ phase = "down"
  /\ phase' = "up" /\ starts' = starts + 1
  /\ created' = IF Bad = "noJournal" THEN created
                ELSE created \cup {i \in Ops : ops[i].phase = "lost" /\ i \in outcome}
  /\ voided' = voided \cup {i \in Ops : ops[i].phase = "lost" /\ Consumes(i) /\ i \notin outcome /\ i \notin settled}
  /\ event' = "none"
  /\ UNCHANGED <<store, dead, outcome, ops, settled, snaps, ever>>

\* The facts of the journal: each rename ends its earlier name at its version.
Fact(i) == Bad \notin {"noJournal", "noEnd"} /\ ops[i].kind = "rename"
DeadAfter(s) ==
  [k \in Keys |-> LET vs == {ops[i].fromVer : i \in {j \in Live : Fact(j) /\ ops[j].from = k}}
                  IN IF vs = {} THEN s.dead[k] ELSE Max(s.dead[k], CHOOSE v \in vs : \A w \in vs : w <= v)]
\* The creation entries that apply: the highest version above the dead version.
Raised(s, d) ==
  [k \in Keys |-> LET base == IF s.store[k].ver <= d[k] THEN Absent ELSE s.store[k]
                      cs == {i \in created \ voided : ops[i].key = k /\ i > d[k] /\ i > base.ver}
                  IN IF cs = {} THEN base
                     ELSE LET i == CHOOSE i \in cs : \A j \in cs : j <= i
                          IN [owner |-> ops[i].owner, ver |-> i]]
\* An in-doubt consumption: its entry applies, and it has no outcome and no creation entry.
Doubt(s) == {i \in Live : i \notin s.outcome /\ i \notin created}

\* The completions in journal order, from operation `i` on. Each in-doubt
\* consumption of the snapshot `s` commits again under its identity when its
\* name is absent and above the dead version `d`, and its owner holds no name.
RECURSIVE Fold(_, _, _, _, _)
Fold(s, i, st, d, done) ==
  IF i > NOps THEN <<st, done>>
  ELSE IF /\ i \in Doubt(s) /\ Bad /= "noJournal"
          /\ (Bad = "noAbsent" \/ st[ops[i].key].owner = None) /\ d[ops[i].key] < i
          /\ (Bad = "noOwner" \/ ~HoldsIn(st, ops[i].owner))
       THEN Fold(s, i + 1, [st EXCEPT ![ops[i].key] = [owner |-> ops[i].owner, ver |-> i]], d, done \cup {i})
       ELSE Fold(s, i + 1, st, d, done)

Restore(s) ==
  /\ phase = "down"
  /\ LET d == DeadAfter(s)
         c == Fold(s, 1, Raised(s, d), d, {})
         refused == {i \in Doubt(s) \ c[2] : c[1][ops[i].key].owner \notin {None, ops[i].owner}}
         zero == {o \in Owners : Holds(o) /\ ~HoldsIn(c[1], o)}
     IN /\ store' = c[1] /\ dead' = d
        /\ outcome' = s.outcome \cup c[2]
        \* The reconciliation of the restored store: each commit that it holds gets its creation entry.
        /\ created' = created \cup c[2] \cup (IF Bad = "noJournal" THEN {} ELSE s.outcome)
        /\ settled' = settled \cup Live
        /\ event' = CASE zero /= {} -> "zeroName"
                      [] refused /= {} -> "doubtRefused"
                      [] c[2] /= {} -> "doubtCompleted"
                      [] OTHER -> "none"
  /\ phase' = "up" /\ starts' = starts + 1
  /\ UNCHANGED <<ops, voided, snaps, ever>>

Next ==
  \/ \E o \in Owners, k \in Keys : Claim(o, k)
  \/ \E o \in Owners, f, k \in Keys : Rename(o, f, k)
  \/ \E i \in Ops : Commit(i) \/ Create(i) \/ Ack(i)
  \/ Snapshot \/ Crash \/ Start
  \/ \E s \in snaps : Restore(s)
Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ phase \in {"up", "down"} /\ store \in [Keys -> Record] /\ dead \in [Keys -> Versions]
  /\ outcome \subseteq Ops /\ ops \in [Ops -> Op] /\ voided \subseteq Ops /\ created \subseteq Ops
  /\ settled \subseteq Ops /\ starts \in 0..MaxStarts /\ ever \subseteq Ops /\ event \in Events

\* Each acknowledged name stays with its owner while the store serves, unless a
\* consumption entry of that name applies: a rename that committed or is in doubt.
Spent(i) == \E j \in Live : ops[j].kind = "rename" /\ ops[j].from = ops[i].key /\ ops[j].fromVer = i
NameKept ==
  phase = "up" =>
    \A i \in Ops : ops[i].phase = "acked" /\ ~Spent(i) =>
      store[ops[i].key] = [owner |-> ops[i].owner, ver |-> i]

\* No restore revives a name that a committed rename ended.
NoRevive ==
  phase = "up" =>
    \A j \in ever : ops[j].kind = "rename" =>
      store[ops[j].from] /= [owner |-> ops[j].owner, ver |-> ops[j].fromVer]

\* An account holds at most one name.
OneName == \A o \in Owners : Cardinality({k \in Keys : store[k].owner = o}) <= 1

\* No restore refuses an in-doubt consumption because another account holds its
\* name, and no restore leaves an account that held a name with none.
NoDoubtRefused == event /= "doubtRefused"
NoZeroName == event /= "zeroName"

\* Reachability witnesses: each holds until its event happens.
NoReclaim == event /= "reclaimed"
NoDoubtCompleted == event /= "doubtCompleted"
=============================================================================
