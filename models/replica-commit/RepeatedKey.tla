---------------------------- MODULE RepeatedKey ----------------------------
EXTENDS Integers

\* One key that can name a record again after its end, such as the grant of
\* one agent. Each server takes versions from its own reserved block. Journal
\* replay ends each version of the key at or below its dead version, so a
\* live record must stay above it (Kept). A create reads a dead version at its
\* check and commits later. The design reads the dead-version record of the
\* key in the primary, and its commit compares that record. Bad = "journal"
\* reads the journal at the check and compares nothing at the commit.
\* Bad = "unchecked" reads nothing.
CONSTANTS Servers, Width, Blocks, Bad
Peers == 1..Servers
Limit == Width * Blocks
Values == 0..Limit
Idle == [phase |-> "idle", value |-> 0, seen |-> 0]
Max(a, b) == IF a > b THEN a ELSE b
VARIABLES floor, unused, live, current, dead, marker, pending, event
vars == <<floor, unused, live, current, dead, marker, pending, event>>

Init ==
  /\ floor = 0 /\ unused = [p \in Peers |-> {}] /\ live = FALSE /\ current = 0
  /\ dead = 0 /\ marker = 0 /\ pending = [p \in Peers |-> Idle] /\ event = "none"

\* The journal raises its floor by one block for one server. CounterBlocks
\* checks the comparison of this step.
Reserve(p) ==
  /\ unused[p] = {} /\ floor + Width <= Limit
  /\ floor' = floor + Width /\ unused' = [unused EXCEPT ![p] = (floor + 1)..(floor + Width)]
  /\ UNCHANGED <<live, current, dead, marker, pending, event>>

Least(p) == CHOOSE n \in unused[p] : \A m \in unused[p] : n <= m

\* A create reads the absence of the record, takes the least unused value of
\* its block, and reads a dead version.
Check(p) ==
  /\ pending[p] = Idle /\ unused[p] /= {} /\ ~live
  /\ LET v == Least(p) IN
     /\ unused' = [unused EXCEPT ![p] = @ \ {v}]
     /\ pending' = [pending EXCEPT ![p] = [phase |-> "checked", value |-> v,
          seen |-> CASE Bad = "journal" -> dead [] Bad = "unchecked" -> 0 [] OTHER -> marker]]
  /\ UNCHANGED <<floor, live, current, dead, marker, event>>

\* One atomic commit compares the absence of the record, the value against the
\* version that its check read, and in the design the marker at that version.
\* A refusal discards each unused value at or below that version.
Commit(p) ==
  /\ pending[p].phase = "checked"
  /\ LET r == pending[p]
         ok == ~live /\ r.value > r.seen /\ (Bad /= "none" \/ marker = r.seen)
     IN /\ pending' = [pending EXCEPT ![p] = Idle]
        /\ IF ok
           THEN /\ live' = TRUE /\ current' = r.value /\ UNCHANGED unused
                /\ event' = IF dead > 0 THEN "recreated" ELSE "created"
           ELSE /\ unused' = [unused EXCEPT ![p] = {n \in @ : n > r.seen}]
                /\ event' = IF ~live /\ r.value <= r.seen THEN "refused" ELSE "none"
                /\ UNCHANGED <<live, current>>
  /\ UNCHANGED <<floor, dead, marker>>

\* A replacement takes a value above the current version, as the proposal
\* requires. The journal records the death of the version that it replaces.
Replace(p) ==
  /\ live /\ pending[p] = Idle
  /\ \E v \in unused[p] :
       /\ v > current
       /\ unused' = [unused EXCEPT ![p] = {n \in @ : n > v}]
       /\ dead' = Max(dead, current) /\ current' = v
  /\ event' = "none"
  /\ UNCHANGED <<floor, live, marker, pending>>

\* An end records the death of the current version. In the design, the same
\* commit writes the marker at that version.
End ==
  /\ live /\ live' = FALSE /\ dead' = Max(dead, current) /\ marker' = current
  /\ event' = "none"
  /\ UNCHANGED <<floor, unused, current, pending>>

Next == End \/ \E p \in Peers : Reserve(p) \/ Check(p) \/ Commit(p) \/ Replace(p)
Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ floor \in 0..Limit /\ unused \in [Peers -> SUBSET (1..Limit)] /\ live \in BOOLEAN
  /\ current \in Values /\ dead \in Values /\ marker \in Values
  /\ pending \in [Peers -> [phase : {"idle", "checked"}, value : Values, seen : Values]]
  /\ event \in {"none", "created", "recreated", "refused"}
Kept == live => current > dead
NoRecreate == event /= "recreated"
NoRefusal == event /= "refused"
=============================================================================
