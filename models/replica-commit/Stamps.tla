------------------------------- MODULE Stamps -------------------------------
EXTENDS Integers

\* The versions of one record from the stamps of several drivers. A stamp is a
\* clock and the identity of the start of the driver that gave it, ordered by
\* clock and then by identity. Each start takes the next identity from the
\* independent journal in one compared write. A driver gives the next version
\* above its own clock and the clock of the version that it read. A crash or a
\* restore stops each driver, so no clock survives a start, and a restore
\* returns the record to any version that it held.
\* Bad = "overlap": a start writes its identity with no comparison.
\* Bad = "keepIdentity": each start of a driver keeps one identity.
\* Bad = "noMerge": a version takes the next clock of its driver only.
\* Bad = "predecessor": a commit compares no version.
CONSTANTS Servers, Starts, Clocks, Restores, Bad
Peers == 1..Servers
Zero == <<0, 0>>
Stamps == (0..Clocks) \X (0..Starts)
Above(a, b) == a[1] > b[1] \/ (a[1] = b[1] /\ a[2] > b[2])
Max(a, b) == IF a > b THEN a ELSE b
None == [read |-> Zero, value |-> Zero]
VARIABLES ids, seen, id, clock, pending, current, round, used, event
vars == <<ids, seen, id, clock, pending, current, round, used, event>>

Init ==
  /\ ids = 0 /\ seen = [p \in Peers |-> -1] /\ id = [p \in Peers |-> 0]
  /\ clock = [p \in Peers |-> 0] /\ pending = [p \in Peers |-> None] /\ current = Zero
  /\ round = 0 /\ used = {} /\ event = "none"

Read(p) ==
  /\ id[p] = 0 /\ seen[p] = -1 /\ ids < Starts
  /\ seen' = [seen EXCEPT ![p] = ids]
  /\ UNCHANGED <<ids, id, clock, pending, current, round, used, event>>
\* The journal compares the last identity and writes the next one in one
\* durable write. A lost reply abandons the identity.
Start(p) ==
  /\ seen[p] >= 0 /\ seen' = [seen EXCEPT ![p] = -1]
  /\ IF seen[p] = ids \/ Bad = "overlap"
     THEN /\ ids' = seen[p] + 1
          /\ id' = [id EXCEPT ![p] = IF Bad = "keepIdentity" THEN p ELSE seen[p] + 1]
          /\ clock' = [clock EXCEPT ![p] = 0]
     ELSE UNCHANGED <<ids, id, clock>>
  /\ UNCHANGED <<pending, current, round, used, event>>

\* The next version is a stamp of the driver above the version that it read.
Prepare(p) ==
  LET c == IF Bad = "noMerge" THEN clock[p] + 1 ELSE Max(clock[p], current[1]) + 1 IN
  /\ id[p] > 0 /\ pending[p] = None /\ c <= Clocks
  /\ clock' = [clock EXCEPT ![p] = c]
  /\ pending' = [pending EXCEPT ![p] = [read |-> current, value |-> <<c, id[p]>>]]
  /\ UNCHANGED <<ids, seen, id, current, round, used, event>>
\* The proposal refuses a value at or below the version that it read. The
\* commit compares the version that it read.
Replace(p) ==
  LET r == pending[p] IN
  /\ r /= None /\ pending' = [pending EXCEPT ![p] = None]
  /\ IF ~Above(r.value, r.read)
     THEN /\ event' = "refused" /\ UNCHANGED <<current, used>>
     ELSE IF r.read = current \/ Bad = "predecessor"
     THEN /\ current' = r.value /\ used' = used \cup {r.value}
          /\ event' = CASE r.value \in used -> "reused" [] r.read /= current -> "stale"
                        [] ~Above(r.value, current) -> "older"
                        [] r.read[2] \notin {0, r.value[2]} -> "switched" [] OTHER -> "none"
     ELSE /\ event' = "none" /\ UNCHANGED <<current, used>>
  /\ UNCHANGED <<ids, seen, id, clock, round>>
Leave(p) ==
  /\ id' = [id EXCEPT ![p] = 0] /\ seen' = [seen EXCEPT ![p] = -1]
  /\ clock' = [clock EXCEPT ![p] = 0] /\ pending' = [pending EXCEPT ![p] = None]
  /\ UNCHANGED <<ids, current, round, used, event>>
Restore ==
  /\ round < Restores /\ round' = round + 1 /\ current' \in used \cup {Zero}
  /\ id' = [p \in Peers |-> 0] /\ seen' = [p \in Peers |-> -1]
  /\ clock' = [p \in Peers |-> 0] /\ pending' = [p \in Peers |-> None]
  /\ UNCHANGED <<ids, used, event>>
Next == Restore \/ \E p \in Peers : Read(p) \/ Start(p) \/ Prepare(p) \/ Replace(p) \/ Leave(p)
Spec == Init /\ [][Next]_vars
TypeOK ==
  /\ ids \in 0..Starts /\ seen \in [Peers -> (-1)..Starts] /\ id \in [Peers -> 0..Starts]
  /\ clock \in [Peers -> 0..Clocks] /\ round \in 0..Restores
  /\ pending \in [Peers -> [read : Stamps, value : Stamps]]
  /\ current \in Stamps /\ used \subseteq Stamps
  /\ event \in {"none", "reused", "stale", "older", "refused", "switched"}
Disjoint == \A p, q \in Peers : p /= q /\ id[p] > 0 => id[p] /= id[q]
FreshValue == event /= "reused"
CurrentPredecessor == event /= "stale"
Increasing == event /= "older"
NoRefusal == event /= "refused"
NoSwitch == event /= "switched"
=============================================================================
