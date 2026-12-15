---------------------------- MODULE RepeatedKey ----------------------------
EXTENDS Integers

\* One key that can name a record again after its end, such as the grant of
\* one agent. Each server gives versions as stamps of its own identity, which
\* Stamps checks. Journal replay ends each version of the key at or below its
\* dead version, so a live record must stay above it (Kept). A create reads the
\* dead-version record of the key in the primary at its check, takes its clock
\* above it, and commits later. Its commit compares that record.
\* Bad = "journal" reads the journal at the check and compares nothing at the
\* commit. Bad = "unchecked" reads nothing. Bad = "noMerge" takes the next
\* clock of the server only, and its commit compares the record.
CONSTANTS Servers, Clocks, Bad
Peers == 1..Servers
Zero == <<0, 0>>
Stamps == (0..Clocks) \X (0..Servers)
Above(a, b) == a[1] > b[1] \/ (a[1] = b[1] /\ a[2] > b[2])
Later(a, b) == IF Above(a, b) THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b
Idle == [phase |-> "idle", value |-> Zero, seen |-> Zero]
VARIABLES clock, live, current, dead, marker, pending, event
vars == <<clock, live, current, dead, marker, pending, event>>

Init ==
  /\ clock = [p \in Peers |-> 0] /\ live = FALSE /\ current = Zero /\ dead = Zero
  /\ marker = Zero /\ pending = [p \in Peers |-> Idle] /\ event = "none"

\* The next clock of server p above the version v.
Tick(p, v) == IF Bad = "noMerge" THEN clock[p] + 1 ELSE Max(clock[p], v[1]) + 1

\* A create reads the absence of the record and a dead version, and takes a
\* stamp above the dead version.
Check(p) ==
  LET seen == CASE Bad = "journal" -> dead [] Bad = "unchecked" -> Zero [] OTHER -> marker
      c == Tick(p, seen)
  IN
  /\ pending[p] = Idle /\ ~live /\ c <= Clocks
  /\ clock' = [clock EXCEPT ![p] = c]
  /\ pending' = [pending EXCEPT ![p] = [phase |-> "checked", value |-> <<c, p>>, seen |-> seen]]
  /\ UNCHANGED <<live, current, dead, marker, event>>

\* One atomic commit compares the absence of the record, the value against the
\* version that its check read, and the marker at that version. A refusal
\* raises the clock of the server to the marker.
Commit(p) ==
  /\ pending[p].phase = "checked"
  /\ LET r == pending[p]
         ok == ~live /\ Above(r.value, r.seen) /\ (Bad \in {"journal", "unchecked"} \/ marker = r.seen)
     IN /\ pending' = [pending EXCEPT ![p] = Idle]
        /\ IF ok
           THEN /\ live' = TRUE /\ current' = r.value /\ UNCHANGED clock
                /\ event' = IF dead /= Zero THEN "recreated" ELSE "created"
           ELSE /\ clock' = [clock EXCEPT ![p] = Max(@, marker[1])]
                /\ event' = IF ~live /\ ~Above(r.value, r.seen) THEN "refused" ELSE "none"
                /\ UNCHANGED <<live, current>>
  /\ UNCHANGED <<dead, marker>>

\* A replacement takes a stamp above the current version. The journal records
\* the death of the version that it replaces.
Replace(p) ==
  LET c == Tick(p, current) IN
  /\ live /\ pending[p] = Idle /\ c <= Clocks /\ Above(<<c, p>>, current)
  /\ clock' = [clock EXCEPT ![p] = c]
  /\ dead' = Later(dead, current) /\ current' = <<c, p>>
  /\ event' = "none"
  /\ UNCHANGED <<live, marker, pending>>

\* An end records the death of the current version. The same commit writes the
\* marker at that version.
End ==
  /\ live /\ live' = FALSE /\ dead' = Later(dead, current) /\ marker' = current
  /\ event' = "none"
  /\ UNCHANGED <<clock, current, pending>>

Next == End \/ \E p \in Peers : Check(p) \/ Commit(p) \/ Replace(p)
Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ clock \in [Peers -> 0..Clocks] /\ live \in BOOLEAN
  /\ current \in Stamps /\ dead \in Stamps /\ marker \in Stamps
  /\ pending \in [Peers -> [phase : {"idle", "checked"}, value : Stamps, seen : Stamps]]
  /\ event \in {"none", "created", "recreated", "refused"}
Kept == live => Above(current, dead)
NoRecreate == event /= "recreated"
NoRefusal == event /= "refused"
=============================================================================
