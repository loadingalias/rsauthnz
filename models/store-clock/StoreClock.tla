---------------------------- MODULE StoreClock ----------------------------
EXTENDS Integers

\* A store with only conditional writes, such as DynamoDB or etcd, reads no
\* clock in its write. Its clock is one record L that only a raise changes.
\* A driver raises it to the latest time of its reading plus Lease. A commit
\* with a deadline, and a replay insert, refuse in their write when L is at or
\* after their deadline. An expiry pass raises L to its own reading, then
\* removes a replay record whose end is before the earliest time of that
\* reading. The insert of another signature at a full share or shard removes
\* the record in its own step when its end is before the clock record.
\*
\* `now` is real time. A reading of an honest clock is within Bound of it. A
\* request lands at any later time: a network, a pause, or a queue can delay
\* it. Live = TRUE is the claimed profile: real time passes only while some
\* raise landed in the last Period. Live = FALSE lets every updater stop.
\*
\* Bad = "nolease" raises to the latest time of the reading, with no lease.
\* Bad = "norecord" checks the deadline only before the send. Bad = "noraise"
\* removes with no raise of the record first. Bad = "evict" lets the insert of
\* another signature remove the record with no time condition, as an eviction
\* of the oldest record to make space does.
CONSTANTS Bound, Lease, Period, Deadline, Expires, MaxTime, Live, Bad

\* A signature refuses at the store from Expires, and its record ends after
\* Expires plus twice the bound, as the retention of the replay contract does.
End == Expires + 2 * Bound
\* The earliest time of a reading is at least two bounds before the start.
Times == (-2 * Bound)..(MaxTime + Bound)
Readings(t) == (t - Bound)..(t + Bound)
Raised(r) == IF Bad = "nolease" THEN r + Bound ELSE r + Bound + Lease
Max(a, b) == IF a > b THEN a ELSE b
Copies == {1, 2}

VARIABLES now, clock, raised, bounded, commit, landed, copy, present, accepted, passing, before, event
vars == <<now, clock, raised, bounded, commit, landed, copy, present, accepted, passing, before, event>>

\* The start of a driver raises the record once.
Init ==
  /\ now = 0 /\ clock \in {Raised(r) : r \in Readings(0)} /\ raised = 0 /\ bounded = TRUE
  /\ commit = "idle" /\ landed = 0 /\ copy = [c \in Copies |-> "idle"] /\ present = FALSE
  /\ accepted = 0 /\ passing = FALSE /\ before = 0 /\ event = "none"

\* Real time passes. In the claimed profile, only while a raise is recent.
Tick ==
  /\ now < MaxTime /\ (Live => now + 1 - raised <= Period)
  /\ now' = now + 1
  /\ UNCHANGED <<clock, raised, bounded, commit, landed, copy, present, accepted, passing, before, event>>

\* The clock source of each updater loses its bound. No raise and no decision
\* reads a clock with no bound.
Lose ==
  /\ bounded /\ bounded' = FALSE
  /\ UNCHANGED <<now, clock, raised, commit, landed, copy, present, accepted, passing, before, event>>

\* A driver raises the record from its reading.
Raise ==
  /\ bounded
  /\ \E r \in Readings(now) : clock' = Max(clock, Raised(r))
  /\ raised' = now
  /\ UNCHANGED <<now, bounded, commit, landed, copy, present, accepted, passing, before, event>>

\* The decision reads the clock: the latest time of its reading is before the
\* deadline. Then the commit goes to the store.
Send ==
  /\ bounded /\ commit = "idle"
  /\ \E r \in Readings(now) : r + Bound < Deadline
  /\ commit' = "sent"
  /\ UNCHANGED <<now, clock, raised, bounded, landed, copy, present, accepted, passing, before, event>>

\* The commit lands at any later time and compares the record in its write.
Land ==
  /\ commit = "sent"
  /\ IF Bad = "norecord" \/ clock < Deadline
     THEN commit' = "accepted" /\ landed' = now
     ELSE commit' = "expired" /\ UNCHANGED landed
  /\ UNCHANGED <<now, clock, raised, bounded, copy, present, accepted, passing, before, event>>

\* A verifier checks the window of a copy of one signature with its reading.
Verify(c) ==
  /\ bounded /\ copy[c] = "idle"
  /\ \E r \in Readings(now) : r + Bound < Expires
  /\ copy' = [copy EXCEPT ![c] = "pending"]
  /\ UNCHANGED <<now, clock, raised, bounded, commit, landed, present, accepted, passing, before, event>>

\* The insert of a copy lands at any later time: one atomic step.
Insert(c) ==
  /\ copy[c] = "pending"
  /\ copy' = [copy EXCEPT ![c] = "done"]
  /\ IF ~present /\ clock < Expires
     THEN /\ present' = TRUE /\ accepted' = accepted + 1
          /\ event' = IF now >= Expires THEN "late insert" ELSE "insert"
     ELSE UNCHANGED <<present, accepted, event>>
  /\ UNCHANGED <<now, clock, raised, bounded, commit, landed, passing, before>>

\* An expiry pass reads its clock and raises the record to it.
Begin ==
  /\ bounded /\ ~passing /\ passing' = TRUE
  /\ \E r \in Readings(now) :
       /\ before' = r - Bound
       /\ clock' = IF Bad = "noraise" THEN clock ELSE Max(clock, Raised(r))
  /\ raised' = IF Bad = "noraise" THEN raised ELSE now
  /\ UNCHANGED <<now, bounded, commit, landed, copy, present, accepted, event>>

\* The removal compares the end of the record with the earliest time of the
\* reading of the pass, in its own step.
Remove ==
  /\ passing /\ passing' = FALSE
  /\ present' = (present /\ ~(End < before))
  /\ UNCHANGED <<now, clock, raised, bounded, commit, landed, copy, accepted, before, event>>

\* The insert of another signature finds its share or shard full. In its own
\* step, it removes this record when its end is before the clock record, which
\* the step reads as it reads it for its own deadline.
Reclaim ==
  /\ present /\ (Bad = "evict" \/ End < clock)
  /\ present' = FALSE /\ event' = "reclaim"
  /\ UNCHANGED <<now, clock, raised, bounded, commit, landed, copy, accepted, passing, before>>

Next ==
  \/ Tick \/ Lose \/ Raise \/ Send \/ Land \/ Begin \/ Remove \/ Reclaim
  \/ \E c \in Copies : Verify(c) \/ Insert(c)
Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ now \in 0..MaxTime /\ clock \in Int /\ raised \in 0..MaxTime /\ bounded \in BOOLEAN
  /\ commit \in {"idle", "sent", "accepted", "expired"} /\ landed \in 0..MaxTime
  /\ copy \in [Copies -> {"idle", "pending", "done"}] /\ present \in BOOLEAN
  /\ accepted \in 0..2 /\ passing \in BOOLEAN /\ before \in Times
  /\ event \in {"none", "insert", "late insert", "reclaim"}

\* A commit with a deadline lands before its deadline.
NoLate == commit = "accepted" => landed < Deadline
\* A replay insert lands before the end of its signature.
NoLateInsert == event /= "late insert"
\* The store accepts one signature once.
Once == accepted <= 1
\* Witnesses: a commit and an insert land in time.
NoAccept == commit /= "accepted"
NoInsert == event /= "insert"
\* Witness: an insert of another signature reclaims the ended record.
NoReclaim == event /= "reclaim"
=============================================================================
