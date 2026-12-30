---------------------------- MODULE CopyFence ----------------------------
EXTENDS Integers, FiniteSets

\* A store whose transactions conflict on a shared item, as DynamoDB
\* transactions do, keeps the instance number in several copies. Each commit
\* compares one copy. A start takes the next number from copy 1 in one atomic
\* increment, raises each other copy to it, and returns only then. A start can
\* crash at any step. A driver serves the number of a start that returned, or
\* joins the number of copy 1 when the replay floor names it or the next one. A
\* commit lands at any later time, at the copy that it chose.
\*
\* An upgrade of the record forms names the next number in the floor, and only
\* then a start takes it. So a driver that the start supersedes joins at once.
\* Until the start takes it, a driver joins the number before it.
\*
\* Bad = "early" returns before the start raised each copy. Bad = "read"
\* takes the next number from a read of copy 1 and a later write, so two starts
\* can take one number. Bad = "named" recovers in a number that an upgrade
\* named.
CONSTANTS Copies, Starts, Last, Commits, Bad
Ids == 1..Copies
Numbers == 0..Last
Idle == [phase |-> "idle", number |-> 0, seen |-> 0]
Pending == [instance |-> 0, at |-> 1, phase |-> "none"]
VARIABLES copy, starts, returned, floor, commits, stale, owners
vars == <<copy, starts, returned, floor, commits, stale, owners>>

Init ==
  /\ copy = [i \in Ids |-> 0] /\ starts = [s \in 1..Starts |-> Idle]
  /\ returned = 0 /\ floor = 0 /\ commits = [c \in 1..Commits |-> Pending]
  /\ stale = FALSE /\ owners = [n \in Numbers |-> 0]

\* The start s takes the next number: one atomic increment of copy 1, or a
\* read of it in the bad variant.
Take(s) ==
  /\ starts[s].phase = "idle"
  /\ IF Bad = "read"
     THEN /\ starts' = [starts EXCEPT ![s] = [phase |-> "read", number |-> 0, seen |-> copy[1]]]
          /\ UNCHANGED <<copy, owners>>
     ELSE /\ copy[1] < Last
          /\ copy' = [copy EXCEPT ![1] = @ + 1]
          /\ starts' = [starts EXCEPT ![s] = [phase |-> "raise", number |-> copy[1] + 1, seen |-> 0]]
          /\ owners' = [owners EXCEPT ![copy[1] + 1] = @ + 1]
  /\ UNCHANGED <<returned, floor, commits, stale>>

\* The bad variant writes copy 1 after its read.
Write(s) ==
  /\ starts[s].phase = "read" /\ starts[s].seen < Last
  /\ LET n == starts[s].seen + 1 IN
     /\ copy' = [copy EXCEPT ![1] = IF @ < n THEN n ELSE @]
     /\ starts' = [starts EXCEPT ![s] = [phase |-> "raise", number |-> n, seen |-> 0]]
     /\ owners' = [owners EXCEPT ![n] = @ + 1]
  /\ UNCHANGED <<returned, floor, commits, stale>>

\* The start raises one copy to its number, and never lowers it.
RaiseCopy(s, i) ==
  /\ starts[s].phase = "raise" /\ copy[i] < starts[s].number
  /\ copy' = [copy EXCEPT ![i] = starts[s].number]
  /\ UNCHANGED <<starts, returned, floor, commits, stale, owners>>

\* The start returns, and its driver recovers. A number that an upgrade named
\* can have drivers already: a start joins them, and an activation that works
\* alone, such as a restore or a cut-over, takes the next number.
Return(s) ==
  /\ starts[s].phase = "raise"
  /\ Bad = "early" \/ \A i \in Ids : copy[i] >= starts[s].number
  /\ \/ /\ floor < starts[s].number \/ Bad = "named"
        /\ starts' = [starts EXCEPT ![s].phase = "recover"]
     \/ floor = starts[s].number /\ starts' = [starts EXCEPT ![s].phase = "serving"]
     \/ floor >= starts[s].number /\ starts' = [starts EXCEPT ![s] = Idle]
  /\ returned' = IF starts[s].number > returned THEN starts[s].number ELSE returned
  /\ UNCHANGED <<copy, floor, commits, stale, owners>>

\* The driver recovered. Its commit publishes the floor, at one copy.
Open(s) ==
  /\ starts[s].phase = "recover" /\ \E i \in Ids : copy[i] = starts[s].number
  /\ starts' = [starts EXCEPT ![s].phase = "serving"]
  /\ floor' = starts[s].number
  /\ UNCHANGED <<copy, returned, commits, stale, owners>>

\* An upgrade: the commit of a driver that serves the number of the floor names
\* the next number, at one copy. A start of any driver takes it later, or none
\* does.
Name(i) ==
  /\ floor > 0 /\ floor < Last /\ copy[i] = floor
  /\ floor' = floor + 1
  /\ UNCHANGED <<copy, starts, returned, commits, stale, owners>>

\* A start crashes before it serves.
Crash(s) ==
  /\ starts[s].phase \in {"read", "raise", "recover"}
  /\ starts' = [starts EXCEPT ![s].phase = "crashed"]
  /\ UNCHANGED <<copy, returned, floor, commits, stale, owners>>

\* A driver serves an instance: the number of its own start, or the number of
\* copy 1 when the floor names it or the next one, as a join reads them. Its
\* commit chooses a copy and goes to the store.
Send(c) ==
  /\ commits[c].phase = "none"
  /\ \E n \in Numbers, i \in Ids :
       /\ n > 0
       /\ (\E s \in 1..Starts : starts[s].phase = "serving" /\ starts[s].number = n)
          \/ (copy[1] = n /\ floor \in {n, n + 1})
       /\ commits' = [commits EXCEPT ![c] = [instance |-> n, at |-> i, phase |-> "sent"]]
  /\ UNCHANGED <<copy, starts, returned, floor, stale, owners>>

\* The commit lands at its copy, which compares the instance number.
Land(c) ==
  /\ commits[c].phase = "sent"
  /\ IF copy[commits[c].at] = commits[c].instance
     THEN /\ commits' = [commits EXCEPT ![c].phase = "landed"]
          /\ stale' = (stale \/ commits[c].instance < returned)
     ELSE /\ commits' = [commits EXCEPT ![c].phase = "refused"]
          /\ UNCHANGED stale
  /\ UNCHANGED <<copy, starts, returned, floor, owners>>

Next ==
  \/ \E s \in 1..Starts : Take(s) \/ Write(s) \/ Return(s) \/ Open(s) \/ Crash(s)
  \/ \E i \in Ids : Name(i) \/ \E s \in 1..Starts : RaiseCopy(s, i)
  \/ \E c \in 1..Commits : Send(c) \/ Land(c)
Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ copy \in [Ids -> Numbers] /\ returned \in Numbers /\ floor \in Numbers /\ stale \in BOOLEAN
  /\ starts \in [1..Starts -> [phase : {"idle", "read", "raise", "recover", "serving", "crashed"},
       number : Numbers, seen : Numbers]]
  /\ commits \in [1..Commits -> [instance : Numbers, at : Ids, phase : {"none", "sent", "landed", "refused"}]]
  /\ owners \in [Numbers -> 0..Starts]

\* No commit of an instance lands after a start of a later instance returned.
NoStaleCommit == ~stale
\* No two starts take one instance number.
OneOwner == \A n \in Numbers : owners[n] <= 1
\* A start recovers alone: no driver serves its number before it publishes the
\* floor. So no commit lands in a store that a cut-over closes.
Alone == \A s \in 1..Starts : starts[s].phase = "recover" =>
           /\ floor /= starts[s].number
           /\ \A c \in 1..Commits : commits[c].instance /= starts[s].number
\* Witness: a driver joins the number that an upgrade named before its start
\* returned.
NoEarlyJoin == \A c \in 1..Commits : commits[c].instance <= returned
\* Witness: a commit lands while a later start is still raising the copies.
NoInFlight == ~(\E c \in 1..Commits : commits[c].phase = "landed"
                  /\ \E s \in 1..Starts : starts[s].phase = "raise" /\ starts[s].number > commits[c].instance)
=============================================================================
