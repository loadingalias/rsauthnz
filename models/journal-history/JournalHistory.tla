---------------------------- MODULE JournalHistory ----------------------------
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS Steps, Fault

\* One fact suffices: a revocation of that fact must survive each permitted restore.
\* A link names a prefix by its history and position. Appends never branch.
VARIABLES store, copy, log, history, phase, seed, starts, required, tick

vars == <<store, copy, log, history, phase, seed, starts, required, tick>>
MarkFloor == -1
Revocation == -2
Zero == <<0, 0>>
Initial == [mark |-> Zero, ended |-> FALSE]
Numbers == 0..(Steps + 3)
Link == Numbers \X Numbers
Image == [mark : Link, ended : BOOLEAN]
Phases == {"up", "pending", "down", "fenced", "one", "two", "renewed"}
TypeOK ==
  /\ store \in Image /\ copy \in Image
  /\ log \in Seq(Numbers \cup {MarkFloor, Revocation})
  /\ history \in Numbers /\ phase \in Phases /\ seed \in Numbers
  /\ starts \in Seq(Numbers) /\ required \in BOOLEAN /\ tick \in 0..Steps

\* A new store writes its mark floor before it reserves the first identity.
Init ==
  /\ store = Initial /\ copy = Initial /\ log = <<MarkFloor, 1>>
  /\ history = 0 /\ phase = "up" /\ seed = 0 /\ starts = <<1>>
  /\ required = FALSE /\ tick = 0

Positions(s) == (s.mark[2] + 1)..Len(log)
HasEnd(s) == \E i \in Positions(s) : log[i] = Revocation
Floors(s) == {i \in Positions(s) : log[i] \in Numbers}
Last(S) == CHOOSE i \in S : \A j \in S : i >= j
Number(s) == IF Floors(s) = {} THEN 0 ELSE log[Last(Floors(s))]
\* The first counter of a replacement excludes a backup with no link.
Matches(s) ==
  IF Len(log) = 0 THEN FALSE
  ELSE IF s.mark = Zero THEN log[1] = MarkFloor \/ Fault = "first"
  ELSE s.mark[1] = history /\ s.mark[2] <= Len(log)

\* The journal entry precedes the commit. A crash can separate them.
End ==
  /\ phase = "up" /\ ~store.ended
  /\ log' = Append(log, Revocation) /\ phase' = "pending"
  /\ UNCHANGED <<store, copy, history, seed, starts, required>>
Commit ==
  /\ phase = "pending"
  /\ store' = [store EXCEPT !.ended = TRUE] /\ required' = TRUE
  /\ phase' = "up" /\ UNCHANGED <<copy, log, history, seed, starts>>

\* With no pending end, the latest counter still has to stay after the mark.
Move ==
  /\ phase = "up" /\ Floors(store) # {}
  /\ LET at == Last(Floors(store)) - 1 IN
       /\ at > store.mark[2]
       /\ store' = [store EXCEPT !.mark = <<history, at>>]
  /\ UNCHANGED <<copy, log, history, phase, seed, starts, required>>
Copy ==
  /\ phase = "up" /\ copy # store /\ copy' = store
  /\ UNCHANGED <<store, log, history, phase, seed, starts, required>>
Crash ==
  /\ phase # "down" /\ phase' = "down"
  /\ UNCHANGED <<store, copy, log, history, seed, starts, required>>

\* A normal restore applies the tail of the matching journal. A pending end
\* can take effect on restore even if the primary commit did not finish.
Open(s) ==
  /\ ((phase = "down" /\ Matches(s)) \/ (phase = "renewed" /\ s = store))
  /\ LET id == Number(s) + 1 IN
       /\ starts' = Append(starts, id) /\ log' = Append(log, id)
  /\ store' = [s EXCEPT !.ended = @ \/ HasEnd(s)]
  /\ required' = (required \/ store'.ended)
  /\ phase' = "up" /\ UNCHANGED <<copy, history, seed>>

\* Loss of both disks limits the promise to the selected backup. Replacing
\* only the journal retains every end that the primary store committed.
Lose(s) ==
  /\ phase \in {"up", "pending", "down"} /\ Len(log) > 0
  /\ store' = s /\ required' = s.ended /\ log' = <<>>
  /\ history' = history + 1 /\ phase' = "down"
  /\ UNCHANGED <<copy, seed, starts>>

\* A trusted reading after the last allocation. Each step takes at least
\* one tick. The check does not use starts, which only the observer sees.
Begin(s) ==
  /\ phase = "down"
  /\ (Fault = "occupied" \/ (\A i \in DOMAIN log : log[i] # Revocation))
  /\ store' = s /\ phase' = "fenced"
  /\ seed' = IF Fault = "low" THEN 0 ELSE tick + 2
  /\ UNCHANGED <<log, history, copy, starts, required>>
AppendFloor ==
  /\ phase \in {"fenced", "one"}
  /\ log' = Append(log, seed)
  /\ phase' = IF phase = "fenced" THEN "one" ELSE "two"
  /\ UNCHANGED <<store, copy, history, seed, starts, required>>
Renew ==
  /\ phase = "two"
  /\ LET mark == CASE Fault = "empty" -> Zero
                   [] Fault = "past" -> <<history, Len(log)>>
                   [] OTHER -> <<history, Len(log) - 1>>
     IN store' = [store EXCEPT !.mark = mark]
  /\ phase' = "renewed"
  /\ UNCHANGED <<copy, log, history, seed, starts, required>>

Next ==
  /\ tick < Steps /\ tick' = tick + 1
  /\ \/ End \/ Commit \/ Move \/ Copy \/ Crash
     \/ \E s \in {store, copy} : Open(s) \/ Lose(s)
     \/ Begin(store)
     \/ (Len(log) > 0 /\ Matches(copy) /\ Begin(copy))
     \/ AppendFloor \/ Renew
Spec == Init /\ [][Next]_vars

Ended == (phase = "up" /\ required) => store.ended
Unique == Cardinality({starts[i] : i \in DOMAIN starts}) = Len(starts)
Restart == phase = "up" => Matches(store) /\ Number(store) = starts[Len(starts)]
Twice == history >= 2 => Restart
Recovered == ~(phase = "up" /\ store.ended /\ copy.ended /\ 0 < copy.mark[1] /\ copy.mark[1] < history)
=============================================================================
