---------------------------- MODULE AuditOrder ----------------------------
EXTENDS Integers

\* Each commit writes one audit record. Its position is <<instance, number,
\* operation>>. The commit step reads the last position of the log and takes
\* the next number, or number 1 in a new store instance. Two steps in flight
\* can take one number, and the operation orders them. Thus a commit can land
\* below a record that a reader has read. The barrier of the store closes that
\* window. The reader reads the last position, the mark, and passes the barrier.
\* No commit lands at or below the mark any more. Then it reads and releases the
\* records to the mark, and its cursor names the last one.
\*
\* Barrier = "wait": a step holds a lock from before its read until it lands,
\* and the barrier waits for each step that held it after the read of the mark.
\* A later step delays no reader, and no step waits for a reader, as in
\* PostgreSQL. An exclusive lock waits for later steps too, so it has fewer
\* behaviors.
\* Barrier = "fence": a step reads a fence number before its read and compares
\* it when it lands, and the barrier raises that number, as in a store with
\* only conditional writes.
\*
\* Bad = "nobarrier" reads to the mark with no barrier. Bad = "noreread"
\* releases records that it read before the barrier. Bad = "listfirst" lists
\* the steps to wait for before it reads the mark. Bad = "readfirst" reads
\* the last position before the lock or the fence. Bad = "noinstance"
\* goes on with the numbers of the snapshot after a restore. Bad = "move"
\* starts the destination of a move at its own instance number. Bad =
\* "anyorder" removes ended records in any order. Bad = "newest" also removes
\* the newest record.
CONSTANTS Ops, MaxInst, MaxRestores, Barrier, Bad

Less(a, b) ==
  \/ a[1] < b[1]
  \/ a[1] = b[1] /\ (a[2] < b[2] \/ (a[2] = b[2] /\ a[3] < b[3]))
Upto(a, b) == a = b \/ Less(a, b)
Lowest(s) == CHOOSE a \in s : \A b \in s : Upto(a, b)
Highest(s) == CHOOSE a \in s : \A b \in s : Upto(b, a)

\* Operation 0 is the start of the log and each restore. The event of a restore
\* tells the receiver that the store can lack records of an earlier instance.
None == <<0, 0, 0>>
First == <<1, 1, 0>>
\* The position that operation o takes at instance i when its step sees `seen`.
Next(seen, i, o) ==
  LET end == Highest(seen \cup {None})
  IN IF end[1] = i \/ Bad = "noinstance" THEN <<end[1], end[2] + 1, o>> ELSE <<i, 1, o>>

\* `waits` holds the steps that the reader waits for. cursor.done = FALSE says
\* that the record of the cursor is the next one to release. `owed` holds each
\* landed record that the receiver has not got, and of which no gap told it.
\* `top` is the highest position that ever landed.
VARIABLES inst, log, commit, place, reader, waits, page, cursor, owed, snapshot, restores, top, ordered
vars == <<inst, log, commit, place, reader, waits, page, cursor, owed, snapshot, restores, top, ordered>>

Init ==
  /\ inst = 1 /\ log = {First} /\ commit = [o \in Ops |-> "idle"] /\ place = [o \in Ops |-> None]
  /\ reader = "idle" /\ waits = {} /\ page = {} /\ cursor = [at |-> First, done |-> TRUE] /\ owed = {}
  /\ snapshot = {First} /\ restores = 0 /\ top = First /\ ordered = TRUE

InFlight(o) == commit[o] \in {"entered", "placed"}
\* The steps that a barrier can wait for.
Open == {o \in Ops : Barrier = "wait" /\ InFlight(o)}
\* A barrier waits for each step of `steps`, or makes each step in flight refuse.
Passed(steps) ==
  IF Barrier = "wait"
  THEN steps = {} /\ UNCHANGED <<commit, place>>
  ELSE /\ commit' = [o \in Ops |-> IF InFlight(o) THEN "idle" ELSE commit[o]]
       /\ place' = [o \in Ops |-> IF InFlight(o) THEN None ELSE place[o]]

\* A step takes its lock, or reads the fence number.
Enter(o) ==
  /\ commit[o] = IF Bad = "readfirst" THEN "read" ELSE "idle"
  /\ commit' = [commit EXCEPT ![o] = IF Bad = "readfirst" THEN "placed" ELSE "entered"]
  /\ UNCHANGED <<inst, log, place, reader, waits, page, cursor, owed, snapshot, restores, top, ordered>>

\* The step reads the last position and takes the next one. `ordered` records
\* that this one is after each position that landed before.
Place(o) ==
  /\ commit[o] = IF Bad = "readfirst" THEN "idle" ELSE "entered"
  /\ commit' = [commit EXCEPT ![o] = IF Bad = "readfirst" THEN "read" ELSE "placed"]
  /\ place' = [place EXCEPT ![o] = Next(log, inst, o)]
  /\ ordered' = (ordered /\ Less(top, place'[o]))
  /\ UNCHANGED <<inst, log, reader, waits, page, cursor, owed, snapshot, restores, top>>

Land(o) ==
  /\ commit[o] = "placed" /\ commit' = [commit EXCEPT ![o] = "done"]
  /\ log' = log \cup {place[o]} /\ owed' = owed \cup {place[o]}
  /\ top' = Highest({top, place[o]}) /\ place' = [place EXCEPT ![o] = None] /\ waits' = waits \ {o}
  /\ UNCHANGED <<inst, reader, page, cursor, snapshot, restores, ordered>>

\* The step refuses, or its connection ends. The caller can send it again.
Abort(o) ==
  /\ InFlight(o) /\ commit' = [commit EXCEPT ![o] = "idle"] /\ place' = [place EXCEPT ![o] = None]
  /\ waits' = waits \ {o}
  /\ UNCHANGED <<inst, log, reader, page, cursor, owed, snapshot, restores, top, ordered>>

\* The cursor did not pass record r.
Ahead(r) == Less(cursor.at, r) \/ (r = cursor.at /\ ~cursor.done)
Rest == {r \in log : Ahead(r)}

\* Only the wrong reader lists the steps before it reads the mark.
List ==
  /\ Bad = "listfirst" /\ reader = "idle" /\ reader' = "listed" /\ waits' = Open
  /\ UNCHANGED <<inst, log, commit, place, page, cursor, owed, snapshot, restores, top, ordered>>

\* The mark can be any record after the cursor. A sound reader keeps only it. The
\* store lists the steps after this read. A step that lands between the two is in
\* the later read of the records, and a step that enters there only adds a wait.
Read ==
  /\ reader = (IF Bad = "listfirst" THEN "listed" ELSE "idle") /\ reader' = "read"
  /\ waits' = IF Bad = "listfirst" THEN waits ELSE Open
  /\ \E r \in Rest : page' = IF Bad = "noreread" THEN {q \in Rest : Upto(q, r)} ELSE {r}
  /\ UNCHANGED <<inst, log, commit, place, cursor, owed, snapshot, restores, top, ordered>>

Settle ==
  /\ reader = "read" /\ reader' = "settled"
  /\ IF Bad = "nobarrier" THEN UNCHANGED <<commit, place>> ELSE Passed(waits)
  /\ waits' = {} /\ UNCHANGED <<inst, log, page, cursor, owed, snapshot, restores, top, ordered>>

\* The read to the mark. When the record of the cursor is gone, a gap goes before
\* the first record of the read. The receiver can answer the gap alone: the
\* cursor then stays before that record. A gap tells of each record that the
\* store lost before this read, at any position: a late commit can land below a
\* record that expired. A restore tells of each earlier record that it lost.
Release ==
  /\ reader = "settled" /\ reader' = "idle" /\ page' = {}
  /\ LET again == IF Bad = "noreread" THEN page ELSE {r \in Rest : Upto(r, Highest(page))}
         gap == again /= {} /\ cursor.at \notin log
         Told(r) == r \notin log /\ (gap \/ \E n \in again : n[3] = 0 /\ Less(r, n))
     IN \/ /\ again /= {}
           /\ cursor' = [at |-> Highest(again), done |-> TRUE]
           /\ owed' = {r \in owed \ again : ~Told(r)}
        \/ /\ gap
           /\ cursor' = [at |-> Lowest(again), done |-> FALSE]
           /\ owed' = owed \cap log
        \/ again = {} /\ UNCHANGED <<cursor, owed>>
  /\ UNCHANGED <<inst, log, commit, place, waits, snapshot, restores, top, ordered>>

\* The retention of the log ends its oldest record. The newest one stays, so
\* the numbers of an instance never start again.
Expire ==
  /\ \E r \in log :
       /\ Bad /= "anyorder" => r = Lowest(log)
       /\ Bad /= "newest" => r /= Highest(log)
       /\ log' = log \ {r}
  /\ UNCHANGED <<inst, commit, place, reader, waits, page, cursor, owed, snapshot, restores, top, ordered>>

\* A restart of the server, or a move of the records to another store. Each one
\* passes the barrier of all steps and starts an instance above the one of the
\* source.
Restart ==
  /\ inst < MaxInst /\ Passed(Open)
  /\ inst' \in {inst + 1} \cup (IF Bad = "move" THEN {1} ELSE {})
  /\ UNCHANGED <<log, reader, waits, page, cursor, owed, snapshot, restores, top, ordered>>

Snapshot ==
  /\ restores < MaxRestores /\ snapshot' = log
  /\ UNCHANGED <<inst, log, commit, place, reader, waits, page, cursor, owed, restores, top, ordered>>

\* The store comes back at the snapshot, in an instance above each earlier one.
\* A cursor outside the store stays, and one in the store goes back: here to
\* any earlier record. A lost operation can come again.
Restore ==
  /\ restores < MaxRestores /\ restores' = restores + 1 /\ inst' = inst + 1
  /\ LET r == Next(snapshot, inst', 0)
     IN /\ log' = snapshot \cup {r} /\ owed' = owed \cup {r}
        /\ top' = Highest({top, r}) /\ ordered' = (ordered /\ Less(top, r))
  /\ cursor' \in {cursor} \cup
       [at : {r \in snapshot \cup {First} : Less(r, cursor.at)}, done : BOOLEAN]
  /\ commit' = [o \in Ops |-> IF \E r \in snapshot : r[3] = o THEN "done" ELSE "idle"]
  /\ place' = [o \in Ops |-> None] /\ waits' = {} /\ snapshot' = {First}
  /\ UNCHANGED <<reader, page>>

Step ==
  \/ List \/ Read \/ Settle \/ Release \/ Expire \/ Restart \/ Snapshot \/ Restore
  \/ \E o \in Ops : Enter(o) \/ Place(o) \/ Land(o) \/ Abort(o)
Spec == Init /\ [][Step]_vars

Positions == Int \X Int \X (Ops \cup {0})
TypeOK ==
  /\ inst \in 1..(MaxInst + MaxRestores) /\ log \subseteq Positions /\ owed \subseteq Positions
  /\ commit \in [Ops -> {"idle", "read", "entered", "placed", "done"}] /\ place \in [Ops -> Positions]
  /\ reader \in {"idle", "listed", "read", "settled"} /\ waits \subseteq Open /\ page \subseteq Positions
  /\ cursor.at \in Positions /\ cursor.done \in BOOLEAN /\ snapshot \subseteq Positions
  /\ restores \in 0..MaxRestores /\ top \in Positions /\ ordered \in BOOLEAN

\* The cursor passes no landed record that the receiver has not got, except a
\* record that a restore lost. Then the event of that restore is still ahead.
NoSkip == \A r \in owed :
  Ahead(r) \/ (r \notin log /\ \E n \in owed : n[3] = 0 /\ Less(r, n) /\ Ahead(n))
\* A step that starts after another commit landed takes a later position, also
\* across a restart, a move, and a restore.
Ordered == ordered
\* Witness: a step in flight is below a record that the reader has read.
NoLow == \A o \in Ops : commit[o] = "placed" /\ reader = "read" => Less(Highest(page), place[o])
\* Witness: the reader can pass the barrier while a later step is in flight.
NoOverlap == reader = "read" /\ waits = {} => Open = {}
\* Witness: the record of the cursor is gone, so the reader gives a gap.
NoGap == reader = "settled" => cursor.at \in log
=============================================================================
