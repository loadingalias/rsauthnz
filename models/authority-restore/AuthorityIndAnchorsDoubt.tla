---------------------- MODULE AuthorityIndAnchorsDoubt ----------------------
(***************************************************************************)
(* The DoubtKeepsNow witness of the anchor domains, from one start state.  *)
(* The search of the complete start did not end within the cap of a        *)
(* profile. In this state a recovery of a2 has its end entry and no        *)
(* commit. The entry ends the only sign-in method of a2. Each variable has *)
(* a value, also in an inactive snapshot slot. The last conjunct puts the  *)
(* state in the complete start of AuthorityIndAnchors.tla.                 *)
(***************************************************************************)
EXTENDS AuthorityIndAnchors

DoubtInit ==
  /\ phase = "up"
  /\ restored = FALSE
  /\ anc = [x \in Anchors |-> IF x \in InitLive THEN "live" ELSE "absent"]
  /\ bvals = {1}
  /\ bused = IF Origin = "bootstrapped" THEN {1} ELSE {}
  /\ bended = {}
  /\ cur = 1
  /\ dead = 0
  /\ revoked = FALSE
  /\ clk = 0
  /\ node = 1
  /\ out = {}
  /\ pend = {}
  /\ pc = [o \in Ops |-> IF o = "o1" THEN "journaled" ELSE "idle"]
  /\ plan = [o \in Ops |-> IF o = "o1"
                           THEN [Plan("recover", "a2", "a2c", "", "a2q", 0) EXCEPT !.retire = {"a2p"}]
                           ELSE NoPlan]
  /\ art = [o \in Ops |-> NoArt]
  /\ lock = [a \in Owners |-> IF a = "a2" THEN "o1" ELSE "none"]
  /\ jEnd = [o \in Ops |-> IF o = "o1" THEN 1 ELSE 0]
  /\ jCre = [o \in Ops |-> 0]
  /\ jVoid = [o \in Ops |-> 0]
  /\ jhead = 1
  /\ committed = {}
  /\ left = [o \in Ops |-> {}]
  /\ promised = InitLive
  /\ bnext = 1
  /\ snaps = [i \in SnapIds |-> Now]
  /\ nSnaps = 0
  /\ IndInitAnchors
=============================================================================
