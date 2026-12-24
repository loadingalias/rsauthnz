-------------------------- MODULE AuthoritySafety --------------------------
(***************************************************************************)
(* The start of the proof IndInv => Safety. It assumes only the parts of   *)
(* IndInv that imply Safety. IndInv implies each of them, so the start     *)
(* holds each invariant state.                                             *)
(***************************************************************************)
EXTENDS AuthorityInvariant

SafetyAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv
  /\ OutcomeInv
  /\ DoubtInv
  /\ AnchorInv
  /\ BootInv
  /\ CounterInv
  /\ AnchorStateInv
  /\ PromiseInv
  /\ KeptNowInv

SafetyInit == IndStartWith(SafetyAssumptions)
=============================================================================
