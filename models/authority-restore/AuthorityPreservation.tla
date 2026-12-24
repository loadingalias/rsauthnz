----------------------- MODULE AuthorityPreservation -----------------------
EXTENDS AuthorityInvariant

\* Each group retains every invariant state through its auxiliary extension.
VARIABLE
  \* @type: Int;
  cutoff

\* A variable survives the checker's operator inlining.
\* @type: (Int) => Bool;
OVERRIDE_AboveNow(n) == n > cutoff

\* Choose the auxiliary before I reads it, then require its exact value.
\* @type: (Bool) => Bool;
LiftInit(I) ==
  /\ \E c \in Int : cutoff = c
  /\ I
  /\ cutoff = LowWater

\* Each branch keeps the original successor and assigns its exact cutoff.
\* @type: (Bool) => Bool;
LiftStep(A) == A /\ cutoff' = LowWater'

\* A group that does not use the exact cutoff takes any value. The exact value
\* is one of them, so a group that reads the cutoff proves more, not less.
\* @type: (Bool) => Bool;
UnusedCutoffInit(I) == (\E c \in Int : cutoff = c) /\ I

\* @type: (Bool) => Bool;
UnusedCutoffStep(A) == A /\ \E c \in Int : cutoff' = c

\* A new snapshot takes its mark from the auxiliary. Then the two restore
\* predicates of the snapshot are those of the current store, at any cutoff,
\* and their proofs do not compute LowWater.
OVERRIDE_SnapshotMark == cutoff

\* Cache only recorded ends with a defined plan operand.
VARIABLE
  \* @type: Set(Str);
  heldEnds

ExactHeldEnds ==
  {o \in Ops :
    IF jEnd[o] > 0 /\ plan[o].kill /= ""
    THEN EndHoldsIn(o, Now)
    ELSE FALSE}

\* @type: (Str) => Bool;
HeldEnd(o) == o \in heldEnds

\* Choose the cache before assumptions or cutoff expressions read it.
\* @type: (Bool) => Bool;
HeldInit(I) ==
  /\ \E h \in SUBSET Ops : heldEnds = h
  /\ I
  /\ heldEnds = ExactHeldEnds

\* The primed choice also precedes a successor cutoff calculation.
\* @type: (Bool) => Bool;
HeldStep(A) ==
  /\ \E h \in SUBSET Ops : heldEnds' = h
  /\ A
  /\ heldEnds' = ExactHeldEnds'

\* A group without a cached consumer imposes no end-fact constraint.
\* @type: (Bool) => Bool;
UnusedHeldInit(I) == heldEnds = {} /\ I

\* @type: (Bool) => Bool;
UnusedHeldStep(A) == A /\ heldEnds' = {}

\* Each copied occurrence is guarded by a positive end entry.
\* A review of each change compares each copy with its original.
\* @type: (Str) => Int;
OVERRIDE_Unreflected(o) ==
  IF Bad = "ownMark" /\ plan[o].own \in Accounts \ {"a1"} THEN jhead + 1
  ELSE Min(IF jEnd[o] > 0 /\ ~HeldEnd(o) /\ jVoid[o] = 0 THEN jEnd[o] ELSE jhead + 1,
           IF jCre[o] > 0 /\ jVoid[o] = 0 /\ anc[plan[o].make] = "absent" THEN jCre[o] ELSE jhead + 1)

\* AnchorStateInv with the cached fact of the crashed end. Each other clause is
\* the text of its original.
OVERRIDE_AnchorStateInv ==
  /\ \A x \in InitLive : anc[x] /= "absent" /\ \A i \in ActiveSnaps : LET s == snaps[i] IN s.anc[x] /= "absent"
  /\ \A x \in Anchors : JournalMade(x) \/ JournalEnded(x) => anc[x] /= "absent"
  /\ \A o \in Ops : pc[o] \in InFlight =>
       \A x \in Anchors : Names(plan[o], x) => anc[x] /= "absent"
  /\ \A x \in Anchors : anc[x] = "ended" =>
       \/ x \in EndedAnchors
       \/ \E o \in Ops :
            /\ Ends(plan[o], x) /\ jEnd[o] > 0 /\ jVoid[o] = 0
            /\ pc[o] \in Crashed /\ o \notin committed /\ HeldEnd(o)
  /\ \A i \in ActiveSnaps : LET s == snaps[i] IN \A x \in Anchors : s.anc[x] = "ended" => anc[x] = "ended"
  /\ \A o \in Ops : pc[o] = "acked" => o \in committed
  /\ \A o \in Ops : pc[o] \in {"committed", "created"} => o \in out
  /\ \A o \in Ops : pc[o] \in {"checked", "cChecked"} => jEnd[o] = 0 /\ jCre[o] = 0 /\ jVoid[o] = 0
  /\ \A o, q \in Ops :
       pc[o] \in InFlight /\ pc[q] \in Crashed =>
         \A e \in {jEnd[o], jCre[o]} : e > 0 => e > jEnd[q] /\ e > jCre[q] /\ e > jVoid[q]

\* The restore components with one clause for each account and for each part. The
\* checker tests each clause on its own. No domain has a fourth account.
\* @type: (Str) => Bool;
SnapshotsKeep(a) ==
  \A i \in ActiveSnaps :
    LET s == snaps[i]
        \* @type: (Int) => Bool;
        After(n) == n > s.lwm
    IN a \in Accounts => AccountRestorable(s, After, a)
OVERRIDE_RestoreAccountInv ==
  /\ SnapshotsKeep("a1")
  /\ SnapshotsKeep("a2")
  /\ SnapshotsKeep("a3")
OVERRIDE_RestoreAdminInv ==
  /\ \A i \in ActiveSnaps :
       LET s == snaps[i]
           \* @type: (Int) => Bool;
           After(n) == n > s.lwm
       IN AdminRestorable(s, After)
  /\ \A i \in ActiveSnaps :
       LET s == snaps[i]
           \* @type: (Int) => Bool;
           After(n) == n > s.lwm
       IN AdminChain(s, After)
\* @type: (Str) => Bool;
NowKeeps(a) == phase = "up" /\ a \in Accounts => AccountRestorable(Now, AboveNow, a)
OVERRIDE_RestoreNowAccountInv ==
  /\ NowKeeps("a1")
  /\ NowKeeps("a2")
  /\ NowKeeps("a3")
OVERRIDE_RestoreNowAdminInv ==
  /\ phase = "up" => AdminRestorable(Now, AboveNow)
  /\ phase = "up" => AdminChain(Now, AboveNow)

\* Two reductions of the actions. If a step from a state of IndInv makes a clause
\* false, then a step of these actions from a state of IndInv does so too.
\* 1. One operation. IndInv and each action treat all operation names alike. Only
\*    Propose reads their order, and its guard is true for the first name. So an
\*    exchange of two names gives the step to o1.
\* 2. One snapshot. Each clause of IndInv reads at most one active snapshot, and
\*    IndInv stays true with fewer of them. Only Snapshot and Restore use one. So
\*    the snapshot of the false clause goes in slot 1. A new snapshot takes slot 1,
\*    because it changes no clause of an earlier one, and its guard bounds nSnaps.
\*    A restore reads slot 1, and slot 2 holds the snapshot of the false clause.
OneSnapshot == nSnaps <= 1
OVERRIDE_NextEnroll == OneSnapshot /\ StartEnroll("o1")
OVERRIDE_NextUnlink == OneSnapshot /\ StartUnlink("o1")
OVERRIDE_NextRecover == OneSnapshot /\ StartRecover("o1")
OVERRIDE_NextBoot == OneSnapshot /\ StartBoot("o1")
OVERRIDE_NextRenew == OneSnapshot /\ StartRenew("o1")
OVERRIDE_NextRevoke == OneSnapshot /\ StartRevoke("o1")
OVERRIDE_NextIssueEnd == OneSnapshot /\ StartIssueEnd("o1")
OVERRIDE_NextIssueNone == OneSnapshot /\ StartIssueNone("o1")
OVERRIDE_NextErase == OneSnapshot /\ StartErase("o1")
OVERRIDE_NextJournal == OneSnapshot /\ JournalEnd("o1")
OVERRIDE_NextCommit == OneSnapshot /\ Commit("o1")
OVERRIDE_NextConflict == OneSnapshot /\ Conflict("o1")
OVERRIDE_NextCreate == OneSnapshot /\ JournalCreate("o1")
OVERRIDE_NextAck == OneSnapshot /\ Ack("o1")
OVERRIDE_NextResolve == OneSnapshot /\ Resolve("o1")
OVERRIDE_NextRecCreate == OneSnapshot /\ ReconcileCreate("o1")
OVERRIDE_NextRecVoid == OneSnapshot /\ ReconcileVoid("o1")
OVERRIDE_NextRedrive == OneSnapshot /\ Redrive("o1")
OVERRIDE_NextRedriveFail == OneSnapshot /\ RedriveFail("o1")
OVERRIDE_NextCrash == OneSnapshot /\ Crash
OVERRIDE_NextRestart == OneSnapshot /\ Restart
OVERRIDE_NextServe == OneSnapshot /\ Serve
OVERRIDE_NextSnapshot == nSnaps = 0 /\ Snapshot
OVERRIDE_NextRestore == nSnaps \in 1..2 /\ Restore(snaps[1])

\* The groups. Each action/component pair occurs once, and the runner checks this
\* product. Assumptions use only invariant conjuncts, so every invariant state
\* remains.
StepPrepareRestoreNowAdminActions ==
  \/ NextEnroll
  \/ NextUnlink
  \/ NextRecover
  \/ NextBoot
  \/ NextRenew
  \/ NextRevoke
  \/ NextIssueEnd
  \/ NextIssueNone
  \/ NextErase

StepPrepareRestoreNowAdmin == HeldStep(LiftStep(StepPrepareRestoreNowAdminActions))

StepPrepareRestoreNowAdminAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ AnchorStateInv
  /\ RestoreNowAdminInv

StepPrepareRestoreNowAdminComponents ==
  /\ RestoreNowAdminInv

StepPrepareRestoreNowAdminInit == HeldInit(LiftInit(IndStartWith(StepPrepareRestoreNowAdminAssumptions)))

StepRecoveryVoidAnchorStateActions ==
  \/ NextRecVoid

StepRecoveryVoidAnchorState == HeldStep(UnusedCutoffStep(StepRecoveryVoidAnchorStateActions))

StepRecoveryVoidAnchorStateAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ AnchorStateInv

StepRecoveryVoidAnchorStateComponents ==
  /\ AnchorStateInv

StepRecoveryVoidAnchorStateInit == HeldInit(UnusedCutoffInit(IndStartWith(StepRecoveryVoidAnchorStateAssumptions)))

StepCommitNowAdminCoreActions ==
  \/ NextCommit
  \/ NextConflict

StepCommitNowAdminCore == HeldStep(LiftStep(StepCommitNowAdminCoreActions))

StepCommitNowAdminCoreAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv
  /\ DoubtInv
  /\ AnchorInv
  /\ AnchorStateInv
  /\ KeptNowInv
  /\ TurnInv

StepCommitNowAdminCoreComponents ==
  /\ RestoreNowAdminInv

StepCommitNowAdminCoreInit == HeldInit(LiftInit(IndStartWith(StepCommitNowAdminCoreAssumptions)))

StepCommitAdminActions ==
  \/ NextJournal
  \/ NextConflict
  \/ NextCreate

StepCommitAdmin == HeldStep(UnusedCutoffStep(StepCommitAdminActions))

StepCommitAdminAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv
  /\ OutcomeInv
  /\ AnchorInv
  /\ AnchorStateInv
  /\ TurnInv
  /\ ServingInv

StepCommitAdminComponents ==
  /\ RestoreAdminInv

StepCommitAdminInit == HeldInit(UnusedCutoffInit(IndStartWith(StepCommitAdminAssumptions)))

StepRecoveryAdminRestorableActions ==
  \/ NextRecCreate
  \/ NextRecVoid

StepRecoveryAdminRestorable == HeldStep(UnusedCutoffStep(StepRecoveryAdminRestorableActions))

StepRecoveryAdminRestorableAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv
  /\ OutcomeInv
  /\ AnchorInv
  /\ AnchorStateInv
  /\ TurnInv
  /\ ServingInv

StepRecoveryAdminRestorableComponents ==
  /\ RestoreAdminInv

StepRecoveryAdminRestorableInit == HeldInit(UnusedCutoffInit(IndStartWith(StepRecoveryAdminRestorableAssumptions)))

StepCommitNowAccountCoreActions ==
  \/ NextCommit
  \/ NextConflict

StepCommitNowAccountCore == HeldStep(LiftStep(StepCommitNowAccountCoreActions))

StepCommitNowAccountCoreAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv
  /\ DoubtInv
  /\ AnchorStateInv
  /\ KeptNowInv
  /\ TurnInv
  /\ ServingInv
  /\ RestoreNowAccountInv

StepCommitNowAccountCoreComponents ==
  /\ RestoreNowAccountInv

StepCommitNowAccountCoreInit == HeldInit(LiftInit(IndStartWith(StepCommitNowAccountCoreAssumptions)))

StepPrepareRestoreAdminActions ==
  \/ NextEnroll
  \/ NextUnlink
  \/ NextRecover
  \/ NextBoot
  \/ NextRenew
  \/ NextRevoke
  \/ NextIssueEnd
  \/ NextIssueNone
  \/ NextErase

StepPrepareRestoreAdmin == UnusedHeldStep(UnusedCutoffStep(StepPrepareRestoreAdminActions))

StepPrepareRestoreAdminAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ OutcomeInv
  /\ RestoreAdminInv

StepPrepareRestoreAdminComponents ==
  /\ RestoreAdminInv

StepPrepareRestoreAdminInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepPrepareRestoreAdminAssumptions)))

StepCommitNowAdminJournalActions ==
  \/ NextJournal

StepCommitNowAdminJournal == HeldStep(LiftStep(StepCommitNowAdminJournalActions))

StepCommitNowAdminJournalAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv
  /\ OutcomeInv
  /\ DoubtInv
  /\ AnchorStateInv
  /\ KeptNowInv
  /\ TurnInv
  /\ ServingInv
  /\ RestoreNowAdminInv

StepCommitNowAdminJournalComponents ==
  /\ RestoreNowAdminInv

StepCommitNowAdminJournalInit == HeldInit(LiftInit(IndStartWith(StepCommitNowAdminJournalAssumptions)))

StepCommitNowAccountJournalActions ==
  \/ NextJournal

StepCommitNowAccountJournal == HeldStep(LiftStep(StepCommitNowAccountJournalActions))

StepCommitNowAccountJournalAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv
  /\ OutcomeInv
  /\ AnchorStateInv
  /\ TurnInv
  /\ RestoreNowAccountInv

StepCommitNowAccountJournalComponents ==
  /\ RestoreNowAccountInv

StepCommitNowAccountJournalInit == HeldInit(LiftInit(IndStartWith(StepCommitNowAccountJournalAssumptions)))

StepPrepareRestoreAccountActions ==
  \/ NextEnroll
  \/ NextUnlink
  \/ NextRecover
  \/ NextBoot
  \/ NextRenew
  \/ NextRevoke
  \/ NextIssueEnd
  \/ NextIssueNone
  \/ NextErase

StepPrepareRestoreAccount == UnusedHeldStep(UnusedCutoffStep(StepPrepareRestoreAccountActions))

StepPrepareRestoreAccountAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ OutcomeInv
  /\ RestoreAccountInv

StepPrepareRestoreAccountComponents ==
  /\ RestoreAccountInv

StepPrepareRestoreAccountInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepPrepareRestoreAccountAssumptions)))

StepPrepareRestoreNowAccountActions ==
  \/ NextEnroll
  \/ NextUnlink
  \/ NextRecover
  \/ NextBoot
  \/ NextRenew
  \/ NextRevoke
  \/ NextIssueEnd
  \/ NextIssueNone
  \/ NextErase

StepPrepareRestoreNowAccount == HeldStep(LiftStep(StepPrepareRestoreNowAccountActions))

StepPrepareRestoreNowAccountAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ RestoreNowAccountInv

StepPrepareRestoreNowAccountComponents ==
  /\ RestoreNowAccountInv

StepPrepareRestoreNowAccountInit == HeldInit(LiftInit(IndStartWith(StepPrepareRestoreNowAccountAssumptions)))

StepPrepareRecordsActions ==
  \/ NextEnroll
  \/ NextUnlink
  \/ NextRecover
  \/ NextBoot
  \/ NextRenew
  \/ NextRevoke
  \/ NextIssueEnd
  \/ NextIssueNone
  \/ NextErase

StepPrepareRecords == HeldStep(UnusedCutoffStep(StepPrepareRecordsActions))

StepPrepareRecordsAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ AnchorStateInv

StepPrepareRecordsComponents ==
  /\ JournalInv
  /\ AnchorStateInv

StepPrepareRecordsInit == HeldInit(UnusedCutoffInit(IndStartWith(StepPrepareRecordsAssumptions)))

StepPrepareEndActions ==
  \/ NextEnroll
  \/ NextUnlink
  \/ NextRecover
  \/ NextBoot
  \/ NextRenew
  \/ NextRevoke
  \/ NextIssueEnd
  \/ NextIssueNone
  \/ NextErase

StepPrepareEnd == UnusedHeldStep(UnusedCutoffStep(StepPrepareEndActions))

StepPrepareEndAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ OutcomeInv
  /\ EndInv

StepPrepareEndComponents ==
  /\ EndInv

StepPrepareEndInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepPrepareEndAssumptions)))

StepPreparePromiseActions ==
  \/ NextEnroll
  \/ NextUnlink
  \/ NextRecover
  \/ NextBoot
  \/ NextRenew
  \/ NextRevoke
  \/ NextIssueEnd
  \/ NextIssueNone
  \/ NextErase

StepPreparePromise == UnusedHeldStep(UnusedCutoffStep(StepPreparePromiseActions))

StepPreparePromiseAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ OutcomeInv
  /\ PromiseInv

StepPreparePromiseComponents ==
  /\ PromiseInv

StepPreparePromiseInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepPreparePromiseAssumptions)))

StepPrepareKeptActions ==
  \/ NextEnroll
  \/ NextUnlink
  \/ NextRecover
  \/ NextBoot
  \/ NextRenew
  \/ NextRevoke
  \/ NextIssueEnd
  \/ NextIssueNone
  \/ NextErase

StepPrepareKept == UnusedHeldStep(UnusedCutoffStep(StepPrepareKeptActions))

StepPrepareKeptAssumptions ==
  /\ TypeInd
  /\ DoubtInv
  /\ KeptNowInv

StepPrepareKeptComponents ==
  /\ KeptNowInv

StepPrepareKeptInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepPrepareKeptAssumptions)))

StepPrepareTurnAnchorsActions ==
  \/ NextUnlink
  \/ NextRecover
  \/ NextBoot

StepPrepareTurnAnchors == HeldStep(UnusedCutoffStep(StepPrepareTurnAnchorsActions))

StepPrepareTurnAnchorsAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv
  /\ AnchorStateInv
  /\ PromiseInv
  /\ TurnInv
  /\ ServingInv

StepPrepareTurnAnchorsComponents ==
  /\ TurnInv

StepPrepareTurnAnchorsInit == HeldInit(UnusedCutoffInit(IndStartWith(StepPrepareTurnAnchorsAssumptions)))

StepPrepareTurnPassiveActions ==
  \/ NextEnroll
  \/ NextRenew
  \/ NextRevoke
  \/ NextIssueEnd
  \/ NextIssueNone
  \/ NextErase

StepPrepareTurnPassive == UnusedHeldStep(UnusedCutoffStep(StepPrepareTurnPassiveActions))

StepPrepareTurnPassiveAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ TurnInv

StepPrepareTurnPassiveComponents ==
  /\ TurnInv

StepPrepareTurnPassiveInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepPrepareTurnPassiveAssumptions)))

StepPrepareOtherActions ==
  \/ NextEnroll
  \/ NextUnlink
  \/ NextRecover
  \/ NextBoot
  \/ NextRenew
  \/ NextRevoke
  \/ NextIssueEnd
  \/ NextIssueNone
  \/ NextErase

StepPrepareOther == UnusedHeldStep(UnusedCutoffStep(StepPrepareOtherActions))

StepPrepareOtherAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ OutcomeInv
  /\ DoubtInv
  /\ AnchorInv
  /\ BootInv
  /\ CounterInv
  /\ ServingInv

StepPrepareOtherComponents ==
  /\ TypeInd
  /\ OutcomeInv
  /\ DoubtInv
  /\ AnchorInv
  /\ BootInv
  /\ CounterInv
  /\ ServingInv

StepPrepareOtherInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepPrepareOtherAssumptions)))

StepCommitNowCreateActions ==
  \/ NextCreate

StepCommitNowCreate == HeldStep(LiftStep(StepCommitNowCreateActions))

StepCommitNowCreateAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ TurnInv
  /\ RestoreNowAccountInv
  /\ RestoreNowAdminInv

StepCommitNowCreateComponents ==
  /\ RestoreNowAccountInv
  /\ RestoreNowAdminInv

StepCommitNowCreateInit == HeldInit(LiftInit(IndStartWith(StepCommitNowCreateAssumptions)))

StepCommitNowReplyActions ==
  \/ NextAck
  \/ NextResolve

StepCommitNowReply == HeldStep(LiftStep(StepCommitNowReplyActions))

StepCommitNowReplyAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ RestoreNowAccountInv
  /\ RestoreNowAdminInv

StepCommitNowReplyComponents ==
  /\ RestoreNowAccountInv
  /\ RestoreNowAdminInv

StepCommitNowReplyInit == HeldInit(LiftInit(IndStartWith(StepCommitNowReplyAssumptions)))

StepCommitValuesActions ==
  \/ NextJournal
  \/ NextCommit
  \/ NextConflict
  \/ NextCreate
  \/ NextAck
  \/ NextResolve

StepCommitValues == UnusedHeldStep(UnusedCutoffStep(StepCommitValuesActions))

StepCommitValuesAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ OutcomeInv
  /\ BootInv
  /\ CounterInv

StepCommitValuesComponents ==
  /\ TypeInd
  /\ OutcomeInv
  /\ BootInv
  /\ CounterInv

StepCommitValuesInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepCommitValuesAssumptions)))

StepCommitRecordsActions ==
  \/ NextJournal
  \/ NextCommit
  \/ NextConflict
  \/ NextCreate
  \/ NextAck
  \/ NextResolve

StepCommitRecords == HeldStep(UnusedCutoffStep(StepCommitRecordsActions))

StepCommitRecordsAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ OutcomeInv
  /\ AnchorInv
  /\ AnchorStateInv

StepCommitRecordsComponents ==
  /\ JournalInv
  /\ AnchorStateInv

StepCommitRecordsInit == HeldInit(UnusedCutoffInit(IndStartWith(StepCommitRecordsAssumptions)))

StepCommitEndsActions ==
  \/ NextJournal
  \/ NextCommit
  \/ NextConflict
  \/ NextCreate
  \/ NextAck
  \/ NextResolve

StepCommitEnds == UnusedHeldStep(UnusedCutoffStep(StepCommitEndsActions))

StepCommitEndsAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv

StepCommitEndsComponents ==
  /\ EndInv

StepCommitEndsInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepCommitEndsAssumptions)))

StepCommitDoubtActions ==
  \/ NextJournal
  \/ NextCommit
  \/ NextConflict
  \/ NextCreate
  \/ NextAck
  \/ NextResolve

StepCommitDoubt == UnusedHeldStep(UnusedCutoffStep(StepCommitDoubtActions))

StepCommitDoubtAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv
  /\ OutcomeInv
  /\ DoubtInv

StepCommitDoubtComponents ==
  /\ DoubtInv

StepCommitDoubtInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepCommitDoubtAssumptions)))

StepCommitAnchorsActions ==
  \/ NextJournal
  \/ NextCommit
  \/ NextConflict
  \/ NextCreate
  \/ NextAck
  \/ NextResolve

StepCommitAnchors == UnusedHeldStep(UnusedCutoffStep(StepCommitAnchorsActions))

StepCommitAnchorsAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ AnchorInv

StepCommitAnchorsComponents ==
  /\ AnchorInv

StepCommitAnchorsInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepCommitAnchorsAssumptions)))

StepCommitPromisesActions ==
  \/ NextJournal
  \/ NextCommit
  \/ NextConflict
  \/ NextCreate
  \/ NextAck
  \/ NextResolve

StepCommitPromises == HeldStep(UnusedCutoffStep(StepCommitPromisesActions))

StepCommitPromisesAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ AnchorStateInv
  /\ PromiseInv

StepCommitPromisesComponents ==
  /\ PromiseInv

StepCommitPromisesInit == HeldInit(UnusedCutoffInit(IndStartWith(StepCommitPromisesAssumptions)))

StepCommitKeptActions ==
  \/ NextJournal
  \/ NextCommit
  \/ NextConflict
  \/ NextCreate
  \/ NextAck
  \/ NextResolve

StepCommitKept == UnusedHeldStep(UnusedCutoffStep(StepCommitKeptActions))

StepCommitKeptAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ DoubtInv
  /\ KeptNowInv

StepCommitKeptComponents ==
  /\ KeptNowInv

StepCommitKeptInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepCommitKeptAssumptions)))

StepCommitTurnActions ==
  \/ NextJournal
  \/ NextCommit
  \/ NextConflict
  \/ NextCreate
  \/ NextAck
  \/ NextResolve

StepCommitTurn == UnusedHeldStep(UnusedCutoffStep(StepCommitTurnActions))

StepCommitTurnAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ TurnInv

StepCommitTurnComponents ==
  /\ TurnInv

StepCommitTurnInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepCommitTurnAssumptions)))

StepCommitServingActions ==
  \/ NextJournal
  \/ NextCommit
  \/ NextConflict
  \/ NextCreate
  \/ NextAck
  \/ NextResolve

StepCommitServing == UnusedHeldStep(UnusedCutoffStep(StepCommitServingActions))

StepCommitServingAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ ServingInv

StepCommitServingComponents ==
  /\ ServingInv

StepCommitServingInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepCommitServingAssumptions)))

StepCommitAccountActions ==
  \/ NextJournal
  \/ NextCommit
  \/ NextConflict
  \/ NextCreate
  \/ NextAck
  \/ NextResolve

StepCommitAccount == HeldStep(UnusedCutoffStep(StepCommitAccountActions))

StepCommitAccountAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv
  /\ OutcomeInv
  /\ AnchorInv
  /\ AnchorStateInv
  /\ RestoreAccountInv
  /\ TurnInv
  /\ ServingInv

StepCommitAccountComponents ==
  /\ RestoreAccountInv

StepCommitAccountInit == HeldInit(UnusedCutoffInit(IndStartWith(StepCommitAccountAssumptions)))

StepRecoveryTypesActions ==
  \/ NextRecCreate
  \/ NextRecVoid
  \/ NextRedriveFail
  \/ NextCrash
  \/ NextRestart
  \/ NextServe

StepRecoveryTypes == UnusedHeldStep(UnusedCutoffStep(StepRecoveryTypesActions))

StepRecoveryTypesAssumptions ==
  /\ TypeInd

StepRecoveryTypesComponents ==
  /\ TypeInd

StepRecoveryTypesInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepRecoveryTypesAssumptions)))

StepRecoveryOutcomesActions ==
  \/ NextRecCreate
  \/ NextRecVoid
  \/ NextRedrive
  \/ NextRedriveFail
  \/ NextCrash
  \/ NextRestart
  \/ NextServe

StepRecoveryOutcomes == UnusedHeldStep(UnusedCutoffStep(StepRecoveryOutcomesActions))

StepRecoveryOutcomesAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ OutcomeInv
  /\ DoubtInv
  /\ BootInv
  /\ ServingInv

StepRecoveryOutcomesComponents ==
  /\ OutcomeInv
  /\ DoubtInv
  /\ BootInv
  /\ ServingInv

StepRecoveryOutcomesInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepRecoveryOutcomesAssumptions)))

StepRecoveryTurnActions ==
  \/ NextRecCreate
  \/ NextRecVoid
  \/ NextRedrive
  \/ NextRedriveFail
  \/ NextCrash
  \/ NextRestart
  \/ NextServe

StepRecoveryTurn == UnusedHeldStep(UnusedCutoffStep(StepRecoveryTurnActions))

StepRecoveryTurnAssumptions ==
  /\ TypeInd
  /\ TurnInv

StepRecoveryTurnComponents ==
  /\ TurnInv

StepRecoveryTurnInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepRecoveryTurnAssumptions)))

StepRecoveryStableAnchorsActions ==
  \/ NextRecCreate
  \/ NextRecVoid
  \/ NextRedriveFail
  \/ NextCrash
  \/ NextRestart
  \/ NextServe

StepRecoveryStableAnchors == UnusedHeldStep(UnusedCutoffStep(StepRecoveryStableAnchorsActions))

StepRecoveryStableAnchorsAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ AnchorInv
  /\ CounterInv
  /\ PromiseInv

StepRecoveryStableAnchorsComponents ==
  /\ AnchorInv
  /\ CounterInv
  /\ PromiseInv

StepRecoveryStableAnchorsInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepRecoveryStableAnchorsAssumptions)))

StepRecoveryStableEndsActions ==
  \/ NextRecCreate
  \/ NextRedriveFail
  \/ NextCrash
  \/ NextRestart
  \/ NextServe

StepRecoveryStableEnds == UnusedHeldStep(UnusedCutoffStep(StepRecoveryStableEndsActions))

StepRecoveryStableEndsAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv

StepRecoveryStableEndsComponents ==
  /\ EndInv

StepRecoveryStableEndsInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepRecoveryStableEndsAssumptions)))

StepRecoveryStableJournalActions ==
  \/ NextRedriveFail
  \/ NextCrash
  \/ NextRestart
  \/ NextServe

StepRecoveryStableJournal == UnusedHeldStep(UnusedCutoffStep(StepRecoveryStableJournalActions))

StepRecoveryStableJournalAssumptions ==
  /\ TypeInd
  /\ JournalInv

StepRecoveryStableJournalComponents ==
  /\ JournalInv

StepRecoveryStableJournalInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepRecoveryStableJournalAssumptions)))

StepRecoveryStableKeptActions ==
  \/ NextRecCreate
  \/ NextRecVoid
  \/ NextCrash
  \/ NextRestart
  \/ NextServe

StepRecoveryStableKept == UnusedHeldStep(UnusedCutoffStep(StepRecoveryStableKeptActions))

StepRecoveryStableKeptAssumptions ==
  /\ TypeInd
  /\ KeptNowInv

StepRecoveryStableKeptComponents ==
  /\ KeptNowInv

StepRecoveryStableKeptInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepRecoveryStableKeptAssumptions)))

StepRecoveryStableAnchorStateActions ==
  \/ NextRedriveFail
  \/ NextCrash
  \/ NextRestart
  \/ NextServe

StepRecoveryStableAnchorState == HeldStep(UnusedCutoffStep(StepRecoveryStableAnchorStateActions))

StepRecoveryStableAnchorStateAssumptions ==
  /\ TypeInd
  /\ AnchorStateInv

StepRecoveryStableAnchorStateComponents ==
  /\ AnchorStateInv

StepRecoveryStableAnchorStateInit == HeldInit(UnusedCutoffInit(IndStartWith(StepRecoveryStableAnchorStateAssumptions)))

StepStableAccountActions ==
  \/ NextRedrive
  \/ NextRedriveFail
  \/ NextCrash
  \/ NextRestart
  \/ NextServe

StepStableAccount == UnusedHeldStep(UnusedCutoffStep(StepStableAccountActions))

StepStableAccountAssumptions ==
  /\ TypeInd
  /\ RestoreAccountInv

StepStableAccountComponents ==
  /\ RestoreAccountInv

StepStableAccountInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepStableAccountAssumptions)))

StepStableAdminActions ==
  \/ NextCommit
  \/ NextAck
  \/ NextResolve
  \/ NextRedrive
  \/ NextRedriveFail
  \/ NextCrash
  \/ NextRestart
  \/ NextServe
  \/ NextRestore

\* No action of this group changes a variable of RestoreAdminInv.
StepStableAdmin == UnusedHeldStep(UnusedCutoffStep(StepStableAdminActions))

StepStableAdminAssumptions ==
  /\ TypeInd
  /\ RestoreAdminInv

StepStableAdminComponents ==
  /\ RestoreAdminInv

StepStableAdminInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepStableAdminAssumptions)))

StepRecoveryCreateJournalActions ==
  \/ NextRecCreate

StepRecoveryCreateJournal == UnusedHeldStep(UnusedCutoffStep(StepRecoveryCreateJournalActions))

StepRecoveryCreateJournalAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv
  /\ OutcomeInv

StepRecoveryCreateJournalComponents ==
  /\ JournalInv

StepRecoveryCreateJournalInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepRecoveryCreateJournalAssumptions)))

StepRecoveryVoidJournalActions ==
  \/ NextRecVoid

StepRecoveryVoidJournal == UnusedHeldStep(UnusedCutoffStep(StepRecoveryVoidJournalActions))

StepRecoveryVoidJournalAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv

StepRecoveryVoidJournalComponents ==
  /\ JournalInv
  /\ EndInv

StepRecoveryVoidJournalInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepRecoveryVoidJournalAssumptions)))

StepRecoveryCreateAnchorStateActions ==
  \/ NextRecCreate

StepRecoveryCreateAnchorState == HeldStep(UnusedCutoffStep(StepRecoveryCreateAnchorStateActions))

StepRecoveryCreateAnchorStateAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ OutcomeInv
  /\ AnchorInv
  /\ AnchorStateInv

StepRecoveryCreateAnchorStateComponents ==
  /\ AnchorStateInv

StepRecoveryCreateAnchorStateInit == HeldInit(UnusedCutoffInit(IndStartWith(StepRecoveryCreateAnchorStateAssumptions)))

StepRecoveryRedriveRecordsActions ==
  \/ NextRedrive

StepRecoveryRedriveRecords == HeldStep(UnusedCutoffStep(StepRecoveryRedriveRecordsActions))

StepRecoveryRedriveRecordsAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv
  /\ DoubtInv
  /\ AnchorStateInv

StepRecoveryRedriveRecordsComponents ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv

StepRecoveryRedriveRecordsInit == HeldInit(UnusedCutoffInit(IndStartWith(StepRecoveryRedriveRecordsAssumptions)))

StepRecoveryRedriveAnchorsActions ==
  \/ NextRedrive

StepRecoveryRedriveAnchors == HeldStep(UnusedCutoffStep(StepRecoveryRedriveAnchorsActions))

StepRecoveryRedriveAnchorsAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ DoubtInv
  /\ AnchorInv
  /\ CounterInv
  /\ AnchorStateInv
  /\ PromiseInv
  /\ KeptNowInv

StepRecoveryRedriveAnchorsComponents ==
  /\ AnchorInv
  /\ CounterInv
  /\ AnchorStateInv
  /\ PromiseInv
  /\ KeptNowInv

StepRecoveryRedriveAnchorsInit == HeldInit(UnusedCutoffInit(IndStartWith(StepRecoveryRedriveAnchorsAssumptions)))

StepRecoveryFailKeptActions ==
  \/ NextRedriveFail

StepRecoveryFailKept == UnusedHeldStep(UnusedCutoffStep(StepRecoveryFailKeptActions))

StepRecoveryFailKeptAssumptions ==
  /\ TypeInd
  /\ DoubtInv
  /\ KeptNowInv

StepRecoveryFailKeptComponents ==
  /\ KeptNowInv

StepRecoveryFailKeptInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepRecoveryFailKeptAssumptions)))

StepRecoveryCreateAccountActions ==
  \/ NextRecCreate

StepRecoveryCreateAccount == UnusedHeldStep(UnusedCutoffStep(StepRecoveryCreateAccountActions))

StepRecoveryCreateAccountAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv
  /\ OutcomeInv
  /\ RestoreAccountInv
  /\ TurnInv

StepRecoveryCreateAccountComponents ==
  /\ RestoreAccountInv

StepRecoveryCreateAccountInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepRecoveryCreateAccountAssumptions)))

StepRecoveryVoidAccountActions ==
  \/ NextRecVoid

StepRecoveryVoidAccount == HeldStep(UnusedCutoffStep(StepRecoveryVoidAccountActions))

StepRecoveryVoidAccountAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv
  /\ OutcomeInv
  /\ AnchorInv
  /\ AnchorStateInv
  /\ RestoreAccountInv
  /\ TurnInv
  /\ ServingInv

StepRecoveryVoidAccountComponents ==
  /\ RestoreAccountInv

StepRecoveryVoidAccountInit == HeldInit(UnusedCutoffInit(IndStartWith(StepRecoveryVoidAccountAssumptions)))

StepNotServingActions ==
  \/ NextRecCreate
  \/ NextRecVoid
  \/ NextRedrive
  \/ NextRedriveFail
  \/ NextCrash
  \/ NextRestart
  \/ NextRestore

StepNotServing == UnusedHeldStep(UnusedCutoffStep(StepNotServingActions))

StepNotServingAssumptions ==
  /\ TypeInd

StepNotServingComponents ==
  /\ RestoreNowAccountInv
  /\ RestoreNowAdminInv

StepNotServingInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepNotServingAssumptions)))

StepRecoveryServeRestorableActions ==
  \/ NextServe

StepRecoveryServeRestorable == HeldStep(LiftStep(StepRecoveryServeRestorableActions))

StepRecoveryServeRestorableAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ AnchorStateInv
  /\ KeptNowInv

StepRecoveryServeRestorableComponents ==
  /\ RestoreNowAccountInv
  /\ RestoreNowAdminInv

StepRecoveryServeRestorableInit == HeldInit(LiftInit(IndStartWith(StepRecoveryServeRestorableAssumptions)))

StepSnapshotPromiseActions ==
  \/ NextSnapshot

StepSnapshotPromise == UnusedHeldStep(UnusedCutoffStep(StepSnapshotPromiseActions))

StepSnapshotPromiseAssumptions ==
  /\ TypeInd
  /\ PromiseInv

StepSnapshotPromiseComponents ==
  /\ PromiseInv

StepSnapshotPromiseInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepSnapshotPromiseAssumptions)))

StepSnapshotRestoreAccountActions ==
  \/ NextSnapshot

StepSnapshotRestoreAccount == UnusedHeldStep(UnusedCutoffStep(StepSnapshotRestoreAccountActions))

StepSnapshotRestoreAccountAssumptions ==
  /\ TypeInd
  /\ RestoreAccountInv
  /\ RestoreNowAccountInv

StepSnapshotRestoreAccountComponents ==
  /\ RestoreAccountInv

StepSnapshotRestoreAccountInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepSnapshotRestoreAccountAssumptions)))

StepSnapshotRestoreAdminActions ==
  \/ NextSnapshot

StepSnapshotRestoreAdmin == UnusedHeldStep(UnusedCutoffStep(StepSnapshotRestoreAdminActions))

StepSnapshotRestoreAdminAssumptions ==
  /\ TypeInd
  /\ RestoreAdminInv
  /\ RestoreNowAdminInv

StepSnapshotRestoreAdminComponents ==
  /\ RestoreAdminInv

StepSnapshotRestoreAdminInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepSnapshotRestoreAdminAssumptions)))

StepSnapshotServingActions ==
  \/ NextSnapshot

StepSnapshotServing == UnusedHeldStep(UnusedCutoffStep(StepSnapshotServingActions))

StepSnapshotServingAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ DoubtInv
  /\ KeptNowInv
  /\ ServingInv

StepSnapshotServingComponents ==
  /\ ServingInv

StepSnapshotServingInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepSnapshotServingAssumptions)))

StepRestoreAnchorsActions ==
  \/ NextRestore

StepRestoreAnchors == HeldStep(UnusedCutoffStep(StepRestoreAnchorsActions))

StepRestoreAnchorsAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv
  /\ AnchorInv
  /\ AnchorStateInv
  /\ PromiseInv

StepRestoreAnchorsComponents ==
  /\ AnchorStateInv
  /\ PromiseInv

StepRestoreAnchorsInit == HeldInit(UnusedCutoffInit(IndStartWith(StepRestoreAnchorsAssumptions)))

StepRestoreKeptActions ==
  \/ NextRestore

StepRestoreKept == UnusedHeldStep(UnusedCutoffStep(StepRestoreKeptActions))

StepRestoreKeptAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv
  /\ RestoreAccountInv
  /\ RestoreAdminInv

StepRestoreKeptComponents ==
  /\ KeptNowInv

StepRestoreKeptInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepRestoreKeptAssumptions)))

StepSnapshotAnchorsActions ==
  \/ NextSnapshot

\* Snapshot retains every input of both exact auxiliary values.
StepSnapshotAnchors == StepSnapshotAnchorsActions /\ UNCHANGED <<cutoff, heldEnds>>

StepSnapshotAnchorsAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv
  /\ OutcomeInv
  /\ AnchorStateInv

StepSnapshotAnchorsComponents ==
  /\ EndInv
  /\ AnchorStateInv

StepSnapshotAnchorsInit == HeldInit(LiftInit(IndStartWith(StepSnapshotAnchorsAssumptions)))

StepRestoreRecordsActions ==
  \/ NextRestore

StepRestoreRecords == UnusedHeldStep(UnusedCutoffStep(StepRestoreRecordsActions))

StepRestoreRecordsAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ OutcomeInv
  /\ BootInv
  /\ CounterInv
  /\ TurnInv

StepRestoreRecordsComponents ==
  /\ TypeInd
  /\ JournalInv
  /\ OutcomeInv
  /\ BootInv
  /\ CounterInv
  /\ TurnInv

StepRestoreRecordsInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepRestoreRecordsAssumptions)))

StepRestoreStoreActions ==
  \/ NextRestore

StepRestoreStore == UnusedHeldStep(UnusedCutoffStep(StepRestoreStoreActions))

StepRestoreStoreAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ EndInv
  /\ OutcomeInv
  /\ DoubtInv
  /\ AnchorInv
  /\ RestoreAccountInv
  /\ ServingInv

StepRestoreStoreComponents ==
  /\ EndInv
  /\ DoubtInv
  /\ AnchorInv
  /\ RestoreAccountInv
  /\ ServingInv

StepRestoreStoreInit == UnusedHeldInit(UnusedCutoffInit(IndStartWith(StepRestoreStoreAssumptions)))

StepSnapshotRecordsActions ==
  \/ NextSnapshot

\* Snapshot retains every input of both exact auxiliary values.
StepSnapshotRecords == StepSnapshotRecordsActions /\ UNCHANGED <<cutoff, heldEnds>>

StepSnapshotRecordsAssumptions ==
  /\ TypeInd
  /\ JournalInv
  /\ OutcomeInv
  /\ DoubtInv
  /\ AnchorInv
  /\ BootInv
  /\ CounterInv
  /\ KeptNowInv
  /\ TurnInv

StepSnapshotRecordsComponents ==
  /\ TypeInd
  /\ JournalInv
  /\ OutcomeInv
  /\ DoubtInv
  /\ AnchorInv
  /\ BootInv
  /\ CounterInv
  /\ KeptNowInv
  /\ TurnInv

StepSnapshotRecordsInit == HeldInit(LiftInit(IndStartWith(StepSnapshotRecordsAssumptions)))

StepSnapshotNowActions ==
  \/ NextSnapshot

\* Snapshot retains every input of both exact auxiliary values.
StepSnapshotNow == StepSnapshotNowActions /\ UNCHANGED <<cutoff, heldEnds>>

StepSnapshotNowAssumptions ==
  /\ TypeInd
  /\ RestoreNowAccountInv
  /\ RestoreNowAdminInv

StepSnapshotNowComponents ==
  /\ RestoreNowAccountInv
  /\ RestoreNowAdminInv

StepSnapshotNowInit == HeldInit(LiftInit(IndStartWith(StepSnapshotNowAssumptions)))

\* The slowest groups come first, because the runner starts them in this order.
PreservationNext ==
  \/ StepRestoreAnchors
  \/ StepRecoveryStableAnchorState
  \/ StepCommitRecords
  \/ StepPrepareRecords
  \/ StepPrepareTurnAnchors
  \/ StepCommitNowAccountCore
  \/ StepCommitAdmin
  \/ StepRestoreStore
  \/ StepCommitTurn
  \/ StepRecoveryRedriveAnchors
  \/ StepPrepareTurnPassive
  \/ StepCommitAccount
  \/ StepCommitPromises
  \/ StepPrepareEnd
  \/ StepStableAccount
  \/ StepStableAdmin
  \/ StepSnapshotRecords
  \/ StepPrepareRestoreAdmin
  \/ StepCommitNowAdminCore
  \/ StepCommitEnds
  \/ StepRestoreRecords
  \/ StepSnapshotNow
  \/ StepPrepareRestoreNowAdmin
  \/ StepPrepareRestoreAccount
  \/ StepPrepareRestoreNowAccount
  \/ StepCommitNowAccountJournal
  \/ StepCommitNowAdminJournal
  \/ StepRecoveryAdminRestorable
  \/ StepPreparePromise
  \/ StepPrepareOther
  \/ StepSnapshotRestoreAccount
  \/ StepRecoveryVoidAccount
  \/ StepCommitNowReply
  \/ StepCommitNowCreate
  \/ StepSnapshotRestoreAdmin
  \/ StepRecoveryStableAnchors
  \/ StepRecoveryRedriveRecords
  \/ StepRecoveryCreateAccount
  \/ StepRecoveryTurn
  \/ StepRecoveryVoidAnchorState
  \/ StepSnapshotAnchors
  \/ StepRestoreKept
  \/ StepPrepareKept
  \/ StepCommitValues
  \/ StepCommitDoubt
  \/ StepCommitAnchors
  \/ StepCommitKept
  \/ StepCommitServing
  \/ StepRecoveryTypes
  \/ StepRecoveryOutcomes
  \/ StepRecoveryStableEnds
  \/ StepRecoveryStableJournal
  \/ StepRecoveryStableKept
  \/ StepRecoveryCreateJournal
  \/ StepRecoveryVoidJournal
  \/ StepRecoveryCreateAnchorState
  \/ StepRecoveryFailKept
  \/ StepNotServing
  \/ StepRecoveryServeRestorable
  \/ StepSnapshotPromise
  \/ StepSnapshotServing
=============================================================================
