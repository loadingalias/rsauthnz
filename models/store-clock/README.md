# A deadline at a store with only conditional writes

A commit with a deadline must land before its deadline, and a replay insert must land before the end of its signature
([Storage contract](../../rsauthnz-conformance/src/guide.md#4-commit-a-proposal)). SQL and a store with one writer read a clock in the atomic
step. DynamoDB conditions and etcd compares read no clock. Such a store decides each write from its state and the
request alone. When nothing writes to the store between an arrival in time and a late arrival, the store holds the
same state at both, and it cannot refuse the late one. Thus a real-time deadline at such a store needs a writer that
changes the state of the store in time.

`StoreClock.tla` checks the construction that keeps the deadline with the fewest assumptions: a clock record.

## Model boundary

The store keeps one number, the clock record `clock`. Only a raise changes it, and a raise never lowers it. Real time
is `now`. A reading of an honest clock is within `Bound` of it. A request lands at any later time, because a network,
a pause, or a queue can delay it.

| Action | Atomic event |
| --- | --- |
| `Raise` | A driver reads its clock and raises the record to the latest time of the reading plus `Lease` |
| `Send`, `Land` | The decision of a commit reads its clock and sees its deadline ahead. The commit lands later and refuses when the record is at or after its deadline |
| `Verify`, `Insert` | A verifier checks the window of a copy of one signature. The insert lands later and refuses when the record is at or after the end of the signature, or when the signature has a record |
| `Begin`, `Remove` | An expiry pass reads its clock and raises the record to it. Later it removes the record of the signature when its end is before the earliest time of the reading |
| `Reclaim` | The insert of another signature finds its share or shard full. In its own step, it removes the record of the signature when its end is before the clock record (A512) |
| `Lose` | Each clock source loses its bound. Then no raise and no decision reads a clock |
| `Tick` | Real time passes |

`Live = TRUE` is the claimed profile: real time passes only while a raise landed in the last `Period`, and `Period` is
less than `Lease`. `Live = FALSE` lets every updater stop, which also covers a clock with no bound. Two copies of one
signature are the original request and its replay.

## Results

| Profile | Constants | Result |
| --- | --- | --- |
| `StoreClock.cfg` | `Bound` 1, `Lease` 3, `Period` 1, `Deadline` 5, `Expires` 4, `MaxTime` 9 | `NoLate`, `NoLateInsert`, and `Once` hold: in the claimed profile every late commit and every late insert refuses, and the store accepts one signature once |
| `StoreClock.Raised.cfg` | Each bound raised: `Bound` 2, `Lease` 5, `Period` 2, `Deadline` 8, `Expires` 7, `MaxTime` 13 | The same properties hold |
| `StoreClock.Timely_reach.cfg`, `StoreClock.TimelyInsert_reach.cfg` | As `StoreClock.cfg` | A commit and an insert land in time |
| `StoreClock.Stall.cfg`, `StoreClock.StallRaised.cfg` | Every updater can stop | `Once` holds: with no updater, the store still accepts a signature once, because the expiry pass raises the record before it removes a replay record |
| `StoreClock.Stall_bad.cfg` | Every updater can stop | `NoLate` fails: a commit in flight lands after its deadline. This is the boundary of the claimed profile, not a defect of the construction |
| `StoreClock.StallInsert_bad.cfg` | Every updater can stop | `NoLateInsert` fails: an insert in flight lands after the end of its signature, once |
| `StoreClock.NoLease_bad.cfg` | A raise with no lease | `NoLate` fails: real time passes the record between two raises |
| `StoreClock.NoRecord_bad.cfg` | The deadline checked only before the send | `NoLate` fails: a delayed commit lands late while the updaters run |
| `StoreClock.NoRaise_bad.cfg` | An expiry pass that does not raise the record, with stopped updaters | `Once` fails: a delayed replay lands after the removal of the first record |
| `StoreClock.Reclaim_reach.cfg` | As `StoreClock.cfg` | The insert of another signature reclaims the ended record |
| `StoreClock.Evict_bad.cfg` | A reclaim with no time condition, as an eviction of the oldest record to make space | `Once` fails: the replay lands after the eviction of the live record |

## The boundary

At a store with only conditional writes, the claimed deadline holds while some driver raises the clock record in
time: a raise lands at least once in each `Period`, and `Period` plus the travel of a raise is less than `Lease`. Then
a commit or an insert that lands late refuses. When every driver stops raising, the record stops too. A request that
is in flight then can land after its deadline, by up to the time until the next raise. Replay protection does not
depend on time: the store accepts each signature once in every profile.

The Rust driver adds a guard that the model leaves out. It refuses a proposal with a deadline whose audit time can be
at or after its own latest raise. Thus a host that stops its raises gets an error, not a silent loss of the bound.

The commit of a store that reads a clock in its step keeps the deadline with no updater, so a binding declares the
clock it has. The deadline of a clock record is shorter by the lease and twice the bound of the clock.

## Rust implementation

The [storage contract](../../rsauthnz-conformance/src/guide.md#4-commit-a-proposal) gives `Clock::Step` and
`Clock::Record`, the primitive `Store::raise_clock`, and `Driver::raise_clock`. The conformance case `Clock` checks the
record of a binding, and a memory binding with a clock record passes every case of the suite. `store::reclaim` gives
the rule of `Reclaim`, and the conformance case `ReplayReclaim` checks it, also on a binding with a clock record.

## Evidence record

2026-12-03, this Mac (macOS 27.2.1, aarch64), TLC2 Version 2026.12.01.201816 (rev: faafd17), `cargo xtask model
store-clock`, model files `sha256:f6255e0eabd7b6ce9097b51ae3fa303b3a17eceba7f82e1e6fc41085637287d9` (14 files), with
the `Reclaim` action of A512. Each profile gave its required result: the four main profiles passed with 0 states left
on the queue, each `_bad` profile violated its one property, and each `_reach` profile reached its target.

| Profile | Distinct states |
| --- | --- |
| `StoreClock.cfg` | 157,354 |
| `StoreClock.Raised.cfg` | 973,950 |
| `StoreClock.Stall.cfg` | 541,216 |
| `StoreClock.StallRaised.cfg` | 2,845,924 |
