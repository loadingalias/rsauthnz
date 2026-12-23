# The order of the audit log

Each commit writes one audit record, and a reader of the log keeps a cursor
([Read the audit log](../../docs/content/storage.md#read-the-audit-log)). Several servers commit at one time, so a
commit can become visible after a commit with a later position. A cursor that goes to the last visible record then
skips the late one, and no later read finds it.

`AuditOrder.tla` checks the rule that closes this window with no order between commits: the settled mark.

## Model boundary

The position of a record is its store instance number, a number, and its operation. The commit step reads the last
position and takes the next number, or number 1 in a new instance.

| Action | Atomic event |
| --- | --- |
| `Enter`, `Place`, `Land`, `Abort` | The step of a commit takes its lock or reads the fence number, reads the last position and takes the next one, and lands or refuses |
| `Read`, `Settle`, `Release` | The reader reads a position, the mark, and passes the barrier of the store. Then it reads the records to the mark, releases them, and moves its cursor |
| `Expire` | The retention removes the first record of the log. The last one stays |
| `Restart` | A start of the store, or a move of its records to another store. It passes the barrier and raises the instance number above the one of the source |
| `Snapshot`, `Restore` | The store comes back at an earlier state, in a new instance. A cursor outside the store stays, and one in the store goes back |

The barrier has two forms. With `Barrier = "wait"`, it waits for each step that was in flight at the read of the mark, as
the PostgreSQL binding does. A later step goes on. One exclusive lock waits for the later steps too, so the model holds
each of its behaviors. With `Barrier = "fence"`, it makes each step in flight refuse: the step compares a fence number
in its write, as at a store with only conditional writes.

`NoSkip` says that the cursor passes no landed record that the receiver did not get. A gap tells the receiver of each
record that the store lost before that read, and the record of a restore tells of the records that the restore lost.
`Ordered` says that a commit takes a position after each commit that landed before its step.

The model has no liveness property. The wait ends when each of those steps ended, and a driver with no step in flight
delays no reader.

## Results

Each known-bad profile and each witness has 2 operations, 2 instances, and 1 restore, and `Move_bad` has 3 instances.
Each main profile raises one of these bounds by one.

| Profile | Difference | Result |
| --- | --- | --- |
| `AuditOrder.cfg`, `AuditOrder.Fence.cfg` | 3 operations, each form of the barrier | `NoSkip` and `Ordered` hold |
| `AuditOrder.Inst3.cfg` | 3 instances | The same properties hold |
| `AuditOrder.Restore2.cfg` | 2 restores | The same properties hold |
| `AuditOrder.Low_reach.cfg` | None | A step in flight takes a position below a record that the reader read |
| `AuditOrder.Overlap_reach.cfg` | None | The reader passes the barrier while a later step is in flight |
| `AuditOrder.Gap_reach.cfg` | None | Expiry removes the record of a cursor, and the reader gives a gap |
| `AuditOrder.NoBarrier_bad.cfg` | A reader that goes to the last visible record | `NoSkip` fails: a commit lands below the cursor |
| `AuditOrder.NoReread_bad.cfg` | A reader that releases the records from before the barrier | `NoSkip` fails: a commit lands between the read and the barrier |
| `AuditOrder.ListFirst_bad.cfg` | A reader that lists the steps before it reads the mark | `NoSkip` fails: a step that enters between the two takes a position below the mark |
| `AuditOrder.ReadFirst_bad.cfg` | A step that reads the last position before it takes the lock | `NoSkip` fails: the barrier does not see the step, which then lands below the cursor |
| `AuditOrder.FenceReadFirst_bad.cfg` | A step that reads the last position before it reads the fence number | `NoSkip` fails for the same reason |
| `AuditOrder.NoInstance_bad.cfg` | Numbers that go on from the snapshot after a restore | `NoSkip` fails: a new commit takes a position below a cursor outside the store |
| `AuditOrder.Move_bad.cfg` | A move whose destination starts its own instance numbers | `NoSkip` fails: a commit at the destination lands below the cursor |
| `AuditOrder.AnyOrder_bad.cfg` | An expiry that removes ended records in any order | `NoSkip` fails: a later record goes, and the record of the cursor stays, so no gap tells of the loss |
| `AuditOrder.Newest_bad.cfg` | An expiry that removes the last record | `NoSkip` fails: the numbers of the instance start again below the cursor |

## The boundary

The step of a commit releases its lock only after its writes are visible. A store that releases it earlier breaks the
rule of `ReadFirst_bad`. The store ends a step that hangs, because the wait has no other bound.

`Release` is one atomic read. `store::settled` reads the page and then the record of the cursor. The log ends only in its
order. When the record of the cursor is there at the second read, no record after it was gone at the first one. When it
is gone, the reader gives a gap, also one that it did not need. No call spans a restore: a restore replaces the store,
so the connection of the call ends.

## Rust implementation

`store::audit_key` gives the position in the step of a commit, and `Store::settle` is the barrier. `store::settled` is
the reader, and `store::expire` ends the log in its order. `Store::start(after)` raises the instance number above the
one of the source of a move. The conformance case `AuditLog` checks a binding, and the
[binding guide](../../rsauthnz-conformance/src/guide.md) gives each form of the barrier.

## Evidence record

2026-12-23 (UTC), EC2 c8g.xlarge (Ubuntu 26.04, aarch64), TLC2 Version 2026.12.16.022133 (rev: 7c00e6c), Temurin JRE
21.0.13.1+2, `cargo xtask model audit-order`, model files
`sha256:ce9e212f8b96dddbdfc7fdcc9eeb07629e75156fe4e9d3ebbe8c83656b8edefc` (17 files). Each profile gave its required
result: the four main profiles passed with 0 states left on the queue, each `_bad` profile violated `NoSkip`, and each
`_reach` profile reached its target.

| Profile | Distinct states |
| --- | --- |
| `AuditOrder.cfg` | 5,352,192 |
| `AuditOrder.Fence.cfg` | 4,329,530 |
| `AuditOrder.Inst3.cfg` | 197,908 |
| `AuditOrder.Restore2.cfg` | 1,588,682 |
