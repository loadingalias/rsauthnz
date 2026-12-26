# Test with the memory store

`rsauthnz_conformance::memory::Memory` keeps a whole site in the memory of the process. It passes each case of the
[conformance suite](storage-binding.md#run-the-conformance-suite), so your tests see the same results and refusals as with
a database. Each of its futures is ready at the first poll.

Never use it in production. A restart loses the state, and the state grows with each commit.

## Make a store

```rust
use std::sync::Arc;

use rsauthnz_conformance::memory::{Memory, Schedule};

let store = Memory::new(Schedule::None).with_clock(Arc::new(clock));
```

Give the store the same clock as the `Auth`. Without `with_clock`, its clock stays at the start of the Unix epoch, so no
commit misses its deadline. Each clone of the store is a handle of the same state.

| Call | Use it to |
| --- | --- |
| `with_retention` | End the audit and outcome records. Without it, they never end |
| `with_capacity` | Set the number of replay records of signed requests. The default is 4,096, with 256 for one agent key |
| `with_commit` | Limit the size of a commit, as a database with a small transaction does |
| `with_clock_record` | Act as a database that reads no clock in its write |

## Make a call fail

A client must never repeat an operation after a lost reply. This test loses the reply of the next commit of your
application:

```rust
use rsauthnz_conformance::suite::Fault;

store.inject_application(Fault::LostResponse);
```

The commit lands, and the store gives an error. Then check that your application shows the result of the first request.

- `inject_application` skips the commits that the driver makes for itself. `inject` gives a fault to the next call of its
  primitive.
- `Fault` has a crash before a commit, a lost reply, a lost append, and a failed sync.
- `Schedule::Seeded(seed)` gives one call in 8 a crash. The same seed gives the same crashes at each run.

## Test a restart and a restore

These calls are methods of the trait `rsauthnz_conformance::suite::Subject`:

| Call | Effect |
| --- | --- |
| `restart()` | The process is lost. The store loses its state, and the journal stays |
| `snapshot()` and `restore(&snapshot)` | The store goes back to the snapshot, and the journal stays. Then call [`Builder::restore`](restore.md#restore-the-store) |
| `lose(sequences)` | The journal loses these entries |
| `set_clock(reading)` | Each later commit reads this time |

The [module](../../rsauthnz-conformance/src/memory/mod.rs) has a complete example, and it gives the state after each fault.
