# Write a storage binding

A storage binding connects rsauthnz to your database. You implement only primitives, and each one is one bounded effect.
The commit driver of the library orders them, also for several servers. A binding that passes the conformance suite
conforms.

Your database needs one atomic conditional commit over a set of keys, absent keys included. A serializable transaction
does this, and so does one atomic write that checks each condition first. To support a restore, you also need a place for
the journal in another failure domain.

## Write the binding

The complete guide is the rustdoc of `rsauthnz_conformance::guide`. It has 13 steps, and each step names the items that
it implements:

```sh
cargo doc --locked --no-deps --package rsauthnz-conformance --open
```

1. Declare the guarantees and implement `Store` and `Journal`: steps 1 to 9.
2. Implement `Subject`, the controls of a test: step 11.
3. Run the conformance suite: step 12.
4. Implement `Import`, if the binding must take a [moved site](export.md): step 13.

## Run the conformance suite

`suite::run(make)` runs each case on a new binding with an empty store. The rustdoc of
[`rsauthnz_conformance::suite`](../../rsauthnz-conformance/src/suite/mod.rs) has a complete test, and the contract of each
`Case`.

- The binding conforms when `report.failures` is empty.
- `report.skipped` names each case that your declaration does not select. A binding with no crash injection skips the
  crash cases, and a binding with no journal skips the restore cases.
- Run the suite on a thread with 2 MiB of stack.
- Declare a small capacity of signature records for the suite, such as 256. Two cases fill a shard.
- For `Import`, also run `suite::moves` between your binding and itself, and between it and the memory binding in both
  directions.

A failure names its case and the check that failed:

```text
the case AbsenceRace failed: a grant change and a revocation that read the absence of each other's write both committed, or neither did
```

The guide gives the step that each case checks first, and the effect of the driver that a message names. When the
library refuses your declaration, each selected case fails with that refusal.

A pass does not prove these properties, so give your own evidence for them:

- **The isolation of your database.** The suite runs two commits at one time. A check that is not atomic with its write
  fails only when the two commits overlap.
- **A sync that survives a loss of power.** The suite runs in one process.
- **The crash cases**, when your binding injects no crash. The guide gives the outcomes that you must show.

## Study the file binding

`examples/storage-binding` is a complete binding that keeps its state in files. It passes each case, with a journal and
without one, and its comments name the steps of the guide. It is an example, not a supported store.

```sh
cargo xtask test -p storage-binding
```

| File | Contents |
| --- | --- |
| `src/lib.rs` | The declaration, and each primitive of `Store`, `Journal`, and `Import` |
| `src/form.rs` | The frame of each write: a length, a CRC-32C checksum, and the payload |
| `src/subject.rs` | The controls of a test. Each fault takes a real failure path of the binding |

It needs a Unix file system and one process. A start reads the whole log, and drops the frames after the first one that is
incomplete or has a wrong checksum.

Each commit and each journal entry costs one sync. This program measures them on the disk of a directory:

```sh
cargo run --locked --release -p storage-binding --example journal_cost -- "$HOME"
```

| Transition | Commits | Entries | Median time |
| --- | ---: | ---: | ---: |
| Sign-in, renewal or end of a session, use of an approval | 1 | 0 | 3.3 ms |
| Revocation or change of a grant | 1 | 1 | 6.8 ms |
| Removal of a passkey | 3 | 1 | 13.5 ms |
| New passkey | 3 | 2 | 16.8 ms |

This is the result of 2026-12-27 on an EC2 c8i.4xlarge with ext4 on EBS.
