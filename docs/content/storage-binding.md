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

## Study a complete binding

The [site program](site.md#the-store) keeps its store in a directory. Its binding passes each case, with a journal and without
one:

```sh
cargo xtask test -p rsauthnz-site --test files
```

| File of `rsauthnz-site` | Contents |
| --- | --- |
| [`src/files/mod.rs`](../../rsauthnz-site/src/files/mod.rs) | The declaration, and each primitive of `Store`, `Journal`, and `Import` |
| [`src/files/form.rs`](../../rsauthnz-site/src/files/form.rs) | The frame of each write: a length, a CRC-32C checksum, and the payload |
| [`tests/files.rs`](../../rsauthnz-site/tests/files.rs) | The controls of a test. Each fault damages the files as a crash does |
