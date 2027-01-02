# Replace a lost journal

A backup keeps the mark of its journal. [Authority restore](../authority-restore/README.md) assumes that the journal
keeps each entry after that mark. This model checks when the site can use that assumption again after a loss.

## Boundary

One site has a store, one backup and one revocable fact. A link identifies a history and a position in it.
Appends have one successor. The initial journal starts with a mark floor. A replacement starts with a counter.
An empty mark has no link to compare, so only the initial journal accepts it.

| Step | Effect |
| --- | --- |
| `End`, `Commit` | Append the revocation, then commit it to the store. A crash can separate the two steps |
| `Move`, `Copy` | Advance the mark up to the last counter, or take a backup |
| `Crash`, `Open` | Stop at a step boundary. A restore checks the link, applies each later revocation and reserves a new number |
| `Lose` | Lose the journal. If the store also failed, the backup defines which revocations survive |
| `Begin`, `AppendFloor`, `Renew` | Check the journal and fence earlier writers. Append two counters in separate steps. Commit the mark between them |

The operator stops all servers before replacement. Trusted recovery time exceeds every earlier allocation.
One tick per step gives that order. The model does not check the clock, the link digest, or the storage binding.
`Restart` checks that a serving store has a matching journal and can read its last reservation. It assumes that
storage can make progress. The model checks no time limit for recovery.

## Evidence

Run `cargo xtask model journal-history`. Each search starts from the initial state.

| Profile | Result |
| --- | --- |
| `JournalHistory.cfg`, `Raised` | `TypeOK`, `Ended`, `Unique` and `Restart` hold through 15 and 16 steps. TLC visited 139,931 and 256,120 distinct states |
| `Recovered_reach` | A revocation survives two replacements with a backup between them |
| `Empty_bad` | After two losses an empty mark prevents a restart |
| `First_bad` | An early backup accepts a replacement and loses a revocation |
| `Occupied_bad` | A replacement with an intact revocation advances past it |
| `Low_bad`, `Past_bad` | A low counter, or a mark after both counters, repeats identity 1 |

Linux x86-64, 2027-01-02. Temurin 21.0.13.1+2, TLC 1.8.0 (76957193632d).
The SHA-256 of the nine model files is `df4a3b2c3d3db4ee7eb68a72e5d4d0ce742fd905563093083e7a33fa9172d5fb`.
