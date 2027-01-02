# Check the design models

The TLA+ models in `models/` check the protocols of rsauthnz: what stays true after a crash, a restart, a restore, or a race. They
check the design, not the Rust code. When you change a rule that a model checks, first change the model and run its profiles.

| Model | Question |
| --- | --- |
| [`authority-restore`](../../models/authority-restore/README.md) | Does each thing that a commit ended stay ended after any crash and restore? Does each account keep a way to sign in? |
| [`journal-history`](../../models/journal-history/README.md) | After a journal loss, can a site restart without losing a stored revocation or repeating a driver number? |
| [`grant-approval`](../../models/grant-approval/README.md) | Does an agent act only within its grant, its budget, and the authority of its owner? Does one approval pay for one effect? |
| [`account-recovery`](../../models/account-recovery/README.md) | Does evidence from before a recovery refuse after it, also after a restore? |
| [`account-directory`](../../models/account-directory/README.md) | Does each name have at most one account, across renames and restores? |
| [`replica-commit`](../../models/replica-commit/README.md) | Do several servers on one store keep these rules? |
| [`outcome-resolution`](../../models/outcome-resolution/README.md) | When can a caller start again after a lost reply? |
| [`store-clock`](../../models/store-clock/README.md) | Does a deadline hold at a store that reads no clock in its write? |
| [`audit-order`](../../models/audit-order/README.md) | Does a reader of the audit log get each record, or a gap? |

The README of each model gives its profiles, its bounds, its results, and what it does not check. A name in brackets, such as
[AUTH Budgets], is a section of the design, which is not in this repository.

## Install the checkers

Put one version of each checker under `~/.local/opt/<name>/<version>/`. The model command installs nothing.

| Name | Version of the last evidence | Path in the version directory |
| --- | --- | --- |
| `temurin-jre` | [21.0.13.1+2](https://adoptium.net/temurin/releases/?version=21) | `bin/java`, or `Contents/Home/bin/java` on macOS |
| `tla2tools` | [1.8.0](https://github.com/tlaplus/tlaplus/releases/tag/v1.8.0), rev cc8aa01 | `tla2tools.jar` |
| `apalache` | [0.63.0](https://github.com/apalache-mc/apalache/releases/tag/v0.63.0) | `bin/apalache-mc` |

Compare each download with the SHA-256 of its release. The TLA+ project builds its release 1.8.0 again from its main branch. A newer
build can give other state counts, but it must give the same verdicts.

## Run a model

```sh
cargo xtask model authority-restore/Authority.TwoOps.cfg   # one profile
cargo xtask model replica-commit                           # each profile of one model
cargo xtask model                                          # each model
```

While you edit, run only the profiles that your change touches. Most of them take seconds. The largest ones take up to one hour, and
an inductive `Step` needs 96 GiB of memory. Run those on a Linux host with 16 cores, such as EC2 r8g.4xlarge.
`cargo xtask --help` gives the names of the profiles and the work that runs in parallel.

| Name of the profile | It passes when |
| --- | --- |
| Ends in `_bad` | The checker finds the violation. The variant has a known defect, so the pass shows that the property can find it |
| Ends in `_reach` | The checker reaches the target |
| Each other name | The checker completes its search or its proof, with no violation |

A search that stops early is no pass, also when the checker exits with 0. A profile stops and fails after one hour. The command prints
the digest of the model files, and keeps `checker.log` and the trace of a violation in `target/model/<model>/<profile>/`.

## When a profile fails

- **A search, or a proof from `Init`, finds a violation.** The trace starts at an initial state. Compare each step with the design. If
  the model follows the design, the design has the defect: correct it first, and then the model. If not, correct the model.
- **A `Step` or `Safety` proof finds a violation.** The trace starts at a state that the proof assumes. If no run reaches that
  state, the invariant is too weak, not the design. Add a clause that excludes the state and holds in each reachable
  state, and check the clause in `Authority.TwoOps.cfg` first. Only a run from an initial state shows a defect of the design.
- **A `_bad` profile finds nothing.** The property or the module changed, so the property possibly no longer finds the defect. Find
  the change before you change the profile.
- **A profile violates another property than its own.** It shows nothing about its own property.

## Change a model

1. Keep each bound large enough to reach each failure that the model names, and add a profile with that bound raised by one.
2. Make a search smaller only with a sound method: symmetry over identical processes, a bound that the model proves, or an inductive
   proof. Add a known-bad variant that still fails under it.
3. Run a new large profile for 10 minutes, and estimate its size from the growth of the states and the queue. A profile that needs
   more than one hour gives no result.
4. Run each profile of the model, and record the digest and the results in its README.
