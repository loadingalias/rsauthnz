# Measure the library

A benchmark compares one operation of rsauthnz with its *floor*. That is the work that no implementation can skip, such as the
signature checks of rscrypto on the same bytes. Both take turns on one core, so a change of the speed of the host changes both.

## Run the benchmarks

```sh
cargo bench --locked -p bench                      # lists the cells
cargo bench --locked -p bench -- passkey sign-in   # measures two of them
```

A cell takes about 30 seconds. The output is the processor features that rscrypto uses, and a Markdown table:

| Column | Value |
| --- | --- |
| `Ours (95%)` | The operation, with its 95% interval. The time is in nanoseconds |
| `Floor` | The floor |
| `R (95%)` | Floor / ours, with its 95% interval. A larger ratio is better, and 1 is equal to the floor |
| `No loss` | `pass`, `loss`, or `inconclusive`, which is no pass |

A result of your own computer gives direction only.

## The cells

| Cell | Operation |
| --- | --- |
| `passkey` | The verification of a passkey sign-in |
| `sign-in` | A sign-in, from the body of its request to the committed session |
| `provider-sign-in` | A sign-in with a provider, from its callback to the committed session. The reply of the provider is ready |
| `id-token-es256`, `id-token-rs256` | The check of an ID token |
| `native-request` | The check of a request of an agent on a connection that the agent proved its key on |
| `signed-request`, `bearer-request`, `secret-request` | The check of a request of an agent with a signature, an access token, or a [short secret](short-secret.md) |
| `signature-ed25519` | The check of an Ed25519 signature of a request and its credential, with no store |
| `credential-*`, `jwt-*` | The first check of a credential, or of a JWT access token |
| `trust-refresh` | The refresh of a remote verifier with a new snapshot |
| `refuse-*` | The refusal of a hostile input. The floor is the signature check that a flood of such inputs tries to cause |
| `decision-compiled`, `decision-tuple`, `decision-link` | One decision of a compiled policy, and of a [stored policy](policy.md) |
| `postgres-rows` | A query and its reply of 100 rows, from bytes to values |
| `build-new`, `build-join` | The start of an `Auth` on a new store, and on the store of a running site |
| `memory-auth`, `memory-session`, `memory-grant` | The resident memory of an idle `Auth`, a session, and an agent with its grant |

The bar of a cell with a floor is no loss. `native-request` must win, because its floor is the work of another protocol: an access
token with a DPoP proof. The `decision-*`, `build-*`, and `memory-auth` cells have no floor.

The store is in memory, so no value includes a disk or a network. Each request of an agent has the same credential or token, so its
signature check ran before the measurement. The function of each cell in [`bench/cells.rs`](../../bench/cells.rs) states its exact
work and its floor.

## The method

These values were declared before the first campaign. Change them only between two campaigns, in one commit with
[`bench/run.rs`](../../bench/run.rs):

| Value | Declaration |
| --- | --- |
| Runs | 20 processes for each cell. A row prints only after the last one |
| One run | 0.2 seconds that do not count, and then 1 second. The operation and its floor take turns of 64 operations |
| Time | The mean and the 99th percentile of single operations. Inputs are ready before the timer starts |
| Memory | The change of the resident memory for each unit, after 64 units |
| Interval | Student's t distribution on the logarithms of the 20 values |
| `pass` | The lower bound of R is at least 0.97, or 0.95 for the 99th percentile |
| `loss` | The upper bound of R is below that value |
| Win | The lower bound of R is at least 1.10 for the mean, and 1.25 for the 99th percentile |

A time includes one reading of the clock, on both sides. So a cell under one microsecond gives an upper bound.

## The hosts

A cell passes only if it passes on both EC2 hosts: `c7i.2xlarge` (Intel Xeon, x86-64) and `c8g.2xlarge` (AWS Graviton4, AArch64).

1. Start the host with no other work, and install the toolchain of `rust-toolchain.toml`.
2. Record the commit, `rustc -vV`, `uname -a`, `lscpu`, and `uptime`.
3. Build the benchmarks, and measure each cell one time on one core:

   ```sh
   cargo bench --locked -p bench
   taskset -c 2 cargo bench --locked -p bench -- <cells>
   ```

4. Record `uptime` again, and keep the full output.

Stop when a run fails, when another program loads the host, or after 30 minutes. Do not measure a cell again at the same commit, and
publish each result, also a loss.

## The time of a revocation

This test measures how long two verifiers admit a revoked credential, on the clock of the system. It fails after the objective of
2,050 ms that its [trust profile](trust-snapshots.md#choose-the-times) declares:

```sh
cargo xtask test --release --no-capture -E 'test(a_revocation_reaches_each_verifier_within_its_propagation_objective_on_the_real_clock)'
```
