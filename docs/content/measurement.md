# Measure the library

The benchmarks of rsauthnz compare each operation with its floor. The floor is the work that no implementation can skip,
such as the signature checks of rscrypto on the same bytes. It runs beside the operation, on the same core and in the
same run. This page is the plan of each measurement. No result decides a cell unless it follows this plan.

Each benchmark is a *cell* with one name. The benchmarks use no other authentication library.

## Run the cells

List the cells, or name the ones to measure:

```sh
cargo bench --locked -p bench
cargo bench --locked -p bench -- passkey sign-in
```

The output is the processor features that rscrypto uses, and then a Markdown table with one row for each metric. A cell
takes about 30 seconds. A wrong name stops the run before its first measurement.

| Column | Value |
| --- | --- |
| `Ours (95%)` | The value of the operation, and its 95% interval |
| `Floor` | The value of the floor |
| `R (95%)` | The ratio floor / ours, and its 95% interval. A larger ratio is better, and 1 is equal to the floor |
| `No loss` | The verdict: `pass`, `loss`, or `inconclusive` |

## The method

These values were declared before the first campaign. Change them only between two campaigns, in the same commit as
`bench/run.rs`.

| Value | Declaration |
| --- | --- |
| Runs | 20 processes for each cell. There is no interim look: a row prints only after the last run |
| One run | 0.2 seconds of warm-up, and then 1 second that counts, on one thread. The operation and its floor take turns of 64 operations. A run counts at most 131,072 operations of each side |
| Inputs | Each block makes its inputs before its timer starts, and drops its outputs after it stops |
| Time | The mean and the 99th percentile of single operations, in nanoseconds |
| Memory | The change of the resident memory of the process, divided by its units, after 64 units warmed it. Linux gives the proportional set size. Another system gives the resident set size |
| Interval | The 95% interval of the geometric mean of the 20 values: Student's t distribution with 19 degrees of freedom, on their logarithms |
| No loss | `pass` if the lower bound of R is at least 0.97, or 0.95 for the 99th percentile. `loss` if the upper bound is below that value. If not, `inconclusive`, which is no pass |
| Win | The lower bound of R is at least 1.10 for the mean, and 1.25 for the 99th percentile |
| Risk of a wrong verdict | At most 2.5% for each `pass` and for each `loss`. The plan has no correction for the number of cells |

The clock is the monotonic clock of the system. Each time includes one reading of it, on both sides. Thus a cell under
one microsecond gives an upper bound.

## The hosts

A cell passes only if it passes on both of these hosts. Each one is an EC2 instance with 8 virtual processors:

| Host | Processor |
| --- | --- |
| `c7i.2xlarge` | Intel Xeon of the 4th generation, x86-64 |
| `c8g.2xlarge` | AWS Graviton4, AArch64 |

1. Start the host with no other work. Install the toolchain of `rust-toolchain.toml`.
2. Record the commit, `rustc -vV`, `uname -a`, `lscpu`, and `uptime`.
3. Build with `cargo bench --locked -p bench`.
4. Measure each cell one time on one core: `taskset -c 2 cargo bench --locked -p bench -- <cells>`.
5. Record `uptime` again. Keep the full output.

The budget is 30 minutes for each host. Stop when a run fails, when another program loads the host, or at the end of
the budget. A cell with no row has no result. Do not measure a cell again at the same commit, and publish each result,
also a loss.

A run on another host gives direction only.

## The cells

Each floor below is work of rscrypto, unless its row says otherwise. A *record* in a floor is one insert of 256 bytes
in an ordered map, with a SHA-256 digest as its key. The bar is no loss, except for `native-request`, which must win.

### People

| Cell | Timed work | Floor | Risk |
| --- | --- | --- | --- |
| `passkey` | The verification of an ES256 sign-in: the client data with its challenge, the read of the passkey, the authenticator data, and the signature | The import of the public key, one digest, and one ES256 check | The memory store has no disk and no network. Another store adds its read |
| `sign-in` | A sign-in from the body of its request to the committed session | One ES256 check and 5 records | The memory store has no disk and no network, so the cell shows no latency of a site |
| `id-token-es256`, `id-token-rs256` | The check of an ID token: issuer, audience, nonce, times, and signature | One signature check | The RSA key has 2,048 bits. A provider with a larger key costs more |
| `provider-sign-in` | A sign-in with a provider, from its callback to the committed session | One RS256 check and 5 records | The reply of the provider is ready. The network dominates a real sign-in |
| `memory-session` | The memory of one session, with each record of its sign-in | The bytes of the records, and 64 bytes for each one | The memory store is for tests. The headroom of 64 bytes is a value of another store |

### Agents

| Cell | Timed work | Floor | Risk |
| --- | --- | --- | --- |
| `native-request` | The check of a request on a TLS connection that the agent proved its key on: the session, the grant, and the policy | The work of an access token with a DPoP proof: two ES256 checks and one digest | The floor is the work of another protocol. A win shows the value of the protocol, not of a primitive |
| `signed-request` | The check of a signed request: the credential, the signature, the replay record, the grant, and the policy | One check of ML-DSA-65 + ECDSA P-256, and one record | The request has no body. A body adds its digest |
| `signature-ed25519` | The credential and the signature of a request with Ed25519 keys, with no store | One Ed25519 check | The default algorithm is a composite. This cell exists to compare with the public record |
| `bearer-request` | The check of a request with an access token: the token, the grant, and the policy | One RS256 check, as a library that checks each token does it | The floor is the work of another design. A bearer token proves no key, so the cell does not compare with `native-request` |
| `memory-grant` | The memory of one agent with its grant, and each record of its enrollment | The bytes of the records, and 64 bytes for each one | As for `memory-session` |

Each request of a cell has the same credential or token, as the requests of one agent have. So its signature check ran
before the measurement ([Check an artifact again](verification.md#check-an-artifact-again)). The next cells give the time
of a first use.

### Credentials, tokens, and trust

| Cell | Timed work | Floor | Risk |
| --- | --- | --- | --- |
| `credential-ed25519`, `credential-ml-dsa-65`, `credential-composite` | The first check of a credential: signature, issuer, audience, purpose, times, and the permission of its subject. It proves no key | One signature check with the same key and bytes | rscrypto makes the matrix of an ML-DSA key again for each check, on both sides |
| `jwt-es256`, `jwt-rs256` | The first check of a JWT access token: type, issuer, audience, times, and signature | One signature check with the same key and bytes | The token is short. A long list of claims adds parse time |
| `trust-refresh` | The refresh of a remote verifier: the snapshot, its signature, and the install | One check of ML-DSA-65 + ECDSA P-256 | The snapshot has one agent. More records add parse time |

### Refusals

The floor of each refusal is the one signature check that a flood of such inputs tries to cause.

| Cell | Timed work | Risk |
| --- | --- | --- |
| `refuse-assertion` | A sign-in body of 60 KiB of JSON escapes that ends one byte early | The transport can refuse a smaller body first |
| `refuse-credential` | A credential whose CBOR ends one byte early | None: no signature work runs |
| `refuse-forgery` | A credential with one changed bit in its signature | The bit is in the last byte. Another place can refuse earlier |
| `refuse-jwt` | A JWT with a header of 1 KiB of escapes that names the algorithm `none` last | As for `refuse-assertion` |

### Decisions and hosts

These cells have no bar, except `postgres-rows`. They give a host its capacity.

| Cell | Timed work | Risk |
| --- | --- | --- |
| `decision-compiled` | One decision of a policy in Rust | The policy has one rule |
| `decision-tuple`, `decision-link` | One decision of the [stored policy](policy.md), with one tuple, or with a link and a tuple | The memory store answers each read at once |
| `postgres-rows` | A query and its reply of 100 rows, from bytes to values. The floor is one copy of the reply and one read of each length | The cell has no socket and no TLS |
| `build-new`, `build-join` | The start of an `Auth` on a new store, and on the store of a running site | [The cost of a join](postgresql.md#serve-many-tenants) gives the time with PostgreSQL |
| `memory-auth` | The memory of one idle `Auth`, with its issuer, policy, and bridge | The database pools are not in the value |

### Revocation

No floor exists for the time that a revocation needs to reach a verifier. The bar is the objective that the
[trust profile](trust-snapshots.md) declares. This test measures it on the clock of the system with two verifiers, and
prints the time of each one:

```sh
cargo xtask test --release --no-capture -E 'test(a_revocation_reaches_each_verifier_within_its_propagation_objective_on_the_real_clock)'
```

It fails if a verifier admits the revoked credential after the objective of 2,050 ms.

## Public results of other projects

Each value below comes from its source, on the host of its source. None was measured here, and no source checks the same
work on the same processor as our hosts. So a value gives direction and decides no cell. These values support no claim
that rsauthnz is faster than another project. They were read on 2026-11-04 and 2026-11-05.

| Cell | Source | Value | Difference |
| --- | --- | --- | --- |
| `passkey` | [graviola benchmarks](https://jbp.io/graviola/), aws-lc-rs 1.18.2 | 36.9 µs on a Ryzen 9 7940HS | The ES256 check only. No WebAuthn library publishes a value |
| `sign-in` | [Keycloak sizing guide](https://www.keycloak.org/high-availability/single-cluster/concepts-memory-and-cpu-sizing) | 66.7 ms of processor time | A sign-in with a password, its hash, and a database |
| `native-request` | [DPoP study](https://github.com/federiconbaez/cortex9-dpop-server-antireplay), dpop-auth 0.1.3 | 63.1 µs, processor unknown | The DPoP proof only, with no access token and no permission |
| `signature-ed25519` | [web-bot-auth](https://github.com/cloudflare/web-bot-auth/pull/139) | 19.5 µs, processor unknown | One signature on one component. No credential, and no check of its end |
| `credential-ed25519` | [Biscuit measurements](https://arxiv.org/html/2603.24775v1), biscuit-auth 6.0 | 188 µs on an Apple M3 Max | The policy language of Biscuit runs in the check. No audience |
| `credential-ml-dsa-65` | [Go JWT benchmarks](https://github.com/jwx-go/benchmarks), golang-jwt-pqc 0.0.60 | 217.5 µs on an EPYC 7763 | A JWT with a check of its end, and with no audience |
| `credential-composite` | None | None | No project publishes a value for a composite |
| `jwt-es256` | [rind benchmarks](https://github.com/moq-dev/rind/pull/159), jsonwebtoken 11.1.0 with aws-lc-rs | 46.6 µs on an i7-8700 | The signature only, on a loaded host |
| `jwt-rs256` | [Java JWT benchmarks](https://github.com/skjolber/java-jwt-benchmark), java-jwt 4.5.0 | 25.0 µs on a Ryzen 9950, 1.1 µs above its RSA check | A check of the issuer, the audience, and the end |
| `id-token-rs256` | [Microsoft.IdentityModel](https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet/pull/3538) | 27.7 µs, processor unknown | No nonce |
| `refuse-forgery` | [BoringSSL](https://github.com/google/boringssl/commit/850a037a1a60) | A bad ML-DSA-65 signature costs a full check | The primitive only |
| `trust-refresh` | [Go JWT benchmarks](https://github.com/jwx-go/benchmarks), jwx 4.6.0 | 4.6 µs for each EC key on an EPYC 7763 | The parse of a key only |
| `memory-session` | [Valkey memory](https://www.percona.com/blog/valkey-memory-optimization/), Valkey 9.1.1 | 64 bytes for each key | The overhead of the store only |
| `decision-tuple` | [Cedar paper](https://arxiv.org/abs/2403.04651), Cedar 3.0.1 | 4.0 µs on an m5.4xlarge | The decision only. The entities are in memory |
