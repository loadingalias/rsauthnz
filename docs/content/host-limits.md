# Check a host at its limits

A host of rsauthnz admits its work at declared limits ([Admit rsauthnz work](admission.md)). Six commands check the
web example at [its limits](web-example.md#limits): floods, a store that does not answer, retained records, and
shutdown. Two more commands check the [approvals of the bank](#the-approvals-of-the-bank). Run them again after a
change of the host, of a passkey operation, or of the store.

## Run the checks

Two checks make no measurement. They run with the other tests of the example, on each host:

```sh
cargo xtask test -p web -E 'test(the_request_after_the_last_waiting_place_gets_503_and_a_page_still_serves)'
cargo xtask test -p web -E 'test(a_shutdown_returns_the_response_of_a_request_in_flight_and_then_stops)'
```

Four runs measure. Run each one alone, in a release build, on a quiet host:

```sh
cargo xtask test --release -p web --run-ignored only --no-capture -E 'test(a_flood_of_malformed_input_gets_its_refusals_and_keeps_no_state)'
cargo xtask test --release -p web --run-ignored only --no-capture -E 'test(a_flood_of_sign_in_verifications_stays_in_its_share_and_keeps_no_state)'
cargo xtask test --release -p web --run-ignored only --no-capture -E 'test(a_legitimate_sign_in_keeps_its_latency_during_a_flood_of_verifications)'
cargo xtask test --release -p web --run-ignored only --no-capture -E 'test(the_records_with_an_end_stay_within_their_limit_at_the_commit_budget)'
```

A run first prints its risk, its budget, its bounds, and its stop condition. Then it prints one `result:` line for
each value that it measured. The run fails if a bound does not hold. The longest run takes about 30 seconds.

## What each check does

| Check | Load | Bounds |
| --- | --- | --- |
| Malformed input | Four kinds of input, 2,000 requests of each kind in each second, for 3 seconds: a body over 16 KiB, a request of another site, a sign-in that is no assertion, and a sign-up that is no JSON | Each request gets its refusal: `413`, `403`, `403`, and `403`. The 99th percentile of each kind is at most 50 ms. The store has no new record |
| Flood of sign-in verifications | 40,000 sign-ins in each second for 3 seconds, with one registered credential and a wrong signature | Each response is `403` after the signature check, or `503` over the share of the credential. The 99th percentile of a `503` is at most 50 ms. The store has no new record. The credential signs in after the flood |
| A store that does not answer | One request for each of the 2 commit drivers waits for the store, and 64 requests wait in the queue | The next request gets `503` at once. The page and the sign-in options still serve. Each waiting request completes when the store answers |
| A legitimate sign-in during a flood | The flood above for 12 seconds. Another account makes 10 complete sign-ins in each second for 10 seconds | Each legitimate sign-in gets its session. The 99th percentile, from the planned start to the session, is at most 50 ms |
| Retained records | 20 sign-ins in each second of the host clock for 5,400 seconds, then 2 hours with no sign-in | At each time, the store has at most 186,540 records with an end. After the 2 hours, the passes of the next requests remove each one |
| Shutdown with a request in flight | One request waits for the store when the shutdown starts | The shutdown does not return before the response. The request gets `200`. The server stops, and it takes no new connection |

The limit of the retained records comes from the limits of the host. One sign-in keeps a replay record for 302
seconds, a session for 30 minutes, and an audit record and an outcome record for 1 hour. At 20 sign-ins in each
second, these are 186,040 records. A pass removes a record at most 5 seconds after its end, and the start and the
burst of the budget add at most 100. An expiry pass runs before the work of a request that takes a commit driver, at
most once each second. After the 2 hours, the run sends sign-ins of a passkey of no account: each takes a driver and
commits nothing, so its pass runs.

## The load

The load is open loop: each request starts at its planned time, also when an earlier response is late. The planned
times have steps of one millisecond. A latency counts from the planned start to the end of the response, so it has
each wait of the client too, and up to one millisecond of the step.

Each load uses one HTTP/2 connection, and the flood has its own thread. The server is `web::serve` on its own
thread, on the runtime of `web::runtime` (a worker for each core) and with the system clock, as the binaries run it. The retention run drives the routes in the process of the
test, with a clock that the test moves, so 5,400 seconds of the host clock take about 30 seconds.

The legitimate sign-in and the flood use ES256 passkeys of the test authenticator. No run uses a browser or a real
authenticator.

## The approvals of the bank

An approval of an operation verifies a passkey assertion, as a sign-in does. Two runs check the bank of the
[operation approval example](operation-approval-example.md) at the default limits of its `Auth`: one commit driver,
64 waiting places, and 8 places of one passkey. A third run sends concurrent payments of one agent, which charge one
budget record. Run each one alone, in a release build, on a quiet host:

```sh
cargo xtask test --release -p operation-approval --run-ignored only --no-capture -E 'test(a_flood_of_approval_verifications_stays_in_its_share_and_keeps_no_state)'
cargo xtask test --release -p operation-approval --run-ignored only --no-capture -E 'test(an_approval_of_another_owner_keeps_its_latency_during_a_flood_of_verifications)'
cargo xtask test --release -p operation-approval --run-ignored only --no-capture -E 'test(concurrent_payments_of_one_agent_charge_only_the_payments_that_commit)'
```

| Check | Load | Bounds |
| --- | --- | --- |
| Flood of approval verifications | 40,000 approvals in each second for 3 seconds, by one signed-in owner, of a pending instance of its agent, with its credential and a wrong signature | Each response is `403` after the signature check, or `503` over the share of the passkey. The 99th percentile of a `503` is at most 50 ms. The store has no new record. The owner approves the instance with the passkey after the flood |
| An approval of another owner during a flood | The flood above for 12 seconds. Other owners approve 10 pending instances of their agents in each second for 10 seconds. An owner holds at most `OWNER_PENDING_MAX` (16) pending instances and an agent at most `PENDING_MAX` (8), so 7 owners have 13 agents | Each approval commits with `200`. The 99th percentile, from the planned start to the answer, is at most 50 ms |
| Concurrent payments of one agent | 8 processes of one agent, with one key and 8 connections, each pay 1.00 EUR 10 times in each second for 10 seconds, at the same planned times: 8 payments at once, 80 in each second. Each is under the threshold, within a budget that the run cannot spend | Each answer is `200`, or `409` when its commit conflicts at the budget record. The spent sum grows by 100 cents for each `200`, so no payment charges twice and no charge is lost. The 99th percentile, from the planned start to the answer, is at most 50 ms. The run gives the rate of conflicts |

The bank serves on its own thread, on a runtime with a worker for each core, as its binary does. Its clock is the
clock of the system, ahead by 70 seconds after the start, so that the agents sign after the replay floor of the
store. The two owners sign up, pair their agents, and review each instance in the process of the run, before the load.
Each agent has a weekly budget of 500.00 EUR and a threshold of 100.00 EUR, and each instance is the approval of a
payment of 120.00 EUR.
The load is the open-loop load of the web runs. The approval routes read their bodies with the same bounded readers as
the sign-in routes, and they commit on the same pool of `Auth`. The runs of the web example check those readers and
that pool for malformed input, a store that does not answer, retained records, and the shutdown. A pending instance
ends after at most 5 minutes, and the expiry pass removes it.

Each bound held in each run of the table. The times are no performance claim: each run is one run.

| Host | Check | Result |
| --- | --- | --- |
| macOS 27.2.1, Apple M1 Pro (aarch64), release build, 2026-12-03, the bank with weekly budgets and a share of 4,096 replay records for each agent key, no other build, load average 6 to 8 | Flood of approval verifications | 120,000 approvals: 32,916 got `403` after the signature check (99th percentile 2.6 ms), and 87,084 got `503` (99th percentile 2.5 ms). 65 records before and after. The owner then approved the instance |
| | An approval of another owner during a flood | 100 of 100 approvals of 13 agents committed during a flood of 480,000 approvals. The median was 2.2 ms, the 99th percentile 3.4 ms, and the longest 3.6 ms |
| | Concurrent payments of one agent | 800 payments: 513 paid (`200`) and 287 conflicted (`409`), a conflict rate of 35.9 %. 51 payments paid in each second. The median was 3.8 ms, the 99th percentile 16.0 ms, and the longest 26.8 ms. The spent sum grew by 51,300 cents. With the same 80 payments in each second at even times, 12.5 ms apart, no payment overlapped another: 800 of 800 paid, with no conflict |
| macOS 27.2.1, Apple M1 Pro (aarch64), release build, 2026-12-10, after the owner limit of 16 pending instances, no other build | Flood of approval verifications | 120,000 approvals: 33,125 got `403` (99th percentile 2.5 ms), and 86,875 got `503` (99th percentile 1.8 ms). 72 records before and after. A run directly after the other runs, at a load average of 15, missed the bound: the 99th percentile of a `503` was 134.6 ms |
| | An approval of another owner during a flood | 100 of 100 approvals of 7 owners committed during a flood of 480,000 approvals. The median was 2.2 ms, the 99th percentile 2.6 ms, and the longest 2.7 ms |
| | Concurrent payments of one agent | 800 payments: 618 paid (`200`) and 182 conflicted (`409`), a conflict rate of 22.8 %. 62 payments paid in each second. The median was 4.1 ms, the 99th percentile 5.9 ms, and the longest 6.8 ms. The spent sum grew by 61,800 cents |
| Linux and Windows | Each check | Not run yet |

## The agents of the health record

The [native agent example](native-agent-example.md) has one flood for each presentation profile of an agent. Each
flood sends one forged request again and again: the record verifies it, and refuses it. The forged request reaches the
most costly refusal of its profile:

- A captured signed chart read of an agent, with one changed character in its signature. Its credential verifies, and
  its signature does not.
- A chart read with the access token of the clinical assistant, with one changed character near its end, in its
  signature.
- A TLS connection to the bedside port with a captured credential of an agent and a proof that no key signed. Each
  connection makes a full handshake with `X25519MLKEM768`.

```sh
cargo xtask test --release -p native-agent --run-ignored only --no-capture -E 'test(a_flood_of_forged_signatures_keeps_no_state_and_another_agent_keeps_its_latency)'
cargo xtask test --release -p native-agent --run-ignored only --no-capture -E 'test(a_flood_of_forged_tokens_keeps_no_state_and_another_assistant_keeps_its_latency)'
cargo xtask test --release -p native-agent --run-ignored only --no-capture -E 'test(a_flood_of_forged_native_sessions_keeps_no_state_and_an_open_session_keeps_its_latency)'
```

| Check | Load | Bounds |
| --- | --- | --- |
| Forged signatures | 40,000 forged reads in each second, for 3 seconds alone and then for 10 seconds. During the second flood, an agent of another nurse signs and sends 10 reads in each second for 8 seconds | Each forged read gets `403`. The flood alone adds no record. Each legitimate read gets `200`, with a 99th percentile of at most 50 ms from its planned start |
| Forged tokens | The same load, with forged bearer reads, and the reads of the assistant of another nurse | Each forged read gets `401`. The flood alone adds no record. Each legitimate read gets `200`, with a 99th percentile of at most 50 ms |
| Forged native sessions | 100 forged sessions in each second, for 3 seconds alone and then for 10 seconds. During the second flood, the open session of an agent of another nurse sends 10 readings in each second for 8 seconds | Each forged session gets the refusal of its proof, or ends at the limit of 64 connections of the bedside port. The flood alone adds no record. Each reading is kept, with a 99th percentile of at most 50 ms |

A signed request or a token takes no place of a share: a signature or a token that does not verify writes no record,
so the flood costs only the work of its checks. The record serves on its own thread, on a runtime with a worker for
each core, as its binary does, with the clock of the system.

| Host | Check | Result |
| --- | --- | --- |
| macOS 27.2.1, Apple M1 Pro (aarch64), release build, 2026-12-10, no other build | Forged signatures | 120,000 forged reads alone: each got `403`. 84 records before and after. Under the flood of 400,000 forged reads, 80 of 80 legitimate reads got `200`: the median was 2.5 ms, and the 99th percentile 8.1 ms |
| | Forged tokens | 120,000 forged reads alone: each got `401`. 94 records before and after. Under the flood of 400,000 forged reads, 80 of 80 legitimate reads got `200`: the median was 2.2 ms, and the 99th percentile 6.4 ms |
| | Forged native sessions | 300 forged sessions alone: each got the refusal of its proof, and none reached the connection limit. 84 records before and after. Under 1,000 forged sessions, 80 of 80 readings were kept: the median was 3.2 ms, and the 99th percentile 4.0 ms |
| Linux and Windows | Each check | Not run yet |

At 100 sessions in each second, no forged session reached the limit of 64 connections, so these runs do not check
that limit.

## Observed results

Each bound held in each run of the table. The times are no performance claim: each run is one run. The macOS runs
of 2026-11-30 are of the example on `Auth`, with 2 commit drivers. The Ubuntu runs of 2026-11-25 are of the example
before its move to `Auth`, with one application thread. Its runs on `Auth` are pending.

| Host | Check | Result |
| --- | --- | --- |
| macOS 27.2.1, Apple M1 Pro (aarch64), release build, 2026-11-30, load average under 4 | Malformed input | 24,000 refusals. For each kind, the median was 0.9 ms, and the 99th percentile was 1.9 ms. 16 records before and after |
| | Flood of sign-in verifications | 120,000 sign-ins: 39,332 got `403` after the signature check (99th percentile 3.4 ms), and 80,668 got `503` (99th percentile 3.3 ms). 33 records before and after |
| | A store that does not answer | Pass |
| | A legitimate sign-in during a flood | 100 of 100 sign-ins got a session during a flood of 480,000 sign-ins. The median was 1.8 ms, the 99th percentile 2.7 ms, and the longest 2.7 ms |
| | Retained records | At most 186,160 records with an end, constant from 3,900 seconds. None after 300 passes of the 2 hours |
| | Shutdown with a request in flight | Pass |
| Ubuntu 26.04 (Linux 7.0.0-1018-aws, glibc), Intel Xeon 6975P-C (x86_64, c8i.4xlarge), release build, 2026-11-25, the only work of the host | Malformed input | 24,000 refusals. For each kind, the median was 1.1 ms to 2.0 ms, and the 99th percentile was 2.5 ms to 2.7 ms. 11 records before and after |
| | Flood of sign-in verifications | 120,000 sign-ins: 21,047 got `403` after the signature check (99th percentile 4.3 ms), and 98,953 got `503` (99th percentile 3.1 ms). 22 records before and after |
| | A store that does not answer | Pass, also with musl |
| | A legitimate sign-in during a flood | 100 of 100 sign-ins got a session during a flood of 480,000 sign-ins. The median was 1.3 ms, the 99th percentile 2.3 ms, and the longest 2.4 ms |
| | Retained records | At most 186,160 records with an end, constant from 3,900 seconds. None after 300 passes of the 2 hours |
| | Shutdown with a request in flight | Pass, also with musl |
| Windows x86_64 | Each check | Not run yet |
