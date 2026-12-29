# Check a host at its limits

A flood of requests must not stop the people and agents of your site. The examples admit work at [declared limits](admission.md), and
these runs show the effect. Run them after a change of a host, of a passkey operation, or of the store. Run each one alone, on a
quiet computer. A run prints its load and its bounds, takes at most about 30 seconds, and fails when a bound does not hold.

```sh
run() { cargo xtask test --release -p "$1" --run-ignored only --no-capture -E "test($2)"; }

run web a_flood_of_malformed_input_gets_its_refusals_and_keeps_no_state
run web a_flood_of_sign_in_verifications_stays_in_its_share_and_keeps_no_state
run web a_legitimate_sign_in_keeps_its_latency_during_a_flood_of_verifications
run web the_records_with_an_end_stay_within_their_limit_at_the_commit_budget

run operation-approval a_flood_of_approval_verifications_stays_in_its_share_and_keeps_no_state
run operation-approval an_approval_of_another_owner_keeps_its_latency_during_a_flood_of_verifications
run operation-approval concurrent_payments_of_one_agent_each_pay_while_the_budget_has_room

run native-agent a_flood_of_forged_signatures_keeps_no_state_and_another_agent_keeps_its_latency
run native-agent a_flood_of_forged_tokens_keeps_no_state_and_another_assistant_keeps_its_latency
run native-agent a_flood_of_forged_native_sessions_keeps_no_state_and_an_open_session_keeps_its_latency
```

## The bounds

Each request starts at its planned time, also when an earlier answer is late, and its latency counts from that time. A legitimate
request, and a refusal with no signature check, takes at most 50 ms at the 99th percentile. A refused request leaves no record.

| Load | Who must stay unaffected |
| --- | --- |
| 8,000 malformed requests in each second | The store |
| 40,000 sign-ins in each second with one passkey and a wrong signature | The passkey itself after the flood, and the sign-ins of another account during it |
| 40,000 approvals in each second with one passkey and a wrong signature | The same owner after the flood, and the approvals of other owners during it |
| 40,000 forged requests of one agent in each second, with a captured signature or token | The requests of the agent of another person |
| 100 forged TLS sessions of one agent in each second, each with a full handshake | An open session of another agent |

Two more runs check the store:

- 20 sign-ins in each second for 90 minutes keep at most 294,640 records with an end. After the last end, only the head of the
  audit log stays.
- 8 concurrent processes of one agent charge one budget. Each payment with room commits one time, none conflicts, and the spent sum
  is the sum of the committed payments.

`cargo xtask test` checks two more limits on each computer. The request after the 64 that wait gets `503` at once, while a page still
serves. A shutdown answers each request in flight and then stops.

## The last results

Release builds on Ubuntu 26.04 with 16 Graviton4 vCPUs (EC2 `c8g.4xlarge`), 2026-12-26, and the payments on 2026-12-29. Each
value is one run, so it is no performance claim. No run on Windows is recorded.

| Run | Refusals (99th percentile) | Legitimate requests during the flood (99th percentile) |
| --- | --- | --- |
| Malformed input | 3.3 ms | — |
| Sign-ins | 4.2 ms | 100 of 100 sign-ins, 2.5 ms |
| Approvals | 4.7 ms | 100 of 100 approvals, 2.0 ms |
| Concurrent payments | — | 800 of 800 paid, 2.6 ms. With room for 400, exactly 400 paid |
| Forged signatures | — | 80 of 80 reads, 7.3 ms |
| Forged tokens | — | 80 of 80 reads, 4.6 ms |
| Forged TLS sessions | — | 80 of 80 readings, 2.1 ms |

The 90 minutes of sign-ins kept at most 294,162 records with an end.
