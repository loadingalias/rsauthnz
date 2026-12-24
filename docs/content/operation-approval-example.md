# Run the operation approval example

The operation approval example is a bank on [axum](https://docs.rs/axum/0.8.9). The owner of a payment agent sets a
weekly budget and a threshold once. The agent then pays within the budget with no prompt. For a payment over the
threshold, the bank asks the owner. A notifier outside the bank gives the owner the address of the approval page. The
owner reads the payment there and approves it with a passkey. The payment then consumes the approval in its own commit.
A changed amount or payee refuses. So the approval binds the amount and the payee, as the dynamic linking of PSD2 strong
customer authentication requires.

The bank is on the short path: one `Auth` and its [route set](http-binding.md#the-route-set), with the routes of
[Serve approvals through `Auth`](operation-approval.md#serve-approvals-through-auth). The bank keeps each account,
grant, approval, and payment in memory, so a restart of the bank loses them. Its site secret and its issuer key stay
in file custody in `.rsauthnz-bank-example` in your home directory. The file `notifier-secret` there holds the secret of
the notifier, and each start of the bank makes a new one. The agent keeps its key and its identity in
`.rsauthnz-payment-agent` in your home directory.

## Before you start

- A checkout of the repository and the toolchain that `rust-toolchain.toml` pins.
- Chrome or Firefox with a passkey provider. Safari omits the `__Host-session` cookie on HTTP, as
  [Run the web example](web-example.md#run-the-example) states.
- On Linux, a synchronized clock: the bank and the agent refuse to start with a clock that has no bound. On macOS and
  Windows, the bound of the clock is 1 second.
- No `.rsauthnz-payment-agent` directory from an earlier run: a pairing makes a new one.

## Run the example

Run each command from the root of the repository.

1. Start the bank:

   ```sh
   cargo run --locked -p operation-approval --bin bank
   ```

   It prints `Serving http://localhost:8090. The store is in memory: a restart of this process loses each account.`
   and serves until you stop it with Ctrl-C.
2. Open `http://localhost:8090`. Sign up with a name and a passkey, then sign in.
3. Select **Make a pairing code**, and copy the code. It needs a sign-in in the last 5 minutes.
4. In a second terminal, start the pairing:

   ```sh
   cargo run --locked -p operation-approval --bin payment-agent -- pair
   ```

   It prints `Paste the pairing code of the owner, then press Return.` Paste the code, such as
   `pair_0123456789abcdef0123456789abcdef`, and press Return. The agent reads the code from standard input, so the code
   never enters the process arguments, where another process of the host can read it. The agent refuses a code in
   its arguments. It prints: Paired. Allow payments on the page of the bank, then run `pay`.
5. Reload the page of the bank. In **Budget for each week, in EUR** and **Approve each payment over, in EUR**, keep
   `500.00` and `100.00`, or type other amounts with two decimals. Select **Allow payments for 4 weeks** for
   `payment-agent`. It needs a sign-in in the last 5 minutes, as the pairing code does. The list shows
   `0.00 EUR of 500.00 EUR spent this week, approval over 100.00 EUR`.
6. Send a payment under the threshold:

   ```sh
   cargo run --locked -p operation-approval --bin payment-agent -- pay 40.00 DE89370400440532013000
   ```

   The amount is in euros. The agent prints `Payment` with the 22 characters of the payment identity, then
   `The bank paid: {"paid":{"amount":"40.00","payee":"DE89370400440532013000"}}`. No page asks you. Reload the page of
   the bank: it shows `40.00 EUR of 500.00 EUR spent this week`.
7. In a third terminal, start the notifier:

   ```sh
   cargo run --locked -p operation-approval --bin notifier
   ```

   It prints `Waiting for a payment that needs an approval.` It polls the bank for the [security
   event](events.md#approval-requested-1) of each payment that waits, and checks its signature. It has no session and no
   passkey, so it can approve nothing.
8. Send a payment over the threshold:

   ```sh
   cargo run --locked -p operation-approval --bin payment-agent -- pay 120.00 DE89370400440532013000
   ```

   The agent prints `The payment is over the threshold. Approve it on http://localhost:8090/approve?instance=…`, with
   the 22 characters of the instance, and waits for at most 5 minutes. The notifier prints
   `A payment waits for your approval:` and the same address.
9. Open the address. The [approval component](browser-adapter.md#show-an-approval-with-the-component) shows the card
   of the payment: its title, the amount, and the payee in groups of four characters. Your passkey signs the digest of
   exactly these values and labels. Select **Approve with a passkey**.
10. The agent sends the payment again with the instance. It prints `The bank paid:` and the payment. The page of the
    bank shows `160.00 EUR of 500.00 EUR spent this week`.

To deny a payment, select **Deny** in step 9. The agent prints `Error: "the owner denied the payment"` and stops. The
bank charges nothing. For 5 minutes after the denial, each payment of the agent over the threshold gets `409`, and
the agent cannot ask you again in that time.

The agent signs its first request 32 seconds or more after the start of the bank: the memory binding refuses each
signature from before its start plus the skew of an agent and twice the bound of its clock. Steps 2 to 5 take
longer than that.

A week of the budget starts at the grant, not on a calendar day: each window is 7 days from the issue of the budget,
and the charges of a window end with it. To change the amounts, select **Allow payments for 4 weeks** again. A change
keeps the sum that the agent spent in the current week.

## What the bank checks

The agent sends each payment to `POST /payments` with an HTTP message signature:
`{"payment","amount","payee"}`, and `"instance"` for a payment that you approved. The bank charges the amount to the
budget of the grant before it decides.

| Request | Answer |
| --- | --- |
| A payment at or under the threshold | `200`, `{"paid":{"amount":…,"payee":…}}`, after one commit that charges the amount and records the payment in the audit |
| A payment over the threshold, with no instance | `202`, `{"instance","expires","page"}`, after the commit of a pending instance. The bank charges nothing |
| The payment of the approval, with its instance | `200`, after one commit that charges the amount, consumes the approval, and records the payment |
| A payment over the rest of the current week | `403`, `{"recovery":"refuse"}`, before any approval. The bank charges nothing |
| A payment with another amount or payee than the approved one | `403`, `{"recovery":"refuse"}`. The approval stays for the approved payment |
| A second payment with the same approval | `409`, `{"recovery":"restart"}`. Send the payment again with no instance for a new approval |
| A payment after the end of the approval, 5 minutes after the request | `409`, `{"recovery":"restart"}` |
| A payment over the threshold in the 5 minutes after a denial | `409`, `{"recovery":"restart"}`, before any instance. The bank charges nothing |
| Two payments at one time that each need the rest of the week | One gets `200`. The other gets `409` when its commit conflicts, or `403` when it reads the sum after that commit |
| Payments at one time that each fit the budget | Each commit charges one budget record, so a payment whose commit conflicts gets `409`, `{"recovery":"restart"}`, and charges nothing. Send it again with the same payment identity |
| A request when the agent key holds 4,096 live replay records | `503` with `Retry-After: 1`. Send it again after one second, with a new signature |

The bank declares 4,096 replay records for each agent key and 65,536 in all (`REPLAY_CAPACITY`). The agent signs each
request with a 10-second window, so the record of a signature lives about 42 seconds: the window, the skew of 30
seconds, and twice the bound of the clock. One agent then keeps about 97 signed requests each second. An agent whose
clock is behind the clock of the bank by about the window or more gets `403` for each request.

The agent draws a payment identity of 16 random bytes for each payment, and prints it in base64url. The operation
identity of the commit comes from it, so the bank commits at most one payment for each identity. A lost reply is an
unknown outcome: the agent does not send the payment again. The bank has no route that finds a payment by its
identity.

The bank declares one type of operation, `bank:payment` version 1, with the title `Payment` and two fields: `amount`,
an amount of `iso4217:EUR` with 2 decimals and the cost field of the type, and `payee`, an IBAN
([Declare a type of operation](operation-approval.md#declare-a-type-of-operation)). The payment route builds the typed
operation of the payment that it executes, from its own inputs. The approval is valid only for the digest of the same
operation. An amount has two decimals, and the type refuses a payee that is not an IBAN with valid check digits. Each
other value refuses before any check of the agent.

## Run the check

```sh
cargo xtask test -p operation-approval
```

The check runs the same journey with the test authenticator of the core in place of a person: the bank on a socket,
the agent and the notifier over HTTP/2, and the steps of the page in process. It checks that a payment under the
threshold pays with no approval and adds its amount to the spent sum. It checks that a payment over the threshold needs
the approval of its card, and that a changed amount and a changed payee refuse. The notifier gives the address of that
payment one time, also after its restart. The approved payment serves once, and a payment over the rest of the week
refuses. A second check sends two payments at one time that each need the rest of the week: one pays, and the spent sum
stays at the limit. A third check denies a payment: the agent stops, the bank charges nothing, and the next payment over
the threshold refuses.

Three resource runs check the bank at the limits of its `Auth`: concurrent payments of one agent, a flood of approvals
with one passkey, and the approvals of another owner during that flood.
[Check a host at its limits](host-limits.md#the-approvals-of-the-bank) gives their commands and bounds.

## Clean up

Stop the notifier and the bank with Ctrl-C. To pair a new agent, remove `.rsauthnz-payment-agent` in your home
directory. To start the bank with a new site secret and issuer key, remove `.rsauthnz-bank-example`, or give another
directory to the bank and to the notifier: `cargo run --locked -p operation-approval --bin bank -- DIRECTORY`.
