# Run the operation approval example

The operation approval example is a bank on [axum](https://docs.rs/axum/0.8.9). The owner of a payment agent sets a
weekly budget and a threshold once. The agent then pays within the budget with no prompt. For a payment over the
threshold, the owner reads the payment on the approval page and approves it with a passkey. The approval is valid only
for that amount and that payee, as the dynamic linking of PSD2 strong customer authentication requires.

## Before you start

- Clone the repository, and install the toolchain that `rust-toolchain.toml` pins.
- Use Chrome or Firefox with a passkey provider. Safari omits the session cookie of a
  [site on HTTP](web-example.md#run-the-example).
- On Linux, use a synchronized clock. The bank and the agent refuse to start with a clock that has no bound.
- Remove the directory `.rsauthnz-payment-agent` of an earlier run from your home directory.

## Run the example

Run each command from the root of the repository.

1. Start the bank. It serves `http://localhost:8090` until you stop it with Ctrl-C:

   ```sh
   cargo run --locked -p operation-approval --bin bank
   ```

2. Open `http://localhost:8090`. Sign up with a name and a passkey, then sign in.
3. Keep the budget of `500.00` EUR for each week and the threshold of `100.00` EUR, or type other amounts with two
   decimals. Select **Make a pairing code**, and copy the code. It needs a sign-in in the last 5 minutes. The agent
   that uses the code gets this budget for 4 weeks.
4. In a second terminal, pair the agent. Paste the code when the agent asks for it. The agent refuses a code in its
   arguments, because other processes of the computer can read them:

   ```sh
   cargo run --locked -p operation-approval --bin payment-agent -- pair
   ```

5. Send a payment under the threshold. No page asks you, and the agent prints `The bank paid:` with the payment:

   ```sh
   cargo run --locked -p operation-approval --bin payment-agent -- pay 40.00 DE89370400440532013000
   ```

   Reload the page of the bank. It shows `40.00 EUR of 500.00 EUR spent this week`.
6. In a third terminal, start the notifier. It gets the [security event](events.md#approval-requested-1) of each
   payment that waits. It has no session and no passkey, so it can approve nothing:

   ```sh
   cargo run --locked -p operation-approval --bin notifier
   ```

7. Send a payment over the threshold. The agent and the notifier print the address of the approval page, and the agent
   waits for you:

   ```sh
   cargo run --locked -p operation-approval --bin payment-agent -- pay 120.00 DE89370400440532013000
   ```

8. Open the address. The [approval component](browser-adapter.md#show-an-approval-with-the-component) shows the amount
   and the payee. Select **Approve with a passkey** in the 5 minutes after the request.
9. The agent sends the payment again with the approval, and prints `The bank paid:`. The page of the bank shows
   `160.00 EUR of 500.00 EUR spent this week`.

To deny the payment, select **Deny** in step 8. The bank charges nothing. For 5 minutes, the agent cannot ask you again.

To change the budget, type the amounts and select **Give this budget** beside the agent. The sum of the current week
stays. A week starts at the first budget, not on a calendar day.

The bank keeps its accounts, grants, and payments in memory, so a restart loses them. It also loses its
[replay records](http-signatures.md#the-replay-store), so the bank refuses each request of an agent in the first 32
seconds after its start.

## When the bank refuses a payment

| Payment | Answer |
| --- | --- |
| Over the rest of the current week | `403`, before any approval |
| With another amount or payee than the approved one | `403`. The approval stays for the approved payment |
| With an approval that ended, or that paid another payment | `409`. Send the payment with no approval |
| At the same time as another payment of the agent | `409` for one of the two, which charged nothing. Send it again |

The bank pays each payment identity at most one time. After a lost answer, the same payment with the same identity gets the
first answer again. Each `pay` command draws a new identity and prints it, so a second command is a second payment.

## Read the code

- [`src/lib.rs`](../../examples/operation-approval/src/lib.rs) is the bank: the declared type of the payment, the
  policy, and the payment route. The route charges the amount that it executes, never a claim of the agent.
- [`src/agent.rs`](../../examples/operation-approval/src/agent.rs) is the agent: its pairing, its credential, and its
  signed requests.
- [`src/notifier.rs`](../../examples/operation-approval/src/notifier.rs) polls the security events and checks their
  signatures.

`cargo xtask test -p operation-approval` runs this journey with a test authenticator in place of a person.

## Clean up

Stop the bank and the notifier with Ctrl-C. Remove these two directories from your home directory:
`.rsauthnz-payment-agent` holds the key of the agent, and `.rsauthnz-bank-example` holds the site secret, the issuer
key, and the secret of the notifier.
