# Run the operation approval example

The operation approval example is a bank on [axum](https://docs.rs/axum/0.8.9). A payment agent asks its owner to
approve one payment of an amount to a payee. The owner reads the payment on the approval page and approves it with a
passkey. Then the payment route consumes the approval in the commit of the payment. A changed amount or payee refuses.
So the approval binds the amount and the payee, as the dynamic linking of PSD2 strong customer authentication requires.

The bank is on the short path: one `Auth` and its [route set](http-binding.md#the-route-set), with the routes of
[Serve approvals through `Auth`](operation-approval.md#serve-approvals-through-auth). The bank keeps each account,
grant, approval, and payment in memory, so a restart of the bank loses them. Its site secret and its issuer key stay
in file custody in `.rsauthnz-bank-example` in your home directory. The agent keeps its key and its identity in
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
4. In a second terminal, pair the agent with the code:

   ```sh
   cargo run --locked -p operation-approval --bin payment-agent -- pair pair_0123456789abcdef0123456789abcdef
   ```

   It prints: Paired. Allow payments with approval on the page of the bank, then run `pay`.
5. Reload the page of the bank. Select **Allow payments with approval for 1 hour** for `payment-agent`. Each payment
   of the agent now needs your approval.
6. Ask for a payment:

   ```sh
   cargo run --locked -p operation-approval --bin payment-agent -- pay 120.00 DE89370400440532013000
   ```

   The amount is in euros. The agent prints the payment and the address of its approval page, `http://localhost:8090/approve?instance=…`
   with the 22 characters of the instance, and waits for at most 5 minutes.
7. Open the address. The [approval component](browser-adapter.md#show-an-approval-with-the-component) shows the card
   of the payment: its title, the amount, and the payee in groups of four characters. Your passkey signs the digest of
   exactly these values and labels. Select **Approve with a passkey**.
8. The agent sends the payment. It prints `The bank answered 200 OK:` and the payment.

The agent signs its first request 32 seconds or more after the start of the bank: the memory binding refuses each
signature from before its start plus the skew of an agent and twice the bound of its clock. Steps 2 to 5 take
longer than that.

## What the bank checks

| Request | Answer |
| --- | --- |
| The payment of the approval | `200`, `{"paid":{"amount":…,"payee":…}}`, after one commit that consumes the approval and records the payment in the audit |
| A payment with another amount or payee | `403`, `{"recovery":"refuse"}`. The approval stays for the approved payment |
| A second payment with the same approval | `409`, `{"recovery":"restart"}`. The agent asks for a new approval |
| A payment after the end of the approval, 5 minutes after the request | `409`, `{"recovery":"restart"}` |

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
the agent over HTTP/2, and the steps of the page in process. It checks that a changed amount and a changed payee
refuse, that the approved payment serves once, and that a second payment refuses.

Two resource runs check the bank at the limits of its `Auth`: a flood of approvals with one passkey, and the approvals
of another owner during that flood. [Check a host at its limits](host-limits.md#the-approvals-of-the-bank) gives their
commands and bounds.

## Clean up

Stop the bank with Ctrl-C. To pair a new agent, remove `.rsauthnz-payment-agent` in your home directory. To start
the bank with a new site secret and issuer key, remove `.rsauthnz-bank-example`, or give another directory:
`cargo run --locked -p operation-approval --bin bank -- DIRECTORY`.
