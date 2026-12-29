# Approve the operations of an agent

Some operations of an agent need the decision of a person each time, such as a large payment or a release. The agent sends the
operation, and your site asks its owner. The owner reads the exact operation, and approves it with a passkey. The agent then
sends the operation again, and it runs one time. A changed amount or payee needs its own approval.

The owner asks for this in the [grant](grants.md#give-a-grant): `approval: true` on a permission, or a `threshold` in a
[budget](budgets.md#set-a-budget). Your [policy](authorization.md#check-an-agent) can also demand it for an action, and then no
grant can leave it out. [Run the operation approval example](operation-approval-example.md) shows the journey in a bank.

## Declare a type of operation

Declare each type of operation that has a cost or that a person can approve. The owner sees its title, its labels, and the
value of each field:

```rust
use rsauthnz::approval::{Field, FieldKind, FieldValue, Operation, Type};

let euro = Id::new("iso4217", "EUR")?;
let fields = vec![
    Field::new("amount", "Amount", FieldKind::Amount { unit: euro, decimals: 2 }),
    Field::new("payee", "Payee", FieldKind::Iban),
];
let payment = Type::new(Id::new("bank", "payment")?, 1, "Payment", fields, Some("amount"))?;
let builder = Auth::builder("https://bank.example", "Bank").operation(payment);
```

`1` is the version of the type. `Some("amount")` names the field that is the cost for a budget, in the unit of the budget.
[`FieldKind`](../../src/approval/operation.rs) has the kinds: an amount, a count, a choice, an IBAN, an HTTPS address, a
resource, a time, and a text. The approval page shows a text as a quote of the agent, so use another kind where you can.

A new label or field needs a new version. Declare each version that a route still runs.

## Execute the operation in your route

One call charges the budget, consumes the approval, and keeps the audit record:

```rust
let declared = auth.operation_type(&Id::new("bank", "payment")?, 1)?;
let operation = Operation::new(declared, vec![FieldValue::Number(cents), FieldValue::Text(payee.into())])?;
let mut scope = routes.agent_limited(&request, &[(&action, &resource)]).await?;
let receipt = auth.execute(&mut scope, &id, &operation).await?;
```

- Build the operation from the values that the route executes, never from a text of the agent.
- `id` is an [`OperationId`](../../src/transition/mod.rs) that names this one operation, such as a payment ID of the agent.
  The same operation with the same `id` gets the receipt of the first commit again. Nothing is charged or approved a second
  time.
- An operation can need several actions, such as the push of a release and the move of a tag. Name each one:
  `&[(&push, &image), (&tag, &latest)]`. The call refuses when one of them refuses.
- An agent has one open request for the same values, and one approval serves one operation. So give the type a field that
  tells two equal operations apart, such as the number of the invoice.

Run the effect after `execute`:

| The effect | What the route does |
| --- | --- |
| A call of a service that takes an idempotency key | Makes the call for each receipt, with `id` as the key. After a crash, the next request of the agent completes it |
| A call of another service | Makes the call only if `receipt.is_first()`. It never runs twice, but a crash can lose it |
| A write in your own database | Takes a [hold](budgets.md#hold-the-amount-for-an-effect-in-your-database) in place of `execute` |

### When the operation needs an approval

With no approval, `execute` asks the owner and refuses. `?` then answers the agent `403` with the approval page:

```json
{"type":"…problems.md#approval-required","recovery":"refuse",
 "instance":"…","expires":1800000300,"page":"https://bank.example/approve?instance=…"}
```

The agent then does this:

1. It gives `page` to its owner. A notifier can do it too, from the event
   [`approval-requested-1`](events.md#approval-requested-1).
2. It sends `{"instance":"…"}` to `POST /approvals/status` until the answer is `{"status":"approved"}`. After
   `{"status":"denied"}`, it stops the operation.
3. It sends the same operation again before `expires`, which is 5 minutes after the first request. After a lost answer, it
   does this again with the same `id`.

In Rust, `Problem::of(&response)` reads this answer, and `problem.waiting()` gives its three members.

## Show the approval page

Serve this page at `/approve`, or give another path to `Builder::approval_page`:

```html
<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Approve</title>
<rsauthnz-approval></rsauthnz-approval>
<script type="module" src="/rsauthnz-approval.js"></script>
```

The element shows each operation with **Approve with a passkey** and **Deny**. Only the signed-in owner of the agent can open
it. [The approval component](browser-adapter.md#show-an-approval-with-the-component) has its attributes, its events, and the
calls for a page of your own.

After **Deny**, each new request of the agent for an approval refuses for 5 minutes.

### List what waits for the owner

`approvals()` gives each operation and each [grant request](grants.md#let-an-agent-ask-for-a-grant) that waits for the
signed-in person:

```js
import { approvals } from "/rsauthnz.js";
const { approvals: operations, requests } = await approvals();
for (const { instance, expires } of operations) link(`/approve?instance=${instance}`, expires);
```

### Approve several operations with one touch

The agent sends each operation, and gives its owner one link with the instances of the refusals, at most 8:

```text
https://bank.example/approve?instance=<first>&instance=<second>
```

One passkey assertion approves the set. The agent then sends each operation again.

## When a request refuses

| Answer to the agent | Cause | What the agent does |
| --- | --- | --- |
| `403`, type `#approval-required` | The operation waits for its owner | Gives `page` to the owner, and sends the operation again after the approval |
| `403`, type `#approval-denied` | The owner denied the operation | Stops the operation |
| `409`, type `#approval-denied` | The owner denied a request in the last 5 minutes | Waits, then sends the operation again |
| `409` | Too many requests wait: 8 of one agent, or 16 for one owner | Sends it again after one of them ends |

An instance ends 5 minutes after the request. These events end it earlier, also after its approval:

| Event | What ends |
| --- | --- |
| The [grant](grants.md#give-a-grant) of the agent changes or ends | Each instance of the agent and of its child agents |
| The agent ends | The same, and each [grant request](grants.md#let-an-agent-ask-for-a-grant) of the agent |
| A restore of the store | Each instance and each grant request |

The owner then no longer finds these requests in the list, and other agents can ask in their places.

## What an approval proves

The passkey signs a digest of each value and each label of the operation, the grant, and the end. A passkey prompt shows none
of this. Only your approval page does. So serve the page from your own origin with no foreign script, and show each value as
text.

The audit record names the owner, the operation, and the set that the passkey signed. An auditor can calculate the digest
again from the receipt: the module [`rsauthnz::approval`](../../src/approval/mod.rs) has the canonical forms. A passkey whose
counter did not advance adds `possible-clone` to the audit action, as at a [sign-in](passkeys.md#read-the-evidence-of-a-sign-in).

## Without `Auth`

[`Approvals`](../../src/approval/mod.rs) gives each step as a proposal that you commit to your store. Its documentation has
the limits and the errors.
