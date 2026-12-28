# Approve the operations of an agent

Some operations of an agent need the decision of a person each time, such as a large payment or a release. The agent asks.
Its owner reads the exact operation, and approves it with a passkey. The agent then runs it one time. A changed amount or
payee refuses.

The owner asks for this in the [grant](grants.md#give-a-grant): `approval: true` on a permission, or a `threshold` in a
[budget](budgets.md#set-a-budget). Your [policy](authorization.md#check-an-agent) can also demand it for an action, and then no
grant can leave it out. [Run the operation approval example](operation-approval-example.md) shows the journey in a bank.

## Declare a type of operation

Declare each type of operation that a person can approve. The owner sees its title, its labels, and the value of each field:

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

## Ask the owner in your route

One route serves both requests of the agent: the first one with no approval, and the second one with it.

```rust
let declared = auth.operation_type(&Id::new("bank", "payment")?, 1)?;
let operation = Operation::new(declared, vec![FieldValue::Number(cents), FieldValue::Text(payee.into())])?;
let mut scope = routes.agent_limited(&request, &action, &resource).await?;
let Some(receipt) = auth.execute(&mut scope, &id, &operation, instance.as_ref()).await? else {
    return routes.ask_owner(&scope, &operation).await;
};
```

- Build the operation from the values that the route executes, never from a text of the agent.
- `id` is an [`OperationId`](../../src/transition/mod.rs) that names this one operation, such as a payment ID of the agent.
  `instance` is `InstanceId::parse(text)?` from the second request.
- `execute` charges the budget, consumes the approval, and keeps the audit record in one commit.
- The same operation with the same `id` gets the receipt of that commit again. Nothing is charged or approved a second time.

Run the effect after `execute`:

| The effect | What the route does |
| --- | --- |
| A call of a service that takes an idempotency key | Makes the call for each receipt, with `id` as the key. After a crash, the next request of the agent completes it |
| A call of another service | Makes the call only if `receipt.is_first()`. It never runs twice, but a crash can lose it |
| A write in your own database | Takes a [hold](budgets.md#hold-the-amount-for-an-effect-in-your-database) in place of `execute` |

`routes.ask_owner` answers `202`:

```json
{"instance":"…","expires":1800000300,"page":"https://bank.example/approve?instance=…"}
```

The agent then does this:

1. It gives `page` to its owner. A notifier can do it too, from the event
   [`approval-requested-1`](events.md#approval-requested-1).
2. It sends `{"instance":"…"}` to `POST /approvals/status` until the answer is `{"status":"approved"}`. After
   `{"status":"denied"}`, it stops the operation.
3. It signs the operation again with the instance, in the 5 minutes after the first request. After a lost answer, it does
   this again with the same `id`.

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

The agent asks for each operation, and gives its owner one link with at most 8 instances of this agent:

```text
https://bank.example/approve?instance=<first>&instance=<second>
```

One passkey assertion approves the set. The agent then sends each operation with its own instance.

An agent can also ask before it sends an operation. `POST /approvals` takes the operation in a signed request, and answers
as `routes.ask_owner`. Each value is a string, also a number:

```json
{"resource":"bank:account-1","action":"bank:payments.send","type":"bank:payment","version":1,
 "values":{"amount":"12000","payee":"DE89370400440532013000"}}
```

## When a request refuses

| Answer to the agent | Cause | What the agent does |
| --- | --- | --- |
| `403`, type `#approval-required` | The route takes no approval with this request | Ask at `POST /approvals` |
| `403` | The operation is not the approved one | Send the approved values |
| `403`, type `#approval-denied` | The owner denied the operation | Stop the operation |
| `409`, type `#approval-denied` | The owner denied a request in the last 5 minutes | Wait, then ask again |
| `409` | The instance ended, or another operation used it | Ask again |
| `409` | Too many requests wait: 8 of one agent, or 16 for one owner | Ask again after one of them ends |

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
