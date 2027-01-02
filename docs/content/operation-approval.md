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
resource, a time, a text, a text of several lines, and a content. The approval page shows a text as a quote of the agent, so
use another kind where you can. For a content, such as a file, it shows only the size and the SHA-256 digest. With
`.optional()`, an operation can have no value of a field, and the page says so.

A new label or field needs a new version. Declare each version that a route still runs.

A request for an approval waits for 5 minutes. For a decision that can come later, such as the one on a release, declare another
time of at most 24 hours: `.with_wait(Duration::from_secs(24 * 60 * 60))?`. A new time needs no new version.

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
2. It sends `{"instance":"…"}` to `POST /approvals/status` with the field `Prefer: wait=50`. The answer comes with the decision,
   or after 50 seconds. After `{"status":"pending"}`, it waits for one second and asks again, until `expires`.
3. After `{"status":"approved"}`, it sends the same operation again in the next 5 minutes. After a lost answer, it does this
   again with the same `id`. After `{"status":"denied"}`, it stops. A `reason` in this answer has the words of the owner.

An agent in Rust [does this with its client](client.md#wait-for-an-approval).

Give the timer of your runtime to the routes: `Routes::new(auth)?.with_timer(tokio::time::sleep)`. Without it, and while 256 other
requests are open in the process, each answer comes at once. The owner can decide at another server of the site.

## Show the approval page

Serve this page at `/approve`, or give another path to `Builder::approval_page`:

```html
<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Approve</title>
<rsauthnz-approval></rsauthnz-approval>
<script type="module" src="/rsauthnz-components.js"></script>
```

The [element](components.md) shows each operation with **Approve with a passkey** and **Deny**. Only the owner of the agent can open
it, and a signed-out owner signs in there. For a page with your own cards, call the
[browser adapter](browser-adapter.md#agents-oauth-clients-and-clis).

After **Deny**, each new request of the agent for an approval refuses for 5 minutes. With **Deny with a reason**, the owner also
tells the agent why.

### List what waits for the owner

With no query, the same page lists each operation and each [grant request](grants.md#let-an-agent-ask-for-a-grant) that waits for
the signed-in person. `approvals()` gives this list to a page of your own.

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
| `409`, type `#approvals-full` | Too many requests wait | Sends it again after one of them ends |

At most 8 requests of one agent wait, and at most 16 for one owner. An agent asks only while fewer of its own requests wait than
its owner has free. So one agent cannot keep the others from their owner.

A request ends at `expires`, and an approval 5 minutes after the decision. These events end both earlier:

| Event | What ends |
| --- | --- |
| The [grant](grants.md#give-a-grant) of the agent changes or ends | Each instance of the agent and of its child agents |
| The agent ends | The same, and each [grant request](grants.md#let-an-agent-ask-for-a-grant) of the agent |
| A restore of the store | Each instance and each grant request |

The owner then no longer finds these requests in the list, and other agents can ask.

## What an approval proves

The passkey signs a digest of each value and each label of the operation, the grant, and the end. A passkey prompt shows none
of this. Only your approval page does. So serve the page from your own origin with no foreign script, and show each value as
text.

The owner can save a [proof](proofs.md) of each decision. Each reader checks it with only the public keys of your site, and the
site itself cannot put another operation into it.

The [audit record](storage.md#read-the-audit-log) of a decision names the owner, the request, and the time, and no value of the
operation. A passkey whose counter did not advance adds `possible-clone` to the audit action, as at a
[sign-in](passkeys.md#read-the-evidence-of-a-sign-in).

### Attacks of an agent on its approval

[A study of agent approvals](https://arxiv.org/abs/2610.21063) names 12 attacks. These rules stop 11 of them:

| Attack | What stops it |
| --- | --- |
| A second amount or a second payee hides in the values | A type has a fixed list of fields, and the page shows each one |
| A text hides a part, or moves the text after it | A [text with a hidden character or a large empty area](parser-limits.md#text-shown-to-a-person) refuses |
| A field of the agent looks like a label of the site | Your code declares each label, and the page marks each text of the agent |
| Two operations look the same | Each kind of field has one exact form. A value with no such form gets no card and no button |
| The agent changes the operation after the approval, or uses the approval again | The commit compares each value with the approved one, and consumes the approval |
| One signature fits two requests | The passkey signs the digest of one canonical form, with the random identity of the request |
| The agent adds a passkey of its own | Only the session of the person adds a passkey, after a recent sign-in |
| The agent asks until the person approves | At most 8 requests of an agent wait. After a denial, it cannot ask for 5 minutes |
| Many small operations stay under the threshold | The limit of the [budget](budgets.md) counts each one |

The last attack is a foreign script in the approval page. It shows one operation, and asks the passkey for another one. Only your
page can prevent it: serve it with `Content-Security-Policy: default-src 'self'`.

## Without `Auth`

[`Approvals`](../../src/approval/mod.rs) gives each step as a proposal that you commit to your store. Its documentation has
the limits and the errors.
