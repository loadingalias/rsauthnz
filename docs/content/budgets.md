# Limit what an agent spends

A budget lets an owner set a limit once. The agent then acts with no prompt within it. For example, alice lets her agent
pay at most 500.00 EUR each day, and she approves each payment over 100.00 EUR. The limit also holds for requests at the
same time on several servers. [Run the operation approval example](operation-approval-example.md) shows it in a bank.

## Set a budget

The owner adds a budget to a permission of the [grant](grants.md#give-a-grant):

```js
await grant(agent, {
  permissions: [{
    resource: "bank:account-1",
    action: "bank:payments.send",
    budget: { unit: "iso4217:EUR", limit: 50_000, period: 86_400, threshold: 10_000 },
  }],
  deadline: new Date(Date.now() + 28 * 86_400_000),
});
```

- `unit` is an identifier of your application. `limit` is in its smallest step, such as cents.
- `period` is the length of each window in seconds, at least 60. The first window starts at the grant, not on a calendar day,
  and the last one ends with the grant. So this grant of 28 days has 28 windows of a day. With no `period`, the limit is for
  the whole grant.
- `threshold` is optional. The owner approves each operation whose cost is over it. Do not use it with `approval: true`,
  which asks for each operation.

A new grant with the same unit and period keeps the sum of the current window, also with another limit or threshold. With
another unit or period, it starts at zero. `agents()` gives the current sum in
[`grant.spent`](grants.md#show-the-active-access).

## Select what to count

A budget can count all that an operation can state:

- **Money**, such as `iso4217:EUR` in cents.
- **Records that leave your system**, such as `app:patient-record`. The limit is then the size of the worst leak.
- **Messages in the name of the person**, such as `app:message`.
- **Changes that reach other people**, such as `app:release`.

## Show what an agent can do alone

`agents()` gives the most that an agent can do from now to its deadline with no approval. For the grant above, before its
first payment:

```json
{"alone":{"most":{"iso4217:EUR":"1400000"},"unlimited":[]}}
```

Each charge is in the commit of its operation, so the agent never passes this amount.

- `most` has, for each unit, what is left of the current window and the limit of each later one. A threshold does not lower
  it, because many small operations reach the limit. The amount is a string of digits, because it can be more than a
  JavaScript number holds.
- `unlimited` has each permission with no budget and no approval.
- A permission with `approval: true` adds nothing, because the owner approves each operation.
- It is `null` for an [agent that another agent enrolled](grants.md#let-an-agent-enroll-child-agents). That one spends the
  budgets of its parent.

In Rust, [`grant::alone`](../../src/grant/budget.rs) gives the sum for a person, or for
[each agent of a site](grants.md#find-who-had-access-at-a-time).

## Charge the cost

Give the [type of the operation](operation-approval.md#declare-a-type-of-operation) a cost field. Then
[`auth.execute`](operation-approval.md#execute-the-operation-in-your-route) charges the cost of what your route executes, and
the owner approves each operation over the threshold:

```rust
let mut scope = routes.agent_limited(&request, &[(&action, &resource)]).await?;
let receipt = auth.execute(&mut scope, &id, &operation).await?;
```

Build the operation, with its cost, from the values that the route executes, never from a cost that the agent claims. `id` is
an [`OperationId`](../../src/transition/mod.rs) that names this one operation, such as a payment ID of the agent. One identity
commits one time, and with another operation it refuses.

- A cost over the rest of the window refuses with `403` and the type `#budget-spent`, before any effect.
- Charges of one budget at the same time take turns. Each one commits while the budget has room.
- **For an effect outside your store**, such as a call to a payment provider,
  [run the effect](operation-approval.md#execute-the-operation-in-your-route) after `execute`. A failed effect keeps its charge,
  so the agent never spends more than the limit.

## Hold the amount for an effect in your database

Use a hold for an effect that commits in your own database, such as the release of a package. The amount counts as spent
until you settle the hold. A capture makes it a charge. A void gives it back, so a refused operation costs nothing.

1. Write the operation identity to your database. You need it to settle the hold after a crash.
2. Take the hold right before your transaction:

   ```rust
   let hold = auth.hold(&mut scope, &id, &operation, DEADLINE_DEFAULT).await?;
   ```

   `DEADLINE_DEFAULT` is 60 seconds. The most is 300 seconds. As `execute` does, `hold` asks the owner to approve an operation
   that needs it. An operation with no cost can hold too.
3. If `hold.settlement` is `Settlement::Open`, run one transaction. Check `hold.deadline` by the clock of your database, and
   write the effect and a receipt. Keep the fields of the hold in the receipt, because the hold ends after its settlement.
4. If the effect did not commit, commit a refusal. Give the receipt and the refusal the same unique key, the operation
   identity. Then only one of them can commit.
5. Settle the hold:

   ```rust
   if released {
       auth.capture(&id).await?;
   } else {
       auth.void(&id, Refusal::new(b"refusal:release-7")?).await?;
   }
   ```

Obey these rules:

- **Settle each hold, also after a crash.** Time settles no hold. An open hold counts until its window ends, and each
  [revocation](#wait-for-open-holds-after-a-revocation) waits for it. After a start, capture each operation that has a receipt.
  For each other one, commit the refusal and then void it.
- **Void each operation that you refuse**, also when you do not know its hold. A hold that arrives later is then
  `Settlement::Voided`, and counts nothing.
- **After a lost reply, make the same call again.** It gives the first outcome. `auth.hold_outcome(&id)` gives it too.
  Never use another identity for the same operation.

A backend in another process makes these calls through [`rsauthnz_http::Backend`](backend.md).

## Wait for open holds after a revocation

A revocation refuses the next request of the agent at once. But an effect with an open hold can still commit in your
database. So `revokeGrant`, `revokeAgent`, the stop of each agent, and `eraseAccount` answer `202` while such a hold is open:

```json
{"until":1800000300,"holds":[{"operation":"<base64url>","agent":"rsauthnz:…","deadline":1800000300}]}
```

Tell the owner that these operations can still complete. After `until`, your application starts none of them. Read
`GET /grants/pending?agent=…` until the answer is `{}`. Then no effect of the grant can commit any more. An erased account has no
session for this read, so look up each named operation with `auth.hold_outcome`.

- To make the wait short, settle right after your transaction. To end it now, commit the refusal of each named operation with
  no receipt, and then void it.
- For 300 seconds after a restore or a start of a memory store, the answer stays `202`. The store can have lost a hold.
- After a change of your policy, `auth.policy_pending()` gives the open holds of the earlier versions.

## Paths that serve no limit

An action with a budget or an approval needs a commit. So these paths refuse it:

- `routes.agent`, and `auth.agent_enforce` before the charge and the approval.
- A [grant that a device checks offline](trust-snapshots.md#check-the-grant-of-an-agent-offline).
- A JWT access token of the [OAuth client](bearer-bridge.md#select-the-format-of-the-tokens), and the introspection of a
  reference token.

## Lost answers and restore

- **A lost answer of a charge.** The commit can have charged the budget. Execute the same operation again with the same `id`,
  which charges nothing twice. Never charge again under another identity.
- **A restore** can lose charges whose effects stay in the world. So each window that started before the restore refuses each
  charge until it ends. For a limit of the whole grant, the owner revokes the grant and gives a new one.
- **A new budget in the first seconds after a start or a restore** gets `503`. Send the grant again.
