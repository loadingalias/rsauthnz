# Commit a change with a proposal

A change of authority is a `Proposal`: the change, its audit, and each record that the decision read. The store checks
those records again and commits everything together. So no concurrent change gets between the decision and the commit. A
proposal grants nothing before its commit.

`Auth` commits the proposals of its own calls, and [`rsauthnz_policy::change`](policy.md#change-a-relation) commits a change of a
stored policy. Commit one yourself to keep the audit and the outcome of your own operation in the store.

## Commit a proposal

This commit records an operation of a person:

```rust
use rsauthnz::store::driver::Plan;
use rsauthnz::transition::{Audit, OperationId, Proposal};

let scope = auth.check(access.session().evidence(), &action, &resource).await?;
let (mut slot, now) = (auth.slot().await?, auth.now());
let audit = Audit { actor: scope.permit().principal.clone(), action, time: now };
let mut proposal = Proposal::new(OperationId::new(payment)?, audit, &request, auth.limits())?;
scope.gate(&mut proposal)?;
slot.commit(proposal, Plan::default(), now).await?;
```

- `payment` names this one operation, such as the payment ID of the client. The same request with that identity gets the first
  result, and nothing commits again. Another request with it refuses.
- `request` has each fact that selects the effect, such as the account and the amount.
- `scope.gate` adds the records of the check. Name each other record that your decision read with `proposal.read`, also a record that
  was absent.
- Set `proposal.until(deadline)` when the authority of the decision ends, such as a one-use value. The store compares it with its
  own clock inside the commit.
- A slot holds one of the [commit drivers](admission.md) of the `Auth`. Take it just before the commit, and wait for no other
  service while you hold it.

For an [operation of an agent](operation-approval.md#execute-the-operation-in-your-route), `scope.propose(operation, request, now)`
makes the proposal, with the owner, the grant, the budget, and the approval of the agent.

A proposal can prepare a credential. Only `receipt.artifact()` of the commit gives its bytes. The receipt clears its memory when it
drops, so clear each copy that you make. A proposal has at most 64 reads and changes, and 8 effect intents. You can change these
[limits](../../src/limits/mod.rs).

## Outcomes and recovery

`?` turns a refused commit into its [response](http-binding.md#return-a-problem). Your own code can read
`error.recovery()`:

| `Recovery` | What occurred | What to do |
| --- | --- | --- |
| `Restart` | Nothing committed, because another change was first | Read the current state, decide again, and commit as a new operation |
| `Wait` | Nothing committed. The host has no room, or a service does not answer | Send the same request again after a moment |
| `Lookup` | The commit can have occurred. Its reply was lost, and its outcome is not known yet | Keep the operation identity. Read `auth.store().outcome(&operation)` later. Never start the request as a new operation |
| `Verify` | Nothing committed. The change needs a new sign-in | Ask the person to sign in, and start again |
| `SignIn` | Nothing committed. The person is signed out | Ask the person to sign in, and start again |
| `Forget` | Nothing committed. The passkey was removed before | The browser tells the passkey provider to forget it |
| `Refuse` | Nothing committed | Stop. A retry gets the same answer |

After a lost reply, the driver looks up the outcome before it answers. So `Lookup` is rare.

## Call another service after the commit

A message or a call of a provider cannot be part of a commit. `proposal.intend` records the call in the commit, so that a
crash does not lose it. A worker makes the call:

1. Read the open intents with `Store::range` and the prefix `Kind::Intent.key(&[])`. Skip `Effect::Journal`, which belongs
   to the driver.
2. Make the call. Use the key of the record as the idempotency key, because a crash can repeat the call.
3. End the record with a commit, after you know the end of the call.

[`Intent`](../../src/transition/mod.rs) gives the states of a call that you cancel.

## Without `Auth`

Commit with `driver.commit(&mut store, proposal, plan, now)`. Its
[`Outcome`](../../src/transition/mod.rs) has the same recoveries.
[Run several servers](servers.md#recover-a-lost-reply-without-auth) gives the recovery on another server.
