# Check and execute from a backend in another process

A backend of your application can run in another process than its `Auth`. [`Backend`](../../rsauthnz-http/src/backend.rs) is its
client. Each method has the name and the result of its operation in the process of the `Auth`:

| Method | Use | Calls to the `Auth` |
| --- | --- | --- |
| `assertion` | Check the request of a browser | About two each day |
| `agent`, `agent_limited` | Check the request of an agent | One for each request |
| `execute` | Charge the cost of an operation of an agent, and consume its approval | One for each call |
| `hold`, `capture`, `void`, `hold_outcome` | Hold and settle that cost for an effect in your database | One for each call |
| `change` | Change a relation of a [stored policy](policy.md), such as the owner of a new document | One for each call |

A call for an agent carries the request of the agent, with its signature or its [short secret](short-secret.md). So a backend
cannot use a grant with no request of its agent.

## Connect the backend

1. At the backend, make its key in [custody](custody.md), and print the fingerprint of the key:

   ```rust
   let key = custody.key(KeyId::from_bytes(*b"shop.backend.key"), Algorithm::default(), &mut random).await?;
   println!("{}", key.fingerprint());
   ```

2. At the `Auth`, name the backend and its fingerprint. The list has each relation that the backend can change:

   ```rust
   let owner = Relation::new("owner")?;
   let builder = builder.backend(Id::new("acme", "shop")?, FINGERPRINT, vec![owner.guard().clone()]);
   ```

3. At the backend, make the client:

   ```rust
   let site = Site::new("https://app.example")?;
   let post = move |body| client.post("https://auth.example/backend", "application/cbor", body);
   let backend = Backend::new(site, auth::audience(), custody, key, clock, random::system, post);
   ```

   `post` is the HTTPS client of your host. It sends each body one time, and gives `None` when no complete response came. Keep
   the bodies out of your logs.

To end the access of a backend, remove its line and start the `Auth` again. For a backend that gets its identity from a
[workload authority](workload.md), use a credential in place of the fingerprint. Then a revocation ends its access with no
restart:

1. At the `Auth`, trust the authority with `Builder::workloads(trust, issuer, audience, fetch)`
   ([Verify with a snapshot](trust-snapshots.md#verify-with-a-snapshot)).
2. Give the backend a credential for the audience `rsauthnz:site`. Call `backend.renew(credential, key)` before its first call,
   and after each renewal. Such a backend changes no relation.

When the backend serves another host than the `Auth`:

- For browsers, give both `Site` values the same registrable domain with `with_assertion_domain`
  ([Check a request without a store read](sessions.md#check-a-request-without-a-store-read)).
- For MCP clients, add `.resource("https://mcp.example/mcp")` to the `Site` of the backend. Send each `GET` of
  `/.well-known/oauth-protected-resource…` at that host to the route set.

## Check the request of a browser

```rust
let checked = backend.assertion(request.headers()).await?;
```

Call it before each effect. It gives the account and its verification with no store read. The client keeps the keys of the
assertions in memory, and asks for the next ones by itself.

The end of the access of a backend stops the next keys. The keys that it holds serve until the end of their day. After a
[new site secret](export.md#keys-that-stay-behind), make a new `Backend`.

## Check the request of an agent

```rust
let caller = backend.agent(&request, &[(&action, &resource)]).await?;
```

Call it before each effect. `caller` names the agent, its owner, and the revision of its grant. An action with a budget or an
approval refuses: call `execute` or `hold` for it. For a request that comes before its operation, such as an upload, call
`backend.agent_limited`.

The body stays at your backend: the client sends only its digest. For a large upload, give a `Request<BodyDigest>`
([Check an upload before you read it](http-signatures.md#check-an-upload-before-you-read-it)). A signed request serves one
call, so name each action of its operation in that call. A request with a [short secret](short-secret.md) serves more than one
call. To learn which actions its client can do, make one call for each.

## Execute or hold an operation

`execute` and `hold` check the request of the agent themselves, so do not call `agent` before them. Build the
[typed operation](operation-approval.md#declare-a-type-of-operation) from your own values, and declare the same type at the
`Auth`.

For an effect outside your database, [execute the operation](operation-approval.md#execute-the-operation-in-your-route) first:

```rust
let first = backend.execute(&request, &[(&action, &resource)], &id, &operation).await?;
```

Run the effect after each accepted call, with `id` as the idempotency key of its service. With no such service, run it only when
`first` is `true`.

For an effect in your database, do the steps of
[Hold the amount for an effect in your database](budgets.md#hold-the-amount-for-an-effect-in-your-database) with the client:

```rust
let hold = backend.hold(&request, &[(&action, &resource)], &id, &operation, DEADLINE_DEFAULT).await?;
// Your database checks `hold.deadline` and commits the effect with its receipt, or commits a refusal.
if released {
    backend.capture(&id).await?;
} else {
    backend.void(&id, Refusal::new(b"refusal:release-7")?).await?;
}
```

When the operation needs an approval, the `Auth` asks the owner, and the problem has the approval page. Its response tells
the agent [what to do](operation-approval.md#when-the-operation-needs-an-approval).

A `Problem` of the kind `ProblemKind::Recovery(Recovery::Lookup)` means that no complete answer came. The `Auth` can have
committed the call:

- After a `capture` or a `void`, make the same call again. It gives the first outcome.
- After an `execute`, ask the agent for a new signed request, and execute the same operation again with the same `id`.
- After a `hold`, call `backend.hold_outcome(&id).await?`. With `None`, the hold can still arrive. Ask the agent for a new
  signed request and hold the same operation again, or commit your refusal and call `void`.

## Change a relation

```rust
let tuple = Tuple { resource: &document, relation: &owner, principal: &person };
backend.change(Change::Tuple(tuple, None)).await?;
```

The person then has each action that a [rule](policy.md) gives to the path `owner`. The `Auth` refuses a relation that is not in
the list of the backend. Give no backend the relation of an administrator: a stolen key then makes one. After a lost answer,
make the same change again.

## Answer a problem

Each method gives a `Problem`, and `problem.response(&site)` is the answer to your caller. `ProblemKind::Backend` is the one that
you correct: the `Auth` refuses the credential, the key, or the clock of the backend. Log it. Its caller gets `503`.

A browser with no current assertion gets `401` with `{"recovery":"refresh"}`. The [browser adapter](browser-adapter.md)
refreshes it and sends the request again.

## Call the route from another language

`POST /backend` takes the media type `application/cbor`, at most 64 KiB, and no `Cookie`, `Origin`, or `Sec-Fetch-Site` field.
The body is the array `[credential, proof, call]` of three byte strings, and `call` is the encoding of one array:

| Call | Answer |
| --- | --- |
| `["keys"]` | The bytes of the assertion keys |
| `["agent", method, target, headers, digest, permissions]` | `[agent, owner, revision]` |
| `["agent_limited", …]` with the same members | `[agent, owner, revision]` |
| `["execute", …, operation, form]` after the same members | `true` when this call committed the operation first, or `false` |
| `["hold", …, operation, form, deadline]` after the same members | The hold |
| `["capture", operation]` | The hold |
| `["void", operation, refusal]` | The hold, or `null` |
| `["hold_outcome", operation]` | The hold, or `null` |
| `["relate", resource, relation, principal, end]` | `null` |
| `["unrelate", resource, relation, principal]` | `null` |
| `["link", resource, relation, resources]` | `null` |

- Each array has the [deterministic encoding](parser-limits.md). An identifier is `[kind, namespace, value]`
  ([CBOR forms](vocabulary.md#cbor-forms)).
- `target` is the path and the query. `headers` is an array of `[name, value]`, with each name in lowercase and each value as a
  byte string. `digest` is the SHA-256 digest of the body. `permissions` is an array of 1 to 8 `[resource, action]`.
- `operation` is the identity of the operation, 1 to 64 bytes, and `refusal` has 1 to 256 bytes. `deadline` is at most 300
  seconds from now.
- `form` is the bytes of [`approval::Operation::form`](../../src/approval/operation.rs).
- `revision` is `[clock, identity]`. A hold is `[operation, agent, owner, revision, policy, approver, cost, deadline,
  settlement]`. `policy` is `[authority, coordinate]`, and `cost` is `[unit, amount]`. `approver` and `cost` can be `null`.
  `settlement` is 0 for open, 1 for captured, and 2 for voided.
- `relation` is the name of a relation. `end` is in seconds since the Unix epoch, or `null` for no end.

`credential` is the 2,017 bytes of the public key, or the workload credential. `proof` is the
[proof of possession](credential-format.md#prove-possession) of these bytes. Its challenge is the SHA-256 digest of the text
`rsauthnz.backend.call.1` and the bytes of `call`.

A status `400` or `415` refuses the backend itself. `413` is a body over 64 KiB, and `503` means that nothing committed. Each
other status is the [problem](problems.md) of the agent or of its operation.

The bytes of the keys are, in this order:

1. The version 1, in one byte.
2. The epoch and the lifetime in nanoseconds, as big-endian 64-bit numbers.
3. The adjacent day, in one byte: 0 for none, 1 for the previous day, 2 for the next day.
4. The current key, and then the adjacent key if there is one. Each has 32 bytes.

Ask for the next set when the latest time of your clock reaches the end of this one:

| Set | End |
| --- | --- |
| With no adjacent key | 5 minutes before the next midnight in UTC |
| With the key of the previous day | One lifetime after the midnight that started its epoch |
| With the key of the next day | One lifetime after the next midnight |
