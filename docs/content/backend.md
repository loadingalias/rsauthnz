# Check and hold from a backend in another process

A backend of your application can run in another process than its `Auth`. [`Backend`](../../rsauthnz-http/src/backend.rs) is its
client. Each method has the name and the result of its operation in the process of the `Auth`:

| Method | Use | Calls to the `Auth` |
| --- | --- | --- |
| `assertion` | Check the request of a browser | About two each day |
| `agent`, `agent_limited` | Check the request of an agent | One for each request |
| `hold`, `capture`, `void`, `hold_outcome` | Hold and settle the cost of an operation of an agent | One for each call |

A call for an agent carries the request of the agent, with its signature or its [short secret](short-secret.md). So a backend
cannot use a grant with no request of its agent.

## Connect the backend

1. At the `Auth`, trust your workload authority with `Builder::workloads(trust, issuer, audience, fetch)`
   ([Verify with a snapshot](trust-snapshots.md#verify-with-a-snapshot)). The route set then serves `POST /backend`.
2. Give the backend a workload credential for the audience `rsauthnz:site`, with its key in [custody](custody.md)
   ([Issue and manage workload credentials](workload.md)).
3. Make the client:

   ```rust
   let site = Site::new("https://app.example")?;
   let post = move |body| client.post("https://auth.example/backend", "application/cbor", body);
   let backend = Backend::new(site, auth::audience(), custody, (credential, handle), clock, random::system, post);
   ```

   `post` is the HTTPS client of your host. It sends each body one time, and gives `None` when no complete response came. Keep
   the bodies out of your logs.
4. Call `backend.renew(credential, handle)` after each renewal of the workload credential.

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

A revocation of the backend stops the next keys. The keys that it holds serve until the end of their day. After a
[move whose site secret stayed behind](export.md#keys-that-stay-behind), make a new `Backend`.

## Check the request of an agent

```rust
let caller = backend.agent(&request, &action, &resource).await?;
```

Call it before each effect. `caller` names the agent, its owner, and the revision of its grant. An action with a budget or an
approval refuses. For a request that comes before its operation, such as an upload, call `backend.agent_limited`.

The body stays at your backend: the client sends only its digest. For a large upload, give a `Request<BodyDigest>`
([Check an upload before you read it](http-signatures.md#check-an-upload-before-you-read-it)). A signed request serves one
call.

## Hold the cost of an operation

Do the steps of [Hold the amount for an effect in your database](budgets.md#hold-the-amount-for-an-effect-in-your-database) with
the client. `hold` checks the request of the agent itself, so do not call `agent` before it:

```rust
let approval = instance.as_ref().map(|instance| (instance, &approved));
let hold = backend.hold(&request, &action, &resource, &operation, &unit, cost, DEADLINE_DEFAULT, approval).await?;
// Your database checks `hold.deadline` and commits the effect with its receipt, or commits a refusal.
if released {
    backend.capture(&operation).await?;
} else {
    backend.void(&operation, Refusal::new(b"refusal:release-7")?).await?;
}
```

A `Problem` of the kind `ProblemKind::Recovery(Recovery::Lookup)` means that no complete answer came. The `Auth` can have committed the call:

- After a `capture` or a `void`, make the same call again. It gives the first outcome.
- After a `hold`, call `backend.hold_outcome(&operation).await?`. With `None`, the hold can still arrive. Ask the agent for a
  new signed request and hold the same operation again, or commit your refusal and call `void`.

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
| `["agent", method, target, headers, digest, action, resource]` | `[agent, owner, revision]` |
| `["agent_limited", …]` with the same members | `[agent, owner, revision]` |
| `["hold", …, operation, unit, cost, deadline, approval]` after the same members | The hold |
| `["capture", operation]` | The hold |
| `["void", operation, refusal]` | The hold, or `null` |
| `["hold_outcome", operation]` | The hold, or `null` |

- Each array has the [deterministic encoding](parser-limits.md). An identifier is `[kind, namespace, value]`
  ([CBOR forms](vocabulary.md#cbor-forms)).
- `target` is the path and the query. `headers` is an array of `[name, value]`, with each name in lowercase and each value as a
  byte string. `digest` is the SHA-256 digest of the body.
- `operation` has 1 to 64 bytes, and `refusal` 1 to 256 bytes. `cost` is in the smallest step of the unit. `deadline` is at most
  300 seconds from now.
- `approval` is `null`, or `[instance, form]`: 16 bytes, and the bytes of `approval::Operation::form`.
- `revision` is `[clock, identity]`. A hold is `[operation, agent, owner, revision, policy, approver, unit, amount, deadline,
  settlement]`. `policy` is `[authority, coordinate]`, `approver` can be `null`, and `settlement` is 0 for open, 1 for captured,
  and 2 for voided.

`proof` is the [proof of possession](credential-format.md#prove-possession) of the credential. Its challenge is the SHA-256
digest of the text `rsauthnz.backend.call.1` and the bytes of `call`.

A status `400` or `415` refuses the backend itself. `413` is a body over 64 KiB, and `503` means that nothing committed. Each
other status is the [problem](problems.md) of the agent or of the hold.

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
