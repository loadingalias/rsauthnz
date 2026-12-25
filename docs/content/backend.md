# Check and hold from a backend in another process

A backend of your application can run in another process than its `Auth`, such as in front of a managed service.
`rsauthnz_http::Backend` is its client. Each method has the name and the result of its operation in the process of the
`Auth`:

| Method | Use | Calls to the `Auth` |
| --- | --- | --- |
| `assertion` | Check the request of a browser | About two each day, for the keys |
| `agent`, `agent_limited` | Check the request of an agent | One |
| `hold`, `capture`, `void`, `hold_outcome` | Hold and settle the cost of an operation of an agent | One |

Each call goes to `POST /backend` of the [route set](http-binding.md#the-route-set). It carries the workload credential
of the backend, and a proof of its key that serves only that call. A call for an agent also carries the request of the
agent. So a backend cannot use a grant with no request of its agent.

## Before you start

- At the `Auth`, `Builder::workloads(trust, issuer, audience, fetch)` trusts the snapshots of your workload authority
  ([Verify with a snapshot](trust-snapshots.md#verify-with-a-snapshot)). The same configuration serves
  [hosted agents](agent-enrollment.md#serve-the-workload-route-through-auth). Their credentials name another audience.
- The backend has an ML-DSA-65 + ECDSA P-256 key in [custody](custody.md). It also has a workload credential whose `cnf`
  key is that key ([Issue and manage workload credentials](workload.md)). The credential is for the assertion audience:
  `rsauthnz:site`, or the audience of `Builder::assertions`. The issuer must list it.
- The backend has an HTTP client with TLS, and a clock with a bound, such as `rsasync::clock::PhysicalClock`.

## Make the client

This is the rustdoc example of `Backend`, and `cargo xtask test` compiles it. `HttpClient` is the client of your host.

```rust
use std::sync::Arc;

use http::{Request, Response};
use rsauthnz::custody::{Custody, Handle};
use rsauthnz::id::Id;
use rsauthnz::time::Reading;
use rsauthnz::{auth, random};
use rsauthnz_http::{Backend, Problem, Site};

/// The backend of `app.example`, with its workload credential and the key of the credential in `custody`.
fn connect(
    client: HttpClient,
    custody: Arc<dyn Custody>,
    identity: (Vec<u8>, Handle),
    clock: fn() -> Reading,
) -> Result<Backend, rsauthnz_http::Error> {
    let site = Site::new("https://app.example")?;
    let post = move |body| client.post("https://auth.example/backend", "application/cbor", body);
    Ok(Backend::new(site, auth::audience(), custody, identity, clock, random::system, post))
}

/// A route that an agent calls with a signed request.
async fn read(backend: &Backend, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, Problem> {
    let action = Id::new("acme", "doc.read").expect("an identifier");
    let resource = Id::new("acme", "doc-1").expect("an identifier");
    let caller = backend.agent(&request, &action, &resource).await?;
    Ok(rsauthnz_http::json(format!(r#"{{"reader":"{}"}}"#, caller.agent).into_bytes()))
}
```

- `post` gives the complete response, or `None` when none came within your limits of time and size. It sends each body
  one time, with no cookie and no `Origin` field.
- Keep the bodies out of your logs. A copy of a call for the keys gets them again while its proof is fresh.
- Call `backend.renew(credential, handle)` after each renewal and each rotation of the workload.

When the backend serves another host than the `Auth`:

- For browsers, give the `Site` of the route set and the `Site` of the backend the same registrable domain with
  `with_assertion_domain`. The browser then sends the assertion cookie to both hosts
  ([Check an application request](sessions.md#check-an-application-request-without-a-store-read)).
- For MCP clients, the resource of the [bridge](bearer-bridge.md) is the endpoint at the host of the backend, such as
  `https://mcp.example/mcp`. Add `.resource("https://mcp.example/mcp")` to the `Site` of the backend. The `401` for a
  request with no credential then names the metadata of the resource. Send each `GET` of
  `/.well-known/oauth-protected-resource…` at that host to the route set, which serves the metadata.

## Check the request of a browser

Before any effect, call `backend.assertion(request.headers()).await?`. It gives the account and its verification, as
[`site.assertion`](sessions.md#check-an-application-request-without-a-store-read) does, with no store read.

The client asks for the keys at the first request, and then only when they are due. From five minutes before UTC
midnight, a set also has the key of the next day. So a new day refuses no assertion before its end, also when the clock
of the backend runs ahead. After a call with no answer, the client checks with the keys that it has. It asks again at
the next request, at most once each second.

The keys can make an assertion for each account of the site, so the client keeps them only in memory. A revocation of
the backend stops the next set. The keys that the backend holds serve until the end of their day. After a
[move whose site secret stayed behind](export.md#keys-that-stay-behind), make a new `Backend`, because the keys differ.

## Check the request of an agent

Before any effect, call `backend.agent(&request, &action, &resource).await?`. It gives the `Caller`: the agent, its
owner, and the revision of its grant. The request has the [signature](http-signatures.md) of the agent, or a token of
the [bridge](bearer-bridge.md). An action that the owner limits with a budget or an approval of each operation refuses.

`backend.agent_limited` admits such an action. Use it for a request that comes before its operation, such as an upload.
The hold of the operation serves the limit.

The client sends the method, the target, the fields, and the SHA-256 digest of the body. The body stays at your backend.
For an upload that is not in memory, give a `Request<BodyDigest>`
([Check an upload before you read it](http-signatures.md#check-an-upload-before-you-read-it)). The `Auth` takes the
replay record of a signature, so a signed request serves one call.

## Hold the cost of an operation

Do the steps of [Hold a budget for an effect in your store](grants.md#hold-a-budget-for-an-effect-in-your-store) with the
methods of the client. `hold` checks the request of the agent itself, so do not call `agent` before it:

```rust
use rsauthnz::grant::{DEADLINE_DEFAULT, Refusal};

let approval = instance.as_ref().map(|instance| (instance, &approved));
let hold =
    backend.hold(&request, &action, &resource, &operation, &unit, cost, DEADLINE_DEFAULT, approval).await?;
// For an open hold, the application checks `hold.deadline` and commits the release and its receipt in one transaction.
// Else it commits a refusal under the key of the receipt.
if release_committed(&hold) {
    backend.capture(&operation).await?;
} else {
    backend.void(&operation, Refusal::new(b"refusal:release-7")?).await?;
}
```

`Problem::Recovery(Recovery::Lookup)` is an unknown outcome: no complete answer came, and the `Auth` can have committed
the call.

1. After a `capture` or a `void`, make the same call again. It gives the first outcome.
2. After a `hold`, call `backend.hold_outcome(&operation).await?`. It gives the hold, or `None`.
3. With `None`, the hold can still arrive. Do one of these:
   - The agent signs a new request. Call `hold` for the same operation with the same approval.
   - Commit your refusal, and call `void`.

## Answer a problem

Each method gives a `Problem`, and `problem.response(&site)` is the response to your caller:

| Problem | Cause | Response |
| --- | --- | --- |
| `Backend` | The `Auth` refuses the backend itself: its credential, its key, or its clock. Log it, and correct the backend | `503` with `Retry-After: 1` |
| `Busy` | A check got no complete answer, no key serves yet, the custody cannot sign now, or the `Auth` has no fresh snapshot or no room | `503` with `Retry-After: 1` |
| `RefreshAssertion` | The browser has no assertion, or one that ended. The [browser adapter](browser-adapter.md) refreshes it, and sends the request once more | `401` with `{"recovery":"refresh"}` |
| `Unauthorized` | The request has no valid credential of an agent | `401` with the challenge of your site |
| `Refusal(Refusal::BodyBytes)` | The fields of the request do not fit in one call of 64 KiB | `413` |
| Each other problem | The problem of the `Auth`, with its recovery and its cause ([Return a problem](http-binding.md#return-a-problem)) | The response of the route set |

## Call the route from another language

`POST /backend` takes the CBOR array `[credential, proof, call]` of three byte strings, with the media type
`application/cbor`. The body has at most 64 KiB (`routes::BACKEND_BYTES_MAX`). Send no `Cookie`, no `Origin`, and no
`Sec-Fetch-Site` field. `call` is the encoding of one array:

| Call | Answer |
| --- | --- |
| `["keys"]` | The bytes of the assertion keys |
| `["agent", method, target, headers, digest, action, resource]` | `[agent, owner, revision]` |
| `["agent_limited", …]` with the same members | `[agent, owner, revision]` |
| `["hold", …, operation, unit, cost, deadline, approval]` after the same members | The hold |
| `["capture", operation]` | The hold |
| `["void", operation, refusal]` | The hold, or `null` for no hold |
| `["hold_outcome", operation]` | The hold, or `null` for no hold |

- Each array has the [deterministic encoding](parser-limits.md), also the answer.
- `target` is the path and the query of the request. `headers` is an array of `[name, value]`, with each name in
  lowercase and each value as a byte string. `digest` is the 32 bytes of the SHA-256 digest of the body.
- `action`, `resource`, `unit`, `agent`, and `owner` are [identifiers](vocabulary.md#cbor-forms): `[kind, namespace,
  value]`.
- `operation` is a byte string of 1 to 64 bytes, and `refusal` one of 1 to 256 bytes.
- `cost` is in the smallest step of the unit. `deadline` is in seconds from now, at most 300.
- `approval` is `null`, or `[instance, form]`: the 16 bytes of the instance, and the bytes of
  `approval::Operation::form` of the operation that you execute.
- `revision` is `[clock, identity]`, two numbers.
- A hold is `[operation, agent, owner, revision, policy, approver, unit, amount, deadline, settlement]`. `policy` is
  `[authority, coordinate]`, and `approver` can be `null`. `deadline` is in seconds since the Unix epoch. `settlement`
  is 0 for open, 1 for captured, and 2 for voided.

The proof is the [proof of possession](credential-format.md#prove-possession) of the credential for the assertion
audience. Its challenge is the SHA-256 digest of the text `rsauthnz.backend.call.1` and the bytes of `call`. The route
accepts an `iat` at most 30 seconds after the clock of the `Auth`, and less than 90 seconds before it.

| Status | Meaning |
| --- | --- |
| `200` | The answer to the call |
| `400`, `415` | The `Auth` refuses the backend: the form of its call, its credential, or its proof. No refusal of an agent has these statuses |
| `413` | The body is longer than 64 KiB |
| `503` with `Retry-After: 1` | The `Auth` has no fresh snapshot or no room now. Nothing committed |
| Each other status | The [problem](problems.md) of the request of the agent, or of the hold |

The bytes of the keys are, in this order:

1. The version 1, in one byte.
2. The epoch and the lifetime in nanoseconds, as big-endian 64-bit numbers.
3. The adjacent day, in one byte: 0 for none, 1 for the previous day, 2 for the next day.
4. The current key, and then the adjacent key if there is one. Each has 32 bytes.

Ask for the next set when the latest time of your clock reaches the end of this one:

| Set | End |
| --- | --- |
| With no adjacent key | 5 minutes before the next midnight |
| With the key of the previous day | One lifetime after the midnight that started its epoch |
| With the key of the next day | One lifetime after the next midnight |

## Support

The tests run on this Mac (macOS aarch64) in one process, on the memory binding with file custody. They cover each
method, one UTC midnight, each refusal of the backend, and a lost answer. No backend has made a call over a network yet.
