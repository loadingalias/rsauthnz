# Sign the requests of an agent

An agent signs each HTTP request with its own key, as [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) defines. The request
carries its credential and the signature, and no bearer secret. The server accepts each signature once. A proxy between them
can end TLS.

The fields add about 12 KB to each request. For many small messages, the agent can instead prove its key
[once for a connection](native-sessions.md).

## Sign a request

Sign each request just before you send it. The [client](client.md) also keeps the credential of the agent current:

```rust
client.sign(&agent, &mut request).await?;
```

With no client, get a [credential](grants.md#get-an-agent-credential), and give it with the key:

```rust
use rsauthnz::httpsig;
use rsauthnz_http::sign_request;

sign_request(&custody, &handle, &credential, &mut request, httpsig::LIFETIME_DEFAULT, now, &mut random).await?;
```

- `handle` names the key of the agent in its [custody](custody.md). `request` is an `http::Request` with its complete body.
- Send the request once. To send the same content again, sign again.
- `LIFETIME_DEFAULT` is 60 seconds. The clocks of the agent and the server can differ by 30 seconds.

A request to another site takes [another signature](agent-enrollment.md#sign-requests-to-other-sites).

For a key in no custody, [`signature_draft`](../../rsauthnz-http/src/signature.rs) gives the bytes to sign, and
`add_signature` adds the fields.

## Verify a request

`routes.agent(&request, &[(&action, &resource)]).await?` checks the signature, takes its replay record, and checks the grant
([Check each request](grants.md#check-each-request)). Call it before each effect of the route.

### Check an upload before you read it

The signature covers the SHA-256 digest of the body. So your route can refuse an upload before it reads the body:

```rust
let digest = BodyDigest::stated(request.headers())?;
let (parts, body) = request.into_parts();
let scope = routes.agent(&Request::from_parts(parts, digest), &[(&action, &resource)]).await?;
```

Then read `body` with a limit into a temporary place, and compute its digest. Refuse the upload if it is not `digest.0`: the
agent did not sign these bytes.

## The replay store

The store of your `Auth` keeps the record of each signature until the signature ends. No other request can use it again.

- **Each server of a site uses the same store.** With two separate stores, a captured request works once at each one.
- **After a restore, or a start of a store in memory**, each signature gets `503` for about half a minute. The agent signs
  again.
- **An agent has a share of the records.** A record lives for the lifetime of the signature plus about 32 seconds. If an agent
  needs more requests at a time, give its signatures a shorter lifetime.

## When a request refuses

| Answer | Cause | What the agent does |
| --- | --- | --- |
| `401` | The request has no signature | Sign it |
| `403` | The signature or the credential ended or is not valid. Or the server has this signature already | Check the clock and each proxy, get a new credential, and sign again |
| `409` | The store stopped the check, and nothing committed | Sign again |
| `503` | The store has no room now, or it lost its records a moment ago | Sign again after `Retry-After` |

A refused repetition does not show whether the first request committed. Look up the operation by its identity
([Outcomes and recovery](transitions.md#outcomes-and-recovery)).

## Proxies

Each proxy must keep the method, the path, the query, the body, `Content-Type`, and the four fields of the signature, byte for
byte. It can change `Host`, add other fields, and add its own signature with its own label.

Check the limits of each server and proxy on the path. Each field has less than 8 KiB, and the four fields have about 12 KB.
A server with a limit of 16 KiB for all fields has about 4 KB for the others.

## The form of a request

An agent in another language sends these four fields:

```http
Content-Digest: sha-256=:<base64 of 32 bytes>:
Agent-Credential: :<base64 of the credential>:
Signature-Input: agent=("@method" "@path" "@query" "content-digest" "content-type" "agent-credential");created=1800000040;expires=1800000100;nonce="<base64url of 16 bytes>";tag="rsauthnz-agent"
Signature: agent=:<base64 of the signature>:
```

- The signature covers exactly these components, in any order. Omit `content-type` if the request has none. `@query` is `?` for
  a target with no query. `Content-Digest` is present also for an empty body.
- Send exactly these four parameters. The credential names the key and its algorithm, so `alg` and `keyid` refuse.
- The key is [ML-DSA-65 + ECDSA P-256](profiles.md). It signs the signature base with an empty context.

## Without `Auth`

The module [`rsauthnz::httpsig`](../../src/httpsig/mod.rs) has the profile, each error, and the two paths of a server:
`accept` for a request that commits nothing, and `check_agent` for one that commits a transition.

The signature covers no host. The audience of the credential is the recipient. So each server of one audience takes the
requests of the others. Give each service with its own store its own audience.
