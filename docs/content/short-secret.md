# Give a standard client a short secret

A client such as `docker push` sends a password or a bearer token, and cannot sign its requests. So an agent signs one request
for a short secret, and gives it to the client. The secret serves only the actions that the agent names, for at most 15 minutes.

A thief of the secret acts as the agent until its end. So an agent that can sign [signs each request](http-signatures.md).

## Permit a secret for an action

By default, no action takes a secret. Permit it in your [policy](authorization.md#write-the-policy):

```rust
"repo.push" => Some(Permit { secret: true, ..permit }),
```

In a [stored policy](policy.md#set-up-the-policy), set `secret: true` in the rule of the action.

## Get a secret

The [client](client.md) of a Rust agent signs the request. It names at most 8 permissions of the grant:

```rust
let (secret, end) = client.short_secret(&agent, &[(&push, &repository)]).await?;
```

An agent in another language [signs](http-signatures.md#the-form-of-a-request) this request:

```http
POST /agents/secret
Content-Type: application/json

{"permissions":[{"resource":"app:repo-x","action":"app:repo.push"}]}
```

The answer is `{"secret":"<43 characters>","expires":1800000900}`. After a lost answer, ask for another secret.

Give the secret to the client on its standard input, never as an argument:

```sh
docker login registry.example --username agent --password-stdin
```

## Check each request

Your route makes the same call as for a signed request:

```rust
let scope = routes.agent(&request, &[(&push, &repository)]).await?;
```

- One request of a standard client can need several actions, such as a push that also moves a tag. Name each one in this call.
- It takes the secret as the password of HTTP Basic, with any user name, or as a bearer token.
- It reads the grant and your policy each time. So a revocation, a new grant, a new key of the agent, a new version of the
  policy, and a [restore](restore.md) refuse the next request.
- [Budgets](budgets.md) and [approvals](operation-approval.md) apply as for a signed request.
- The [audit record](storage.md#read-the-audit-log) of each operation names the secret by its digest.

Many clients send the secret only after a challenge. So for `ProblemKind::Unauthorized`, answer `401` with the challenge of their
protocol, such as `WWW-Authenticate: Basic realm="registry.example"`.

If the protocol has a token endpoint, check the request there too, and give the same secret back as the token:

```rust
routes.agent(&request, &[(&push, &repository)]).await?;
let token = rsauthnz_http::bridge::short_secret(&request).ok_or(ProblemKind::Unauthorized { token: false })?;
```

## Keep outcome records for longer

A signature serves one request, for 60 seconds. A request with a secret can come late, or twice, until the secret ends. So set
[`Retention::outcome`](storage.md#what-the-store-holds) to more than 15 minutes. A repeated operation then gets its first outcome.

## When a request refuses

| Answer | Cause | What the agent does |
| --- | --- | --- |
| `403` to `POST /agents/secret` | The grant has no such permission, or the policy permits no secret for it | Sign each request for this action |
| `401` to the client | The secret ended, or the grant changed | Get another secret |
| `403` to the client | The secret does not name the action, or the [grant ended](grants.md#check-each-request) | Get a secret for the action, or ask the owner |
