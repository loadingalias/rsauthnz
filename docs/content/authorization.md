# Authorize an operation

Your application owns its policy. The policy decides whether one principal can do one action on one resource. The check binds
that decision to the evidence of the caller, and your operation enforces it where it acts. A sign-in or a valid signature
alone gives no permission.

## Write the policy

`resolve` gives a permit, or `None` for a request that the policy does not permit. In this policy, each account reads, and an
editor publishes within 5 minutes of a sign-in:

```rust
use core::time::Duration;

use rsauthnz::authz::{Permit, Policy, Request, Requirements};
use rsauthnz::id::{AuthorityVersion, Principal};

struct Documents {
    version: AuthorityVersion,
    editors: Vec<Principal>,
}

impl Policy for Documents {
    fn version(&self) -> &AuthorityVersion {
        &self.version
    }

    fn resolve(&self, request: &Request<'_>) -> Option<Permit> {
        let permit = request.permit(&self.version);
        match request.action.value() {
            "doc.read" => Some(permit),
            "doc.publish" if self.editors.contains(request.principal) => Some(Permit {
                requires: Requirements { max_age: Duration::from_secs(300), ..Requirements::PASSKEY },
                ..permit
            }),
            _ => None,
        }
    }
}
```

- `request.permit` requires a passkey sign-in in the last 24 hours, and has no end. For another rule, change the field.
- A `Request` has only the proven principal, the action, and the resource. Do not decide from a role, a group, or a flag that
  the caller sends.
- Give the policy to `Auth::builder(…).authorization(policy)`.
- Raise the [version](../../src/id/mod.rs) when a decision changes. The new version ends each grant of an agent until its
  owner gives it again. To change who holds an action with no new version, [store the policy as data](policy.md).

## Check a person

```rust
let (access, _) = routes.session(&request).await?;
let scope = auth.check(access.session().evidence(), &action, &resource).await?;
```

Then do the operation:

- For a read or a write in your own database, act after the check. In a long response, call
  `auth.enforce(&scope, &action, &resource).await?` before each part.
- For a commit in the store of rsauthnz, call `scope.gate(&mut proposal)?`. The commit then refuses if the policy, a record of
  its decision, or the time changed the answer ([Commit a change with a proposal](transitions.md)).

In a handler that gives a [`Problem`](../../rsauthnz-http/src/response.rs), `?` turns each refusal into its response:

| Response | Cause | What the page does |
| --- | --- | --- |
| `403` with `"recovery":"verify"` | The person is signed out, or the sign-in is older than `max_age`. With the type [`passkey-required`](problems.md#passkey-required), it is not strong enough | Calls `signIn()`, then sends the request again |
| `409` with `"recovery":"restart"` | The policy or a record of its decision changed | Sends the request again |
| `403` with `"recovery":"refuse"` | The policy does not permit the request, or the permit ended | Shows the refusal |

## Check an agent

An agent has access only through the grant of its owner, so `auth.check` refuses it. Call `routes.agent`
([Check each request](grants.md#check-each-request)). Each call asks the policy whether the owner still holds the action.

Of `requires`, only `approval` applies to an agent. It makes the owner [approve each operation](operation-approval.md) of the
action, also when the grant does not ask for it:

```rust
"bank.pay" => Some(Permit { requires: Requirements { approval: true, ..Requirements::PASSKEY }, ..permit }),
```

`secret: true` permits a [short secret](short-secret.md) for a client that cannot sign.

## Decide from records of the store

`rsauthnz-policy` decides from relations that you change with a commit, and no build ([Store the policy as data](policy.md)).
For a model of your own, implement `Policy::step`: it names the records that it needs, and the check reads them from one store
state. The module [`rsauthnz::authz`](../../src/authz/mod.rs) has a complete example and the bounds.

## Decide for another service

A backend of your own application uses the [backend client](backend.md). A gateway, or a service in another language, can ask
the evaluation endpoints of the
[OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html):

1. Make one secret for each service with `bridge::introspection_secret(&mut random)?`. It gives the text and its digest.
2. Give the digests to the builder: `.enforcement(vec![digest])`.
3. Give the text to the service. It sends `Authorization: Bearer <secret>` over TLS.

The service authenticates its caller itself, and states how:

```sh
curl https://app.example/access/v1/evaluation \
  -H "Authorization: Bearer $SECRET" -H "Content-Type: application/json" -d '{
    "subject": { "type": "human", "id": "app.example:alice",
      "properties": { "user_verified": true, "phishing_resistant": true, "auth_time": 1800000000 } },
    "action": { "name": "example:doc.read" },
    "resource": { "type": "example", "id": "doc-1" }
  }'
```

The answer is `{"decision":true}` or `{"decision":false}`.

- `subject.type` is `human` or `workload`. An agent always gets `false`, because its access needs its own credential.
- A missing property states nothing. The route ignores `context`, because a claim of the caller is no evidence.
- `POST /access/v1/evaluations` decides at most 64 evaluations in one request.
- After `503`, send the request again. `400` means that the request has no valid form.

The [module of the endpoints](../../rsauthnz-http/src/routes/decisions.rs) gives each member. The site has no search endpoints.

## Without `Auth`

`authz::check`, `check_stored`, `check_agent`, and `evaluate` take the policy, the store, and the time as arguments. The module
[`rsauthnz::authz`](../../src/authz/mod.rs) has their examples and each refusal.
