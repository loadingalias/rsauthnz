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
  its decision, or the time changed the answer ([Make a transition](transitions.md)).

In a handler that gives a [`Problem`](../../rsauthnz-http/src/response.rs), `?` turns each refusal into its response:

| Response | Cause | What the page does |
| --- | --- | --- |
| `403` with `"recovery":"verify"` | The sign-in is older than `max_age`, or has no user verification | Calls `signIn()`, then sends the request again |
| `409` with `"recovery":"restart"` | The policy or a record of its decision changed | Sends the request again |
| `403` with `"recovery":"refuse"` | The policy does not permit the request, or the permit ended | Shows the refusal |

## Check an agent

An agent has access only through the grant of its owner, so `auth.check` refuses it. Call `routes.agent`
([Check each request](grants.md#check-each-request)). Each call asks the policy whether the owner still holds the action.
`requires` does not apply to the agent. It applies to the sign-in of the owner who gives the grant.

## Decide from records of the store

`rsauthnz-policy` decides from relations that you change with a commit, and no build ([Store the policy as data](policy.md)).
For a model of your own, implement `Policy::step`: it names the records that it needs, and the check reads them from one store
state. The module [`rsauthnz::authz`](../../src/authz/mod.rs) has a complete example and the bounds.

## Decide for another process

- A backend of your application in another process uses the [backend client](backend.md).
- An enforcement point that speaks AuthZEN, such as a gateway, asks the
  [evaluation endpoints](http-binding.md#answer-the-decisions-of-another-service).

## Without `Auth`

`authz::check`, `check_stored`, `check_agent`, and `evaluate` take the policy, the store, and the time as arguments. The module
[`rsauthnz::authz`](../../src/authz/mod.rs) has their examples and each refusal.
