# Grant an agent access

A grant gives one agent named actions on named resources, until a deadline. Only the owner of the agent gives it. For
example, alice lets her build agent read the repository `repo-x` until 17:00. A write, another repository, and each
request after 17:00 refuse.

Start with an [enrolled agent](agent-enrollment.md). The site needs a policy and an issuer key
([Prepare the site](agent-enrollment.md#prepare-the-site)).

## Give a grant

The element [`<rsauthnz-agents>`](components.md) lists the agents of the owner. There the owner gives, changes, and ends the
[access that your page offers](components.md#set-the-access-and-the-words). On a page of your own, after a sign-in of the owner in
the last 5 minutes:

```js
import { agents, grant, revokeGrant } from "/rsauthnz.js";
const [build] = await agents();
await grant(build.agent, {
  permissions: [{ resource: "app:repo-x", action: "app:repo.read" }],
  deadline: new Date("2026-12-31T17:00:00Z"),
});
```

A resource and an action are identifiers of your application, each with a namespace and a value.

- **A grant never exceeds its owner.** It keeps only the permissions that the owner holds now, and the answer names them.
  Each request of the agent also asks your policy again. So a permission that the owner loses refuses at the next request.
- **An agent has one grant.** A new grant replaces the earlier one. The agent then asks for a new credential, and again
  for each [approval](operation-approval.md#when-a-request-refuses) that it did not use.
- **A new version of your policy ends each grant** until the owner gives it again.
- **A new key of the agent keeps the grant.**

To limit what the agent spends, [add a budget](budgets.md). To approve each operation, add `approval: true` to a
permission ([Approve the operations of an agent](operation-approval.md)).

`revokeGrant(build.agent)` ends the grant. It needs only a signed-in session. The next request of the agent refuses, and so
does the next part of a [long response](#check-each-request).

## Get an agent credential

An agent signs its requests with its key and a credential. A credential lives 15 minutes, and it never outlives the grant.
The [client](client.md#sign-each-request) of a Rust agent gets each one with this request.

1. The agent makes a new nonce, and proves its key for it:

   ```rust
   use rsauthnz::{auth, credential, grant};

   let mut nonce = [0; 32];
   random.fill_bytes(&mut nonce);
   let audience = auth::audience();
   let statement = grant::statement(&auth::authority(), &agent, &audience, None);
   let proof = credential::prove(&custody, &handle, &statement, &audience, &nonce, now, &mut random).await?;
   ```

   `agent` is the ID from the enrollment: `text.parse()?`. `random` is `rsauthnz::random::system()`, and `now` is
   `clock.read()`, as in the [quickstart](quickstart.md#the-server).

2. It sends its public key, the nonce, and the proof, each in base64url with no padding:

   ```http
   POST /agents/credential
   Content-Type: application/json

   {"agent":"rsauthnz:…","key":"<base64url>","audience":"rsauthnz:site","nonce":"<base64url>","proof":"<base64url>"}
   ```

3. The answer is `{"credential":"<base64url>","expires":1800000900,"renew_at":1800000450}`, with the times in Unix
   seconds. At `renew_at`, the agent asks for the next credential with a new nonce.

After a lost answer, ask again with a new nonce. For another lifetime, at most 1 hour, give `Some(lifetime)` to the
statement, and `"lifetime"` in seconds to the body. A run of a
[workload that its owner approved once](agent-enrollment.md#approve-a-workload-once) also sends `"token"`.

## Check each request

The agent signs each request, and sends it once:

```rust
client.sign(&agent, &mut request).await?;
```

In your route, one call checks the signature, the credential, the grant, and your policy:

```rust
let (action, resource) = (Id::new("app", "repo.read")?, Id::new("app", "repo-x")?);
let scope = routes.agent(&request, &[(&action, &resource)]).await?;
```

`scope.agent()` and `scope.owner()` name the agent and its owner. In a handler that gives a
[`Problem`](../../rsauthnz-http/src/response.rs), `?` turns each error into its response.

- Name each action that the request uses, at most 8. The call refuses when one of them refuses.
- `routes.agent` refuses an action that the owner limits with a budget or an approval, because the route would ignore the
  limit. A route that serves these limits calls `routes.agent_limited` ([Charge the cost](budgets.md#charge-the-cost)).
- Before each part of a long response, call `auth.agent_enforce(&scope, &action, &resource).await?`. Then a revocation stops
  the response.
- For a list of what the agent can use, such as the tools of an MCP server, call `routes.agent_permissions`.
- An agent on a TLS connection of your own protocol proves its key once ([Native sessions](native-sessions.md)).
- A client that cannot sign, such as `docker push`, sends a [short secret](short-secret.md).
- A device with no connection to the site checks a [signed snapshot of the grants](trust-snapshots.md#check-the-grant-of-an-agent-offline).

[Sign the requests of an agent](http-signatures.md) has the signature, its window, and uploads.

| Answer to the agent | Cause | What the agent does |
| --- | --- | --- |
| `401` | The request has no signature, or its token or short secret ended, or the grant of this one changed or ended | Sign it, or get a new token or secret |
| `403`, type `#budget-spent` | The cost is over the rest of the budget | Wait for the next window, or ask the owner |
| Each other `403` | The credential or the grant ended or changed, or the grant does not name the action | Ask for a new credential one time. If that refuses with the type `#grant-ended`, ask the owner for a new grant |
| `503` | The site is busy, or its store lost its records a moment ago | Sign the request again after `Retry-After` |

## Let an agent ask for a grant

An enrolled agent can ask for its first grant, for more access, or for more time. It needs no credential.

1. The agent proves its key over the grant that it asks for:

   ```rust
   let statement = approval::ask_statement(&auth::authority(), &agent, &draft, "Triage the open issues");
   ```

   `draft` is a [`grant::Draft`](../../src/grant/mod.rs) with the audience of the site and no allowance. The key, the nonce,
   and the proof are as for a [credential](#get-an-agent-credential). The new grant replaces the current one, so name each
   permission that the agent keeps. It ends each [child agent](#let-an-agent-enroll-child-agents), and the agent can enroll
   them again.
2. It sends the same values to `POST /grant-requests`:

   ```json
   {"agent":"rsauthnz:…","key":"<base64url>","deadline":1800003600,"reason":"Triage the open issues",
    "permissions":[{"resource":"app:repo-x","action":"app:repo.read"}],
    "nonce":"<base64url>","proof":"<base64url>"}
   ```

   The answer is `{"request":"…","expires":1800086400,"page":"https://app.example/approve?request=…"}`. After a lost answer,
   send the same body again.
3. The agent gives `page` to its owner. A notifier can do it too, from the event
   [`grant-requested-1`](events.md#grant-requested-1).
4. The owner decides on your [approval page](operation-approval.md#show-the-approval-page), after a sign-in in the last 5 minutes.
   It shows the reason, and each permission that the owner holds now. An approval grants only these, and the owner can give less.
   It keeps the allowance of the current grant, so the agent can give them to [child agents](#let-an-agent-enroll-child-agents).

   A page of your own sends `{"request":"…"}` with `change` to `/grant-requests/review`, and then to `/grant-requests/approve` or
   `/grant-requests/deny`. For less access, it adds `deadline` and `permissions` to the approval.
5. The agent sends `{"request":"…"}` to `POST /grant-requests/status`, and waits for the decision
   [as for an operation](operation-approval.md#when-the-operation-needs-an-approval). After `{"status":"granted"}`, it gets a
   credential.

A request ends after 24 hours, at the `deadline` that it asks for, or with its agent. After a denial, each new request of the
agent refuses for 5 minutes. Grant requests and [operation approvals](operation-approval.md#when-a-request-refuses) share these
limits, so an agent cannot fill the page of its owner.

## Let an agent enroll child agents

An agent that directs other agents can give them parts of its own access, with no prompt for the owner.

1. The owner adds an allowance to the grant: `allowance: { children: 4, depth: 1, approval: false }`. It permits 1 to 8
   children at one time, and 1 to 3 levels. With `approval: true`, the owner approves each operation of a child.
2. The child makes its own key, and gives its public key to the parent.
3. The parent proves its own key over `agent::child_statement(&auth::authority(), &parent, &child_key, name, &draft)`. It
   sends the proof to `POST /agents/child`:

   ```json
   {"agent":"rsauthnz:<parent>","key":"<base64url of the parent key>","child_key":"<base64url>","name":"reader",
    "deadline":1800003600,"permissions":[{"resource":"app:repo-x","action":"app:repo.read"}],
    "nonce":"<base64url>","proof":"<base64url>"}
   ```

   `agent` in the answer is the ID of the child. After a lost answer, send the same body again.
4. The child [gets a credential](#get-an-agent-credential) with its own key.

A child has the owner of its parent, and each audit record names the child. Its grant is within the grant of the parent.
Each cost of a child also counts in the budget of each agent above it.

The grant of a child never changes. When a grant above it changes or ends, the child ends too. To end one child, the parent
sends `{"agent","key","child","nonce","proof"}` to `POST /agents/child/end`, with a proof over `agent::end_statement`. The
owner can revoke a child as each other agent.

## Show the active access

Show `<rsauthnz-account>` and `<rsauthnz-agents>` on one page, so the owner finds each session, CLI, and agent there. On a page of
your own, show each session of `sessions()` and each agent of `agents()`. For each agent:

- Show `workload` first, because the site verified it. Then show `fingerprint`, and `name` as a claim of the agent.
- Mark an agent whose `grant` is `null`. It has no access, and the owner can find an agent that they did not add.
- `grant.lastUse` is the start of the 5-minute window of the last use, in Unix seconds. It is `null` before the first use.
- `grant.spent` has the sum of the current window of each budget.
- `grant.alone` has the most that the agent [can do with no approval](budgets.md#show-what-an-agent-can-do-alone).
- Offer `revokeGrant(agent)`, and `revokeAgent(agent)`, which also ends the identity of the agent.

A [recovery](recovery.md) of the account keeps its agents. Ask the owner to review this page after it.

### Stop each agent at once

**Stop all agents** in the element, or `change("/agents/stop")`, ends each agent of the owner and each of their grants, in one
commit. Use it when a key leaked and the owner does not know which one. Each next request, connection, and token of these
agents refuses. The owner then enrolls the agents again.

## Find who had access at a time

The audit log keeps each change of a grant. [`grant::History`](../../src/grant/history.rs) replays it:

```rust
let mut history = History::new(auth::authority(), start, []);
let page = store::settled(&mut store, None, limit).await?;
for (_, record) in &page.records {
    history.apply(record)?;
}
let live = history.grants(at); // `None`: the history does not know this time.
```

This history starts with an empty store at `start`. After a page with a `gap`, call `history.gap()`, because records are
lost. [Read the audit log](storage.md#read-the-audit-log) has the cursor and the retention. `grant::alone` of these grants gives
the most that all agents of the site [can do with no approval](budgets.md#show-what-an-agent-can-do-alone).

## Lost answers and restore

- **A grant or a revocation.** Load `agents()` again. The change can have committed.
- **A restore** gives back no grant that changed or ended after the snapshot. The owner gives it again.
- **A budget** has its own rules ([Lost answers and restore](budgets.md#lost-answers-and-restore)).

## Without `Auth`

The module [`rsauthnz::grant`](../../src/grant/mod.rs) gives each step as a proposal that you commit to your store, and
[`authz::check_agent`](../../src/authz/agent.rs) checks a request. Their documentation has the limits and the errors.
