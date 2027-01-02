# Problem types

Each refusal of the HTTP binding is a problem response of [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457), with
the content type `application/problem+json`. Its `recovery` member names the action of the client
([Handle a problem](browser-adapter.md#handle-a-problem)). Most refusals have no `type` member: they mean no more than
their status and their recovery.

A refusal with a cause beyond its recovery also has a `type`: this page with the name of the cause as its fragment,
such as `https://github.com/loadingalias/rsauthnz/blob/main/docs/content/problems.md#name-taken`. Compare it as text,
and never fetch it. In Rust, `Recover::cause` gives the cause (`rsauthnz::transition::Cause`), and
`rsauthnz_http::TYPES` is the base of each type. In the browser, `Problem.type` gives it.

A type concerns only the authority of the caller or its own journey, so no type tells a caller whether another
account exists. A type never changes after the first release.

## approval-required

The operation of the agent waits for a one-use approval of its owner. The recovery is `refuse`. Three more members name the
request to the owner: `instance`, its end `expires` in seconds since the Unix epoch, and the address `page` of the approval page.
The agent gives `page` to its owner, and sends the same operation again after the approval
([When the operation needs an approval](operation-approval.md#when-the-operation-needs-an-approval)). In Rust,
`rsauthnz_http::Problem::of` reads the response of a site.

## approval-denied

The owner denied an approval of the agent. After the denial itself, the recovery is `refuse`: the agent stops the
operation. If the owner gave a reason, the member `reason` has their text. During the cool-down after a denial, the recovery is
`restart`: the agent can ask again after it ends.

## approvals-full

Too many requests of the agent, or of its owner, wait for the owner. The recovery is `restart`. The agent sends the operation
again after one of them ends ([When a request refuses](operation-approval.md#when-a-request-refuses)).

## budget-spent

The cost of the operation is over the rest of its budget in the current window, so nothing was charged. The recovery
is `refuse`. The agent waits for the next window, or the owner raises the limit ([Set a budget](budgets.md#set-a-budget)).

## grant-ended

The grant of the agent, or its credential, ended: it passed its deadline, or the owner revoked it. The recovery is
`refuse`. The agent gets a new credential, or asks its owner for a new grant
([Get an agent credential](grants.md#get-an-agent-credential)).

## name-taken

Another account holds the name. The recovery is `refuse`. The person chooses another name. A sign-up shows which names
are taken by nature, so the type tells no more than the journey.

## no-account

No account links the identity of a sign-in at an identity provider. The recovery is `restart`. The person makes an account with
the provider, or signs in another way and links the identity ([Link identities to accounts](provider-sign-in.md#link-identities-to-accounts)).

## passkey-required

The sign-in of the session does not show that a device verified the person, and the same sign-in again does not show it. An
example is a sign-in with GitHub. The recovery is `verify`. The person signs in with a passkey. A person with no passkey first
adds one ([Add the first passkey](accounts.md#add-the-first-passkey)).

## provider-consent

The owner has no connection that a call to the provider can use. No consent exists, an unlink or the provider ended it, or
the owner has two at the issuer. The recovery is `refuse`. The owner connects the provider again, and then the
agent sends the call again ([Let an agent call a provider API](provider-api.md#let-an-agent-call-the-api)).

## workload-mismatch

The token of a CI run or of another workload is valid, but the owner approved another workload for the agent. The issuer,
the subject, or a claim differs. The recovery is `refuse`. Compare the claims of the token with the approval in the list
of agents. Then correct the workflow, or approve the workload that runs
([Approve a workload once](agent-enrollment.md#approve-a-workload-once)).
