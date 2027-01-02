# Serve the routes of a site

`rsauthnz-http` serves the routes of an `Auth` on `http` 1.x values. It needs no framework, server, or runtime. The
[quickstart](quickstart.md#the-server) mounts it on axum with one fallback route. [Serve a site without a proxy](host.md) gives a
server for HTTP/3, HTTP/2, and HTTP/1.1.

## The route set

`Routes::serve` answers each request to the paths below, and it gives `404` for each other path. The
[components](components.md) and the [browser adapter](browser-adapter.md) call these paths for your pages. The rustdoc of
[`rsauthnz_http::routes`](../../rsauthnz-http/src/routes.rs) gives the body and the answer of each route.

| Paths | Job |
| --- | --- |
| `/rsauthnz-components.js`, `/rsauthnz.js` | The [components](components.md), and the [browser adapter](browser-adapter.md) |
| `/sign-up/…`, `/sign-in/…`, `/sign-out` | [Passkeys](passkeys.md) |
| `/session`, `/sessions…` | [Browser sessions](sessions.md) |
| `/account…`, `/passkeys/…`, `/activity`, `/invitation…` | [Accounts](accounts.md) |
| `/activity/…` | [Proofs](proofs.md) of what a person decided |
| `/recovery-code`, `/recover/…` | [Recovery](recovery.md) |
| `/provider/…` | [Identity providers](provider-sign-in.md) and [their APIs](provider-api.md) |
| `/agents…`, `/grants…`, `/grant-requests…` | [Agents](agent-enrollment.md) and [grants](grants.md) |
| `/approvals…` | [Approvals](operation-approval.md) |
| `/oauth/…`, `/.well-known/oauth-…` | [OAuth clients, such as MCP clients](bearer-bridge.md) |
| `/cli/…`, `/clis…` | [CLIs](cli.md) |
| `/backend` | [Your backend in another process](backend.md) |
| `/access/v1/…`, `/.well-known/authzen-configuration` | [Decisions for another service](authorization.md#decide-for-another-service) |
| `/ssf/…`, `/.well-known/ssf-configuration` | [Security events](events.md) |
| `/audit/…` | [Receipts of the audit log](receipts.md), and the keys that check them and each [proof](proofs.md) |
| `/issuer/rotate` | [The rotation of the issuer key](custody.md#rotate-the-issuer-key) |

- **Bodies.** Your framework reads the body first. It must accept 16 KiB. A [backend](backend.md) and the check of a
  [proof](proofs.md) need 64 KiB, and a [provider API](provider-api.md) needs 1 MiB.
- **Proxies.** A proxy must pass `Origin`, `Sec-Fetch-Site`, and the cookies unchanged. The origin of the site comes from your
  builder, never from a request.
- **Cookies.** Each cookie is a `__Host-` cookie with `Secure`, `HttpOnly`, and `SameSite=Lax`. So a link in an email opens a
  signed-in page. For `SameSite=Strict`, give `routes.with_site(…)` a [`Site`](../../rsauthnz-http/src/lib.rs) with it.
- **Open requests.** With `routes.with_timer(tokio::time::sleep)`, an agent waits for
  [the decision of its owner](operation-approval.md#when-the-operation-needs-an-approval) in one request of at most 50 seconds.
  Let each proxy keep a request open for 60 seconds.
- **Caches.** Each response has `Cache-Control: no-store`, with two exceptions. A cache can keep the
  [public key of an agent](agent-enrollment.md#sign-requests-to-other-sites) for 60 seconds. A browser keeps each script, and
  asks at each load whether it changed (`ETag`).

## Write your own route

```rust
use http::{Request, Response};
use rsauthnz::id::Id;
use rsauthnz_http::{Problem, Routes};

async fn publish(routes: &Routes<Store>, request: &Request<Vec<u8>>) -> Result<Response<Vec<u8>>, Problem> {
    let body = routes.site().json_change(request, 16 * 1024)?;
    let (access, account) = routes.session(request).await?;
    let (action, resource) = (Id::new("example", "note.publish")?, Id::new("example", "notes")?);
    routes.auth().check(access.session().evidence(), &action, &resource).await?;
    save_note(&account, body);
    Ok(rsauthnz_http::json(b"{}".to_vec()))
}
```

`?` turns each refusal into a `Problem`. For `Err(problem)`, send `problem.response(routes.site())`. For a body that your
route cannot read, return `ProblemKind::Recovery(Recovery::Refuse).into()`. Start with the check that fits the caller:

| Caller | First check |
| --- | --- |
| A page of your site that changes state | `site.json_change(request, bytes_max)`, or `site.check_change(request)` for a body that is not JSON |
| A page of your site that reads | `routes.session(request)` |
| An agent or an OAuth client | [`routes.agent(request, &[(&action, &resource)])`](grants.md#check-each-request) |
| A CLI | [`routes.cli(request)`](cli.md#make-a-call) |

## The state change check

A page of another site can make the browser of a signed-in person send a request with their cookies. `check_change` refuses
this request before any work. It needs a method that is not safe, the `Origin` of your site, and
`Sec-Fetch-Site: same-origin`. The browser sets both fields, and no script can change them. So you need no CSRF token.

- Never change state in a `GET`. A link of another site can send it with the cookies.
- A page of a sibling subdomain also refuses.
- For the body of a program, call `rsauthnz_http::machine_json(request, bytes_max)?` or `machine_cbor`. They refuse a
  request that has a cookie, an `Origin`, or a `Sec-Fetch-Site`. So no page can call this route for a signed-in person.

## Return a problem

A refusal has a problem body ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)) that tells the client what to do. It never
repeats a byte of the request. The browser adapter gives the same value as `problem.recovery`.

| Status | Body | What the client does |
| --- | --- | --- |
| `409` | `{"recovery":"restart"}` | Starts the action again |
| `503` with `Retry-After` | `{"recovery":"restart"}` | Waits, and then sends the request again |
| `500` | `{"recovery":"check"}` | Loads the current state ([Lost responses](#lost-responses)) |
| `403` | `{"recovery":"verify"}` | Asks the person to sign in, and then starts the action again |
| `410` | `{"recovery":"forget"}` | Tells the passkey provider to forget the passkey. The person signs in with another one |
| `401` | `{"recovery":"refresh"}` | [Refreshes the assertion](sessions.md#check-a-request-without-a-store-read), and sends the request one more time |
| `401` with `WWW-Authenticate` | No body | An agent gets a new credential or token |
| `400`, `403`, `413`, `415` | `{"recovery":"refuse"}` | Stops |

Some refusals also have a `type` that names the cause, such as a spent budget. [Problem types](problems.md) lists them.

### Log a problem

The response keeps its `Problem` for your server, and the client never gets the text of the error. So one middleware logs each
refusal of the route set and of your routes:

```rust
use core::error::Error as _;

if let Some(problem) = response.extensions().get::<Problem>() {
    eprintln!("{problem}: {:?}", problem.source());
}
```

`source()` is the error behind the problem, such as the error of the store. It is `None` for a refusal of the request itself.

## Lost responses

The commit of a request can succeed although its response is lost. The server looks up the outcome itself, so a client seldom
sees this case. After `{"recovery":"check"}`, or after a request with no response:

1. Load the current state, such as the account page. After a sign-in, use the cookie that the browser has.
2. Never send a one-use request again, such as a sign-in or an approval. If the state does not show the change, start a new
   action.
