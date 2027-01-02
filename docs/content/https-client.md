# Send the HTTPS requests of a site

`Auth` opens no connection. You give it a function for each request that it needs.
[`rsauthnz-rsnetwork`](crates.md#add-postgresql-or-rsnetwork) gives you these functions in `Fetch`.

```rust
use rsauthnz_rsnetwork::fetch::Fetch;

let fetch = Fetch::tokio(None, |host, error| eprintln!("{host}: {error}"))?;
let builder = builder.identity_providers(&[work], keys, move |request| Box::pin(fetch.provider(request)))?;
```

| Request | Function |
| --- | --- |
| To an [identity provider](provider-sign-in.md) and [its API](provider-api.md) | `.identity_providers(…, move \|request\| Box::pin(fetch.provider(request)))` |
| For the document of an [OAuth client](bearer-bridge.md) | `.documents(move \|url\| fetch.document(url))` |
| To a [receiver of events](events.md#push-the-events) | `.push_events(move \|push\| fetch.push(push))` |
| For the key set of a [platform](agent-enrollment.md#trust-a-platform) or a [workload authority](backend.md) | `.platform(…, move \|\| fetch.get(url))` |
| To a server of your own behind the site | Your route calls `fetch.call(request).await` |

## Select the addresses

| `fetch.egress` | A request reaches | Use it for |
| --- | --- | --- |
| `Egress::Public`, the default | Public addresses | Each URL that another party selects, such as the one of an OAuth client |
| `Egress::Any` | Each address | The URLs of your own configuration, such as a provider in your network |
| `Egress::Loopback` | Your computer | A development server |

Each address of a name must pass. The connection goes only to an address that passed.

## Know the limits

- A request ends after 10 seconds. `fetch.timeout` changes this.
- A request follows no redirect, sends no cookie, and goes only one time. After a lost answer, the server can have it.
- An answer has at most 5 KiB for the document of a client, 1 MiB for an API or your own server, and 128 KiB for each other
  request.
- Clones share 256 connections and 256 MiB. When 256 requests wait for a connection, one more fails at once.
- Make a second `Fetch` for `documents`. A slow host that a stranger selects then takes no place of your providers.
- Your function gets the host and the cause of each failure. It gets no path, because a path can name a person.
- `None` reads the certificate roots of the system one time, so make a new `Fetch` after a change of the roots. For your own
  certificate authority, give `Some(Trust::Roots(&roots))`.
- On rsasync, use `Fetch::rsasync`.
- `Fetch` has no client certificate. For a provider with [mutual TLS](provider-sign-in.md#use-mutual-tls), use another HTTP client.
