# Choose the crates

**Do not use them in production.** No independent audit covers them, and each minor version before 1.0 can change the API. Each
release reads the store of the release before it, and you [upgrade a site](upgrade.md) while it serves.

| Crate | What it gives |
| --- | --- |
| [`rsauthnz`](https://docs.rs/rsauthnz) | Passkeys, sessions, recovery, agents, grants, and approvals |
| [`rsauthnz-http`](https://docs.rs/rsauthnz-http) | The [routes of a site](http-binding.md), and the [client](client.md) of an agent or a CLI |
| [`rsauthnz-policy`](https://docs.rs/rsauthnz-policy) | The [policy as data](policy.md) |
| [`rsauthnz-conformance`](https://docs.rs/rsauthnz-conformance) | The [memory store](memory-binding.md), and the tests of a [storage binding](storage-binding.md) |

They need stable Rust 1.101 or later. The [quickstart](quickstart.md) has the lines for `Cargo.toml`.

`rsauthnz-site` is a program in place of your own server: it [runs a site from one file](site.md).

## Add PostgreSQL or rsnetwork

Use `rsauthnz-postgres` for the [PostgreSQL store](postgresql.md). It uses the `rspostgres` client.
`rsauthnz-rsnetwork` gives you an [HTTP server](host.md), an [HTTPS client](https-client.md) and
[TLS sessions for agents](native-sessions.md).

These three crates need Rust 1.103 for rsnetwork. Use `nightly-2026-12-19`.
For a site on Tokio, put these lines in `Cargo.toml`.

```toml
[dependencies]
rsasync = { version = "0.2.0", default-features = false, features = ["std"] }
rsauthnz = { version = "0.1.0", features = ["native-custody"] }
rsauthnz-http = "0.1.0"
rsauthnz-postgres = { version = "0.1.0", features = ["tokio"] }
rsauthnz-rsnetwork = { version = "0.1.0", features = ["tokio"] }
rsnetwork = "0.1.2"
tokio = { version = "1.54.1", default-features = false, features = ["macros", "net", "rt-multi-thread", "time"] }
```

## What has run

| Part | Evidence |
| --- | --- |
| Passkeys, sessions, and recovery | [Chrome, Safari, and Firefox](web-example.md#support) on macOS |
| Agents, grants, and approvals | The journeys of the [native agent](native-agent-example.md) and of the [bank](operation-approval-example.md), and the [MCP TypeScript SDK](mcp.md#tested) |
| Sign-in with a provider | [The OpenID suite and Keycloak](provider-sign-in.md#tested-providers), and no live account of Google, Microsoft, or GitHub |
| Custody | [Each custody on its platforms](custody.md#tested-platforms) |
| Storage | [PostgreSQL 15 and 19](postgresql.md#tested-versions) |
| The [server](host.md) | The client of rsnetwork over HTTP/3, HTTP/2, and HTTP/1.1: on Linux and macOS, and with Tokio on Windows x86_64. curl 8.7.1 over HTTP/2 and HTTP/1.1. No browser yet |
| The [HTTPS client](https-client.md) | On Linux and macOS, and with Tokio on Windows x86_64: a sign-in and an API call at a test provider over HTTP/2, and one server over HTTP/1.1. No live provider yet |

In December 2026, an AI reviewer that wrote none of this code read these parts: the secrets that leave a site, the commit of a
cost, lost and moved keys, the end of an account, the audit log, the provider sign-in, the stored policy, and the PostgreSQL
binding. Each finding of high or medium severity has a correction and a test. This is no audit.
