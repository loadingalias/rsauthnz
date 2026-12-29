# Use the alpha

`0.1.0-alpha.2` is for early adopters. **Do not use it in production.** No independent audit covers it, and each part can change
before 0.1.0. A release with another form of the stored records refuses your store, and leaves it as it is.

| Crate | What it gives |
| --- | --- |
| [`rsauthnz`](https://docs.rs/rsauthnz/0.1.0-alpha.2) | Passkeys, sessions, recovery, agents, grants, and approvals |
| [`rsauthnz-http`](https://docs.rs/rsauthnz-http/0.1.0-alpha.2) | The [routes of a site](http-binding.md), and the [client](client.md) of an agent or a CLI |
| [`rsauthnz-policy`](https://docs.rs/rsauthnz-policy/0.1.0-alpha.2) | The [policy as data](policy.md) |
| [`rsauthnz-conformance`](https://docs.rs/rsauthnz-conformance/0.1.0-alpha.2) | The [memory store](memory-binding.md), and the tests of a [storage binding](storage-binding.md) |

They need stable Rust 1.101 or later. The [quickstart](quickstart.md) has the lines for `Cargo.toml`. Keep the `=` of each
version: an alpha works only with the same version of the other crates.

## Add PostgreSQL or rsnetwork

`rsauthnz-postgres` and `rsauthnz-rsnetwork` wait for a release of rsnetwork, so they come from Git. Take the other crates from
Git too, because the types of two sources do not match. Copy `rust-toolchain.toml` and `Cargo.lock` of a checkout into your
project: rsnetwork needs that nightly, and the lock names the tested commits.

```toml
[dependencies]
rsasync = { git = "https://github.com/loadingalias/rsasync", branch = "main", default-features = false, features = ["std"] }
rsauthnz = { git = "https://github.com/loadingalias/rsauthnz", branch = "main", features = ["native-custody"] }
rsauthnz-http = { git = "https://github.com/loadingalias/rsauthnz", branch = "main" }
rsauthnz-postgres = { git = "https://github.com/loadingalias/rsauthnz", branch = "main", features = ["tokio"] }
```

## What has run

| Part | Evidence |
| --- | --- |
| Passkeys, sessions, and recovery | [Chrome, Safari, and Firefox](web-example.md#support) on macOS |
| Agents, grants, and approvals | The journeys of the [native agent](native-agent-example.md) and of the [bank](operation-approval-example.md), and the [MCP TypeScript SDK](bearer-bridge.md#tested-clients) |
| Sign-in with a provider | [The OpenID suite and Keycloak](provider-sign-in.md#tested-providers), and no live account of Google, Microsoft, or GitHub |
| Custody | [Each custody on its platforms](custody.md#tested-platforms) |
| Storage | [PostgreSQL 15 and 19](postgresql.md#tested-versions) |
