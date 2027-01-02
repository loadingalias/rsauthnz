# rsauthnz-rsnetwork

**DO NOT USE IN PRODUCTION.** Each minor version before 1.0 can change the API.

`rsauthnz-rsnetwork` binds an agent proof to a TLS or QUIC connection.
The `tokio` and `rsasync` features add an [HTTP server](../docs/content/host.md) and
an [HTTPS client](../docs/content/https-client.md). Use `rsasync` on Linux and macOS.

Use Rust `nightly-2026-12-19` for rsnetwork. The minimum Rust version is 1.103.

[Agent sessions](../docs/content/native-sessions.md) · [Apache-2.0](../LICENSE)
