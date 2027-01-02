# rspostgres

**DO NOT USE IN PRODUCTION.** Each minor version before 1.0 can change the API.

`rspostgres` connects to PostgreSQL over TLS with SCRAM-SHA-256 and channel binding.
Use the `tokio` feature for Tokio or `rsasync` for rsasync on Linux and macOS.

Use Rust `nightly-2026-12-19` for rsnetwork. The minimum Rust version is 1.103.

[PostgreSQL guide](../docs/content/postgresql.md) · [Apache-2.0](../LICENSE)
