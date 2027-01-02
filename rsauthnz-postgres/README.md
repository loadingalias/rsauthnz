# rsauthnz-postgres

**DO NOT USE IN PRODUCTION.** Each minor version before 1.0 can change the API.

`rsauthnz-postgres` stores a site in PostgreSQL 15 or later. Keep the restore journal in a separate database.
Enable `tokio` for the connection in the [PostgreSQL guide](../docs/content/postgresql.md).

Use Rust `nightly-2026-12-19` for rsnetwork. The minimum Rust version is 1.103.

[Restore a backup](../docs/content/restore.md) · [Apache-2.0](../LICENSE)
