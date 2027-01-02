# rsauthnz

**Do not use in production.** Each minor version before 1.0 can change the API.

rsauthnz gives Rust services passkey sign-in, sessions, account recovery, and access control for agents.

- **Each agent has an owner.** The owner chooses what it can do, on which resources, and for how long.
  [One stop](docs/content/grants.md#stop-each-agent-at-once) ends every agent of the owner.
- **A risky operation waits.** The owner [approves exactly that operation](docs/content/operation-approval.md) with a passkey, for one use.
- **Anyone can check the record.** A person saves a [proof](docs/content/proofs.md) of each decision, and an auditor gets a
  [receipt](docs/content/receipts.md) of each commit. Both verify with public keys only.
- **Post-quantum by default.** Each credential that it issues has an [ML-DSA-65 and an ECDSA P-256 signature](docs/content/profiles.md).

[Run a complete site](docs/content/site.md) with one command and no database. One more command moves it to PostgreSQL. [Put it
before your MCP server](docs/content/mcp.md), or build your own server with the [quickstart](docs/content/quickstart.md). Browse
the [guides](docs/content/README.md).
[Choose the crates](docs/content/crates.md) gives each crate and what has run. Report a security problem [in private](SECURITY.md).

The core leaves the web framework, runtime, and database to your application.
Its cryptography is [rscrypto](https://github.com/loadingalias/rscrypto).

## License

[Apache-2.0](LICENSE) covers this repository, including the PostgreSQL binding, and permits commercial use.
The multi-tenant server and management console have separate licenses and live outside this repository.
