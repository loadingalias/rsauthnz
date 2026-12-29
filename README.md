# rsauthnz

**Do not use in production.** Each minor version before 1.0 can change the API.

rsauthnz gives Rust services passkey sign-in, sessions, account recovery, and access control for agents.
Each person chooses what their agents can do, on which resources, and for how long. They can revoke access at any time.

Start with [Passkeys and sessions](docs/content/quickstart.md) or browse the [guides](docs/content/README.md).
[Choose the crates](docs/content/crates.md) gives each crate and what has run. Report a security problem [in private](SECURITY.md).

The core leaves the web framework, runtime, and database to your application.
It uses [rscrypto](https://github.com/loadingalias/rscrypto) and defaults to
[hybrid signatures](docs/content/profiles.md) for credentials it issues.

## License

[Apache-2.0](LICENSE) covers this repository, including the PostgreSQL binding, and permits commercial use.
The multi-tenant server and management console have separate licenses and live outside this repository.
