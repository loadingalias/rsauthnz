# rsauthnz documentation

**Do not use in production.** [Run a site with one program](site.md) shows a complete site after one command, with no database. To
build your own server, start with the [quickstart](quickstart.md).
[Choose the crates](crates.md) gives each crate, its toolchain, and what has run.

Each guide gives the shortest path to one result. The reference gives each signature, limit, and error:

```sh
cargo doc --locked --no-deps --workspace --all-features --open
```

## Sign people in

- [Sign people in with passkeys](passkeys.md)
- [Keep a person signed in](sessions.md)
- [Recover an account](recovery.md)
- [Build an account page](accounts.md)
- [Sign in with an identity provider](provider-sign-in.md)
- [Call a provider API](provider-api.md)

## Give agents limited access

- [Write an agent or a CLI in Rust](client.md)
- [Enroll an agent](agent-enrollment.md)
- [Grant an agent access](grants.md)
- [Limit what an agent spends](budgets.md)
- [Approve the operations of an agent](operation-approval.md)
- [Prove what a person decided](proofs.md)
- [Put approvals before an MCP server](mcp.md)
- [Connect an MCP client](bearer-bridge.md)
- [Sign the requests of an agent](http-signatures.md)
- [Give a standard client a short secret](short-secret.md)
- [Authenticate an agent on a TLS connection](native-sessions.md)
- [Compare with the NIST tenets for agents](nist-tenets.md)

## Connect CLIs and workloads

- [Connect a CLI](cli.md)
- [Issue credentials to workloads](workload.md)
- [Open a local authority](local-authority.md)

## Build the server

- [Serve the routes of a site](http-binding.md)
- [Serve a site without a proxy](host.md)
- [Send the HTTPS requests of a site](https-client.md)
- [Show a journey with a component](components.md)
- [Call the site from a page](browser-adapter.md)
- [Authorize an operation](authorization.md)
- [Store the policy as data](policy.md)
- [Check and execute from a backend in another process](backend.md)
- [Commit a change with a proposal](transitions.md)
- [Send security events to other services](events.md)
- [Prove the audit log to an auditor](receipts.md)
- [Test with the memory store](memory-binding.md)

## Operate the site

- [Run a site with one program](site.md)
- [Choose a store](storage.md)
- [Store a site in PostgreSQL](postgresql.md)
- [Hold keys in custody](custody.md)
- [Run several servers](servers.md)
- [Upgrade a site](upgrade.md)
- [Limit the work of a site](admission.md)
- [Restore a store](restore.md)
- [Move a site to another store](export.md)
- [Retire a broken algorithm](algorithm-retirement.md)

## Work with keys and credentials

- [Choose a signature profile](profiles.md)
- [Issue and verify credentials](credential-format.md)
- [Refresh trust with snapshots](trust-snapshots.md)
- [Verify and sign JOSE tokens](jose.md)
- [Verify a COSE or CWT artifact](verification.md)
- [Issue and check X.509 certificates](certificates.md)
- [Check who built a file](certificates.md#check-who-built-a-file)
- [Run the core in a browser Worker and on mobile](portable-core.md)

## Run an example

- [Run the web example](web-example.md)
- [Run the native CLI example](native-cli-example.md)
- [Run the native agent example](native-agent-example.md)
- [Run the operation approval example](operation-approval-example.md)

## Look up a value

- [Problem types](problems.md)
- [Name people, agents, actions, and resources](vocabulary.md)
- [Limit untrusted input](parser-limits.md)

## Work on rsauthnz

- [Write a storage binding](storage-binding.md)
- [Check a host at its limits](host-limits.md)
- [Check the design models](design-models.md)
- [Fuzz the parsers](fuzzing.md)
- [Measure the library](measurement.md)

## Support

The crates on crates.io build with stable Rust 1.101. A checkout uses the nightly of
[rust-toolchain.toml](../../rust-toolchain.toml), which rsnetwork needs.

The test suite passes on macOS 27 (aarch64), Ubuntu 26.04 (x86_64, glibc), and Debian 12 (x86_64, musl). Another platform, a
browser, or a provider has only the evidence that its guide names.
