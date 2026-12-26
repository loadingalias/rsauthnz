# rsauthnz documentation

**Do not use in production.** Start with [Passkeys and sessions](quickstart.md) to run a local site.

## People

- [Register a passkey and sign in](passkeys.md)
- [Keep a browser session](sessions.md)
- [Manage accounts](accounts.md)
- [Recover an account](recovery.md)
- [Sign in with an identity provider](provider-sign-in.md)
- [Link provider identities to accounts](provider-sign-in.md#link-identities-to-accounts)
- [Extend provider sign-in](provider-sign-in.md#choose-a-profile)

## Agents

- [Enroll an agent](agent-enrollment.md)
- [Grant an agent access](grants.md)
- [Approve the operations of an agent](operation-approval.md)
- [Let an agent call a provider API](provider-api.md#let-an-agent-call-the-api)
- [Sign the requests of an agent](http-signatures.md)
- [Authenticate an agent on a TLS connection](native-sessions.md)
- [Issue access tokens to an MCP client](bearer-bridge.md)
- [Fetch client metadata over HTTPS](bearer-bridge.md#use-the-https-fetch)

## CLIs and workloads

- [Open a local authority](local-authority.md)
- [Call with a CLI credential](cli.md)
- [Issue and manage workload credentials](workload.md)

## Servers

- [Mount the HTTP binding](http-binding.md)
- [Use the browser adapter](browser-adapter.md)
- [Check and hold from a backend in another process](backend.md)
- [Authorize an operation](authorization.md)
- [Store the policy as data](policy.md)
- [Answer the decisions of another service](http-binding.md#answer-the-decisions-of-another-service)
- [Send security events to other services](events.md)
- [Prove the audit log to an auditor](receipts.md)
- [Propose a transition](transitions.md)
- [Admit rsauthnz work](admission.md)
- [Run several servers on one store](servers.md)
- [Check a host at its limits](host-limits.md)
- [Run the core in a browser Worker and on mobile](portable-core.md)

## Storage

- [Storage contract](storage.md)
- [Store the authority in PostgreSQL](postgresql.md)
- [Test with the memory binding](memory-binding.md)
- [Write a storage binding](storage-binding.md)
- [Walk through a file binding](storage-binding-walkthrough.md)
- [Run the conformance suite](conformance.md)
- [Restore journal](restore.md)
- [Move an authority to another store](export.md)

## Keys and credentials

- [Hold keys in custody](custody.md)
- [Signature profiles](profiles.md)
- [Issue and verify credentials](credential-format.md)
- [Verify COSE and CWT artifacts](verification.md)
- [Verify and sign JOSE tokens](jose.md)
- [Issue, read, and check X.509 certificates](certificates.md)
- [Refresh trust with snapshots](trust-snapshots.md)
- [Retire a broken algorithm](algorithm-retirement.md)

## Examples

- [Run the web example](web-example.md)
- [Run the native CLI example](native-cli-example.md)
- [Run the native agent example](native-agent-example.md)
- [Run the operation approval example](operation-approval-example.md)

## Reference

- [Problem types](problems.md)
- [Parser limits](parser-limits.md)
- [Vocabulary](vocabulary.md)
- [Check the design models](design-models.md)
- [Fuzz the parsers](fuzzing.md)
- [Measure the library](measurement.md)

## Tested platforms

The test suite passes on macOS 27 (aarch64), and on Ubuntu 26.04 (x86_64) with glibc and with musl.
Other platforms, browsers, and providers have only the evidence that a page names.

## Nightly features

Use the toolchain in [rust-toolchain.toml](../../rust-toolchain.toml).

- `random` gives the core and the [native CLI](native-cli-example.md) the system source of randomness.
- `allocator_ext` lets the [HTTPS fetch](bearer-bridge.md#use-the-https-fetch) use `Box::try_new` for each pending TCP connection.
  If allocation fails, the fetch returns `None`.
