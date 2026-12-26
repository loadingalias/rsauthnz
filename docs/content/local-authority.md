# Open a local authority

A tool that runs on one host can have its own administrators, with no site, no hosted account, and no daemon. The owner of
the host makes a one-use value. A CLI gives that value with its public key, and becomes the first administrator. After that,
each administrator proves its key at each call.

Use this for the tool of a host, such as a self-hosted server. To connect a CLI to an account of a site, see
[Connect a CLI](cli.md). [`rsauthnz::local`](../../src/local/mod.rs) gives the operations, and its example runs this page on
the memory binding. You can also [run it as a program](native-cli-example.md#run-the-headless-example).

## Bootstrap the first administrator

On the host, the owner opens the authority and makes the value:

```rust
let grant = HostGrant { owner, origin };
let authority = Authority::open(&mut store, &grant, id, issuer.clone(), limits).await?;
let (proposal, plan) = authority.issue(&mut store, &grant, alice, now, &mut random, operation).await?;
let outcome = driver.commit(&mut store, proposal, plan, now).await?;
```

- `issuer` is the handle of an ML-DSA-65 and ECDSA P-256 key in [custody](custody.md). It signs the credentials of the CLIs.
- Make a `HostGrant` only for a call of the local owner, such as a command on the host. A remote request, a session, or an
  agent never gives one.
- The receipt gives the text of the value, `rsauthnz-bootstrap-1-` and 64 digits. It is a secret for one use in 15 minutes.
  Give it to the CLI by a local path. Never put it in an address, a log, or an argument.

The CLI makes its key first, and then sends the value and its public key. The authority binds them:

```rust
let value = Bootstrap::parse(&text)?;
let serial = Serial(driver.allocate()?);
let pending = authority.bootstrap(&mut store, &value, &holder, serial, now).await?;
let signature = custody.sign(&issuer, issuer.algorithm(), &pending.to_be_signed(), &mut random).await?;
let (proposal, plan) = pending.finish(&signature, operation)?;
let outcome = driver.commit(&mut store, proposal, plan, now).await?;
```

The receipt gives the credential of the CLI, which is valid for 365 days. A second use of the value refuses.

## Admit a call

The CLI proves its key over a challenge and its request, as [each CLI does](cli.md#make-a-call). `authority.challenge` gives
the first challenge, and `authority.admit` checks a call. The example of [`rsauthnz::cli`](../../src/cli/mod.rs) shows both.
Give the administrator calls only to `Holder::Administrator`.

## Make another value

Call `authority.issue` again when a value expired or its answer was lost. The new value ends the earlier one.

An administrator with a valid credential gets no second value, so `issue` refuses with `Error::Bound`. When an
administrator lost the key, make a value for another name. Bootstrap the new CLI, and then remove the first administrator.

An authority holds at most 64 administrators. After `Error::Full`, call [`store::expire`](../../src/store/mod.rs), which
removes each one whose credential ended. You can also remove an administrator.

## Remove an administrator

An administrator removes another one, or itself, with a signed call. Both sides make the same
`Unlink::new(challenge, operation, administrator, limits)`. The CLI proves `unlink.call()`, and the authority commits the
result of `authority.unlink`. The last administrator with a valid credential cannot go.

`authority.report(store, now)` lists each value and each administrator, with its state. Read it after a restore, to find an
administrator that you no longer want.

## Lost answers and restore

- **The CLI got no credential.** `authority.credential(store, &administrator, &holder, now)` signs it again for the same key.
  `Error::Unknown` means that the bootstrap did not commit, so ask for a new value. Limit the rate of this call, because each
  one costs a signature.
- **A restore.** A value from after the snapshot is lost, so make another one. An administrator from after the snapshot stays.
  Each open challenge ends, and the CLI asks for a new one.

## Errors that need a correction

| `local::Error` | Correction |
| --- | --- |
| `Grant`, `Issuer` | Open the authority with the owner, the origin, and the issuer key that made it |
| `Dit` | This AArch64 build cannot handle the value in constant time. Build with `-C target-feature=+dit` |
| `Time` | Give a reading of the clock with a known error |
| `Record` | [Restore the store](restore.md) |
