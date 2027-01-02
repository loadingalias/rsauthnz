# Hold keys in custody

A [custody](../../src/custody/mod.rs) holds the secret keys of your application and signs with them. Your application
holds only a **handle**: the ID, the algorithm, and the public key of one key. So no secret key enters your records,
logs, prompts, or tool output.

A handle is not a permission. A key gets its authority from the authority that enrolls its public key.

## Select a custody

The feature `native-custody` gives five custodies. Each one has the same operations.

| Custody | Host | Use it for | Where the key is |
| --- | --- | --- | --- |
| [`FileCustody`](../../src/custody/file/mod.rs) | Linux, macOS, Windows | A server, a site with more than one host, a program with no user session | A key file that only the OS user of the process can read |
| [`TpmCustody`](../../src/custody/file/tpm.rs) | Linux or Windows with a TPM 2.0 | The issuer key of a site with one host | The P-256 half in the TPM, the ML-DSA-65 half in a key file |
| [`EnclaveCustody`](../../src/custody/file/enclave.rs) | A Mac with a Secure Enclave | The issuer key of a site with one host | The P-256 half in the enclave, the ML-DSA-65 half in a key file |
| [`CngCustody`](../../src/custody/file/cng.rs) | Windows | A host with no TPM, or a key that the TPM cannot hold | A native key of the Microsoft Software Key Storage Provider, or a key file under DPAPI-NG |
| [`KeychainCustody`](../../src/custody/keychain/mod.rs) | macOS | An application of a person, whose keys must move with its records | The login keychain of the user |

- Only the TPM and the enclave keep a part of the key in hardware. They sign with the P-256 half and never give it, so a
  copy of the key file signs nothing on another host.
- These two custodies hold only the default profile, `MlDsa65EcdsaP256`. The documentation of each custody names its
  algorithms. [Signature profiles](profiles.md) compares the profiles.
- `open` takes the [isolation](../../src/custody/mod.rs) that you require. `Isolation::User` keeps the key from the other
  accounts of the OS. No custody of the library gives `Isolation::Process`, so that value refuses.
- `Custody::report` states the guarantees of a custody: the owner of the key, its time in memory, its deletion, and its
  recovery. Read it before you select one.
- An `Arc` of a custody is a custody too. Give one `Arc` to each part that signs.

## Give a custody to a site

An `Auth` needs two items: the site secret and, for CLIs and agents, the issuer key. It makes both at the first build.
The [quickstart](quickstart.md) shows a complete server.

```rust
let custody = Arc::new(FileCustody::open("secrets", Isolation::User)?);
let auth = Auth::builder("https://app.example", "Example")
    .issuer(Arc::clone(&custody))
    .build(store, &custody, clock)
    .await?;
```

### The keys of a site

An `Auth` finds each item by an ID that it derives from the relying-party ID, such as `app.example`. An operator finds
the same items with `auth::site_secret(rp_id)` and `auth::issuer_key(rp_id)`. A key file has its ID as its name.

- Sites with different relying-party IDs can share one custody.
- Each server of one site uses the same custody. A server with another secret or another issuer key refuses at its build,
  with `Error::Secret` or `Error::Issuer`.
- Keep a protected copy of the custody of a site. A key of a TPM or an enclave has no copy. To replace that host,
  [move the site](export.md) while it works.
- If a key is lost, [replace it](#replace-lost-keys).

## Hold a key of your own

A CLI, a client of an OpenID provider, or an agent can use a custody directly:

```rust
use rsauthnz::custody::{Custody, FileCustody, Isolation, KeyId};

let custody = FileCustody::open("secrets", Isolation::User)?;
let mut random = rsauthnz::random::system();
// Makes the key at the first run, and opens it at each later one.
let handle = custody.key(KeyId::from_bytes(*b"build-agent-key1"), Algorithm::MlDsa65EcdsaP256, &mut random).await?;
let signature = custody.sign(&handle, Algorithm::MlDsa65EcdsaP256, b"message", &mut random).await?;
```

A program with no executor polls each future one time, because a custody of the library is ready at its first poll. The
[native CLI example](native-cli-example.md) does this.

- **For many keys**, draw each ID with `KeyId::random` and record it. Then call `enroll`. After a lost response, delete the ID
  and enroll again. `Error::Unknown` from that delete means that the custody made no key. The documentation of
  [`FileCustody`](../../src/custody/file/mod.rs) has the complete program.
- **To show the key to a person**, print `handle.fingerprint()`. It is the base64url text of the COSE Key Thumbprint of the
  key ([RFC 9679](https://www.rfc-editor.org/rfc/rfc9679)). A program in another language computes the SHA-256 digest of the
  10 bytes `a30107033836205907e1` and the 2,017 bytes of the public key.
- **To replace a key**, call `rotate`. Delete the old key only after the authority commits the new one. A lost commit then
  leaves a key that still works.

## Prepare the platform

### Files on each host

- The directory must exist. The custody checks the permissions of each key file at each operation. A file that another
  account can read or change, a link, and a file of another owner refuse with `Error::Permissions`.
- Root and an administrator can read a key file. So can each program that copies the directory: a `FileCustody` file holds
  the plaintext key. Exclude the directory from general backups, such as Time Machine.
- Put the directory on a volume with full-disk encryption. The storage device can keep the blocks of a deleted file.
- A crash during the first make of a secret can leave a `.draft` file. Delete it.
- Give each thread that uses a secret 64 KiB of free stack. The library clears that part of the stack after the work.

### TPM

- On Linux, the user of the process must read and write `/dev/tpmrm0`. Add it to the group `tss`, which owns the device
  where the package `tpm-udev` is installed. The owner hierarchy must have the empty authorization value.
- A host that gives no TPM refuses at `open` with `Error::Hardware`. The custody makes no software key in its place.
- A virtual TPM, such as NitroTPM of EC2, gives only the guarantee of its hypervisor. The report tells a virtual TPM from a
  chip by the manufacturer ID, which no attestation proves.
- The commands of the TPM run on the thread that polls. On a server, use the
  [blocking threads](#supply-a-custody) of the host.

### Windows

- Run the program in a logon that holds the credentials of its user. This is an interactive logon, a service account, or a
  scheduled task with a password. A session of OpenSSH with a public key holds none, so CNG and the TPM provider refuse
  each new key.
- `CngCustody` requires virtualization-based security (VBS) for each new native key on a host that supports it. Then
  `report` gives `CngCustody::VBS_REPORT`. An existing key keeps the protection of its creation.
- A crash during an enroll or an `open` can leave two keys of the provider with no key file. Their names start with
  `rsauthnz-`. List them with `certutil -csp "Microsoft Software Key Storage Provider" -key`, and delete one with
  `certutil -csp "Microsoft Software Key Storage Provider" -delkey <name>`.

### macOS

- The enclave signs from the first unlock of the Mac after a start. It shows no dialog and needs no code signature.
- The keychain gives an item to the program that made it. Another program, a build with another code signature, or a locked
  keychain gets a dialog, and the operation waits for the person. Sign your program with a stable identity, such as a
  Developer ID certificate. An ad-hoc signature changes with each build.

## Rotate the issuer key

The issuer key signs the credentials of CLIs and agents, the tokens of the [bridge](bearer-bridge.md), and the
[receipts](receipts.md). One audited commit rotates it, and no server stops.

| Rotation | Use | Result |
| --- | --- | --- |
| Routine | A planned change, such as each quarter | The new key signs after a lead of one day. The old key verifies what it signed until that ends |
| Emergency | A key that an attacker can hold | The new key signs at once. The next check of each server refuses each earlier key, because one custody held them |

1. In the authorization policy, permit your operators the action `auth::issuer::action()` on `auth::invite_resource()`.
2. Sign the operator in, with a [fresh user verification](accounts.md#fresh-user-verification).
3. Send `POST /issuer/rotate` with `{"rotation":"routine"}`. For an emergency, send
   `{"rotation":"emergency","compromise":"<seconds since the Unix epoch>"}`. `Auth::rotate_issuer` does the same in Rust.
4. After a routine rotation, give the new public key to each verifier that holds a copy of it within the lead.
   `auth.issuer_keys().await` gives each key with its times. A JWT library reads the key set of the site again.

After an emergency rotation:

- A client of the bridge refreshes its token, and an agent gets a new credential with its own key. No person acts.
- A CLI credential from before the time of compromise serves until its end, because the binding holds that exact credential.
  To stop it, disconnect the [CLI](cli.md).
- A verifier outside the site gets the retired key in its next [trust snapshot](trust-snapshots.md). An auditor
  [drops each earlier key](receipts.md#check-the-log).

After a lost response, read `auth.issuer_keys()` before you rotate again. The record holds at most seven keys, and a routine
rotation leaves one place for an emergency. `Error::Rotation(time)` gives the earliest time of a new attempt.

A route that verifies the message signatures of an agent itself can meet a new key. After `cose::Error::KeyId`, it calls
`auth.reload_issuer()` and verifies again. The routes of the library do this for you.

## Replace lost keys

A site that lost its site secret or its issuer key, for example with its TPM, starts again with new keys. No person enrolls
again.

With the [site program](site.md#operate-the-site), stop each server, and run `rsauthnz-site replace-keys site.jsonc host.jsonc`.
It makes each key that the directory `keys` does not have. Then do step 4. With your own server:

1. Stop each server of the store.
2. Open the custody of the lost key on a new empty directory. No custody opens the key files of lost hardware.
3. Call this one time, for example from a command of your server. Give the builder the settings of your site:

   ```rust
   Auth::builder("https://app.example", "Example")
       .issuer(Arc::clone(&custody))
       .replace_lost_keys(store, &custody, clock)
       .await?;
   ```

   After an error or a crash, wait 30 seconds, and call it again. It continues.
4. Start the servers with the new custody. Then do the steps for
   [each new key](export.md#keys-that-stay-behind), as after a move.

A new site secret changes the record of each account name and of each provider link. On PostgreSQL, plan 10 minutes for each
million names. A new issuer key takes one commit. The audit log has the action `rsauthnz:site.keys.replace`.

## Supply a custody

To keep keys in a key service or an HSM, implement [`Custody`](../../src/custody/mod.rs). Its documentation has an example
that signs in a key service. The future waits for the network and blocks no thread, and no commit of the site waits for it.

- `secret` and `key` make one item for each ID, also for two callers at one time. Store the item before you return it.
- Give `Error::Unavailable` when the custody cannot serve now. A route then answers `503` with `Retry-After: 1`.
- A composite key has two halves. Sign the message with both, and join the signatures.
- To let keys move to another custody, implement `seal` and `open` with `Sealed`. The defaults keep each key where it is.

A custody of the library does its work on the thread that polls it. To free that thread, wrap the custody in your own. In
`sign`, copy the inputs and seed a generator for the job. Run the inner custody on the blocking threads of your runtime,
such as with `tokio::task::spawn_blocking`. Forward each other operation.

A custody future is `Send`, so it cannot wait for a `Promise` of a browser, such as a WebCrypto signature. A
[host in a browser](portable-core.md#a-custody-of-the-host) makes such a signature itself.

## Errors

The documentation of [`custody::Error`](../../src/custody/mod.rs) gives each error with its cause. These need an action of
the operator. Never delete an item [of a site](#the-keys-of-a-site): the site then needs [new keys](#replace-lost-keys).

| Error | Action |
| --- | --- |
| `Permissions` | Another account can use the file. After your own copy of the file, correct its owner and its mode (`0600`). Else treat the key as compromised, and replace it |
| `Mismatch` | The file or the item is damaged, or it holds another key. Restore it from your copy, or enroll a new key |
| `Unknown` | Another custody holds the key, or it was deleted. Correct the directory or the service name |
| `Hardware` | Give the process the TPM, or select another custody |

`Vault(code)` holds the code of the OS:

| Code | Meaning | Action |
| --- | --- | --- |
| `-25308` | macOS needs a dialog, and the session cannot show one | Unlock the login keychain, or run the program in the session of the user |
| `-128`, `-25293` | The person denied access, or gave a wrong password | Do the operation again, and allow it |
| `-25291` | No keychain is available | Make the login keychain of the user again |
| `-3` | The key file is of another Mac, or it changed | Delete the key, and enroll a new one |
| `-2146893772`, `-2146893808` | The Windows logon holds no credentials of the user | Run the program in a [logon that holds them](#windows) |

## What a custody does not prevent

A hostile process of the same OS account can read a key file. It can make a TPM, an enclave, or CNG sign, but it cannot
take that key off the host. It can start your program, or load its code into it. Run each service as its own OS account.

## Tested platforms

| Custody | The tests pass on |
| --- | --- |
| `FileCustody` | macOS aarch64, Ubuntu 26.04 x86_64 and aarch64, Linux musl x86_64, Windows Server 2025 x86_64 |
| `TpmCustody` | Ubuntu 26.04 x86_64 and aarch64, and Windows Server 2025 x86_64, each with NitroTPM of EC2 |
| `EnclaveCustody`, `KeychainCustody` | macOS aarch64, with Apple silicon |
| `CngCustody` | Windows Server 2025 x86_64 with no VBS, Windows 11 ARM64 with VBS |

There is no claim for another target. iOS, Android, and WebAssembly have the contract and the handle, but no custody.
