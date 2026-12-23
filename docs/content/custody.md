# Hold keys in custody

`rsauthnz::custody` holds the secret keys of the application. The application keeps a handle, which holds no secret.
A custody signs with the key of the handle and gives only the signature. Thus no key enters application state,
logs, prompts, or tool output.

A handle is not a permission. The authority of a key comes from the authority that enrolls its public key.

## The model

- A **handle** (`Handle`) names one key: its key ID, its algorithm, and its public key. The application stores
  these three parts, and `Handle::new` makes the handle again after a restart.
- A **custody** (`Custody`) holds the secret keys. Its operations are `enroll`, `rotate`, `sign`, and `delete`.
  `Handle::verify` checks a signature with the public key of the handle.
- Each operation of a custody gives a **future**, as each operation of a storage binding does. Add `.await` in the
  `async` code of your host. A custody of this library is ready at its first poll. A custody that does I/O, such as a
  custody of a key service, waits in its future and blocks no thread ([Supply a custody](#supply-a-custody)).
- A custody also keeps **secrets** of 32 bytes. `secret(id, random)` opens the secret of an ID, or makes it. An
  [`Auth`](quickstart.md) keeps its site secret this way, at the ID `auth::site_secret(rp_id)`, and derives its keys
  from it.
- A custody also opens or makes a **key** at an ID that the caller knows: `key(id, algorithm, random)`. An `Auth` keeps
  its issuer key this way, at the ID `auth::issuer_key(rp_id)`, so the application keeps no handle.
- An `Auth` derives both IDs from its relying-party ID ([The keys of a site](#the-keys-of-a-site)). Thus two sites on
  one custody never share a key.
- An `Arc` of a custody is a custody too, so several owners can share one: for example, an `Auth` that reads its site
  secret from a custody and signs credentials with an issuer key of the same custody (`Builder::issuer`).
- A **report** (`Report`) states the guarantees of a custody: the owner of the key, the lifetime of the plaintext
  key, the zeroization, the recovery path, and the isolation that the OS enforces.
- The **isolation** (`Isolation`) is `User` or `Process`. `User` keeps the key from other OS accounts. `Process`
  also keeps it from a hostile process of the same account. A custody refuses a caller that requires more than it
  gives.

A custody holds the composite keys, `MlDsa65EcdsaP256`, the default profile, and `MlDsa65Ed25519`, and the
trust-root keys of `SlhDsaSha2_128s`. A root key signs issuer keys, and no credential or proof: as the issuer key of
a local authority or the key of a CLI, it refuses with `credential::Error::Profile`. [Signature profiles](profiles.md)
gives the profiles.

A custody also holds the keys of a client of another service, such as the client key and the DPoP key of an OpenID
provider ([Choose the client protections](provider-sign-in.md#choose-the-client-protections)). Such a service verifies
no composite, so these keys are `MlDsa65` ([RFC 9964](https://www.rfc-editor.org/info/rfc9964)), and the classical
`Es256` and `Ed25519`. Use `MlDsa65` where the service takes it. The library never selects a classical key: only your
call names its algorithm. A key of one of these algorithms also signs the [security
events](events.md#choose-the-algorithm) for a receiver that needs it. No such key signs a credential of this library: as
an issuer key, it refuses with `credential::Error::Profile`. Each random value comes from the seeded `rscrypto::ChaCha20Rng` of the
caller: the key ID, each key, and the randomness of each signature. The signing is hedged: rscrypto takes fresh
randomness from the generator for each signature.

## Select a custody

The feature `native-custody` gives five custodies:

- `FileCustody`, the software custody, keeps each key in a key file under OS file permissions. It is available on
  Linux, macOS, and Windows.
- `KeychainCustody`, the OS-vault custody, keeps each key in the login keychain of macOS. It is available on macOS.
- `EnclaveCustody`, the hardware-bound hybrid custody, keeps the P-256 half of each `MlDsa65EcdsaP256` key in the
  Secure Enclave of the Mac, and the ML-DSA-65 half in a key file. It is available on macOS.
- `CngCustody`, the OS-vault custody of Windows, keeps each `MlDsa65EcdsaP256` key as two native keys of the Microsoft
  Software Key Storage Provider, and each key that CNG cannot hold under DPAPI-NG in a key file: `MlDsa65Ed25519`,
  `SlhDsaSha2_128s`, and `Ed25519`. It is available on Windows ([Use the CNG custody](#use-the-cng-custody)).
- `TpmCustody`, the hardware-bound hybrid custody, keeps the P-256 half of each `MlDsa65EcdsaP256` key in the TPM 2.0
  of the host, and the ML-DSA-65 half in a key file. It is available on Linux and Windows ([Use the TPM
  custody](#use-the-tpm-custody)).

Each custody gives the same operations and the same isolation. The keychain encrypts the keys at rest, and it adds no
directory for you to protect. Only `EnclaveCustody` and `TpmCustody` give hardware non-exportability: the Secure
Enclave or the TPM signs with the P-256 half and never gives it. A native key of `CngCustody` never enters the process
either, but software of Windows holds it. The other custodies read the key into process memory to sign.

On a Mac with a Secure Enclave, use `EnclaveCustody` for the issuer key: it needs no keychain item, no code signature,
and no dialog, and a copy of its files is of no use on another Mac. Use `KeychainCustody` for a key that must move
with its records, and `FileCustody` if the program runs with no user session, or if its code signature changes with
each build (see [Keychain dialogs](#keychain-dialogs)).

On Linux or Windows with a TPM, use `TpmCustody` for the issuer key. On Windows, use `CngCustody` on a host with no
TPM, and for a key of a profile that the TPM cannot hold.

## Use the file custody

`FileCustody` is the software custody. It keeps each key in a key file under OS file permissions. It needs the
feature `native-custody`:

```toml
[dependencies]
rsauthnz = { git = "https://github.com/loadingalias/rsauthnz", branch = "main", features = ["native-custody"] }
# The generator of the examples. Take the rscrypto release that rsauthnz takes, or the types do not match.
rscrypto = { version = "=0.15.0", default-features = false, features = ["chacha20-rng"] }
```

The feature has an effect on Linux, macOS, and Windows only. A build for another target, such as WebAssembly, iOS,
or Android, has no `FileCustody` and no `KeychainCustody`: the host holds the keys ([Run the core in a browser Worker
and on mobile](portable-core.md)).

1. Select a directory for the key files. Give it to `FileCustody::open` with the isolation that you require. The
   library reads no environment variable and has no default directory.
2. Draw a key ID with `KeyId::random`, and record it before you enroll the key.
3. Enroll the key. Store the ID, the algorithm, and the public key of the handle.
4. Sign with the handle. Give the algorithm that the signed artifact names. A different algorithm refuses.
5. Delete the key when you no longer use it. Then each handle of the key refuses.

This example is also the example of the `FileCustody` documentation, and `cargo xtask test` runs it. It is the body of
an `async` function or block of your host:

```rust
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody, FileCustody, Handle, Isolation, KeyId};
use rsauthnz::limits::{Limits, SignatureBudget};
use rscrypto::ChaCha20Rng;

let dir = std::env::temp_dir().join(format!("rsauthnz-custody-example-{}", std::process::id()));
std::fs::create_dir(&dir)?;
// Only for this example: take the seed from the entropy source of the host.
let mut random = ChaCha20Rng::from_seed([7; 32]);

let custody = FileCustody::open(&dir, Isolation::User)?;
// Draw the key ID, and record it before the enroll. After a lost response, delete the ID and enroll again.
let id = KeyId::random(&mut random);
let enrolled = custody.enroll(id, Algorithm::MlDsa65EcdsaP256, &mut random).await?;
// Store the ID, the algorithm, and the public key. They make the handle again after a restart.
let handle = Handle::new(enrolled.id(), enrolled.algorithm(), &enrolled.public_key())?;

let signature = custody.sign(&handle, Algorithm::MlDsa65EcdsaP256, b"message", &mut random).await?;
let mut budget = SignatureBudget::new(&Limits::default());
assert_eq!(handle.verify(b"message", &signature, &mut budget), Ok(true));

custody.delete(id).await?;
std::fs::remove_dir(&dir)?;
```

A program with no executor polls the future one time, because a custody of this library is ready at its first poll.
The [native CLI example](native-cli-example.md) does this with its `ready` function.

`Handle::public_key` gives the public key in the encoding of the LAMPS draft for a composite key: the `pub` of a
composite `COSE_Key`. It gives the encoding of FIPS 204 for an `MlDsa65` key, the 32 bytes of an `Ed25519` key, and the
uncompressed SEC1 point of an `Es256` key. `jose::key_set(&[&handle])` gives the JWK set of a client key.

## Use the Keychain custody

`KeychainCustody` keeps each key in the login keychain of the OS user account that runs the process. It needs the
feature `native-custody`, and it is available on macOS only. The library adds no entitlement and no code-signing step.

1. Select a service name for the keys of your application, such as its bundle ID. Give it to `KeychainCustody::open`
   with the isolation that you require. The library has no default service name.
2. Draw a key ID with `KeyId::random`, and record it before you enroll the key.
3. Enroll the key. Store the ID, the algorithm, and the public key of the handle.
4. Sign with the handle. Give the algorithm that the signed artifact names. A different algorithm refuses.
5. Delete the key when you no longer use it. Then each handle of the key refuses.

This example is also the example of the `KeychainCustody` documentation, and `cargo xtask test` runs it on macOS:

```rust
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody, Handle, Isolation, KeyId, KeychainCustody};
use rsauthnz::limits::{Limits, SignatureBudget};
use rscrypto::ChaCha20Rng;

// Name the keys of the application with a service, such as its bundle ID. Only for this example: the process ID
// keeps the items of each run apart.
let service = format!("com.example.rsauthnz-example.{}", std::process::id());
// Only for this example: take the seed from the entropy source of the host.
let mut random = ChaCha20Rng::from_seed([7; 32]);

let custody = KeychainCustody::open(service, Isolation::User)?;
// Draw the key ID, and record it before the enroll. After a lost response, delete the ID and enroll again.
let id = KeyId::random(&mut random);
let enrolled = custody.enroll(id, Algorithm::MlDsa65EcdsaP256, &mut random).await?;
// Store the ID, the algorithm, and the public key. They make the handle again after a restart.
let handle = Handle::new(enrolled.id(), enrolled.algorithm(), &enrolled.public_key())?;

let signature = custody.sign(&handle, Algorithm::MlDsa65EcdsaP256, b"message", &mut random).await?;
let mut budget = SignatureBudget::new(&Limits::default());
assert_eq!(handle.verify(b"message", &signature, &mut budget), Ok(true));

custody.delete(id).await?;
```

### Keychain items

| Property | Value |
| --- | --- |
| Keychain | The login keychain of the user: `~/Library/Keychains/login.keychain-db`. Each add, read, and delete names it, so another default keychain or another keychain of the search list takes no part. Not the data protection keychain |
| Class | Generic password |
| Service | The service name that you give to `KeychainCustody::open` |
| Account | The key ID as 32 lowercase hexadecimal digits |
| Data | The PKCS #8 (version 1) DER encoding of the key, as rscrypto writes it |
| Synchronization | None. The item does not synchronize through iCloud |
| Access | The default access of macOS: the program that made the item reads it without a dialog |
| Durability | macOS writes the item before enroll returns |

macOS encrypts the login keychain with a key from the login password of the user. Each operation checks that the
length, the algorithm, and the public key of the item match the handle. An item with another key refuses with
`Error::Mismatch`.

### Keychain dialogs

macOS shows a dialog that needs a person in these cases:

- Another program reads the item. The program that made the item does not get a dialog.
- A build of your program with another code signature reads the item. An ad-hoc signature changes with each build,
  for example after each `cargo install`.
- The login keychain is locked.

The operation waits until the person answers. If the person denies access, the operation refuses with
`Error::Vault`. macOS documents `errSecInteractionNotAllowed` (`-25308`) for a dialog that the session cannot show,
for example in an SSH session. No test of the library runs that path.

To keep access across updates, sign your program with a stable identity, such as a Developer ID certificate. If a
program lost its access, allow it in the dialog, or enroll a new key and register it with the authority.

## Use the enclave custody

`EnclaveCustody` holds only the default profile, `MlDsa65EcdsaP256`. It needs the feature `native-custody`, and a Mac
with a Secure Enclave. The example is also the example of the `EnclaveCustody` documentation, and `cargo xtask test`
runs it:

```rust
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody, EnclaveCustody, Handle, Isolation, KeyId};
use rsauthnz::limits::{Limits, SignatureBudget};
use rscrypto::ChaCha20Rng;

let dir = std::env::temp_dir().join(format!("rsauthnz-enclave-example-{}", std::process::id()));
std::fs::create_dir(&dir)?;
// Only for this example: take the seed from the entropy source of the host.
let mut random = ChaCha20Rng::from_seed([7; 32]);

let custody = EnclaveCustody::open(&dir, Isolation::User)?;
let id = KeyId::random(&mut random);
let enrolled = custody.enroll(id, Algorithm::MlDsa65EcdsaP256, &mut random).await?;
let handle = Handle::new(enrolled.id(), enrolled.algorithm(), &enrolled.public_key())?;

let signature = custody.sign(&handle, Algorithm::MlDsa65EcdsaP256, b"message", &mut random).await?;
let mut budget = SignatureBudget::new(&Limits::default());
assert_eq!(handle.verify(b"message", &signature, &mut budget), Ok(true));

custody.delete(id).await?;
std::fs::remove_dir(&dir)?;
```

- The enclave makes the P-256 half, and gives only a **wrapped form** of it: the key that the enclave of this Mac
  encrypts, which CryptoKit calls `dataRepresentation`. Only the enclave of this Mac opens it. So a backup or a copy of
  the key file signs nothing on another Mac.
- The enclave signs for each process of the OS user account that can read the key file, with no dialog and no user
  presence. The key has the protection class `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`: the enclave signs
  with it from the first unlock of the Mac after a start.
- A signature has two halves over one composite message: the ML-DSA-65 half in process memory, and the P-256 half in
  the enclave. The custody verifies the composite before it gives it.
- Each secret (`Custody::secret`) is a `FileCustody` secret in the same directory, so a move carries it sealed.
- A key cannot leave the custody: `seal` of a key refuses with `Error::Bound`, and a move leaves the key behind. An
  `Auth` import into an `EnclaveCustody` makes a new issuer key in the enclave ([Keys that stay
  behind](export.md#keys-that-stay-behind)).
- A key file whose wrapped form another enclave made, or that changed, refuses with `Error::Vault(-3)`
  (`TKErrorCodeCorruptedData`). The custody never signs with a software P-256 key in its place.

## Use the CNG custody

`CngCustody` keeps each key for the OS user account that runs the process, in one of two forms:

- A `MlDsa65EcdsaP256` key is two **native keys** of the Microsoft Software Key Storage Provider: the ML-DSA-65 half and
  the P-256 half. The provider makes them, signs with them in its key isolation process, and never gives a private
  key. The custody joins the two halves, and rscrypto verifies the composite before the custody gives it.
- A key that CNG cannot hold is under DPAPI-NG: `MlDsa65Ed25519`, `SlhDsaSha2_128s`, and `Ed25519`. CNG has no EdDSA
  and no SLH-DSA. The custody keeps the PKCS #8 encoding under the descriptor `LOCAL=user`, and the key signs in the
  process, as in the Keychain custody. Windows protects the blob with a key of the user, so a copy of the key file
  opens for no other user and on no other host.

Each other algorithm refuses with `Error::Algorithm`.

1. Open the custody of a directory that you select: `CngCustody::open(&dir, Isolation::User)`. Each operation is the
   operation of `FileCustody` ([Use the file custody](#use-the-file-custody)).
2. Run the program in a logon that holds the credentials of its user: an interactive logon, a Windows service
   account, or a scheduled task with a password. The provider and DPAPI-NG open the keys of the user only there. A
   session of OpenSSH with a public key holds none. There, an enroll of a native key refuses with
   `Error::Vault(-2146893808)` (`NTE_PERM`), and an enroll of each other key with `Error::Vault(-2146893772)`
   (`NTE_ENCRYPTION_FAILURE`). `open` can refuse with `NTE_PERM` too, because it makes two keys of the provider.

The provider names the two keys of a native key `rsauthnz-<tag>-ml-dsa-65` and `rsauthnz-<tag>-p-256`. The tag is 16
random bytes in hexadecimal, which the key file holds, so two custodies of one user never share a key. `certutil -csp
"Microsoft Software Key Storage Provider" -key` lists them. A crash during an enroll or an `open` can leave two keys
with no key file. Delete such a key with `certutil -csp "Microsoft Software Key Storage Provider" -delkey <name>`.

Check the custody report for virtualization-based security (VBS). Windows can run VBS without [VBS key protection](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreatepersistedkey#additional-hardware-requirements-for-vbs-keys).
Windows documents no query of the VBS protection of one key. So `CngCustody::open` makes the two keys of an enroll
with VBS required (`NCRYPT_REQUIRE_VBS_FLAG`), and then deletes them.

- `CngCustody::VBS_REPORT` means that both creates succeeded. The custody then requires VBS for each new native key or refuses to create it.
- `CngCustody::REPORT` means that the provider refused a create with `NTE_VBS_UNAVAILABLE` or `NTE_NOT_SUPPORTED`. New native keys use the provider's isolation process.
- Each other refusal stops `open` with `Error::Vault(code)`. An unknown result never reads as a host without VBS.

Both reports describe only a new key. An existing key keeps the protection that it had at creation. On EC2, AWS gives
VBS only on the instance types of [Credential Guard for Windows
instances](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/credential-guard.html). A c8i.xlarge host with VBS set
by policy did not run it.

A native key cannot leave the provider: `seal` of it refuses with `Error::Bound`, and a move leaves it behind ([Keys
that stay behind](export.md#keys-that-stay-behind)). The custody opens each DPAPI-NG blob into memory of the process
and clears that memory before its free. Such a key moves to another custody with `Custody::seal` and `Custody::open`,
as a key of the file custody does.

## Use the TPM custody

`TpmCustody` holds only the default profile, `MlDsa65EcdsaP256`. It needs the feature `native-custody`, Linux or
Windows, and a TPM 2.0 that the OS gives to the process. Its operations are those of `EnclaveCustody` ([Use the enclave
custody](#use-the-enclave-custody)):

1. Give the process the TPM. On Linux, the user of the process can read and write `/dev/tpmrm0`: add it to the group
   `tss`, which owns the device where the package `tpm-udev` is installed. The owner hierarchy of the TPM has the empty
   authorization value, as on a host that no one provisioned. On Windows, run the program in a logon that holds the
   credentials of its user, as for `CngCustody`. In a session of OpenSSH with a public key, an enroll refuses with
   `Error::Vault(-2146893808)` (`NTE_PERM`).
2. Open the custody of a directory that you select: `TpmCustody::open(&dir, Isolation::User)`.
3. If the host gives no TPM, the open refuses with `Error::Hardware`. The custody makes no software key in its place.
   Select another custody in your own code.

- The TPM makes the P-256 half and never gives it. On Linux, the custody sends its own TPM 2.0 commands to the resource
  manager of the kernel, `/dev/tpmrm0`, with no TSS library. The TPM gives a wrapped form of the key under its storage
  key, which only this TPM opens, and the key file holds it. On Windows, the Microsoft Platform Crypto Provider keeps
  the key for the OS user account that runs the process, named `rsauthnz-<tag>-p-256`, and the key file holds the tag.
  So a copy of the key file signs nothing on another host.
- The P-256 half has the attributes `fixedTPM` and `fixedParent`, so the TPM never duplicates it.
- A signature has two halves over one composite message: the ML-DSA-65 half in process memory, and the P-256 half in
  the TPM. TPMs have no ML-DSA. The custody verifies the composite before it gives it.
- Each operation waits for the TPM on the thread that polls it. Run the operations of a server on the blocking threads
  of the host ([A slow custody on the blocking threads of the
  host](#a-slow-custody-on-the-blocking-threads-of-the-host)).
- Each secret (`Custody::secret`) is a `FileCustody` secret in the same directory, so a move carries it sealed.
- A key cannot leave the custody: `seal` of a key refuses with `Error::Bound`, and a move leaves the key behind.
- The report names the kind of the TPM from the manufacturer ID that the TPM gives
  ([The custody report](#the-custody-report)). No attestation proves that ID. A virtual TPM, such as NitroTPM of EC2,
  gives the guarantee of its hypervisor.

## Lost responses and rotation

A lost response is an unknown outcome, and a custody never retries an operation. A future of an operation that the
caller drops before it is ready is a lost response too. Thus the caller draws each key ID and records it before it
enrolls the key. After a lost response or a crash, delete that ID and enroll again. A
delete of an ID with no key refuses with `Error::Unknown`, so the recovery is the same in each case.

`rotate` makes the successor of a key: a key of the same algorithm with a new ID. The predecessor stays until you
delete it. Delete it only after the authority commits the successor, so a lost commit leaves a key that still works.

`secret` has no unknown outcome. It makes a secret only when the ID has none, and two callers that make one at the same
time get the same secret. A repeat after a lost response opens that secret.

## The keys of a site

An [`Auth`](quickstart.md) keeps these items in custody, and it derives the ID of each one from its relying-party ID,
such as `app.example`:

| Item | Custody ID | Custody |
| --- | --- | --- |
| The site secret | `auth::site_secret(rp_id)`: the first 16 bytes of the SHA-256 digest of `rsauthnz.custody.site-secret.1`, one zero byte, and the relying-party ID | The custody of `Builder::build` |
| The first issuer key | `auth::issuer_key(rp_id)`: the first 15 bytes of the SHA-256 digest of `rsauthnz.custody.issuer-key.1`, one zero byte, and the relying-party ID, then the byte 1 | The custody of `Builder::issuer` |
| The issuer key of each rotation | The ID of the key before it, with its last byte one higher | The custody of `Builder::issuer` |
| For each issuer key, the key of each other algorithm that a [receiver of security events](events.md) names | The first 16 bytes of the SHA-256 digest of `rsauthnz.custody.event-key.1`, one zero byte, the ID of the issuer key, and the `alg` of the algorithm, such as `ES256` | The custody of `Builder::issuer` |

- Two sites with different relying-party IDs can use one custody: one directory of `FileCustody`, or one service name
  of `KeychainCustody`. Each site has its own secret and its own issuer keys.
- Each server of one site uses the same custody, so each one opens the same items. A server whose custody has another
  secret or another issuer key refuses at its build, with `Error::Secret` or `Error::Issuer`.
- A [move](export.md) keeps each ID, because the destination has the same relying-party ID.
- An operator finds the items of a site with the two functions, for example to make a backup of a key file. The
  text form of a `KeyId` is 32 lowercase hexadecimal digits, and the file custody names the file of the item with it
  ([Key files](#key-files)).

## Rotate the issuer key

The issuer key of a site signs the credentials of CLIs and agents, the tokens of the bridge, and the checkpoints of the
[receipts](receipts.md). Rotate it with one audited commit. No server stops. The issuer record (`Kind::Site`) names each
key: its public key, the time from which it signs, and the end of the trust of its artifacts. It is an anchor of the
site, so a restore never brings back a replaced key. Each server of the site shares the custody of the issuer.

| Kind | Use | Result |
| --- | --- | --- |
| Routine | A planned rotation, such as each quarter | The new key signs after the lead (`issuer::LEAD_DEFAULT`, one day). The old key verifies each artifact that it signed until that artifact ends |
| Emergency | A key that can be in the hands of an attacker | The new key signs at once. The retired set names the old key with its time of compromise |

To rotate on a site of the short path:

1. Permit `auth::issuer::action()` on `auth::invite_resource()` to your operators in the authorization policy.
2. Sign the operator in. Get a fresh user verification of the session.
3. Call `auth.rotate_issuer(&access, Rotation::Routine { lead })`, or `POST /issuer/rotate` with
   `{"rotation":"routine"}`. For an emergency, give the time of compromise: `Rotation::Emergency { compromise }`, or
   `{"rotation":"emergency","compromise":"<seconds since the Unix epoch>"}`.
4. For a routine rotation, give the new public key to each verifier outside the site within the lead:
   `auth.issuer_keys().await` gives each key with `public_key()`, `from()`, and `until()`.

After an emergency rotation, each server refuses each artifact of the old key at its next check, because each check
reads the retired set. A bearer token of the old key refuses, and the client refreshes it. An agent credential of the
old key refuses, and the agent gets a new credential with its key. A CLI binding holds its exact credential, so a CLI
credential from before the time of compromise serves until its end. A verifier outside the site gets the retired set
in its next trust snapshot. An auditor [drops the old key itself](receipts.md#check-the-log).

Each issuance reads the issuer record and signs with the key whose start is at or before the time now. An issuance
holds no commit driver while the custody signs, so a custody that waits delays no other commit of the site. A check
reads no record. A server that meets an unknown `kid` reads the record again, at most once each second
(`issuer::RELOAD_INTERVAL`), and checks once more. A route that verifies HTTP message signatures itself calls
`auth.reload_issuer()` after `cose::Error::KeyId`, and then verifies again.

The record holds at most 7 keys (`retire::KEYS_MAX`): the bound of one record of the default limits. An old key stays
until one CLI lifetime (one year) after it stops signing. A routine rotation keeps one place free for an emergency
rotation. A rotation with no place refuses with `Error::Rotation(time)`, the earliest time of a new attempt: the start of
a next key that waits, or the end of the oldest key. After the commit, the custody deletes each key that left the
record and the key that an emergency rotation replaced, each with its keys of the security events.

A lost response of the commit is an unknown outcome, and the commit driver looks it up: one rotation writes one key.
After a lost response of the route, read `auth.issuer_keys()` before you rotate again.

## Key files

| Property | Value |
| --- | --- |
| Name | The key ID as 32 lowercase hexadecimal digits, then `.key`, in the directory of the custody |
| Content | The PKCS #8 (version 1) DER encoding of the key, as rscrypto writes it. A root key has the form of [RFC 9909](https://www.rfc-editor.org/rfc/rfc9909): 84 bytes |
| Linux and macOS | A regular file of the effective user of the process, with the mode `0600`, set when the file is created. On macOS, also no extended ACL entry |
| Windows | The user of the process is the owner. The DACL is protected and has one entry, which allows that user. The security descriptor applies when the file is created |
| Durability | Enroll flushes the key file before the handle returns. On Linux and macOS, enroll and delete also flush the directory |

A `CngCustody` key file has the name of its key ID and `.cng`. For a native key, it holds the 16 bytes of the tag
that names the two keys of the provider. For each other key, it holds the DPAPI-NG blob of the PKCS #8 encoding of the
key. Its secret file, named by its ID and `.secret.cng`, holds the blob of the 32 bytes. Each has the permissions and
the checks of a key file. A changed blob refuses with `Error::Vault`.

A `TpmCustody` key file has the name of its key ID and `.tpm`. It holds the PKCS #8 encoding of the ML-DSA-65 half,
then the P-256 half: on Linux, its wrapped form (the `TPM2B_PRIVATE` and the `TPM2B_PUBLIC` that the TPM gives), and
on Windows, the 16 bytes of its tag in the provider. It has the permissions and the checks of a key file.

An `EnclaveCustody` key file has the name of its key ID and `.enclave`. It holds the PKCS #8 encoding of the ML-DSA-65
half, then the wrapped form of the P-256 half, and it has the permissions and the checks of a key file.

A secret is one file with the name of its ID and `.secret`: its 32 bytes, with the permissions and the checks of a key
file. The custody writes a new secret to a file that ends in `.draft`, flushes it, and links the file of the secret to
it. A link never replaces a file, so the first link wins, and a reader never sees a part of a secret. A crash during
the first make can leave a `.draft` file, which no operation reads: delete it. A file of the secret with another length
refuses with `Error::Mismatch`. In the keychain, a secret is one item whose account is its ID and `.secret`.

Each operation checks the permissions of the key file before it reads the key. A key file that another account can
read or change refuses with `Error::Permissions`. On Linux, a POSIX ACL is covered too, because the group bits of
the mode are the mask of the ACL. The open follows no link, and the checks read the open file. A link at the path and
a file of another owner refuse with `Error::Permissions`. Thus a key file that a restore keeps with the owner of
another account refuses, also for a service that runs as root. On Linux and macOS, the open does not block, so a FIFO
or a device at the path refuses at once. On Windows, each reparse point refuses: a link, a junction, or the
placeholder of a sync service such as OneDrive, which can copy the key off the host. A DACL that is not protected
refuses too, also with one entry for the user, because a later change of a parent directory passes its entries on
to it. Each operation also checks that the length, the algorithm, and the public key of
the key file match the handle. A key file with another key refuses with `Error::Mismatch`.

An administrator or root can still read a key file, through file privileges. The software custody does not keep
the key from them.

A backup of the directory, such as a Time Machine backup, copies each key file, and the key in it is plaintext.
Exclude the directory of the key files from backups.

## The custody report

`Custody::report` gives a `Report`. `FileCustody::REPORT` and `KeychainCustody::REPORT` have these values.
`EnclaveCustody::REPORT` names the custody of each half: the P-256 half in the Secure Enclave, which never gives it,
and the ML-DSA-65 half and each secret in a file, with the values of `FileCustody`. Its recovery is none: the P-256
half never leaves the Mac, so a move leaves the key behind. `CngCustody::REPORT` names the two keys of the provider
for each native key, and DPAPI-NG (`LOCAL=user`) for each other key. It also names the process boundary that Windows
enforces, and the clear of each buffer of DPAPI-NG before its free. `CngCustody::VBS_REPORT` adds that VBS isolates
each new native key.

`TpmCustody` has three reports, which differ only in the owner of the P-256 half. The manufacturer ID of the TPM
selects one:

| Report | Manufacturer IDs | Owner of the P-256 half |
| --- | --- | --- |
| `TpmCustody::VIRTUAL_REPORT` | `AMZN` (NitroTPM of EC2), `GOOG`, `VMW` | A virtual TPM, which gives the guarantee of its hypervisor |
| `TpmCustody::HARDWARE_REPORT` | `AMD`, `ATML`, `BRCM`, `IFX`, `INTC`, `NSM`, `NTC`, `NTZ`, `QCOM`, `ROCC`, `SMSC`, `SNS`, `STM`, `TXN`, `WEC` | The TPM chip or the firmware TPM of the host |
| `TpmCustody::UNKNOWN_REPORT` | Each other ID, such as `MSFT`, which Pluton and the virtual TPM of Hyper-V share | A TPM that the custody cannot name as hardware or virtual |

| Field | Type | Value of `FileCustody` | Value of `KeychainCustody` |
| --- | --- | --- | --- |
| `owner` | `&'static str` | A key file of the OS user account that runs the process. Only that account can read it | An item of the login keychain of the OS user account that runs the process. macOS gives it to another program, or to a build of the program with another code signature, only after the user allows it in a dialog |
| `plaintext` | `&'static str` | In process memory during one operation only. Swap space and a core dump can hold it | macOS decrypts the item and gives it to the process for one operation. In process memory during that operation only. Swap space and a core dump can hold it |
| `zeroization` | `&'static str` | rscrypto clears the key in memory after each operation. Delete removes the key file, but the storage device can keep its blocks | rscrypto clears its copy of the key after each operation. macOS frees its copy of the item, which the custody cannot clear. Delete removes the item. A backup of the login keychain keeps the item, encrypted |
| `recovery` | `&'static str` | None. Enroll a new key, and register it with the authority | None. Enroll a new key, and register it with the authority |
| `isolation` | `Isolation` | `User` | `User` |

`Report::require` refuses with `Error::Isolation` if a caller requires more isolation than the report gives.
`FileCustody::open`, `KeychainCustody::open`, `EnclaveCustody::open`, `CngCustody::open`, and `TpmCustody::open` call it
before they read the storage, so `Isolation::Process` refuses there.

A custody keeps a key in memory only during one operation, and each copy that it makes is in memory that is cleared
when it drops. rscrypto builds the key in place in its allocation, and signing reads it there. An import reads the
PKCS #8 encoding in place, and an export writes it into a buffer that is cleared. Thus an import or an export holds
the encoding and the key together for that one call. The file custody reads the key file into such a buffer. A test
of the library reads each heap block that the file custody frees, through the OS, and it finds no key bytes. That
test passes on macOS 27.2.1 on aarch64, on Ubuntu 26.04 on x86_64 with glibc and with musl, and on Windows Server
2025 (build 26100) on x86_64.

The Keychain custody also gets a copy of the item in memory of macOS, and rscrypto reads the key from it in place.
The custody releases that copy before it signs, but it cannot clear it. Enroll writes the encoding into memory that
CoreFoundation owns, and CoreFoundation gives it back to rsauthnz to clear when the item data ends. A test of the library reads each region of the process that the process can write, after the
Keychain custody and its handles drop, and it finds no key bytes. That test passes on macOS 27.2.1 on aarch64.

Each operation of the library on a secret also clears the stack where it ran. This covers custody enroll and sign,
bootstrap values, recovery codes, session identifiers, the key of passkey challenges, enrollment codes, the secrets of
a provider sign-in, and bridge codes and verifiers. A move or a spill of a kernel can leave a copy of a secret in a
stack frame that returned, and a later value can carry those bytes to the heap in its padding. So the library zeroes
64 KiB of the stack below the operation when it returns, as libsodium's `sodium_stackzero` does. Each such operation
needs that much free stack on its thread. The clear does not reach registers, a copy deeper than 64 KiB, or a copy
that the host makes. Tests of the library read each heap block that a bootstrap issue, a recovery code, and a
sign-in free, through the commit loop, and they find no part of the secret. Those tests pass on macOS 27.2.1 on
aarch64.

Use full-disk encryption on the volume of the key files, because a deleted key file can stay on the storage device.

## Operations

| Operation | Cost class | Result | Refusals |
| --- | --- | --- | --- |
| `FileCustody::open(dir, required)` | `External` | The custody of the key files in `dir` | `Isolation`, `Storage` |
| `KeychainCustody::open(service, required)` | `Parse` | The custody of the keychain items of `service`. It does no keychain work | `Isolation` |
| `EnclaveCustody::open(dir, required)` | `External` | The custody of the enclave keys and the secrets in `dir` | `Isolation`, `Storage` |
| `CngCustody::open(dir, required)` | `External` | The custody of the CNG keys and the secrets in `dir`. It makes and deletes the two keys of an enroll, with VBS required, to select its report | `Isolation`, `Storage`, `Vault` |
| `TpmCustody::open(dir, required)` | `External` | The custody of the TPM keys and the secrets in `dir`. It reads the manufacturer ID of the TPM to select its report | `Isolation`, `Hardware`, `Storage` |
| `Custody::enroll(id, algorithm, random)` | `External` | The handle of a new key. The key is durable first | `Algorithm`, `Exists`, `Storage`, `Vault`, `Crypto` |
| `Custody::rotate(from, id, random)` | `External` | The handle of the successor of `from` | The refusals of `sign` for `from`, then those of `enroll` |
| `Custody::sign(handle, algorithm, message, random)` | `External` | The signature of `message`: a composite signature, an SLH-DSA signature of 7,856 bytes for a root key, an ML-DSA-65 signature of 3,309 bytes, or the 64 bytes of an Ed25519 signature or of the `r \|\| s` of an ES256 signature, as JOSE needs | `Algorithm`, `Unknown`, `Mismatch`, `Permissions`, `Storage`, `Vault`, `Crypto` |
| `Custody::delete(id)` | `External` | The key file or the keychain item is gone | `Unknown`, `Storage`, `Vault` |
| `Custody::secret(id, random)` | `External` | The secret of 32 bytes of `id`, which the custody opens or makes. It is durable first | `Mismatch`, `Permissions`, `Storage`, `Vault` |
| `Custody::key(id, algorithm, random)` | `External` | The handle of the key of `id`, which the custody opens or makes. It is durable first, so a repeat opens the same key | `Algorithm`, `Mismatch`, `Permissions`, `Storage`, `Vault` |
| `Custody::recipient(id, random)` | `External` | The recipient of a move into the custody: the X-Wing public key of the secret `id` | The refusals of `secret` |
| `Custody::seal(id, item, to, random)` | `External` | The key or the secret `id`, sealed to the recipient `to` | `Bound`, then the refusals of `sign` or `secret` |
| `Custody::open(sealed, with, random)` | `External` | The sealed key, kept under its ID. A repeat gives `Ok` | `Bound`, `Recipient`, `Exists`, `Unknown`, `Storage`, `Vault` |
| `Handle::new(id, algorithm, public)` | `Verify` | The handle of a stored key | `Algorithm`, `Mismatch` |
| `Handle::verify(message, signature, budget)` | `Verify` | Whether the signature is valid | `Limit::SignatureChecks` if the budget has less than the checks of the key: two for a composite key, and one for each other key |

Each `Custody` operation gives a future (`custody::Operation`) of the result. A future that the caller drops before it
is ready has an unknown outcome, as a lost response has. `key` and `secret` open the same item at the next call, so
they need no recovery.

[Admit rsauthnz work](admission.md) explains the cost classes. A root signature is about 2.5 million SHA-256
compressions, because SLH-DSA signs with hashes only. A root signs rarely, so the cost is named and not optimized: a
debug build takes several seconds for one signature.

## Errors

`custody::Error` holds no key byte and no path.

| Error | Cause | Recovery |
| --- | --- | --- |
| `Isolation` | The custody cannot give the isolation that the caller requires | Use a custody whose report gives it |
| `Algorithm` | The custody holds no keys of the algorithm (ES384, RS256, or PS256), or the algorithm is not that of the handle | Sign with the algorithm of the handle. Enroll a key of an algorithm that the custody holds |
| `Unknown` | No key has the ID: the key was deleted, or another custody holds it | Use the custody of the key. Enroll a new key |
| `Exists` | A key with the ID exists, or an open finds another key or secret under the ID | Delete the ID, or draw another ID |
| `Mismatch` | The stored key does not match the handle: another public key, or a damaged key file or item | Delete the key, and enroll a new key |
| `Permissions` | Another account can read or change the key file, or the custody cannot read its permissions | Delete the key, and enroll a new key |
| `Storage(kind)` | The storage refused the operation. `kind` is the kind of the OS error | Correct the cause, such as the directory or the free space |
| `Vault(code)` | The keychain, the Secure Enclave, a CNG provider, or DPAPI-NG refused the operation. `code` is the `OSStatus` of macOS, the code of the enclave, or the `SECURITY_STATUS` of Windows | See the codes in the next table |
| `Crypto` | rscrypto refused to make the key or the signature | Enroll a new key |
| `Bound` | The key cannot leave or enter the custody, such as a key of a Secure Enclave | The key stays behind in a move, and the destination makes a new one ([Keys that stay behind](export.md#keys-that-stay-behind)) |
| `Recipient` | The sealed key was sealed to another recipient, or it changed | Seal it again to the recipient of this custody |
| `Unavailable` | The custody cannot serve now, such as a key service that is busy or that the network does not reach. No custody of this library gives it | Send the request again later. Its recovery is `Restart`, and a route of an [`Auth`](http-binding.md) answers `503` with `Retry-After: 1` |
| `Hardware` | The host does not give the custody the hardware that it needs, such as a TPM: the host has none, or the OS does not give it to the process, as with the TPM device disabled or with no access to `/dev/tpmrm0` | Use another custody. The custody makes no software key in its place |

These are the frequent `Vault` codes. macOS names each code in its `SecBase.h` header, and each code of the enclave in
the `TKError.h` header of CryptoTokenKit. Windows names each `SECURITY_STATUS` in its `winerror.h` header.

| Code | Name | Cause | Recovery |
| --- | --- | --- | --- |
| `-25308` | `errSecInteractionNotAllowed` | macOS needs a dialog, but the session cannot show one | Unlock the login keychain, or run the program in the session of the user |
| `-128` | `errSecUserCanceled` | The person canceled the dialog | Do the operation again, and allow it in the dialog |
| `-25293` | `errSecAuthFailed` | The authorization or the authentication failed, for example with a wrong keychain password | Do the operation again with the keychain password |
| `-25291` | `errSecNotAvailable` | No keychain is available | Restore or make the login keychain of the user |
| `-3` | `TKErrorCodeCorruptedData` | The enclave did not make the wrapped form of an `EnclaveCustody` key file: a file of another Mac, or a changed file | Delete the key, and enroll a new key |
| `-2146893772` | `NTE_ENCRYPTION_FAILURE` | DPAPI-NG cannot open the key of the user: the logon holds no credentials of the user | Run the program in a logon with the credentials of the user ([Use the CNG custody](#use-the-cng-custody)) |
| `-2146893808` | `NTE_PERM` | The software provider or the provider of the TPM cannot keep a key of the user: the logon holds no credentials of the user | Run the program in a logon with the credentials of the user |

## Move keys to another custody

A [move of an authority](export.md#move-the-custody-keys) carries each key and secret that can leave its custody:

1. The destination custody gives its recipient: `custody.recipient(id, random)`, the X-Wing public key of its secret
   `id`, which it opens or makes as `secret` does. Carry `recipient.as_bytes()` (1,216 bytes) to the source over a
   channel that an attacker cannot change, and read it there with `Recipient::from_bytes`.
2. The source custody seals each key: `custody.seal(id, item, &recipient, random)`, with `Item::Key(algorithm)` for a
   key and `Item::Secret` for a secret. The key also stays in the source custody.
3. The destination custody opens each sealed key, and keeps it under its own ID: `custody.open(&sealed, id, random)`,
   with the ID of the recipient. A repeat after a lost response opens it again with no change.

The seal is HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)) in Base mode with the X-Wing KEM (ML-KEM-768 +
X25519), HKDF-SHA256, and ChaCha20-Poly1305. Its associated data names the ID and the item of the key, so a sealed key
opens only as that key. A sealed key holds no plaintext, and its `Debug` shows only its ID and its item.

`FileCustody` and `KeychainCustody` seal and open each key and secret, in cleared frames. An open never replaces an
item: when the destination holds another key or secret under the ID, it refuses with `Error::Exists`. A test of the
library reads each heap block that a seal and an open free, through the OS, and it finds no key bytes. That test passes
on macOS 27.2.1 on aarch64. A custody that keeps the default `seal` and `open`, such as a custody of a Secure Enclave,
refuses with `Error::Bound`, and its keys stay behind ([Keys that stay behind](export.md#keys-that-stay-behind)).

## Supply a custody

A host can supply its own custody: a browser application, or a server that keeps its keys in a key service or an HSM.
Implement the `Custody` trait, and give a `Report` that states your own guarantees.

- Each operation gives a `custody::Operation`: a boxed future of the result that is `Send`. A custody is `Send` and
  `Sync`. The trait is object safe, so a consumer takes `&dyn Custody`.
- `secret` and `key` make one item for each ID, also for two callers at one time, and keep it durable before they
  return. Make each handle with `Handle::new`.
- Give `Error::Unavailable` when the custody cannot serve now. The caller then tries again.
- For keys that can move, implement `seal` with `Sealed::seal` and `open` with `Sealed::open`. Their defaults refuse
  with `Error::Bound`, and the keys stay behind in a move.

### A custody that does I/O

A custody of a key service waits for the network in its future. The wait blocks no thread, and an `Auth` holds no
commit driver during it, so the site commits other requests while a signature waits. This example is also the example
of the `Custody` documentation, and `cargo xtask test` runs it. `Service` is the client of your application for its
key service:

```rust
use core::future::Future;
use core::pin::Pin;

use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody, Error, Handle, Isolation, KeyId, Operation, Report};
use rscrypto::{ChaCha20Rng, SecretBytes};

/// The client of the application for its key service. A call waits for the network, and it gives `None` when the
/// service does not answer in time.
trait Service: Send + Sync {
    fn sign<'a>(&'a self, key: KeyId, message: &'a [u8]) -> Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send + 'a>>;
}

struct ServiceCustody<S>(S);

impl<S: Service> Custody for ServiceCustody<S> {
    fn report(&self) -> Report {
        // State the guarantees of your own service.
        Report {
            owner: "the key service",
            plaintext: "none in this process",
            zeroization: "the key service",
            recovery: "the key service",
            isolation: Isolation::User,
        }
    }

    fn sign<'a>(
        &'a self,
        handle: &'a Handle,
        algorithm: Algorithm,
        message: &'a [u8],
        _random: &'a mut ChaCha20Rng,
    ) -> Operation<'a, Vec<u8>> {
        Box::pin(async move {
            if algorithm != handle.algorithm() {
                return Err(Error::Algorithm);
            }
            // The wait blocks no thread. A service that does not answer cannot serve now: the caller tries again.
            self.0.sign(handle.id(), message).await.ok_or(Error::Unavailable)
        })
    }

    // Each other operation has the same form.
}
```

This library ships no custody of a key service. A composite key has two halves, so such a custody signs both halves
and joins them, as `EnclaveCustody` does for its P-256 half.

### A slow custody on the blocking threads of the host

A custody of this library does its work in the first poll of its future, on the thread that polls it. That work is a
file read, a call of the OS vault, or the commands of a TPM, and one signature. A host that must not keep an executor thread for that time
gives the signature to the blocking service of its runtime. This custody does it on Tokio, with the feature `rt`. The
blocking service of rsasync does the same job.

```rust
use std::sync::Arc;

use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody, Error, FileCustody, Handle, KeyId, Operation, Report};
use rscrypto::{ChaCha20Rng, SecretBytes};

/// A custody whose signature runs on the blocking threads of Tokio.
struct Offload(Arc<FileCustody>);

impl Custody for Offload {
    fn sign<'a>(
        &'a self,
        handle: &'a Handle,
        algorithm: Algorithm,
        message: &'a [u8],
        random: &'a mut ChaCha20Rng,
    ) -> Operation<'a, Vec<u8>> {
        // The job runs on another thread, so it owns each input and a generator of its own.
        let (custody, handle, message) = (Arc::clone(&self.0), handle.clone(), message.to_vec());
        let mut seed = [0; 32];
        random.fill_bytes(&mut seed);
        let runtime = tokio::runtime::Handle::current();
        Box::pin(async move {
            let job = tokio::task::spawn_blocking(move || {
                let mut random = ChaCha20Rng::from_seed(seed);
                runtime.block_on(custody.sign(&handle, algorithm, &message, &mut random))
            });
            // A job that the runtime stopped gives no signature: the caller tries again.
            job.await.map_err(|_| Error::Unavailable)?
        })
    }

    // Each other operation is the one of the inner custody.
    fn report(&self) -> Report {
        self.0.report()
    }

    fn enroll<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        self.0.enroll(id, algorithm, random)
    }

    fn rotate<'a>(&'a self, from: &'a Handle, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        self.0.rotate(from, id, random)
    }

    fn delete(&self, id: KeyId) -> Operation<'_, ()> {
        self.0.delete(id)
    }

    fn secret<'a>(&'a self, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, SecretBytes<32>> {
        self.0.secret(id, random)
    }

    fn key<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        self.0.key(id, algorithm, random)
    }
}
```

One run on macOS 27.2 on aarch64 compiled this custody with Tokio 1.54.1, and its signature verified. No test of the
repository holds it.

### A custody in a browser Worker

`HostCustody` in `xtask/portable/src/lib.rs` is a custody for a browser Worker, and
[A custody of the host](portable-core.md#a-custody-of-the-host) gives its limits. A future of a custody is `Send`, so a
custody cannot wait for a `Promise` of the browser, such as a WebCrypto signature. A host with such keys makes each
signature itself: each draft of this library gives its bytes with `to_be_signed()` and takes the signature back.

## Support

| Target | `FileCustody` | `KeychainCustody` | `EnclaveCustody` | `CngCustody` | `TpmCustody` |
| --- | --- | --- | --- | --- | --- |
| macOS aarch64 | The tests pass | The tests pass, in the session of a user with an unlocked login keychain | The tests pass on macOS 27.2.1, with the Secure Enclave of an Apple silicon Mac | Not available | Not available |
| macOS x86_64 | No claim | No claim | No claim | Not available | Not available |
| Linux x86_64 and aarch64, glibc | The tests pass on Ubuntu 26.04 (kernel 7.0) | Not available | Not available | Not available | The tests pass on Ubuntu 26.04 (kernel 7.0) with NitroTPM of EC2, on c8i.xlarge (x86_64) and c8g.xlarge (aarch64), and the refusal with no access to the TPM |
| Linux x86_64 and aarch64, musl | The tests pass on x86_64 in CI. On aarch64, the lints pass, and the test runs are pending | Not available | Not available | Not available | No claim |
| Windows x86_64 | The tests pass on Windows Server 2025 (10.0.26100) | Not available | Not available | The tests pass on Windows Server 2025 (10.0.26100), in a logon with a password: the native keys of `MlDsa65EcdsaP256` with no VBS, each key that CNG cannot hold, a readable key file, a changed blob, a move, and the residue case. VBS isolation has no claim | The tests pass on Windows Server 2025 (10.0.26100) with NitroTPM of EC2 on c8i.xlarge, in a logon with a password, and the refusal with the TPM device disabled |
| Windows aarch64 | No claim | Not available | Not available | The tests pass on Windows 11 ARM64 (10.0.26200), in a logon with a password: the native keys of `MlDsa65EcdsaP256` with VBS isolation of each new key (`CngCustody::VBS_REPORT`), each key that CNG cannot hold, a readable key file, a changed blob, a move, and the residue case | The refusal with no TPM. A TPM has no claim |
| iOS, Android, WebAssembly | Not available. The contract and the handle are available | Not available | Not available | Not available | Not available |

No custody of the library keeps a key from a hostile process of the same OS account, and none gives
`Isolation::Process`. Such a process can read a key file. With an `EnclaveCustody` or a `TpmCustody` key file, it can
make the enclave or the TPM sign, but it cannot take the P-256 half off the host. It can sign with a native key of
`CngCustody` too, but it cannot take that key out of the provider. It can also start your program and make it sign, or load
its own code into your program, and then use the keychain item without a dialog.
