# Run the core in a browser Worker and on mobile

`rsauthnz` builds for `wasm32-unknown-unknown` with its default features, and the same production code runs in a
dedicated browser Worker. It also compiles for `aarch64-apple-ios` and `aarch64-linux-android`. The core needs no
runtime, filesystem, socket, thread, or shared memory: the host supplies each input.

## What the host supplies

| Input | What the core takes | In a browser Worker |
| --- | --- | --- |
| Entropy | A `rscrypto::ChaCha20Rng` from a seed of 32 bytes | `crypto.getRandomValues` |
| Time | A `time::Reading`: the time since the Unix epoch, and the bound of its error | `Date.now()`, with a bound that the application declares |
| Policy | An implementation of `authz::Policy` ([Authorize an operation](authorization.md)) | The policy of the application |
| Storage | A storage binding ([Write a storage binding](storage-binding.md)) | The memory binding of `rsauthnz-conformance` keeps its state in the Worker, and the state ends with the Worker ([Test with the memory binding](memory-binding.md)). Persistent browser storage belongs to the application |
| Custody | An implementation of `custody::Custody` that holds the keys that sign | The application supplies it: no custody of the library builds for these targets ([A custody of the host](#a-custody-of-the-host)) |
| Grant | A `local::HostGrant`: the local owner and the origin of the application, for a [local authority](local-authority.md) | The application builds it at its trusted boundary. A remote caller cannot supply it |
| Execution | Each operation that reads the store or calls the custody is a future | Poll it with the executor of the host. A future of the memory binding is ready at its first poll, and so is a future of a custody that holds its keys in the Worker |

## Build the module

1. Add the target to the pinned toolchain: `rustup target add wasm32-unknown-unknown`. `machine update all` adds it,
   and also `aarch64-apple-ios` and `aarch64-linux-android`.
2. Depend on `rsauthnz` with its default features. The feature `native-custody` has no effect on these targets.
3. Build the module of the application as a `cdylib` for the target only:

   ```sh
   cargo rustc --locked --release --lib --target wasm32-unknown-unknown --crate-type cdylib
   ```

   A `cdylib` in the manifest also builds for each other target, and a target such as `x86_64-unknown-linux-musl`
   drops it with a warning.

The module of `xtask/portable` has no import, so the Worker instantiates it with an empty import object. Its exports
take and give only integers. The Worker gives the seed as four 64-bit words and the time in milliseconds, and reads
the result from the memory of the module:

```rust
/// The report of the last [`rsauthnz_portable_run`], which [`rsauthnz_portable_report`] gives to the host.
static REPORT: Mutex<String> = Mutex::new(String::new());

/// Runs [`report`] with the seed of the four words `a` to `d`, in little-endian order, and the time `now_ms` in
/// milliseconds since the Unix epoch. It keeps the report and gives its length in bytes. A browser Worker calls it with
/// `crypto.getRandomValues` and `Date.now()`.
#[expect(
    unsafe_code,
    reason = "a WebAssembly export needs an unmangled symbol; the function takes and gives only integers"
)]
#[unsafe(no_mangle)]
pub extern "C" fn rsauthnz_portable_run(a: u64, b: u64, c: u64, d: u64, now_ms: u64) -> usize {
    let mut seed = [0; 32];
    for (bytes, word) in seed.as_chunks_mut::<8>().0.iter_mut().zip([a, b, c, d]) {
        *bytes = word.to_le_bytes();
    }
    let text = report(seed, Duration::from_millis(now_ms));
    let mut kept = REPORT.lock().unwrap_or_else(PoisonError::into_inner);
    *kept = text;
    kept.len()
}

/// The address of the UTF-8 bytes of the report of the last [`rsauthnz_portable_run`]. They stay until the next run.
#[expect(
    unsafe_code,
    reason = "a WebAssembly export needs an unmangled symbol; the function gives only an address"
)]
#[unsafe(no_mangle)]
pub extern "C" fn rsauthnz_portable_report() -> *const u8 {
    REPORT.lock().unwrap_or_else(PoisonError::into_inner).as_ptr()
}
```

```js
// The dedicated Worker of `cargo xtask portable`. It instantiates the module with no imports, gives it a seed from
// `crypto.getRandomValues` and the time of `Date.now()`, and posts its report to the page. A trap posts its error.
(async () => {
  try {
    const bytes = await (await fetch('portable.wasm')).arrayBuffer();
    const { instance } = await WebAssembly.instantiate(bytes, {});
    const { memory, rsauthnz_portable_run: run, rsauthnz_portable_report: report } = instance.exports;
    const seed = crypto.getRandomValues(new BigUint64Array(4));
    const length = run(seed[0], seed[1], seed[2], seed[3], BigInt(Date.now()));
    postMessage(new TextDecoder().decode(new Uint8Array(memory.buffer, report(), length)));
  } catch (error) {
    postMessage('trap: ' + error + '\n');
  }
})();
```

## Open a local authority in a Worker

A [local authority](local-authority.md) runs in the Worker with no daemon and no hosted account. The consumer
`xtask/portable` runs this journey in each browser (`local_journey` in `xtask/portable/src/lib.rs`):

1. Enroll the issuer key in the custody of the host, and open the authority with `Authority::open` under the host
   grant, on the memory binding with a started commit driver.
2. Issue a bootstrap value with `authority.issue`. Give a time reading with a known bound: a reading with no bound
   refuses with `Error::Time`.
3. Enroll the key of the client in custody. Then call `authority.bootstrap` with the value and the public key of the
   client, have custody sign `pending.to_be_signed()` with the issuer key, and commit the proposal of `pending.finish`.
   Only the receipt of the accepted commit gives the ML-DSA-65 + ECDSA P-256 CLI credential.
4. For each call, take a challenge with `authority.challenge`, prove the key with `credential::prove(&custody, …).await`,
   and commit the proposal of `authority.admit`. `Admission::release` gives the admitted call and its next challenge.

The [cases](#the-cases) show the refusals: a grant of another origin, a consumed value, a changed credential, and a
composite signature with one invalid half. A finish with no signature, or with the signature of another key, refuses
and commits nothing. A lost response and an old-snapshot restore follow the journal rules of
[Restore journal](restore.md). The conformance cases `Bootstrap` and `Rebootstrap` run them in each browser.

### A custody of the host

The application implements `custody::Custody` and makes each handle with `Handle::new` ([Supply a custody](custody.md#supply-a-custody)).
The consumer's `HostCustody` keeps each composite key in the memory of the Worker, and signs with randomness from the
generator of the caller. Its limits are those of each custody in a Worker:

- The keys end with the Worker. A new Worker has no issuer key, so a persistent authority needs persistent custody,
  which the application owns.
- Each script that runs in the Worker can call the custody. `Report` states `Isolation::User`, the weakest level, and
  claims no hardware protection.
- A lost key has no recovery path: the owner issues a new value, and the client bootstraps a new key.
- Each operation gives a future that is `Send`, so the custody cannot wait for a `Promise` of the browser
  ([A custody in a browser Worker](custody.md#supply-a-custody)).

## Check a grant offline

An offline reader can release a resource to a named agent while its signed grant snapshot is fresh.
It needs the issuer's public key, the snapshot root, current owner policy, and a clock with a known error bound.
The authority holds the signing keys and the grant store.

1. On the authority, read `trust::Draft::agent` for the owner and agent. Sign and finish the draft.
2. Configure the reader with `trust::Profile::new(...).for_agent(owner, agent)`. Install the signed snapshot.
3. Call `trust.view(now)` before verifying credentials. Verify the credential for the application's audience and its proof against a fresh verifier challenge.
4. Call `trust.check_agent(&evidence, &audience, &action, &resource, &policy, now)` before releasing data. Repeat before each stream chunk.
5. For `OfflineError::Online`, use the authority's charge or approval path. A refusal releases no data.

The result names the agent, its human owner, and the earliest deadline of the snapshot, credential, grant, or current owner permission.
A changed grant revision or a known revocation stops the next read. A disconnected reader can miss a revocation until its snapshot ends.
A child agent has no offline grant: its snapshot signs no grant, because the reader cannot read the grant of each ancestor.
The example sets a 12-second maximum age and a two-second clock bound. Its declared residual revocation window is 14 seconds.

Keep the signed snapshot in the host cache. Protect the latest 56-byte `trust.checkpoint()` record against replacement and rollback.
Bind it to the verifier configuration. Save each advance before releasing a result, including a refusal that first observes expiry.
Serialize these updates across Workers that share a verifier.

After restart, call `Trust::resume(profile, &record)`. Install the cached bytes with a fresh ticket and a bounded clock reading.
The reader verifies the signature again. An older snapshot, a conflicting digest, or an expired window refuses.
The host must still supply bounded physical time after reboot. A clock that lost its bound cannot authorize a read.
If the clock moves backward, wait until its latest bound catches up. If the protected record is missing, obtain fresh evidence directly from the authority.
The portable example exercises this contract with caller-owned bytes. Production storage protection belongs to the host.
[Signed snapshots and freshness](trust-snapshots.md)

## Check the portable core

`cargo xtask portable` runs each check of the portable core on this Mac (macOS aarch64). CI builds no wasm32 or
mobile target, so the command is the gate of each task that changes the portable closure.

Before the first run:

1. Install Chrome and Firefox in `/Applications`. The command starts them headless with a temporary profile, with no
   driver.
2. Run `sudo safaridriver --enable` once. Safari has no headless mode, so the command opens one session of the system
   `safaridriver`, and Safari shows one automation window.
   Quit Safari before each run. The command starts Safari, and quits it after the report.
3. Give the pinned toolchain the targets `wasm32-unknown-unknown`, `aarch64-apple-ios`, and `aarch64-linux-android`.

The command:

1. Builds `xtask/portable` for `wasm32-unknown-unknown`, and checks the module: no import, no shared memory, and only
   the exports `memory`, `rsauthnz_portable_report`, and `rsauthnz_portable_run`.
2. Checks the closure on `wasm32-unknown-unknown`: exactly the crates of the table below, and no `native-custody`.
3. Runs the native test of the consumer, and builds it for `aarch64-apple-ios` and `aarch64-linux-android`.
4. Serves the page, the Worker, and the module on a loopback port, and opens the page in Chrome, Firefox, and Safari.
   The page starts one dedicated Worker, and runs [the page cases](#the-page-cases). It posts one report. The command
   compares the report of each browser with `xtask/portable/report.txt`, then `xtask/portable/page.txt`.

A run prints each step with its time, the version of each browser, and its user agent. A browser cell passes only on
a report that equals the expected text: a build alone passes no cell. A failed cell prints each line that differs, and
the command fails. A trap in the Worker gives `trap: <error>` as the report. A browser that gives no report in 180
seconds fails its cell. Each run owns its temporary profiles. The command stops its browser processes before it removes those profiles.
A Safari error at `POST /session` occurs before the Worker starts.
If WebDriver times out during launch, make sure that the Mac is unlocked. Check the Safari automation settings.
If WebDriver still cannot connect, open Safari once, quit it, and run the command again.

## The cases

Each case uses the public API, and the native test and each browser give the same line. The cases do not depend on
the seed or the time of the host.

| Case | Expected result |
| --- | --- |
| `cbor rfc8949 appendix-a deterministic` | 64 vectors |
| `cbor rfc8949 appendix-a other encodings` | 17 vectors refuse |
| `cbor limits` | 8 limits |
| `cose rfc9052 c.2.1` | verifies, and a changed payload refuses |
| `cwt rfc8392 a.3` | verifies with the claims of A.1 |
| `receipt and later checkpoint` | A stored [receipt](receipts.md) verifies, and the log grows to a later checkpoint. A changed record and another earlier root refuse |
| `text check` | one text passes, and 3 refuse |
| `credential issue, verify, and possession` | ML-DSA-65 + ECDSA P-256 |
| `credential refusals` | a changed byte and another audience refuse |
| `authz permit and refusals` | 6 refusals and one permit |
| `transition refusals` | a write of no later version and a read past the limit refuse |
| `local authority bootstrap and call` | one administrator, an ML-DSA-65 + ECDSA P-256 credential, and one admitted call |
| `local authority refusals` | another origin, a reused value, an altered credential, and each invalid composite half refuse |
| `local authority missing host inputs` | a time with no bound, no signature, and the signature of another key commit nothing |
| `conformance memory binding` | 34 cases pass |
| `conformance lost outcome reads` | fails LostResponse |
| `conformance no instance check` | fails Fencing |
| `offline grant issue and inspection` | The read and audit identify the agent and its owner |
| `offline grant scope` | The audience, key, action, resource, and current owner policy govern each use. A policy that reads a record refuses offline |
| `policy decision from a record` | A tuple record in the store of the Worker permits the check of an agent, and its removal stops the scope at its next use |
| `offline grant change and restart` | A new revision replaces the old one. Restart preserves the deadline and clock |
| `offline grant revocation` | The next stream chunk refuses after revocation |
| `offline grant deadlines` | The original deadlines hold through a partition, refresh, and restart |
| `offline grant stop` | The first snapshot after the one stop of the owner refuses each of its agents |

The conformance suite runs on the memory binding. The two defects are the positive control of the suite in the
browser: a wrapper of the memory binding gives no outcome record, or gives each commit the instance number of its last
start, and each one must fail the case that names its defect. The twelve broken bindings of the memory binding change
its private state, so they run only in the native tests ([Run the conformance suite](storage-binding.md#run-the-conformance-suite)).

## The page cases

The page runs under `Content-Security-Policy: default-src 'self'`, in English. It shows the [approval
component](browser-adapter.md#show-an-approval-with-the-component) of `rsauthnz-http/browser/` for each review of
`xtask/portable/www/reviews/`. The server of the command gives each review at `POST /approvals/review`, as the route
set does. The command expects these lines in `xtask/portable/page.txt`:

| Case | Expected result |
| --- | --- |
| `approval card` | The title, then each label with the HTML of its value: a field of each kind, an amount and a count above 2^53 − 1 in exact digits, and a text with markup as escaped text. The card sets `time-zone="UTC"`, because Safari under `safaridriver` takes the zone of the Mac |
| `approval card text` | The card holds only the title, the labels, and the values |
| `approval set` | A review of a set of two operations shows two cards. Each card has its own title, and the title labels the card |
| `approval status`, `approval button` | The end of the request, and the button of the approval |
| `approval card refusal` | No card and no button for an amount as a JSON number, a choice past its labels, a time past the range of a JavaScript `Date`, and an unknown kind |
| `logout` | The [provider sign-out](provider-sign-in.md#send-the-person-to-the-provider) adapter submits one POST. The page checks all four fields and the action URL before navigation. |
| `fedcm` | Controlled browser and site replies check the [FedCM adapter](provider-sign-in.md#sign-in-with-fedcm). Missing support selects a redirect. Cancellation and token refusal stop sign-in |
| `assertion recovery` | The adapter repeats once after a backend requests a refresh. A lost response causes no repeat |
| `renewal` | An answer of the site that asks for a renewal gets one request, which outlives the page. The caller sees no error of it |
| `csp` | An inline script and `eval` do not run: the positive control of the policy |

## The closure

On `wasm32-unknown-unknown`, the consumer has exactly these crates. The core has no feature.

| Crate | Features |
| --- | --- |
| `rsauthnz` | None: no `native-custody` |
| `rsauthnz-conformance` | None |
| `rsauthnz-portable` | None |
| `rscodec` | `base64`, `hex`, `json`, `std` |
| `rscrypto` | `alloc`, `blake3`, `chacha20-rng`, `chacha20poly1305`, `ecdsa-p256`, `ecdsa-p384`, `ed25519`, `hkdf`, `hmac`, `hpke`, `ml-dsa`, `ml-kem`, `mldsa65-ecdsa-p256`, `mldsa65-ed25519`, `rapidhash`, `rsa`, `sha2`, `sha3`, `siphash`, `slh-dsa`, `std`, `x-wing`, `x25519`, `xchacha20poly1305` |
| `rstypes` | None |

## Support

| Target | Evidence |
| --- | --- |
| `wasm32-unknown-unknown` in a dedicated Worker | The report of each case passes in Chrome 159.0.8154.113, Firefox 162.0.2 and Safari 27.2, on macOS 27.2.1 aarch64 |
| The approval component on the page | The approval cases pass in the same browsers under `Content-Security-Policy: default-src 'self'`. No passkey approval or accessibility check ran |
| The FedCM and provider logout adapters on the page | Both passed in the same browsers with controlled replies. The page captured the logout POST before navigation. No live provider ran. |
| `aarch64-apple-ios`, `aarch64-linux-android` | The consumer compiles as an rlib. No device run, custody, or mobile binding is claimed |

The browser runs cover the codecs, receipts, credential proofs, policy, transitions, the memory binding, local authority, and offline agent grants.
The qualification uses a software authenticator and host-supplied restart records. The host supplies persistent custody and storage.
