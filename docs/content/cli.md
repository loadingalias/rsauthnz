# Call with a CLI credential

`rsauthnz::cli` gives a CLI the calls of a [local authority](local-authority.md): the calls of an administrator after a
headless bootstrap, or the calls of an account that a human approved in a browser. The CLI keeps its key in
[custody](custody.md). Its CLI credential is no bearer secret: each call proves the possession of the
key over a one-use challenge of the authority and over the request of the call. Thus a captured call cannot repeat,
and a proof for one request refuses for another.

## The model

- The **CLI key** is an ML-DSA-65 + ECDSA P-256 key in custody. The CLI keeps only its handle: the key ID, the algorithm,
  and the public key.
- The **CLI credential** names its human, and its `cnf` key is the CLI key. It is valid for `local::CLI_LIFETIME` (365
  days). A **binding** holds it, without its signature. An **administrator binding** comes from a bootstrap value. An
  **account binding** comes from the approval of a human in a browser: it acts for the account, and it makes no
  administrator call. An account binding is an anchor of the account, and no sign-in method.
- A **challenge** (`Challenge`) is 32 random bytes of the authority, valid for `CHALLENGE_LIFETIME` (60 seconds). Each
  binding has at most one pending challenge. A request for a challenge authenticates no caller, so it
  never replaces a challenge that is still valid: it gives that challenge. `Debug` of a challenge and of a call does
  not show the challenge.
- A **call** (`Call`) is a challenge, an operation identity, and a request: the CBOR value of the call that the
  application defines, such as its action, its target, and the digest of its content. Its request binding is the
  SHA-256 digest of `["rsauthnz.cli.call.1", challenge, operation, request]`. The proof binds it in place of a
  challenge of the verifier. `Call::new` encodes the request within the `limits` that you give it, and a request past
  them refuses with `transition::Error::Request`.
- An **admission** (`Admission`) is the proposal of a call before its commit. The commit consumes the challenge and
  writes the next one. Only the accepted commit gives the admitted call (`Admitted`), with the challenge of the next
  call.

## Enroll the CLI

1. The local owner issues a bootstrap value for the administrator, and gives the CLI the value and the name of the
   administrator by a local path ([Open a local authority](local-authority.md)).
2. The CLI draws a key ID with `KeyId::random`, records it with the name of the administrator, and enrolls its key
   with `custody.enroll(id, Algorithm::MlDsa65EcdsaP256, random).await`.
3. The CLI submits the value and its public key of 2,017 bytes. The authority calls `authority.bootstrap`, and the
   artifact of the accepted commit is the CLI credential.
4. The CLI stores its credential with the handle of its key. Neither is a secret.

The CLI enrolls its key before it submits the value. Thus a bootstrap that commits binds a key that the CLI has, also
when the CLI lost the response, or when a restore completed the bootstrap.

## Enroll the CLI from a browser

The CLI of an account enrolls in the shape of OAuth device authorization ([RFC
8628](https://www.rfc-editor.org/rfc/rfc8628)): the human approves it in a browser with a passkey. The CLI needs no
secret from the human.

On a site of the short path, the route set serves each step below. Give the custody of the issuer key to the builder:
`Auth::builder(…).issuer(custody)`. The build opens or makes the issuer key `auth::issuer_key(rp_id)` there, or the key of the
latest rotation ([Rotate the issuer key](custody.md#rotate-the-issuer-key)), and opens the
CLI authority `rsauthnz:cli`, whose owner and origin are
`rsauthnz:site`, so a CLI proves each call for the audience `rsauthnz:site`. The page calls `cliRequest(code)`, and
then `cliApprove(code, accountId)` or `cliDecline(code)`, of the [browser adapter](browser-adapter.md#the-short-path). A
route of the application admits a call with `auth.admit_cli(credential, proof, &call)` ([The route set](http-binding.md#the-route-set)).

1. The CLI draws a key ID, and enrolls its key with
   `custody.enroll(id, Algorithm::MlDsa65EcdsaP256, random).await`.
2. The CLI sends its public key of 2,017 bytes and a name, such as `alice-laptop`. The authority calls
   `authority.enroll(&holder, name, None, now, random)`, which gives the proposal, its plan, and an `agent::UserCode`. The
   name has 1 to `CLI_NAME_BYTES_MAX` (64) bytes and passes the [text check](parser-limits.md#text-shown-to-a-person), because the owner sees it
   before the approval. The artifact of the accepted commit is the 32
   bytes of the `agent::DeviceCode`. Give the CLI both codes. The request ends after `ENROLLMENT_LIFETIME` (10 minutes).
   The CLI path and [agent enrollment](agent-enrollment.md) use the same codes and the same check rule.
3. The CLI shows the user code, such as `WDJB-MJHT`, the address of the approval page, and the SHA-256 digest of its
   public key. The example reads the code from a form on the approval page.
4. The human signs in on the page with a passkey. The page reads the code with `UserCode::parse`, and calls
   `authority.request(store, &access, &code, now, random)` with the `Access` of the session check. The call gives
   `(proposal, plan, checked)`. Commit the proposal and its plan, then call `checked.release(&outcome)`:
   - `Some(request)`: show the name, the fingerprint (the SHA-256 digest of the key), and the time of the request. The
     human compares the fingerprint with the one on the screen of the CLI.
   - `None`: the code is wrong, or the commit did not accept. Show nothing of the request, and ask the human to give
     the code again. A wrong code counts against the bound.
   A human who did not start the request declines it with `authority.decline(store, &access, &code, now, random)`, and
   no fresh user verification. Commit it in the same way. Then the request ends, and its CLI gets no credential.
5. Get fresh verification from the browser session. Allocate `serial` with `driver.allocate()`.
   Commit the proposal and plan from `authority.approve(store, &fresh, &code, Serial(serial), now, random)`.
   `checked.release(&outcome)` gives `Some(None)` when the approval committed, and `None` for a wrong code or another
   outcome.
6. The CLI polls with `authority.poll(store, &code, &device, None, now)`. On `Status::Approved(id)`, save the account and serial in `id` before sending the finish.
7. Submit `authority.finish(store, &code, &device, None, &id.account, now)`. Custody signs `finish.to_be_signed()`.
   Submit the proposal and plan from `finish.finish(signature, operation)`. The accepted receipt carries the CLI credential.
8. The CLI asks for a challenge with `authority.account_challenge(store, &id, &holder, now, random, operation)`,
   and makes each call as [Make a call](#make-a-call) says. `admitted.holder()` is `Holder::Account`.

The finish binds the key that the request holds, so the approval of one request binds no other key. An account has
at most `ACCOUNT_CLIS_MAX` (16) active bindings per issuer and passkey site. Two finishes for the last place can commit only once.

### Enroll a CLI on the same computer with a loopback address

A CLI on the same computer as the browser uses a loopback address. Then the human types no code, and a human who
approves the request of a remote CLI by mistake binds no key: only the browser of the human gets the redirect code.
Prefer this flow. Use the flow above only for a CLI whose browser is on another computer, for example over SSH.

1. Before the request, the CLI listens on `127.0.0.1` at a port that the OS chooses. It gives the address, such as
   `http://127.0.0.1:49152/approved`, as an `agent::Loopback`: `authority.enroll(&holder, name, Some(&loopback), now,
   random)`. `Loopback::parse` takes only a loopback IP literal with a port and a path, and never `localhost`.
2. The CLI opens the approval page with its code in the address, such as `/cli?code=WDJB-MJHT`. The page reads the
   code from the address, and the check and the approval are as in steps 4 and 5. `request.loopback` tells the page
   which flow the request uses.
3. `checked.release(&outcome)` of the approval gives `Some(Some(loopback))`, and the artifact of the receipt is the 32
   bytes of the redirect code: `RedirectCode::from_bytes(bytes)`. The page sends the browser to
   `loopback.redirect(&redirect)`: the loopback address with the query `code=` and the base64url of the code.
4. The listener of the CLI takes that one request, answers it, and closes. It ends at the end of the request.
5. The CLI polls once with `authority.poll(store, &code, &device, Some(&redirect), now)`, saves the `CliId`, and
   submits `authority.finish(store, &code, &device, Some(&redirect), &id.account, now)`. The rest is as in step 7.

The poll and the finish of a loopback request refuse with `local::Error::Redirect` without its redirect code, or with
another one. So the device code alone gives nothing, not even the account of the approval. A request with no loopback
address refuses a redirect code. [Run the native CLI example](native-cli-example.md#connect-a-cli-to-your-account)
shows both flows.

### List and disconnect a CLI

With the route set, `GET /clis` lists the CLIs of the signed-in account, and `POST /clis/disconnect` with
`{"serial":…}` ends one ([HTTP binding](http-binding.md#the-route-set)). In process, call `auth.clis(&access)` and
`auth.disconnect_cli(&access, serial)`. Show each name, public-key fingerprint, and expiry.
A disconnect needs fresh user verification. Without it, the route answers `{"recovery":"verify"}` and ends nothing.
With a local authority, call `authority.account_clis(store, &access, now)`. To disconnect, submit the proposal and plan
from `authority.disconnect(store, &fresh, serial, now, operation)`.
After it commits, the selected CLI cannot receive a challenge, reissue its credential, or complete a pending call.
Either account recovery policy disconnects all earlier CLIs and ends their unfinished approvals.

## Make a call

1. For its first call, the CLI asks for a challenge. The authority calls
   `authority.challenge(store, &administrator, now, random, operation)`, which gives a `local::Offer`:
   - `Offer::Open(challenge)`: the binding holds a challenge that is valid now. Nothing commits. Give it to the CLI.
   - `Offer::New(proposal, plan)`: the binding holds no valid challenge. Submit the proposal. The artifact of the
     accepted commit is the 32 bytes of the new challenge: `Challenge::from_bytes`.
2. The CLI makes the call with `Call::new(challenge, operation, &request, limits)`. Draw a new operation identity for
   each call, and keep it until the call has an outcome.
3. The CLI signs the proof in custody with
   `credential::prove(custody, &handle, &credential, &audience, call.binding(), now, random).await`. The audience is the
   origin of the authority. The CLI sends the credential, the proof, the challenge, the operation identity, and the
   request.
4. The authority makes the same call from the values that it received, with `Call::new`. Then
   `authority.admit(store, &credential, &proof, &call, now, random)` gives the proposal and the admission.
5. The authority adds the reads and the changes of the call to the proposal, and submits it with an empty `Plan`. The
   proposal has the end of the challenge or of the credential as its deadline, so a commit after either one refuses
   with `transition::Error::Expired`.
6. `admission.release(&outcome)` gives `Admitted` only for the accepted commit of this proposal. Then the authority
   does the call, and gives the CLI `admitted.next()` in the response.
7. For its next call, the CLI uses that challenge, with no issue. In steady state, a call costs one round trip, one
   commit, one custody signature, and the checks of the credential and the proof.

An unlink of an administrator binding is a call of its own: the CLI proves `local::Unlink::new(challenge, operation,
administrator, limits).call()`, and the authority calls `authority.unlink`. The proof of another call refuses for it
([Remove an administrator](local-authority.md#remove-an-administrator)).

This example is the rustdoc example of `rsauthnz::cli`, and `cargo xtask test` runs it. It needs the feature
`native-custody`, on Linux, macOS, or Windows. It runs the journey on the [memory binding](memory-binding.md), with the
key files of `FileCustody`. To stay short, it keeps the issuer key of the authority in the same custody. A host uses
its own storage binding, and its CLI and its authority are two processes. [Run the native CLI
example](native-cli-example.md) runs the same journey as a program, with two failures and the cleanup.

```rust
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;

use rsauthnz::cbor::Value;
use rsauthnz::cli::{Call, Challenge};
use rsauthnz::credential::{self, Serial};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody, FileCustody, Isolation, KeyId};
use rsauthnz::id::Id;
use rsauthnz::limits::Limits;
use rsauthnz::local::{Authority, Bootstrap, Holder, HostGrant, Offer};
use rsauthnz::store::driver::{Answer, Driver, Plan};
use rsauthnz::store::{self, Kind, Store};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::{OperationId, Outcome, Proposal};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rscrypto::ChaCha20Rng;

type Failure = Box<dyn core::error::Error>;

/// The output of a future of the memory binding or of the file custody, which is ready at its first poll.
fn ready<T>(future: impl Future<Output = T>) -> T {
    let Poll::Ready(output) = pin!(future).poll(&mut Context::from_waker(Waker::noop())) else {
        unreachable!("the memory binding and the file custody wait for no I/O");
    };
    output
}

/// The outcome of the commit of `proposal` with `plan`, after the driver gives each effect to the binding.
fn commit(memory: &mut Memory, driver: &mut Driver, (proposal, plan): (Proposal, Plan)) -> Result<Outcome, Failure> {
    let ticket = driver.submit(proposal, plan)?;
    ready(driver.run(memory))?;
    match driver.take(ticket) {
        Some(Answer::Outcome(outcome)) => Ok(outcome),
        answer => Err(format!("the commit gave {answer:?}").into()),
    }
}

/// The artifact of an accepted commit.
fn artifact(outcome: Outcome) -> Result<Vec<u8>, Failure> {
    match outcome {
        Outcome::Accepted(receipt) => Ok(receipt.artifact().ok_or("no artifact")?.to_vec()),
        outcome => Err(format!("the commit did not land: {outcome:?}").into()),
    }
}

let now = Reading::new(Duration::from_secs(1_800_000_000), Some(Duration::from_secs(1)), ReadingSource::Caller);
// Only for this example: take the seed from the entropy source of the host.
let mut random = ChaCha20Rng::from_seed([7; 32]);
let dir = std::env::temp_dir().join(format!("rsauthnz-cli-example-{}", std::process::id()));
std::fs::create_dir(&dir)?;
let custody = FileCustody::open(&dir, Isolation::User)?;
let id = KeyId::random(&mut random);
let issuer = ready(custody.enroll(id, Algorithm::MlDsa65EcdsaP256, &mut random))?;

let mut memory = Memory::new(Schedule::None);
let mut driver = Driver::new(store::Profile::new(memory.declaration())?, Limits::default(), &mut random)?;
driver.start(now);
ready(driver.run(&mut memory))?;

// 1. The local owner opens the authority and issues a bootstrap value for the administrator `alice`.
let grant = HostGrant { owner: Id::new("acme", "owner")?, origin: Id::new("acme", "build-app")? };
let authority = ready(Authority::open(&mut memory, &grant, Id::new("acme", "auth")?, issuer.clone(), Limits::default()))?;
let alice = Id::new("acme", "alice")?;
let issue = ready(authority.issue(&mut memory, &grant, alice.clone(), now, &mut random, OperationId::new(b"i-1")?))?;
let value = Bootstrap::parse(&String::from_utf8(artifact(commit(&mut memory, &mut driver, issue)?)?)?)?;

// 2. The CLI draws a key ID, records it with `alice`, and enrolls its key before it submits the value.
let id = KeyId::random(&mut random);
let key = ready(custody.enroll(id, Algorithm::MlDsa65EcdsaP256, &mut random))?;
let holder: [u8; 2017] = key.public_key().as_slice().try_into()?;
let serial = Serial(driver.allocate()?);
let pending = ready(authority.bootstrap(&mut memory, &value, &holder, serial, now))?;
let signature = ready(custody.sign(&issuer, Algorithm::MlDsa65EcdsaP256, &pending.to_be_signed(), &mut random))?;
let bootstrap = pending.finish(&signature, OperationId::new(b"b-1")?)?;
let credential = artifact(commit(&mut memory, &mut driver, bootstrap)?)?;

// 3. The first call: the authority issues a challenge, and the CLI proves the possession of its key in custody.
let mut challenge = match ready(authority.challenge(&mut memory, &alice, now, &mut random, OperationId::new(b"c-1")?))? {
    Offer::Open(challenge) => challenge,
    Offer::New(proposal, plan) => {
        Challenge::from_bytes(artifact(commit(&mut memory, &mut driver, (proposal, plan))?)?.as_slice().try_into()?)
    }
};
for (operation, target) in [(&b"call-1"[..], "status"), (b"call-2", "deploy")] {
    let call = Call::new(challenge, OperationId::new(operation)?, &Value::Text(target), Limits::default())?;
    let binding = call.binding();
    let proof = ready(credential::prove(&custody, &key, &credential, &grant.origin, binding, now, &mut random))?;

    // 4. The authority makes the call again from what it received, and admits it in one commit.
    let (proposal, admission) = ready(authority.admit(&mut memory, &credential, &proof, &call, now, &mut random))?;
    let outcome = commit(&mut memory, &mut driver, (proposal, Plan::default()))?;
    let admitted = admission.release(&outcome).ok_or("the call was not admitted")?;
    assert_eq!((admitted.subject(), admitted.holder()), (&alice, Holder::Administrator));
    // The next call uses the challenge that this commit wrote, with no issue.
    challenge = admitted.next();
}

ready(custody.delete(key.id()))?;
ready(custody.delete(issuer.id()))?;
std::fs::remove_dir(&dir)?;
```

A replay of a proof refuses with `local::Error::Challenge`, because the commit of its call replaced the challenge. A
proof with another request, another operation, or no proof refuses with `local::Error::Credential`.

## Select the custody of the CLI key

`credential::prove` takes a `&dyn Custody` and a handle. The core has no default custody. The CLI selects it:

- On a Mac with a Secure Enclave, use `EnclaveCustody`: the P-256 half of the CLI key never leaves the enclave, and
  no dialog shows ([Use the enclave custody](custody.md#use-the-enclave-custody)). On another Mac, use
  `KeychainCustody`, unless the CLI runs with no user session ([Select a custody](custody.md#select-a-custody)).
- On Linux and Windows, use `FileCustody`, in a directory that only the account of the CLI uses.

The key never leaves custody. The CLI gives `credential::prove` the handle only, and custody signs the bytes of the proof.
[The custody report](custody.md#the-custody-report) states the owner of the key, its plaintext lifetime, its
zeroization, its recovery, and the isolation that the OS enforces.

## Lost responses and restore

- **A lost response of a bootstrap.** The CLI keeps no secret for the recovery. It asks the authority, with the name
  of its administrator and its public key. The authority calls `authority.credential(store, &administrator, &holder,
  now)`, has custody sign `reissue.to_be_signed()` with the issuer key, and gives the CLI `reissue.finish(signature)`:
  the credential of the binding whose `cnf` key is that key. The binding keeps no signed credential, so each recovery
  costs one issuer signature. `local::Error::Unknown` shows that the bootstrap did not commit. A bootstrap that a
  restore completed gives its credential in the same way.
- **A lost response of a check or an approval.** The server looks up the operation, and `checked.release` takes the
  receipt of the lookup. If the outcome stays unknown, the human gives the code again.
- **A lost response of a request, a poll, or a finish.** After a lost request, the CLI makes a new request. After a
  lost poll, it polls again. After a lost finish, it gives its saved `CliId` and public key. The authority calls
  `authority.account_credential(store, &id, &holder, now)`, and custody signs `reissue.to_be_signed()` again. A
  finish completed during restore gives its credential the same way. On `local::Error::NotEnrolled`, check the original operation outcome.
  A disconnected CLI or one from an earlier recovery requires fresh enrollment.
- **A lost response of an issue of a challenge.** Ask for a challenge again. While the challenge of the lost commit is
  valid, the request gives it with `Offer::Open`. If that commit did not land, the request gives a new proposal.
- **A lost response of a call.** The outcome is unknown, and the call can have committed. The authority looks up the
  operation that `Outcome::Unknown` gives, with `driver.lookup(operation)`. Never send the call again as a new
  operation. After the lookup, the CLI asks for a challenge: the request gives the next challenge that the commit
  wrote, or the challenge of the call if it did not commit.
- **A restore.** A restore ends each pending challenge, also a challenge that the snapshot holds. A call over it
  refuses with `local::Error::Challenge`, and the CLI asks for a new challenge.

## Operations

| Operation | Side | Result |
| --- | --- | --- |
| `authority.enroll(&holder, name, loopback, now, random)` | Authority | `(Proposal, Plan, UserCode)`. The receipt gives the 32 bytes of the `DeviceCode` |
| `agent::UserCode::parse(text)`, `code.text()`, `agent::DeviceCode::from_bytes(bytes)`, `device.as_bytes()` | Both | The codes of a request, and their text and bytes |
| `authority.request(store, &access, &code, now, random)` | Authority | `(Proposal, Plan, Checked<Request>)`. The `Request` of the approval page has `name`, `fingerprint`, `loopback`, `created`, `ends`, and `approved` |
| `authority.approve(store, &fresh, &code, serial, now, random)` | Authority | `(Proposal, Plan, Checked<Option<Loopback>>)`: the approval by the account of `fresh`. For a loopback request, the receipt gives the 32 bytes of the `RedirectCode` |
| `authority.decline(store, &access, &code, now, random)` | Authority | `(Proposal, Plan, Checked<()>)` that ends the request |
| `checked.release(&outcome)` | Authority | The answer of a right code from the accepted commit of its check, also after a lookup. `None` for a wrong code and each other outcome |
| `authority.poll(store, &code, &device, redirect, now)` | Authority | `Status::Waiting`, or `Status::Approved(id)` |
| `authority.finish(store, &code, &device, redirect, &id.account, now)`, then `finish.finish(signature, operation)` | Authority | `(Proposal, Plan)`. The receipt gives the CLI credential |
| `agent::Loopback::parse(text)`, `loopback.redirect(&code)`, `agent::RedirectCode::from_bytes(bytes)` | Both | The loopback address, the address of the redirect, and the redirect code |
| `authority.account_credential(store, &id, &holder, now)`, then `reissue.finish(signature)` | Authority | The CLI credential of the account binding whose `cnf` key is `holder`, which custody signs again |
| `authority.account_challenge(store, &id, &holder, now, random, operation)` | Authority | An `Offer` for the account binding whose `cnf` key is `holder` |
| `authority.challenge(store, &administrator, now, random, operation)` | Authority | `Offer::Open(challenge)` while the binding holds a valid challenge, with no commit. Else `Offer::New(proposal, plan)`: the receipt gives the 32 bytes of the new challenge |
| `Challenge::from_bytes(bytes)`, `challenge.to_bytes()` | Both | The challenge, and its bytes |
| `Call::new(challenge, operation, &request, limits)` | Both | `Call` |
| `credential::prove(custody, &handle, &credential, &audience, call.binding(), now, random).await` | CLI | The bytes of the proof |
| `authority.admit(store, &credential, &proof, &call, now, random)` | Authority | `(Proposal, Admission)` |
| `admission.release(&outcome)` | Authority | `Some(Admitted)` for the accepted commit of the proposal, else `None` |
| `admitted.subject()`, `admitted.holder()`, `admitted.evidence()`, `admitted.next()` | Authority | The human of the credential, its `local::Holder` (`Administrator` or `Account`), the evidence of the possession, and the challenge of the next call. Give an administrator call only to `Holder::Administrator` |
| `authority.credential(store, &administrator, &holder, now)`, then `reissue.finish(signature)` | Authority | The CLI credential whose `cnf` key is `holder`, which custody signs again |
| `local::Unlink::new(challenge, operation, administrator, limits)`, `unlink.call()` | Both | The unlink, and the call that the CLI proves |

Account challenge and credential reissue look up the binding by account and serial, then check its recovery number.
A new challenge also reads the CLI challenge record. Admission checks the binding and recovery number again in the commit.
An approved enrollment request requires one keyed lookup for its request and one for its recovery number.
Finish reads the capacity revision and one device page. Listing uses one paired session read and one device page.

## Errors

| Error | Cause | Recovery |
| --- | --- | --- |
| `transition::Error::Request` | The request of `Call::new` has no CBOR encoding, or the form of the call is longer than `Limits::bytes` | Give the digest of a long content in the request, not the content |
| `credential::Error::Custody` | Custody refused to sign the proof | Follow the recovery of the `custody::Error` |
| Each other `credential::Error` of `credential::prove` | The proof can be longer than its bound, or the signature of custody does not verify with the key of the handle ([Errors](credential-format.md#errors)) | A refused signature shows a fault of custody or another key |
| `local::Error::Challenge` | The binding holds no pending challenge, another one, or one whose end passed | Refuse the call. The CLI asks for a new challenge, and makes a new call |
| `local::Error::Retired` | The authority retired each component of the CLI key or of the issuer key. The admission reads the retired set with the challenge ([Retire a broken algorithm](algorithm-retirement.md)) | Refuse the call. The CLI enrolls again with a key of an accepted algorithm |
| `local::Error::IssuerRetired` | An emergency rotation retired the issuer key of the CLI credential, and the credential is from its time of compromise or later ([Rotate the issuer key](custody.md#rotate-the-issuer-key)) | Refuse the call. The CLI enrolls again |
| `local::Error::NotEnrolled` | No binding with a valid CLI credential holds the credential, the administrator, or the account and key, or the binding of its serial holds another credential. Also an unlink by the CLI of an account | Refuse the call |
| `local::Error::Name` | The name of the CLI is empty, longer than 64 bytes, or fails the [text check](parser-limits.md#text-shown-to-a-person) | Give the name in NFC, with no control or format character |
| `local::Error::Request` | No open request has the user code and the device code: it ended, a finish consumed it, or the codes differ | Make a new request |
| `local::Error::Expired` | The end of the request passed | Make a new request |
| `local::Error::Locked` | The request had `agent::ATTEMPTS_MAX` (5) wrong checks of its user code | Make a new request |
| `local::Error::Waiting` | No account approved the request yet | Poll again after 5 seconds |
| `local::Error::Approved` | An account approved the request already | Show the approval |
| `local::Error::Account` | Another account approved the request | Finish with the account of the poll |
| `local::Error::Redirect` | A loopback request has no redirect code or another one, or a request with no loopback address has one | Refuse. A CLI whose browser brought no redirect code makes a new request |
| `local::Error::Full` | The account has 16 bindings | Wait for the end of a credential |
| `local::Error::Credential` | The credential or the proof refuses: another request or operation, another key, or a credential after its end or of another authority | Refuse the call |

[Open a local authority](local-authority.md#errors) gives each other `local::Error`.

## Limits

- The issue of a challenge authenticates no caller, and its audit names the administrator. A caller that reaches the
  issue can replace the pending challenge, and the call of the CLI then refuses. Give the issue only to the clients
  of the authority.
- The recovery of a credential authenticates no caller either, and each recovery costs one signature of the issuer
  key. The credential gives nothing without the CLI key. Limit the rate of recoveries of one administrator.
- A binding has one pending challenge. Two calls of one CLI at the same time conflict: one commits, and the other
  refuses with `local::Error::Challenge` or a conflict. Make the calls of one CLI one at a time.
- The proposal of an admission carries the next challenge as its prepared artifact. Thus a call that releases its
  own artifact commits it in a second transition.
- The scope of a CLI credential is its issuer, its audience, its purpose `rsauthnz:cli`, its human, its binding, and
  its validity. It names no resource action. The binding tells an administrator from an account
  (`admitted.holder()`).
- A request authenticates no caller, and its audit names the local owner. Limit the rate of requests and polls of one
  client. Show a request only to a signed-in human: it names the CLI.
- The first 4 letters of a user code find the request, and the last 4 check it. Only a signed-in human makes a check.
  Each check is a commit at the version of the request, whose audit names the account, and a wrong check counts. Of
  the checks that read one version, only one commits, and only its answer releases. After `agent::ATTEMPTS_MAX` (5)
  wrong checks, the request is locked, and one request admits a guess with a chance of at most 5 in 160,000. A
  signed-in human can lock the request of another CLI with wrong checks. That CLI makes a new request.
- A check of an approved request writes its next version too. A finish that read the earlier version conflicts: the
  CLI sends the finish again.
- A user code proves nothing. Anyone can send a human the code of a request of their own CLI. So the page shows the
  name and the fingerprint, and asks the human to approve only a CLI on their own screen. The CLI shows the account of
  the approval.
- The loopback flow binds no key of a remote CLI. A remote CLI can still make a request with no loopback address, and
  finish it with its device code. So the page tells the human the flow of each request, and warns for a request with no
  loopback address ([RFC 8628, section 5.4](https://www.rfc-editor.org/rfc/rfc8628#section-5.4)). A host whose CLIs
  all run on the computer of the browser can refuse each request with no loopback address.
- The redirect code is in the address of the loopback redirect, as an OAuth authorization code is in RFC 8252. It is
  one-use, it goes only to the loopback interface, and it admits nothing without the device code.
- An account recovery ends prior CLI access. The owner can also disconnect one CLI. [List and disconnect a CLI](#list-and-disconnect-a-cli).

## Support

| Target | `FileCustody` | `KeychainCustody` |
| --- | --- | --- |
| macOS aarch64 | The tests pass | The tests pass, in the session of a user with an unlocked login keychain |
| Linux x86_64 and aarch64, glibc and musl | The test runs are pending | Not available |
| Windows x86_64 | The test run is pending | Not available |

The enrollment from a browser runs in the tests on this Mac (macOS aarch64), on the memory binding, with rscrypto in
place of custody and the test authenticator of the passkey tests. They cover the journey, the approval of one request
and the finish of another, an ended request, the attempt bound with checks at the same time, a request of the earlier
form, the loopback flow and its redirect code, a lost finish response, and a restore.
Chrome 158 on macOS aarch64 also ran the approval page with a virtual passkey and the native CLI in file custody, with
the device code and with a loopback address, over HTTP and over HTTPS.
[Run the native CLI example](native-cli-example.md#connect-a-cli-to-your-account).
