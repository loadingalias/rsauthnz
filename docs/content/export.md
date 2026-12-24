# Move an authority to another store

An authority export moves the store of an authority to another deployment or storage binding, for example from a
managed service to your own hosts. After the move, each user signs in with the same passkeys. No revoked session or
grant comes back, and no used one-use value works again.

A site of `Auth` moves with one call on each side: `auth.export` at the source and the `import` of the builder at the
destination ([Move an `Auth` site](#move-an-auth-site)). The explicit path is the module `rsauthnz::export`, with the
cut-over and the activation of the commit driver ([Move a store](#move-a-store)). The move is a
[restore](restore.md) at the destination, so it adds a format, not a second recovery path.

## Before you start

Use export version 4 at both ends. The signed manifest now counts provider session entries and logout progress.
Import an older stream with its matching version before you upgrade.
To move again, make a new export with version 4. Never edit the signed stream.

- The source and the destination bindings each keep a restore journal (`Restore::Journal`).
- The destination binding implements `rsauthnz::store::Import`, and no start opened its store. The
  [memory binding](memory-binding.md) and the file binding of `examples/storage-binding` implement it.
- The destination uses the same relying-party ID as the source. A passkey works only at its relying-party ID, so an
  import into another one refuses.
- Each custody key and secret of the source moves sealed to the custody of the destination
  ([Move the custody keys](#move-the-custody-keys)). `FileCustody` and `KeychainCustody` seal each key. A key that
  cannot leave its custody, such as a key of a Secure Enclave, stays behind, and the destination makes a new one with
  no person ([Keys that stay behind](#keys-that-stay-behind)).
- The key of the source authority signs the manifest. It is an ML-DSA-65 + ECDSA P-256 key in [custody](custody.md), such
  as the issuer key of an `Auth` ([The keys of a site](custody.md#the-keys-of-a-site)).
- The clock of the destination has a bound, and its reading at the import is after the reading of the export.

## Move an `Auth` site

The source `Auth` needs an issuer (`.issuer(custody)`): its key signs the manifest. Both keys of the site, the site
secret and the issuer key, go to one recipient, so the destination keeps them in one custody: give its builder the
same custody for the site and for the issuer. The example is also the example of `Auth::export`, and
`cargo xtask test` runs it:

```rust
use core::time::Duration;

use rsauthnz::auth::Auth;
use rsauthnz::custody::{Custody, FileCustody, Isolation, KeyId};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz_conformance::memory::{Memory, Schedule};

// A clock at `seconds`. A real host reads its system clock, which moves on during the move.
let at = |seconds| move || Reading::new(Duration::from_secs(seconds), Some(Duration::from_secs(1)), ReadingSource::Caller);
let custody = |dir| FileCustody::open(dir, Isolation::User);
let source = custody(&source_dir)?;
let builder = Auth::builder("https://app.example", "Example").issuer(custody(&source_dir)?);
let auth = ready(builder.build(Memory::new(Schedule::None), &source, at(1_800_000_000)))?;

// 1. The destination gives the recipient of its custody. Carry its bytes to the source.
let destination = custody(&destination_dir)?;
let with = KeyId::from_bytes(*b"move recipient 1");
let recipient = ready(destination.recipient(with, &mut rsauthnz::random::system()))?;

// 2. The source closes its store and gives the stream. Carry the stream and the fingerprint to the destination.
let mut export = ready(auth.export(&recipient, &source))?;
let mut stream = Vec::new();
while let Some(part) = ready(export.next())? {
    stream.extend(part);
}
let pin = export.fingerprint();

// 3. The destination imports the stream, opens both keys, and builds. Its issuer keeps its key in the same custody.
let builder = Auth::builder("https://app.example", "Example").issuer(custody(&destination_dir)?);
let mut import = builder.import(Memory::new(Schedule::None), &destination, with, pin);
for part in stream.chunks(64 * 1024) {
    ready(import.read(part))?;
}
let moved = ready(import.finish(at(1_800_000_010)))?;
assert_eq!(moved.authority(), auth.authority());
```

1. `auth.export(&recipient, &custody)` seals the site secret of `custody`, the [key of the account
   names](accounts.md#the-model), and the issuer key first. A key that cannot leave its custody
   (`custody::Error::Bound`) stays behind. Another refusal of a custody is `Error::Custody(error)`,
   and the site keeps serving. Then the export runs the cut-over: each commit of the site refuses from then on.
2. `export.next()` gives the next part of the stream, or `None` after the last part. Write each part in order. A part
   holds at most one page of records. `export.fingerprint()` gives the fingerprint of the issuer key, and
   `export.report()` the count of each case after the last part. Its `stayed` names each key that stays behind: read it
   before you carry the stream ([Keys that stay behind](#keys-that-stay-behind)).
3. `builder.import(store, &custody, with, pin)` takes a store that no start opened. Give each part of the stream to
   `import.read(part)`, then build with `import.finish(clock)`. The finish checks the whole stream, opens each sealed
   key in the custody, activates the store, and builds as `build` does. The build recovers each key that stayed behind.
   A refusal of the move is `Error::Export(error)`, with the `export::Error` of the [Errors](#errors) table. A key of
   the issuer, sealed or staying behind, needs a custody of the issuer at the destination, else `Error::NoIssuer`.

## Move a store

The example is also the example of the `rsauthnz::export` module documentation, and `cargo xtask test` runs it. It
moves a store from one memory binding to another:

```rust
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;

use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Handle, KeyId};
use rsauthnz::export::{self, Exporter, Importer};
use rsauthnz::id::Id;
use rsauthnz::limits::Limits;
use rsauthnz::passkey::{Keys, RelyingParty};
use rsauthnz::store::driver::{self, Driver, Status};
use rsauthnz::store::{Profile, Store as _};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rscrypto::ChaCha20Rng;
use rscrypto::auth::MlDsa65EcdsaP256;

/// The output of a future of the memory binding, which is ready at its first poll.
fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => unreachable!("the memory binding does no I/O"),
    }
}

let at = |seconds| Reading::new(Duration::from_secs(seconds), Some(Duration::from_secs(1)), ReadingSource::Caller);
let authority = Id::new("acme", "auth")?;
let keys = Keys { challenges: [3; 32], names: [4; 32] };
let rp = RelyingParty::new(authority.clone(), "app.example", "https://app.example", "Acme", keys, Limits::default())?;
// The key of the source authority. Custody holds it in production. Here rscrypto signs in place of custody.
let (public, secret) = MlDsa65EcdsaP256::generate_keypair(|out| {
    out.fill(7);
    Ok(())
})?;
let key = Handle::new(KeyId::from_bytes([7; 16]), Algorithm::MlDsa65EcdsaP256, &public.to_bytes())?;

// The source: a store that a driver serves.
let mut source = Memory::new(Schedule::None);
let profile = Profile::new(source.declaration())?;
let mut driver = Driver::new(profile, Limits::default(), &mut ChaCha20Rng::from_seed([1; 32]))?;
driver.start(at(1_000));
ready(driver.run(&mut source))?;

// 1. The cut-over closes the source.
driver.cut_over(at(1_010));
ready(driver.run(&mut source))?;
assert_eq!(driver.status(), Status::Refused(driver::Error::Closed));

// 2. The export reads the closed store, and the key of the authority signs the manifest.
let mut exporter = Exporter::new(authority, &rp, &key, Limits::default())?;
let mut stream = Vec::new();
while let Some(effect) = exporter.effect() {
    let output = ready(driver::execute(&mut source, effect));
    stream.extend(exporter.give(output)?);
}
let unsigned = exporter.finish(at(1_010))?;
let signature = secret.sign_deterministic(unsigned.message(), &[])?;
let (last, report) = unsigned.sign(signature.as_bytes())?;
stream.extend(last);
// The operator gives this fingerprint to the import.
let fingerprint = export::fingerprint(&key);

// 3. The import writes the stream into a store that no start opened.
let mut destination = Memory::new(Schedule::None);
let mut importer = Importer::new(rp.id(), fingerprint, Limits::default());
let mut rest = stream.as_slice();
loop {
    while let Some(effect) = importer.effect() {
        let installed = ready(export::install(&mut destination, effect))?;
        importer.give(installed)?;
    }
    match importer.read(rest)? {
        Some(read) => rest = &rest[read..],
        None => break,
    }
}
let checked = importer.finish(at(1_020))?;
assert_eq!(*checked.report(), report);

// 4. The activation is a restore. Then the destination serves.
let profile = Profile::new(destination.declaration())?;
let mut driver = Driver::new(profile, Limits::default(), &mut ChaCha20Rng::from_seed([2; 32]))?;
driver.import(&checked, at(1_020))?;
ready(driver.run(&mut destination))?;
assert_eq!(driver.status(), Status::Serving);
```

The steps of a move in production:

1. Run the cut-over on one server: `driver.cut_over(now)`, then `driver.run(&mut binding)`. The driver activates a new
   store instance, which fences the commits and journal appends of each peer. It reconciles the journal as a start
   does, and writes the mark record closed. Its status is then `Status::Refused(Error::Closed)`.
2. Send the traffic of the site to a page that says that the service is unavailable, or let the requests refuse.
   Nothing commits after the cut-over. A request of the closed driver refuses with `Error::Closed`
   (`Recovery::Restart`). A peer that commits stops with `Error::Superseded`, and its request gets an unknown outcome.
   Its next start refuses with `Error::Closed` before it writes, and then each of its requests refuses with
   `Error::Closed`.
3. Run the export on the closed store. Write the bytes of each `exporter.give(output)` to the stream in order. Then
   sign `unsigned.message()` with the key of the authority (`Custody::sign`), and write the last item of
   `unsigned.sign(&signature)`. Give `export::fingerprint(&key)` to the operator of the destination, as 64
   hexadecimal digits.
4. Run the import at the destination with that fingerprint. Read the stream in chunks. Give the buffered bytes to
   `importer.read`, and run each write of `importer.effect()` with `export::install` before the next read.
   `importer.read` gives `None` when the buffer ends inside an item: read more bytes. At the end of the stream,
   `importer.finish(now)` gives the `Checked` value.
5. Activate the destination with `driver.import(&checked, now)` and `driver.run`. Then start each other server of the
   destination with `driver.start`, and send the traffic there.

A buffer of the stream holds at most one item and one chunk. An item holds at most `Limits::bytes` of record or entry
data, and 16 KiB more.

## Move the custody keys

The store holds no plaintext key or provider token. The stream carries the keys separately from the records. An `Auth` keeps
its site secret at `auth::site_secret(rp_id)` (`Item::Secret`) in its custody, and its first issuer key at
`auth::issuer_key(rp_id)` (`Item::Key(Algorithm::MlDsa65EcdsaP256)`) in the custody of its issuer. Both IDs come from the
relying-party ID, so the destination has the same IDs ([The keys of a site](custody.md#the-keys-of-a-site)).
The site secret derives the key of the account names, so no custody holds it. `auth.export` seals it at
`auth::names_key(rp_id)`. An application with its own `RelyingParty` carries its `passkey::Keys` itself.

1. Before the export, the operator of the destination calls `custody.recipient(id, random).await` on the destination
   custody,
   with an ID that no key of the move has. Carry `recipient.as_bytes()` (1,216 bytes) to the source over a channel that
   an attacker cannot change, as you carry the fingerprint the other way. Read it with `Recipient::from_bytes`.
2. After the last `exporter.give`, seal each key: `custody.seal(id, item, &recipient, random).await`, and write the bytes of
   `exporter.sealed(&sealed)` to the stream. When the custody refuses with `custody::Error::Bound`, the key cannot leave
   its custody: write the bytes of `exporter.stays(id, item)`. Then run `exporter.finish`.
3. After `importer.finish`, and before the activation, open each key of `checked.sealed()` in the destination custody:
   `custody.open(&sealed, id, random).await`, with the ID of the recipient. A repeat after a lost response opens it again with
   no change. The secret of the recipient can stay: it opens only keys that the destination custody holds.

`checked.report().sealed` names each key that the stream carries, and `checked.report().stayed` each key that stays
behind. The manifest holds the count and the digest of the key items, so the import refuses a changed, added, or
removed key with `Error::Keys`. [Move keys to another custody](custody.md#move-keys-to-another-custody) gives the seal.

## Keys that stay behind

A key that cannot leave its custody, such as a key of a Secure Enclave or an HSM, stays behind in the custody of the
source. The custody refuses its seal with `custody::Error::Bound`, and the stream names the key with no sealed bytes.
`auth.export` does this by itself, and the explicit path calls `exporter.stays(id, item)`. A sealed key that the
custody of the destination cannot take, such as an issuer key for an `EnclaveCustody` ([Use the enclave
custody](custody.md#use-the-enclave-custody)), is the same case. The destination `Auth` recovers each such key in its
build, with no person:

| Key | What the destination does | What still works |
| --- | --- | --- |
| Site secret (`auth::site_secret(rp_id)`) | The custody makes a new secret, and the build writes its check value in place of the earlier one. The build also keeps the key of the account names of the stream, sealed under the new secret | Each passkey, session, recovery code, and account name. An open ceremony refuses, as after each move |
| Issuer key (`auth::issuer_key(rp_id)`, or the key of the latest rotation) | The custody of the issuer makes a new key, and the build rotates to it. The store keeps the public key of the stream as the previous key, until one CLI lifetime (`local::CLI_LIFETIME`, 365 days) after the import | Each CLI and agent credential that the earlier key signed, until it ends. Each new credential has the new key |

The previous issuer key verifies only a credential that a record of the store pins. A CLI binding holds its exact
credential, and an agent proves the key of its identity record and acts only within its grant. So the holder of the
earlier key, such as the operator of the source, can make no credential that the destination accepts. A bearer token
of the bridge has no such record, so a token of the earlier key refuses. The refresh token of the client ends at each
move, so the client asks its owner again for a token ([Bearer bridge](bearer-bridge.md)).

After the import, do these steps outside the library:

1. When the site secret stayed behind, the keys of the session assertions change. Each backend fetches its key set
   again with `POST /sessions/keys` before it checks an assertion of the destination
   ([Check in a backend in another process](sessions.md#check-in-a-backend-in-another-process)).
2. When the issuer key stayed behind, give the new public key of the issuer to each verifier outside the site that
   holds the earlier key, as you gave it that key: a `Format::Jwt` resource server, and a host that checks agent grants
   offline. `auth.issuer_keys().await` gives each key of the issuer record with `public_key()`. An offline host can
   keep the earlier key (`credential::Profile::with_key`) until the agent credentials of that key end.

The issuer record keeps the key that stayed behind until one CLI lifetime after the move, as for a rotation ([Rotate
the issuer key](custody.md#rotate-the-issuer-key)). It verifies only the credentials of CLIs and agents, and no bearer
token. A move whose record holds its bound of keys refuses with `Error::Rotation`.

The `Auth` path is the one path that recovers a key that stays behind. A store that the explicit path moves, with a
site key that stayed behind, refuses at the build of its `Auth`: `Error::Secret` for the site secret, and
`Error::Issuer` for the issuer key. A server with another issuer key also refuses with `Error::Issuer`, so a wrong
custody breaks no credential of the site.

## What the destination holds

The export holds each record of each kind of `export::Form::Record`, with its key, version, end, and form, and the
journal after the low-water mark. `export::form(kind)` gives the form of each kind. The activation then applies the
journal as a restore does: each new start takes an identity above each floor of the source, so no new serial or
version repeats one of the source.

| What the user had | After the move |
| --- | --- |
| A passkey, a session, a recovery code, an invitation, a bootstrap value, a grant, an agent | The same. A grant keeps its deadline |
| A [provider session](provider-sign-in.md#sign-out-with-a-provider) | The indexes and any logout progress keep their deadlines. The original site secret opens the sealed hint. Without it, use local sign-out. |
| A [provider API grant](provider-sign-in.md#request-provider-api-access) | The destination needs the original site secret, issuer, client, API origin, scopes and any bound DPoP key. The site supplies the provider keys separately. An empty refresh reservation carries no grant. |
| A revoked session, an ended grant revision, a used recovery code or bootstrap value | It refuses, as at the source |
| A sign-in or registration challenge, a provider login, a CLI or agent enrollment, a pairing offer, an operation approval, a bridge code or refresh family | It refuses (`export::Form::Ended`): start the ceremony again. The cut-over settled each consumption in doubt, so none is lost |
| A signed request or DPoP proof from before the export | It refuses: the replay floor of the activation is after the export |

A lookup of an operation that committed at the source finds its outcome record at the destination. The stream contains no plaintext secret.
Provider tokens stay sealed under the site secret. The recipient key protects the custody keys.
`Debug` shows no record data or key.

Use `let (auth, report) = import.finish_with_report(clock).await?;` to check the effect of the move.
If the site secret stays behind, `report.ended_provider_grants` counts the sealed grants that need new consent.
The old ciphertext cannot open under the new secret. The count excludes logout hints and changes to provider configuration.

## The stream

The stream is a CBOR sequence ([RFC 8742](https://www.rfc-editor.org/rfc/rfc8742)) of items, each one a CBOR array:

| Item | Form |
| --- | --- |
| Header | `["rsauthnz.export.5", authority, rp_id, [origin, …], generation, [sequence, link], public_key]`: the authority, the relying-party ID, the origin and each related origin, the instance of the cut-over, the low-water mark, and the public key of the manifest |
| Record | `["record", key, version, end, data]`, with the end `[seconds, nanoseconds]` or null. The closed mark record comes first, then each record in key order |
| Entry | `["entry", sequence, data]`: each journal entry after the low-water mark, in the order of the sequences |
| Key | `["key", id, item, [encapsulation, ciphertext]]`: a custody key sealed to the recipient, or null in place of the array for a key that stays behind. `item` is 0 for a secret, else the number of the algorithm: 1 Ed25519, 2 ES256, 6 ML-DSA-65, 7 ML-DSA-65 + ECDSA P-256, 8 ML-DSA-65 + P-256, 9 SLH-DSA-SHA2-128s |
| Last | `["signed", manifest, signature]` |

The manifest is `["rsauthnz.export.manifest.5", authority, rp_id, [origin, …], generation, [sequence, link], head,
time, [[kind, count, digest], …], [count, digest], [count, digest]]`. It names the values of the header again, the
journal head, the latest time of the reading of the export, and the count and the SHA-256 digest of the items of each
kind, of the journal entries, and of the keys. The key of the header signs it.

## Operations

| Operation | Use |
| --- | --- |
| `auth.export(&recipient, &custody)` | Seals the keys of an `Auth` site, or leaves behind each key that cannot leave its custody, runs the cut-over, and gives the `Export` |
| `export.next()`, `export.fingerprint()`, `export.report()` | The next part of the stream, the fingerprint of the issuer key, and the report after the last part |
| `builder.import(store, &custody, with, pin)` | The `Import` of a stream into a store that no start opened |
| `import.read(part)`, `import.finish(clock)` | Takes a part of the stream, then checks it, opens the keys, activates the store, and gives the `Auth` |
| `import.finish_with_report(clock)` | Activates the destination and returns the `Auth` and the import report together |
| `driver.cut_over(now)` | Closes the store for an export. A restore of the store keeps it closed |
| `driver.reopen(now)` | Serves a closed store again, when a move stops before its activation |
| `driver.import(&checked, now)` | Activates the destination with a restore. `Error::Unsupported` for a binding with no journal |
| `Exporter::new(authority, &rp, &key, limits)` | The export of a closed store. `Error::Key` for a key that is not ML-DSA-65 + ECDSA P-256 |
| `exporter.effect()`, `exporter.give(output)` | The next read of the store (`driver::Effect`), and the bytes of the stream that its output makes |
| `exporter.sealed(&sealed)`, `exporter.stays(id, item)` | The item of a sealed key, or of a key that stays behind, after the last read. `Error::Keys` for a repeated ID or more than `Limits::keys` keys |
| `exporter.finish(now)` | The manifest to sign (`Unsigned`). `Error::Time` for a reading with no bound |
| `unsigned.message()`, `unsigned.sign(&signature)` | The bytes to sign, and the last item of the stream with the `Report` of the export |
| `export::fingerprint(&key)` | The SHA-256 digest of the public key, which the import pins |
| `Importer::new(rp_id, fingerprint, limits)` | The import of a stream for the relying-party ID of the destination |
| `importer.read(input)` | Reads one item. `None` when `input` is empty or ends in the item |
| `importer.effect()`, `export::install(&mut binding, effect)`, `importer.give(installed)` | The next write into the destination, and its result |
| `importer.finish(now)` | The `Checked` stream, after the manifest and the last write |
| `checked.report()` | The count of the records of each kind and of the journal entries, and each key that moved or stayed behind |
| `checked.sealed()` | The sealed keys, to open in the destination custody before the activation |
| `checked.public_key()` | The public key that signed the stream. When it stays behind, it verifies the credentials of CLIs and agents that it signed until they end (`credential::Profile::with_key`, `local::Authority::with_key`) |

## Errors

The export refuses with `export::Error`. After an error, start the export or the import again.

| Error | Cause | Recovery |
| --- | --- | --- |
| `Open` | The store is not closed | Run the cut-over, then export |
| `Changed` | The mark record changed during the export: a reopen or a restore ran | Run the cut-over again, and export again |
| `Key` | The key of the export is not ML-DSA-65 + ECDSA P-256, or the key of the stream does not have the fingerprint of the import | Use the key of the source authority, and its fingerprint |
| `Signature` | The signature of the manifest does not verify | Refuse the stream |
| `Site` | The stream names another relying-party ID | Refuse the stream. No passkey works at another relying-party ID |
| `RecordBytes` | A record or an entry has more bytes than `Limits::bytes` | Export and import with larger limits |
| `Journal(journal::Error::Missing(sequence))` | The journal of the stream has a gap, or ends before the head of the manifest | Refuse the stream, or export again from a journal that has each entry |
| `Journal(other)` | The journal of the source does not reach back to its mark, or an entry changed | Repair the journal of the source |
| `Long` | The journal has more than `driver::JOURNAL_ENTRIES_MAX` entries after the mark | Reopen the source, move its mark (`driver.advance(now)`), and run the move again |
| `Form`, `Manifest` | An item has no valid form, is out of order, or follows the manifest. Or the manifest names other values than the header | Refuse the stream |
| `Count(kind)`, `Digest(kind)` | The records of a kind, or the journal entries (`None`), differ from the manifest | Refuse the stream |
| `Keys` | A key ID repeats, the keys pass `Limits::keys`, or the key items differ from the manifest. Or the site secret stays behind with no key of the account names | Refuse the stream, or export each key once |
| `Incomplete` | The stream ended before its manifest, or a write waits | Read the rest of the stream, and run each write |
| `Floor` | The reading of the destination is not after the reading of the export, so its replay floor would be lower | Import with a clock that has a bound and is after the export |
| `Time` | The reading of the export has no bound | Export with a reading that has a bound |
| `Occupied` | The destination holds another import | Import into a new store |
| `Started` | A start opened the destination | Import into a new store |
| `Binding` | The binding gave an output that the export did not ask for | Fix the binding |

The activation refuses with `driver::Error::Record` when the mark record of the store is not the closed mark of the
stream, and with `driver::Error::Journal` when the journal head is not the head of the stream.

## Stop a move

- Before the activation, the destination is not active. The import writes the closed mark record first, so each start
  of the destination refuses with `Error::Closed`, also after a partial import. Import again into a new store.
- To serve the source again, call `driver.reopen(now)` on the source. Never reopen the source after an activation of
  its export: two deployments would then serve one authority.

## Limits

- The conformance suite runs the move between the memory binding and the file binding of `examples/storage-binding`,
  in each direction ([Move cases](conformance.md#move-cases)). Another binding needs its own run of the move cases.
