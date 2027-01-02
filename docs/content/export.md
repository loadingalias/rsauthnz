# Move a site to another store

Move a site to another deployment or database, for example from a managed service to your own hosts. Each person signs in
with the same passkey after the move. Nothing that ended comes back, and no used one-use value works again.

The site does not serve during the move. Show a page that says so.

## Before you start

- Run the same release of rsauthnz at both ends. The destination can also run the next one: then
  [upgrade its store](upgrade.md) after the move. Another import refuses.
- Keep the domain. A passkey works only at its domain, so an import into another one refuses.
- The source has an [issuer key](custody.md#give-a-custody-to-a-site), which signs the stream.
- The destination has a new store, which no server opened. The memory binding, the
  [PostgreSQL binding](postgresql.md), and the [directory](site.md#the-store) of the site program accept an import.
- The destination keeps the site secret and the issuer key in one custody.

## Use the site program

Stop each server of the site. If one computer reaches both stores, run one command there. It moves a site from its directory to
PostgreSQL, for example:

```sh
rsauthnz-site move site.jsonc host.jsonc new.jsonc
```

Both host files can name the same directory `keys`. To move the site to another computer:

1. Make a recipient there, and carry it to the source over a channel that nobody can change. An attacker who replaces it gets
   the keys:

   ```sh
   rsauthnz-site recipient new.jsonc > recipient
   ```

2. At the source, close the store, and write the site to a file:

   ```sh
   rsauthnz-site export site.jsonc host.jsonc recipient stream
   ```

   Carry the file, and carry the printed fingerprint over a channel that nobody can change. The file holds personal data.
3. Read the file at the destination, start its servers, and delete the file:

   ```sh
   rsauthnz-site import site.jsonc new.jsonc stream FINGERPRINT
   ```

If a move stops, delete the new store. Then run `rsauthnz-site reopen site.jsonc host.jsonc`, and start the old servers. Never do
this after a move that completed.

## Use your own server

1. At the destination, make a recipient for the keys of the site:

   ```rust
   let with = KeyId::from_bytes(*b"move recipient 1");
   let recipient = custody.recipient(with, &mut random).await?;
   carry(recipient.as_bytes());
   ```

   Carry the bytes to the source over a channel that nobody can change. An attacker who replaces them gets the keys.
2. At the source, close the store and write the stream. From this call on, each request of the site refuses:

   ```rust
   let mut export = auth.export(&Recipient::from_bytes(&bytes)?, &custody).await?;
   while let Some(part) = export.next().await? {
       file.write_all(&part)?;
   }
   let fingerprint = export.fingerprint();
   ```

   Carry the stream, and carry the fingerprint over a channel that nobody can change. The keys in the stream are sealed.
   The records are not, and they hold personal data. So protect the stream as you protect the store.
3. At the destination, import the stream in place of a `build`. Give the builder the settings of the site:

   ```rust
   let builder = Auth::builder("https://app.example", "Example").issuer(issuer);
   let mut import = builder.import(store, &custody, with, fingerprint);
   while let Some(part) = next_part(&mut file)? {
       import.read(&part).await?;
   }
   let (auth, report) = import.finish(clock).await?;
   ```

4. Read `report.stayed`, and do the steps for [each key that stayed behind](#keys-that-stay-behind).
5. Serve `auth`, start the other servers, and send the traffic there. Delete the stream.

## Stop a move

Before `finish` gives the `Auth`, you can serve the source again:

1. Delete the store of the destination. After an error of `finish`, that store can be active.
2. Open the store of the source, and then start its servers:

   ```rust
   Auth::builder("https://app.example", "Example").reopen(&mut store, clock()).await?;
   ```

To try the move again, use another new store at the destination.

Never open the source again after `finish` succeeded. Two sites would then serve the same accounts.

## What people and agents see

| At the source | After the move |
| --- | --- |
| A passkey, a session, a recovery code, an invitation, a CLI, an agent, a grant | The same, with the same end |
| What ended or was used | It refuses |
| An open sign-in, enrollment, approval, or request, an OAuth code, and a [short secret](short-secret.md) | It ends. The person or the agent starts again |
| The refresh token of an OAuth client | It ends. The client asks its owner again |
| An open [hold](budgets.md#hold-the-amount-for-an-effect-in-your-database) | The same. Settle it at the destination |
| Access to a [provider API](provider-api.md) | The same, unless the site secret stayed behind |

## Keys that stay behind

A key of a Secure Enclave or a TPM cannot leave its hardware. The report names it, and the destination makes a new key with
no action of a person. The same occurs when the custody of the destination accepts no key. A key service that both ends use
keeps its issuer key. After a new key, do these steps:

| Key | What you do |
| --- | --- |
| Site secret | Restart each [backend in another process](backend.md#check-the-request-of-a-browser), so it gets the new keys. `report.ended_provider_grants` counts the grants of provider APIs that need a new consent |
| Issuer key | Give the new public key to each verifier that holds a copy of it, such as a server that [checks grants offline](trust-snapshots.md#check-the-grant-of-an-agent-offline). `auth.issuer_keys()` gives the keys |

After a new issuer key, the credential of each CLI serves until it ends, and an agent gets a new credential with its own key.
An access token of an OAuth client refuses, and the client asks its owner again.

## When a move refuses

After an error, start the export or the import again. An import needs another new store. Each
[`export::Error`](../../src/export/mod.rs) names its correction. These ones need an action first:

| Error | What to do |
| --- | --- |
| `Key`, `Site` | The stream is from another site, or the fingerprint is wrong. Do not use the stream before you know the cause |
| `Signature`, `Manifest`, `Count`, `Digest`, `Keys`, `Form` | The stream changed. Carry it again |
| `RecordBytes` | Give both builders the `limits` of the site |
| `Floor` | Correct the clock of the destination. It is not after the time of the export |
| `Occupied`, `Started` | Use a new store |

## Without `Auth`

[`rsauthnz::export`](../../src/export/mod.rs) has the same steps for an application with its own driver, with an example that
runs. No operation there recovers a site key that stays behind.

## Tested with

The conformance suite moves a site between the memory binding and the directory of the site program, and between the memory
binding and PostgreSQL 19, in each direction. The site program moved a site from a directory to PostgreSQL 19, and from there to
the directory of another host. For another binding, run the [move cases](storage-binding.md#run-the-conformance-suite).
