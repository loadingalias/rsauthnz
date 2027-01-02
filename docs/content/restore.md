# Restore a store

A snapshot is older than your store. A plain restore brings back each passkey, session, and grant that ended after the
snapshot. The restore journal prevents this. It records the end of each passkey and grant, and each new sign-in method,
outside the failure domain of the snapshots. A restore also ends every browser session, so each person signs in again.

## Prepare for a restore

1. Keep the journal in another failure domain than the store and its snapshots, such as another cluster with its own
   backups. A loss of the journal together with the store leaves nothing to apply.
2. Take a snapshot often, or use point-in-time recovery. Each grant from after the snapshot is lost. A restore also
   applies at most 1,048,576 journal entries. Each revocation, grant change, and new sign-in method writes one or two. A
   sign-in, a renewal of a session, and a sign-out write none.
3. Plan the time and the memory of a restore. At that limit, with PostgreSQL on the same machine, revocations took 71 seconds
   and 1.9 GB. New passkeys took 113 seconds and 9.2 GB.
4. Delete a journal entry only when no snapshot that you keep needs it ([PostgreSQL](postgresql.md#delete-old-journal-entries)).
5. Practice the restore on copies of the store and the journal.

## Restore the store

With the [site program](site.md#operate-the-site), stop each server, run this command, and start the servers:

```sh
rsauthnz-site restore site.jsonc host.jsonc backup
```

For PostgreSQL, restore the store database first, and give no file. With your own server:

1. Stop each server of the store.
2. Restore the store from the snapshot. Never set the journal back to an earlier state.
3. Apply the journal one time, for example from a command of your server. Give the builder the `limits` of your site, if
   you changed them:

   ```rust
   Auth::builder("https://app.example", "Example").restore(&mut store, clock()).await?;
   ```

4. Start the first server. If your application takes [holds](budgets.md#hold-the-amount-for-an-effect-in-your-database),
   [settle them](#settle-the-holds-of-an-application) before this server takes a request.
5. Start the other servers.
6. If the snapshot is from before an [upgrade of the store](upgrade.md), upgrade the store again.

Never skip step 3. After a restore, the build of an `Auth` refuses with `driver::Error::Restored`, but only when the
journal proves the restore. A recent snapshot gives no such proof. The server then accepts what ended after the snapshot.

If step 3 stops, run it again. If it refuses, its `driver::Error` gives the cause:

| `driver::Error` | What to do |
| --- | --- |
| `Journal` | The journal does not reach back to the snapshot, or an entry is missing or changed. Restore another snapshot, or repair the journal |
| `Long` | More than 1,048,576 entries follow the snapshot. Restore a newer snapshot |
| `Unsupported` | The store keeps no journal, so it supports no restore |

## What people and agents see

| After the snapshot | After the restore |
| --- | --- |
| A revocation, the removal of a passkey, an erasure | It applies again |
| A new account, passkey, provider link, CLI, recovery code, or account name | It stays |
| A browser session, also one from before the snapshot | It ends. The person signs in again |
| A new or changed grant | The owner gives it again |
| A new agent | It enrolls again |
| New rules of a [stored policy](policy.md) | They stay. Write a new tuple or link again |
| A charge of a budget | The budget refuses each charge until its window ends |
| An open sign-in, an open request, an approval that nobody used, a [short secret](short-secret.md) | It ends. The person or the agent starts again |

Each receiver of security events gets [`events-lost-1`](events.md#events-lost-1). The log of [receipts](receipts.md) gets
another name. A reader of the [audit log](storage.md#read-the-audit-log) sees a gap.

## Settle the holds of an application

The journal has no entry for a hold. So a restore can lose a hold, or show a settled one as open. Compare the holds with
the receipts of your own database:

1. For each operation with no receipt, commit a refusal under the same unique key. A transaction from before the restore
   can then commit no effect.
2. Capture each operation that has a receipt, and void each operation that you refused. `Error::NoHold` for a capture means
   that the restore lost the hold. Then you have nothing to settle.

Do not skip the refusals. An acknowledgement of a revocation can say that nothing is open, although an old transaction can
still commit.

## Without `Auth`

Call [`Driver::restore`](../../src/store/driver/mod.rs) on one driver after the restore of the snapshot, and never
`Driver::start`. Then start the driver of each other server. The rustdoc of the driver gives each step of the commit
protocol, and [`rsauthnz::store::journal`](../../src/store/journal/mod.rs) gives the entries and their rules.
