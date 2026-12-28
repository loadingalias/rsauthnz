# Run several servers

Several servers can serve one site on one store. No service orders their writes. A server that starts, stops, or crashes
leaves the others serving.

1. Give each server the same store, and one `Auth` with the same builder values.
2. Give each server the [same site secret and issuer key](custody.md#give-a-custody-to-a-site). The build refuses with
   `auth::Error::Secret` or `auth::Error::Issuer` for other keys.
3. Set `Builder::drivers` to the commits that one server runs at one time. The default is 1. The store in memory needs no
   more than 1.
4. Before you use a new release, check that its servers start. A server refuses with `driver::Error::Record`, and writes
   nothing, when the store has another record form than its release.

## What happens between servers

| Event | Result |
| --- | --- |
| Two servers change the sign-in methods of one account at one time | One change commits. The other gets `409`, and the person tries again. Two servers never remove the last two sign-in methods |
| A server stops inside such a change | The others finish it or cancel it. Until then, for at most 30 seconds, another such change of the account gets `409` |
| A server loses the reply of a commit | It looks up the outcome itself, and answers with it |
| The rules of a [stored policy](policy.md) change | The first decision of each other server refuses, and the next one uses the new rules |
| An operator [restores the store](restore.md) | The next commit of a server that still runs has no known result. Then this server joins the restored store |

## What it costs

- **A start** reads the state of the store and the new journal entries. It appends and syncs one entry, and then moves
  the mark of the journal. [PostgreSQL](postgresql.md#serve-many-tenants) gives the round trips.
- **A sign-in, an end of a session, and the use of an approval** cost one commit, as with one server. A renewal of a
  session costs two: the new cookie, and its first use.
- **A revocation of a grant, an agent, or a CLI, and a grant change** add one journal entry and one sync.
- **A change of the sign-in methods** makes three commits and up to two journal entries, each with a sync.

## Recover a lost reply without `Auth`

`driver.commit` recovers the outcome itself. Use a handle only when another server must finish the request:

1. Take `driver.handle(&proposal)` before the submission, and keep it where the other server can read it. It holds no
   secret.
2. After `Outcome::Unknown`, call `driver.recover(handle, now)` on any server of the store.
3. Act on the [`Recovered`](../../src/store/driver/mod.rs) result. `Fresh` means that the operation did not commit, and that
   it never can. Only then can you start the request again, with a new operation identity.

At a store that reads no clock in its write (`Clock::Record`), also call `driver.raise_clock(now)` on each server at least
one time in each second. An `Auth` does it itself.
