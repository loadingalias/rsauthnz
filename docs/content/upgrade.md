# Upgrade a site

You can take the next release of rsauthnz while the site serves. Each session, passkey, CLI, agent, and grant stays as it is.

A release reads the store of the release before it, and of no earlier one. So take one release at a time.

## Upgrade the servers and the store

1. Take the next release of the [site program](site.md), or build your server with the next release of the rsauthnz crates.
2. Replace the servers of the site one at a time. The old and the new servers use the same store, so you can go back to the
   old release until step 4. A site with one server stops for the time of a restart.
3. When each server runs the new release, make sure that no old server runs or starts again.
4. Upgrade the store one time. With the site program, run `rsauthnz-site upgrade host.jsonc` on one host. With your own server,
   make this call, for example from a command of it. Give the builder the `limits` of your site, if you changed them:

   ```rust
   Auth::builder("https://app.example", "Example").upgrade(&mut store, clock()).await?;
   ```

The site serves during the call. If the call stops, run it again. The next start of a server also completes it. Do step 4 for
each release: when no stored form changed, the call is one start.

After step 4, the old release cannot serve this store. An old server that still runs refuses each change, and a start of it
refuses. Neither one changes the store.

## Before you start

- **PostgreSQL.** The first server of a release makes each new table and index. The role of the site then needs `CREATE` on
  the schema. An index on 2,000,000 records took 0.9 seconds.
- **A stored policy.** Your server commits its [rules](policy.md#set-up-the-policy) at each start. A restart of an old server
  thus brings its rules back. If your new version also changes the rules, commit them after step 3.

## Without `Auth`

Call [`Driver::upgrade`](../../src/store/driver/mod.rs) on one driver, and run it. A program that is the only user of its store,
such as a tool with a [local authority](local-authority.md), can call it at each start in place of `Driver::start`.
