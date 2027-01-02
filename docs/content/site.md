# Run a site with one program

`rsauthnz-site` serves a complete site from one file: passkeys, accounts, agents with budgets, approvals, and the page of each
journey. It needs no Rust code and no database. It runs on Linux and macOS.

## Try it on your computer

In a checkout of this repository, run:

```sh
cargo run --locked --release -p rsauthnz-site -- dev
```

1. Open `http://localhost:8080` in Chrome or Firefox. Safari keeps no session cookie over HTTP.
2. Enter a name, and make a passkey. Then sign in with it.
3. Stop the program with Ctrl-C, and start it again. Your account is still there.

The directory `.rsauthnz` keeps the data. Delete it to start again, and delete the passkey from its provider.

`cargo install --locked --path rsauthnz-site` installs the program `rsauthnz-site`, which the next commands use.

## Write the file of your site

The file is JSON with comments and a last comma. Start with a small one, and look at it on your computer:

```sh
rsauthnz-site example > site.jsonc
rsauthnz-site dev site.jsonc
```

Only `origin` and `name` are necessary. This file has each field:

```jsonc
{
  // The address of the site, and its name on the pages.
  "origin": "https://auth.example.com",
  "name": "Example",

  // The language of the pages, with the form of their numbers and times. "words" has the texts.
  "language": "en",

  // The color of the buttons, the links, and the icon. The pages correct it so that each person can read it.
  "color": "#1f3f9e",

  // The domain of the passkeys: the host of the origin, or a domain above it. A later change ends each passkey.
  "domain": "example.com",

  // "open", or "invitation" when only an invitation makes an account.
  "signUp": "open",

  // A session ends at its lifetime, or after this time with no use. These are the defaults.
  "session": { "lifetime": "24h", "idle": "1h" },

  // Who can do what. With no path, each person can. With a path, only a person who has this relation to the resource.
  // A backend writes the relations.
  "rules": [
    { "action": "shop:order.place" },
    { "action": "shop:article.edit", "path": "editor" },
    // A manager of the shop that the order belongs to, with a passkey in the last 5 minutes. An agent needs an approval of its
    // owner each time.
    { "action": "shop:order.refund", "path": "shop/manager", "maxAge": "5m", "approval": true },
    // An agent can also use a short secret for this action, such as in a standard client.
    { "action": "shop:catalog.read", "secret": true },
    // Who can invite a person on the pages: each person with the relation "staff" to `rsauthnz:site`.
    { "action": "rsauthnz:account.invite", "path": "staff" },
  ],

  // What a person reads before an approval. A change of a label or a field needs the next version.
  "operations": [{
    "type": "shop:order",
    "version": 1,
    "title": "Order",
    "fields": [
      { "name": "article", "label": "Article", "kind": "text", "max": 64 },
      { "name": "pieces", "label": "Number", "kind": "count", "unit": "shop:piece", "things": "pieces" },
      { "name": "price", "label": "Price", "kind": "amount", "unit": "iso4217:EUR", "decimals": 2 },
      { "name": "speed", "label": "Delivery", "kind": "choice", "choices": ["Standard", "Express"] },
      // A text of several lines. An order can have no note, and the page then says so.
      { "name": "note", "label": "Note", "kind": "lines", "max": 1000, "optional": true },
      // The other kinds have no more fields: "iban", "https", "resource", "time", and "content" for a file.
      { "name": "until", "label": "Deliver before", "kind": "time" },
    ],
    // The field that a budget counts.
    "cost": "price",
    // The time of a person for a decision, 24 hours at most. The default is 5 minutes.
    "wait": "8h",
  }],

  // The access that a person can give to an agent on the pages. This is the start, and the person can change each amount: at
  // most 50.00 EUR in 7 days, and an approval of each order of more than 20.00 EUR.
  "permissions": [{
    "resource": "shop:orders",
    "action": "shop:order.place",
    "budget": { "unit": "iso4217:EUR", "limit": 5000, "period": "7d", "threshold": 2000 },
  }],

  // An MCP server behind the site, and each of its tools that an agent can call at `/mcp`.
  "servers": { "shop": "https://shop.example.com/mcp" },
  "tools": [{
    "name": "place_order",
    "server": "shop",
    // The name at the server, when agents see another one.
    "tool": "placeOrder",
    "action": "shop:order.place",
    "resource": "shop:orders",
    "operation": "shop:order",
    "fields": { "price": "decimal" },
    "digest": "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU",
  }],

  // An OAuth client that has no document at an address of its own.
  "clients": [{ "id": "editor", "name": "Example Editor", "redirects": ["http://localhost/callback"] }],

  // Your words for an identifier or for an English text of a page.
  "words": { "shop:orders": "", "shop:order.place": "Order for you", "Sign out": "Log out" },

  // Each program of your application that asks the site. It prints the fingerprint of its key. The list has each relation that
  // it can write.
  "backends": [{
    "name": "shop:server",
    "fingerprint": "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU",
    "relations": ["editor", "shop"],
  }],

  // Each service that gets the security events, such as the end of a grant. With no "push", it asks for them.
  "receivers": [{
    "audience": "https://shop.example.com",
    "digest": "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU",
    "algorithm": "ES256",
    "push": "https://shop.example.com/events",
  }],

  // A signed state of the audit log at most each minute, and the auditors who can ask for a receipt.
  "receipts": { "interval": "1m", "auditors": ["47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"] },

  // Each service that asks for decisions in the form of OpenID AuthZEN.
  "enforcement": ["47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"],

  // Each platform whose jobs are agents of a person, such as GitHub Actions. The last four fields are the defaults. The other
  // values of "kind" and "binding" are "svid" and "bearer".
  "platforms": [{
    "issuer": "https://token.actions.githubusercontent.com",
    "keys": "https://token.actions.githubusercontent.com/.well-known/jwks",
    "audience": "https://auth.example.com/agent",
    "algorithm": "RS256",
    "kind": "jwt",
    "binding": "key",
  }],
}
```

| Field | Guide |
| --- | --- |
| `domain` | [Choose the domain](passkeys.md#choose-the-domain) |
| `rules` | [Store the policy as data](policy.md) |
| `operations` | [Approve the operations of an agent](operation-approval.md) |
| `permissions` | [Limit what an agent spends](budgets.md) |
| `servers`, `tools` | [Put approvals before an MCP server](mcp.md) |
| `clients` | [Add a client with no document](bearer-bridge.md#add-a-client-with-no-document) |
| `words` | [Show a journey with a component](components.md) |
| `backends` | [Check and execute from a backend in another process](backend.md) |
| `receivers` | [Send security events to other services](events.md) |
| `receipts` | [Prove the audit log to an auditor](receipts.md) |
| `enforcement` | [Decide for another service](authorization.md#decide-for-another-service) |
| `platforms` | [Trust a platform](agent-enrollment.md#trust-a-platform) |

- `rsauthnz-site check site.jsonc` checks the file. An error names its field, such as `permissions[0].budget.limit`.
- The file holds no secret. `rsauthnz-site secret` makes one for a receiver, an auditor, or a service, with the digest for the
  file.
- A change serves after the next start. A change of `rules` also stops the access of each agent, until its owner gives it
  again.

A person has two pages. `/` shows what waits for a decision, what each agent can do alone, and the last changes. `/settings` has
the account. A link opens each other page: `/join`, `/recover`, `/cli`, `/agent`, `/approve`, `/oauth/authorize`, or `/proof`,
which checks a [proof](proofs.md) that a person saved.

## Serve the site

A second file has the parts of the host:

```jsonc
{
  "listen": "[::]:443",

  // PEM files. With no certificate, the site serves HTTP/1.1 for a proxy on a private address.
  "certificate": { "chain": "/etc/rsauthnz/fullchain.pem", "key": "/etc/rsauthnz/privkey.pem" },

  // Two private directories. The program makes them.
  "keys": "/var/lib/rsauthnz/keys",
  "store": "/var/lib/rsauthnz/store",

  // A private directory with the secret of each MCP server, in a file with the name of the server.
  "credentials": "/etc/rsauthnz/credentials",

  // The audit log keeps each record for this time.
  "audit": "365d",

  // Put the journal on a disk that fails apart from the store and its backups. The default is a directory in the store.
  "journal": "/mnt/journal/rsauthnz",
}
```

1. Point the name of the site to the host, and open the port on TCP and on UDP.
2. Run the program as a user of its own:

   ```sh
   rsauthnz-site serve site.jsonc host.jsonc
   ```

3. Open the site, and make your account. When only an invitation makes an account, invite the first person on the host:

   ```sh
   rsauthnz-site invite host.jsonc alice@example.com
   ```

The program completes each open request before it stops. Start it again after the renewal of the certificate. Its log goes to
the standard error. It holds no secret and no query of an address.

On Linux, the clock needs a time service, such as `chrony`. The program refuses to start with an unknown error of the clock. On macOS,
give the largest error yourself: `"clockBound": "1s"`.

## The store

One server writes to the directory, and each request reads from memory. An answer waits until its write is on the disk. One sync
of the disk serves each request that waits for it, so many requests at one time cost no more than one:

| Requests at one time | Commits in each second | Median time of a commit |
| ---: | ---: | ---: |
| 1 | 204 | 4.9 ms |
| 64 | 8,206 | 7.8 ms |
| 1,024 | 46,138 | 22.2 ms |

This is the result of 2027-01-01 on an Apple M1 Pro, with records of 300 bytes. The memory must hold the store.

## Use PostgreSQL

Use it for more than one server. Make [the role and the two databases](postgresql.md#connect-a-site), and name them in the host
file in place of the two directories:

```jsonc
{
  "listen": "[::]:443",
  "certificate": { "chain": "/etc/rsauthnz/fullchain.pem", "key": "/etc/rsauthnz/privkey.pem" },
  "keys": "/var/lib/rsauthnz/keys",
  "audit": "365d",

  "store": {
    "host": "db.example.com",
    "database": "auth",
    "user": "auth",
    // A private file that holds only the password.
    "passwordFile": "/etc/rsauthnz/store-password",
    // The largest error of the clock of this database, with a margin.
    "clockBound": "50ms",
  },

  // Another cluster with its own backups. The default of "port" is 5432.
  "journal": {
    "host": "journal.example.com",
    "port": 5432,
    "database": "auth_journal",
    "user": "auth",
    "passwordFile": "/etc/rsauthnz/journal-password",
  },

  // The certificate authorities of both, in PEM. The default is the list of the operating system.
  "databaseRoots": "/etc/rsauthnz/databases.pem",
}
```

- Give each server the same two files, and a copy of the directory `keys` of the first one. After a
  [new issuer key](custody.md#rotate-the-issuer-key), copy it again: within one day after a routine rotation, and at once after
  an emergency.
- Sites with different domains can share the two databases.

## Operate the site

| To do | Command |
| --- | --- |
| [Restore a backup](restore.md#restore-the-store) | `rsauthnz-site restore site.jsonc host.jsonc backup` |
| [Replace a lost journal](restore.md#replace-a-lost-journal) | `rsauthnz-site replace-journal site.jsonc host.jsonc` |
| [Upgrade the store](upgrade.md), when each server has the new release | `rsauthnz-site upgrade host.jsonc` |
| [Move the site](export.md#use-the-site-program), such as from a directory to PostgreSQL | `rsauthnz-site move site.jsonc host.jsonc new.jsonc` |
| [Replace lost keys](custody.md#replace-lost-keys) | `rsauthnz-site replace-keys site.jsonc host.jsonc` |

The site serves during an upgrade. Stop each server before the other commands.

Back up two things:

- **The store.** Copy the file `store` from the directory of the store, also while the site serves. This one file is a complete
  backup. For PostgreSQL, use the backups of the store database.
- **The keys.** Copy the directory `keys` after the first start and after each new issuer key. Keep this copy as a secret, apart
  from the backups of the store.
