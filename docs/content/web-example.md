# Run the web example

The web example is a web application on [axum](https://docs.rs/axum/0.8.9). It builds one `Auth` and mounts its
[route set](http-binding.md#the-route-set), as the [quickstart](quickstart.md) does, and adds the status call of a CLI
on the same `Auth`. A person signs up with a passkey, signs in, names, adds, and removes passkeys, ends
sessions, invites a new account, and recovers the account with a code. A person can also approve a native CLI. The page calls the server through the [browser
adapter](browser-adapter.md).

The [Keycloak journey](#sign-in-with-keycloak) links a provider to a passkey account.

The code of the example is in `examples/web/`: `src/lib.rs` holds `router` and `App`, and `www/` holds the pages. To
start a server of your own, start from the code of the [quickstart](quickstart.md#the-server).

The server keeps accounts, sessions, and CLI bindings in memory. A server restart ends them.
The CLI issuer key stays in file custody. The default key directory is `.rsauthnz-web-example` in your home directory.
To select another key directory, give its path after `--`. Use a new directory outside the checkout. The server makes
it:

```sh
cargo run --locked -p web -- "$HOME/rsauthnz-web-keys"
```

With HTTPS, `--https` comes first: `cargo run --locked -p web -- --https "$HOME/rsauthnz-web-keys"`.

## Run the example

You need a checkout of the repository and the toolchain that `rust-toolchain.toml` pins. Run it from the root of the
repository:

```sh
cargo run --locked -p web
```

The server prints two lines and serves until you stop it:

```text
Serving http://localhost:8080. The store is in memory: a restart of this process loses each account.
Stop the server with Ctrl-C. It first completes each request that it took.
```

Ctrl-C starts the shutdown. The server takes no new connection and sends the response of each request that it took.
Then the process exits with status 0.

Open `http://localhost:8080` in a browser with a passkey provider. The relying party ID is `localhost`.
The session requires a `Secure`, host-only cookie named `__Host-session`. Safari 27.2 omitted this cookie on HTTP after a successful passkey sign-in.
Use the HTTPS setup below for Safari.

For a few seconds after the start, the sign-in options answer `503` with `Retry-After`: the store accepts no
challenge from before its start. The browser module asks again by itself. Other requests serve during this wait.

If you cancel sign-up in the passkey provider, you can use the same name again.
The first completed registration claims the name. Sign in with that passkey to open your first session.

The name field of **Sign in** only lets the provider offer its passkeys as autofill. **Sign in with a passkey** does not
read it: the passkey that you select gives the account.

A signed-out page reads `GET /account`, which answers `403`. The browser console shows this request as an error. It is
the normal signed-out answer.

## Use HTTPS on localhost

Safari 27.2 omits the session cookie on HTTP, so it needs HTTPS. Headless Chrome 159 kept the cookie on HTTP. Firefox
ran only over HTTPS. The steps are for macOS. You need:

- OpenSSL 3 or later. Check with `openssl version`. The `openssl` of macOS is LibreSSL 3.3, which signs with SHA-1,
  and browsers refuse that certificate. Homebrew installs OpenSSL with `brew install openssl`. The commands below ran
  with OpenSSL 4.1.1.
- `socat` with OpenSSL support, for local TLS. Homebrew installs it with `brew install socat`.

1. Make a root and a certificate for `localhost` in a new directory outside the checkout:

   ```sh
   mkdir "$HOME/rsauthnz-tls" && cd "$HOME/rsauthnz-tls"
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout root.key -out root.pem -days 30 \
     -subj /CN=rsauthnz-localhost-root -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
   openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout localhost.key -out localhost.csr -subj /CN=localhost
   printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > localhost.ext
   openssl x509 -req -in localhost.csr -CA root.pem -CAkey root.key -out localhost.pem -days 30 -extfile localhost.ext
   ```

2. Trust the root for TLS in your login keychain. macOS asks for your password:

   ```sh
   security add-trusted-cert -r trustRoot -p ssl -k "$HOME/Library/Keychains/login.keychain-db" root.pem
   ```

3. Start the listener from the same directory.

   ```sh
   socat 'OPENSSL-LISTEN:8443,bind=127.0.0.1,reuseaddr,fork,max-children=16,cert=localhost.pem,key=localhost.key,verify=0' 'TCP4:127.0.0.1:8081'
   ```

4. In another terminal, start the example from the repository root.

   ```sh
   cargo run --locked -p web -- --https
   ```

5. Open `https://localhost:8443`. When enrolling the native CLI, use port `8081`. Its approval link opens the HTTPS page,
   with its code. After the approval, the HTTPS page sends the browser to the loopback address of the CLI.

The browser verifies the server certificate. The listener accepts connections on loopback and does not require a client certificate.

When you finish, stop both processes. Then remove the trust, the root from the keychain, and the keys. macOS asks for
your password again:

```sh
cd "$HOME/rsauthnz-tls"
security remove-trusted-cert root.pem
security delete-certificate -c rsauthnz-localhost-root "$HOME/Library/Keychains/login.keychain-db"
cd && rm -r "$HOME/rsauthnz-tls"
```

## Approve a CLI

Start enrollment in the terminal. The CLI opens `/cli` with its code in the address, and the page reviews the request
at once. You can also select **Connect a CLI** on the account page and enter the code. For a CLI that listens on the
loopback interface, the approval sends the browser to that CLI with its one-use redirect code. For a CLI with
`--device-code`, the page warns that it finishes without the browser.
Review the account, device name, and key fingerprint. Approval requires passkey verification within five minutes.
If the account changes after review, review the request again. [Connect a CLI to your account](native-cli-example.md#connect-a-cli-to-your-account).
A review and an approval each commit a check of the user code. A wrong code answers `{"recovery":"restart"}` and shows
nothing of the request. After 5 wrong codes, the request is locked, and the CLI starts again.

## The steps

Each browser change uses a same-origin `POST` with a JSON body. The router reads the body within `BODY_BYTES_MAX` (16 KiB),
and the handler checks it with `site.json_change` or `site.check_change` before other work. The route set serves the
account and CLI steps. The example serves the status call of a CLI with `auth.admit_cli`. It gives its policy of
invitations to the builder (`.authorization(policy)`), and the first build writes the record of the policy version. One
file custody keeps the site secret and the issuer key of the CLI (`.issuer(custody)`).

| Step | Routes | Operations |
| --- | --- | --- |
| Sign up | `/sign-up/options`, `/sign-up/finish` | The route set: `auth.sign_up_options` and `auth.sign_up`, which run `rp.start` with `Decision::SignUp`, `rp.finish`, and `registration.propose` ([Register](passkeys.md#register)) |
| Sign in | `/sign-in/options`, `/sign-in/finish` | The route set: `auth.sign_in_options` and `auth.sign_in`, which run `rp.sign_in_read`, `records.verify`, `sign_in.open`, and `opening.release`, then the session cookie ([Sign in](passkeys.md#sign-in)) |
| The account page | `GET /account` | The route set: one session check, then `auth.passkeys`, `auth.list`, and `auth.retired`. The response gives the data of `signalRenamed` and `signalAccepted`: `rpId`, `userId`, `name`, `displayName`, and the `id` of each passkey. When the site retired an algorithm, the page names it, marks each passkey of it, and states that a person whose authenticators offer only retired algorithms can recover but cannot add a passkey ([Retire a broken algorithm](algorithm-retirement.md)) |
| Rename the account | `/account/rename` | The route set: `auth.rename_account`, which runs `rp.rename_account` for a new `name`, with a `Fresh`, and `rp.set_display_name` for a new `displayName` alone, with the session ([Rename an account](accounts.md#rename-an-account)). A name of another account refuses with `Error::Taken` |
| Rename a passkey | `/passkeys/rename` | The route set: `auth.rename_passkey`, which runs `rp.rename`. It needs no fresh user verification |
| Add a passkey | `/passkeys/add/options`, `/passkeys/add/finish` | The route set: `auth.add_passkey_options` and `auth.add_passkey`, which run `rp.start` and `registration.propose` with `Decision::Add` ([Add a passkey](accounts.md#add-a-passkey)) |
| Remove a passkey | `/passkeys/remove` | The route set: `auth.remove_passkey`, which runs `rp.remove` with a `Fresh`. Its commit writes the removal mark of the passkey ([Remove a passkey](accounts.md#remove-a-passkey)) |
| Renew this session | `/sessions/renew` | The route set: `auth.renew` rotates the identifier. The browser receives its replacement cookie after the commit and stays signed in to the same account |
| End a session | `/sessions/revoke` | The route set: `auth.revoke`, with `Revoker::Own` for the session of the request, and `Revoker::Fresh` for another one |
| Invite | `/invitations` | The route set: `auth.invite`, which runs `rp.find` to refuse a name that an account holds, then `authz::check_stored` and `rp.invite` under the policy of the example: each account that signed in with user verification may invite ([Issue an invitation](accounts.md#issue-an-invitation)) |
| Activate an invitation | `/invitation/options`, `/invitation/finish` | The route set: `auth.activation_options` and `auth.activate`, which run `rp.activation_options`, `rp.activate`, and `activation.propose`. The invitation names the account and its name, so the page sends only the invitation value |
| Make a recovery code | `/recovery-code` | The route set: `auth.recovery_code`, which runs `rp.recovery_code` with a `Fresh`. Only the accepted commit gives the code, and the page shows it once |
| Recover | `/recover/options`, `/recover/finish` | The route set: `auth.recovery_options` and `auth.recover`, which run `rp.recovery_options`, `rp.recover` with `Methods::End`, and one `attempt.propose` ([Recover](recovery.md#recover)) |
| Review, approve, or decline a CLI | `/cli`, `/cli/request`, `/cli/approve`, `/cli/decline` | The page `/cli` of the example, with the route set: `auth.cli_request`, `auth.cli_approve`, and `auth.cli_decline`. Each commits a check of the user code. `authority.request` shows the device after its commit. `authority.approve` checks fresh verification and commits the approval. For a loopback request, the answer is `{"redirect":"<address>"}`, and the page goes there. |
| Pair an agent | `/agents/offer` | The route set: `auth.agent_offer`, which runs `agents.offer` with a `Fresh`. Only the accepted commit gives the pairing code, and the page shows it once. The agent sends it to `/agents/pair` ([Pair a remote agent](agent-enrollment.md#pair-a-remote-agent)) |
| The agents | `GET /agents`, `/agents/revoke` | The route set: `auth.agents`, which runs `grants.list`. The page marks each agent with no grant with "No access", and its Remove button runs `auth.revoke_agent` ([The active-access page](grants.md#the-active-access-page)) |
| Review, approve, or decline an agent | `/agent`, `/agents/request`, `/agents/approve`, `/agents/decline` | The page `/agent` of the example: `auth.agent_request` gives the verified workload first, the name as the claim of the agent, and the time and route of the request. For an agent-shown code, the page asks whether the person started the request on another device. Approve and Decline have the same weight. The example does not turn on the agent-shown code, so only a loopback request reaches this page |
| Sign out | `/sign-out` | The route set: `auth.sign_out`, and the cookie ends |

A sensitive change, such as a removal, a new code, a new account name, or the end of another session, needs a fresh
user verification: a sign-in with user verification at most 5 minutes old. After it, the server answers `403` with
`{"recovery":"verify"}`, and the page shows **Sign in with a passkey**. That sign-in replaces the session, and then the
page makes the change again.

Each passkey has a name: the name that you gave it, else its provider, else the browser and the day of its
registration. When two passkeys have the same name, the page adds the time of each registration, in UTC. **Remove**
asks for confirmation. A removal ends no session: the sessions that the passkey opened stay open until you end them
under **Sessions**. The **last active** time of a session is its last use within half the idle time, so a request does
not change it each time.

At each load of the account, also after each sign-in, the page calls `signalRenamed` and `signalAccepted` with the
data of `/account`. Thus a provider on another device learns a rename or a removal at the next sign-in there. After
the removal of a passkey, the page also calls `signalDeleted`. After a rename of a passkey, it makes no Signals call: a
provider keeps its own label of a passkey.

A sign-in with a removed passkey, such as from a provider that no call reached, gets `410` with
`{"recovery":"forget"}`. `signIn` of the browser module then calls `signalDeleted` for it, and the page asks for a
sign-in with another passkey.

A recovery ends each earlier passkey with no removal mark ([Recover](recovery.md#recover)). A sign-in with such a
passkey gets `403` with `{"recovery":"refuse"}`, and the page asks for another passkey or a recovery. The provider
keeps the passkey: remove it in the provider.

## Limits

The example builds one `Auth` with `DRIVERS` (2) commit drivers. A read, such as the account page or a session check,
takes no driver. A commit takes one driver, and a sign-in holds its driver while it verifies its signature. A request
that finds no free driver waits in one queue. The pages, the browser module, and the sign-in options need no driver.
A request over a limit gets its refusal before the store does work for it.

| Limit | Value | Over the limit |
| --- | --- | --- |
| Request body (`BODY_BYTES_MAX`) | 16 KiB | `413` on the request path |
| Commit drivers (`DRIVERS`) | 2: the most commits, and the most sign-in verifications, at one time | The request waits in the queue |
| Requests that wait for a driver (`PENDING_MAX`) | 64 | `503` at once |
| Places of one credential among the waiting and running sign-ins (`SHARE_MAX`) | 8 | `503` at once |
| Commits (`COMMIT_INTERVAL`, `COMMIT_BURST`) | 20 each second, after a burst of 100 | `503` before the store does work for the commit |
| Sign-ups that wait for their finish | Pending registrations in the store, each for `REGISTRATION_LIFETIME` (300 seconds). The commit budget gives at most 6,100: a burst of 100, then 20 starts each second | `503` at the commit budget |
| Expiry (`auth::EXPIRY_INTERVAL`, `auth::EXPIRY_BATCH`) | At most one pass each second, at most 256 ended records of each kind. The next request that takes a driver runs it first | The next pass continues |
| Audit and outcome records (`RETENTION`) | 1 hour | The expiry pass removes them |

The directory of accounts is in the store, so the number of accounts is a limit of the store, not of the example. The
commit budget bounds the rate of sign-ups: one sign-up is two commits, so at most 10 each second. The memory binding
keeps each account until a restart.

An overload answer is `503` with `Retry-After: 1` and the body `{"recovery":"restart"}`. Nothing committed, so the
client can send the request again. The page shows "The server is busy. Try again in a moment."

The share of a credential keeps places free during a flood of sign-ins with one passkey. A person with many
registered passkeys can still fill the queue.

The commit budget and the account bound are for the whole site. One account that signs in faster than the budget
delays the sign-ins of the other accounts.

A store that does not answer holds each driver that waits for it. Each later commit waits in the queue, up to the 64
places, and the next one gets `503`. The pages and the sign-in options still serve.

The server runs on a Tokio runtime with a worker for each core (`web::runtime`). A sign-in verifies on the worker that
runs it, so at most `DRIVERS` workers verify at one time, and the others serve the connections.

The example sets no bound on connections or on the time to read the request headers. Put a server or a proxy with
such bounds in front of a host that the public can reach.

## Failures and recovery

The native CLI sends CBOR to `/cli/enroll`, `/cli/poll`, `/cli/finish`, `/cli/credential`, and `/cli/challenge` of the route set, and to `/cli/status` of the example.
These routes take `POST` requests on loopback. The device code stays in the request body. A signed proof admits the `status` call.

Browser handlers return `rsauthnz_http::Problem` when the request fails. An ended session clears the session cookie on the account page.
On the CLI approval page, an absent or ended session asks for fresh sign-in. [HTTP problem responses](http-binding.md#return-a-problem).

After a commit whose response is lost, the driver starts again and recovers the operation (`Driver::commit`). Sign-in,
renewal, and recovery then return the session cookie for a proved commit. A start of a ceremony has no options in the
receipt of a recovery, so it answers `{"recovery":"restart"}`. A proved absence answers `{"recovery":"restart"}`, and
an outcome that stays unknown answers `{"recovery":"check"}` ([Lost responses](http-binding.md#lost-responses)).

## The mount on axum

The `router` function mounts the pages, the routes of the example, and the route set. The `serve` function serves them
until its shutdown future completes. The router performs these steps.

1. Serve each page of the example at its path.
2. For each other path, read the body with `axum::body::to_bytes`. Return `Refusal::BodyBytes` if it exceeds
   `BODY_BYTES_MAX`.
3. Give the `http::Request<Bytes>` to `App::serve`. A route of the example runs its handler. Each other path goes to
   `routes.serve`.
4. Convert the response with `response.map(Body::from)`.

`App::new` takes each store that implements `web::Binding`: the storage contract, and the response of the
application as a `Send` future. The language proves that a future is `Send` for a named binding only, so each binding
names it in one line. The binaries give it the memory binding. CLI credential issuance also reads the issuer key from
file custody, and the `Auth` keeps its site secret in the same key directory. [Write a storage binding](storage-binding.md).

## Sign in with Keycloak

This [journey](../../examples/web/tests/journey/keycloak.rs) links a provider to a passkey account. It starts a
temporary Keycloak 26.8.2 realm in Docker and drives the router in process. A form client completes the pages of
Keycloak, so you need no browser and no developer account.

1. Prepare Docker, Python 3.10 or later, and OpenSSL 3 or later. On Linux, use a disposable host with `sudo -n docker`.
   On macOS, start Docker Desktop. The macOS path has no recorded run.
2. Keep the loopback port 8443 free, and run one provider example at a time.
3. Run the journey from the root of the repository:

   ```sh
   cargo xtask test -p web --test journey --run-ignored only -E 'test(keycloak::)'
   ```

| Step | Result |
| --- | --- |
| Register a passkey for `alice@example.invalid`, and sign in with it | The owner has a session |
| Sign in with the same verified email at Keycloak | The site refuses the identity. It makes no link and no session |
| Call `/provider/link` from the session of the owner, and complete the [callback](provider-sign-in.md#handle-the-callback) | The account has a link to the issuer and the subject |
| Sign in with Keycloak in a second browser | Both sessions open the same account |
| End the session at Keycloak | The [signed logout](provider-sign-in.md#accept-a-signed-logout) ends the provider session. The session of the passkey stays |
| Lose the reply of the store to one more sign-in | The site looks up the outcome, and the browser gets its session. The audit log has one new sign-in |

For your own provider, give `App::build` an `Auth` builder with its registration.
After an interrupted run, remove the container that `docker ps -a --filter name=rsauthnz-keycloak-` shows.

## Check the example

```sh
cargo xtask test -p web
```

The tests drive the routes in process with the responses of the test authenticator of the core: each step of the
journey, the rename of an account, a commit whose response is lost, a request of another site, and a change after the
verification window.
One test serves the router on a loopback port and sends the same request over HTTP/1.1 and HTTP/2.

The limit tests use a store that does not answer until the test releases it. They check the queue, the share of a
credential, the commit budget, and the expiry pass. One test stops the server with a request in flight: the request
gets its response, and then the server stops.

The command skips the [Keycloak journey](#sign-in-with-keycloak) and four load tests.
[Check a host at its limits](host-limits.md) gives the commands, the bounds, and the results of the load tests.

## Check a browser and passkey provider

1. Start the TLS listener above. Use the provider example as its backend with a new issuer directory.

   ```sh
   cargo run --locked -p web --example providers -- --https "$HOME/.rsauthnz-provider-issuer"
   ```

2. Open `https://localhost:8443/run` in the browser you want to check. Use the prefilled test name.
3. Select **Make a passkey**. Record the provider you choose and the verification method it requests.
4. After the provider confirms, select **Sign in with a passkey**. Check the account and current session.

The terminal prints the offered algorithm identifiers and the algorithm of the credential that the provider returns.
It also shows the server result and whether each browser signal completed. Check the provider to confirm a rename or removal.
Keep the server running across browsers to use the same accounts. Remove your test passkeys from the provider when you finish.

## Support

| Profile | Evidence |
| --- | --- |
| macOS aarch64, HTTP/1.1 and HTTP/2 | The tests pass |
| Linux x86_64, glibc and musl (Ubuntu 26.04) | The tests passed before the move to `Auth`. Not run yet on `Auth` |
| Windows x86_64 | Not run yet |
| Chrome, Edge, and Firefox on Windows, with Windows Hello | Postponed: not run, so no claim |
| Chrome 159.0.8154.59 on macOS 27.2.1 (aarch64), over HTTPS | Apple Passwords with Touch ID (synced) and the Chrome profile (on this Mac only), 2026-12-11. Sign-up, sign-in, a canceled add, passkey autofill, an added passkey, the end of another session, an invitation, the native CLI approval and its signed `status`, and a recovery passed. The page named each passkey by its provider. A sign-in with a passkey that Safari removed answered `forget`, and Chrome sent the unknown-credential signal. Conditional creation refused. Chrome offered no Google Password Manager: no claim |
| Safari 27.2 (22625.2.8.11.9) on macOS 27.2.1, over HTTPS | Apple Passwords with Touch ID, 2026-12-11. Sign-up, sign-in, a canceled add (no second provider offered), passkey autofill, a rename of the account, a renewal, and a removal of a passkey by name passed. Conditional creation refused |
| Firefox 162.0 on macOS 27.2.1, over HTTPS | Apple Passwords with Touch ID, 2026-12-11. Sign-up, sign-in, a canceled add, passkey autofill, and the activation of an invitation passed. Firefox has no conditional creation and no Signals calls: the page uses **Add a passkey** |
| Each browser above | Each registration offer listed ML-DSA-65 (`-49`) first, no browser refused it, and each provider chose ES256 (`-7`) |

A host with persistent accounts needs its own storage binding.
