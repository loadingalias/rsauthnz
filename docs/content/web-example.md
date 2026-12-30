# Run the web example

The web example is one site on axum, with each journey of a person: from the sign-up to an agent that orders within a budget. Each
page is one or more [components](components.md). Read [`src/lib.rs`](../../examples/web/src/lib.rs) for the server and its pages, and
[`www/site.js`](../../examples/web/www/site.js) for the access that a person can give. To start your own site, use the
[quickstart](quickstart.md).

## Run the example

In the root of a checkout, run:

```sh
cargo run --locked -p web
```

Open `http://localhost:8080` in a browser with a passkey provider. For Safari, [use HTTPS](#use-https-on-localhost). Stop the server
with Ctrl+C. The accounts, sessions, and CLIs are in memory, so a restart ends them.

The keys of the site stay in `.rsauthnz-web-example` in your home directory. Delete it when you finish. For another directory, give
its path: `cargo run --locked -p web -- "$HOME/keys"`.

| Page | What you do there | Guide |
| --- | --- | --- |
| `/` | Sign up, sign in, manage your account and your agents, and invite a person | [Build an account page](accounts.md), [Grant an agent access](grants.md) |
| `/join` | Make an account from an invitation | [Issue an invitation](accounts.md#issue-an-invitation) |
| `/recover` | Open your account with a recovery code | [Recover an account](recovery.md) |
| `/cli` | Approve a CLI | [Connect a CLI to your account](native-cli-example.md#connect-a-cli-to-your-account) |
| `/agent` | Approve an agent that shows its code | [Enroll an agent](agent-enrollment.md) |
| `/approve` | Approve an order of an agent | [Approve the operations of an agent](operation-approval.md) |

A page with no session asks for the account and gets `403`. The console of the browser shows this normal answer as an error.

## Use HTTPS on localhost

Safari 27.2 keeps no session cookie on HTTP. These steps are for macOS. You need `socat`, and OpenSSL 3 or later, because browsers
refuse a certificate of the `openssl` that macOS has. `brew install openssl socat` installs both.

1. Make a root and a certificate in a new directory outside the checkout:

   ```sh
   mkdir "$HOME/rsauthnz-tls" && cd "$HOME/rsauthnz-tls"
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout root.key -out root.pem -days 30 \
     -subj /CN=rsauthnz-localhost-root -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
   openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout localhost.key -out localhost.csr -subj /CN=localhost
   printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > localhost.ext
   openssl x509 -req -in localhost.csr -CA root.pem -CAkey root.key -out localhost.pem -days 30 -extfile localhost.ext
   ```

2. Trust the root in your login keychain. macOS asks for your password:

   ```sh
   security add-trusted-cert -r trustRoot -p ssl -k "$HOME/Library/Keychains/login.keychain-db" root.pem
   ```

3. In the same directory, start the TLS listener:

   ```sh
   socat 'OPENSSL-LISTEN:8443,bind=127.0.0.1,reuseaddr,fork,max-children=16,cert=localhost.pem,key=localhost.key,verify=0' 'TCP4:127.0.0.1:8081'
   ```

4. In another terminal, start the example from the root of the checkout, and open `https://localhost:8443`:

   ```sh
   cargo run --locked -p web -- --https
   ```

When you finish, stop both processes. Then remove the trust, the root, and the keys:

```sh
cd "$HOME/rsauthnz-tls"
security remove-trusted-cert root.pem
security delete-certificate -c rsauthnz-localhost-root "$HOME/Library/Keychains/login.keychain-db"
cd && rm -r "$HOME/rsauthnz-tls"
```

## Limits

The example [sets these limits](admission.md#set-the-limits-of-an-auth). A request over a limit gets its answer before the store
does work for it. [Check a host at its limits](host-limits.md) gives the load tests.

| Limit | Value | Over the limit |
| --- | --- | --- |
| Request body (`BODY_BYTES_MAX`) | 16 KiB | `413` |
| Commits, and sign-in verifications, at one time (`DRIVERS`) | 2 | The request waits |
| Requests that wait (`PENDING_MAX`) | 64 | `503` |
| Places of one passkey among them | Half | `503` |
| Commits (`COMMIT_INTERVAL`, `COMMIT_BURST`) | 20 in each second, after a burst of 100 | `503` |
| Audit and outcome records (`RETENTION`) | 1 hour | A pass deletes them |

The example does not limit the connections or the time to read a request. Put a server with such limits in front of a public site.

## Sign in with Keycloak

This [test](../../examples/web/tests/journey/keycloak.rs) links a provider to an account that has a passkey. It starts a temporary
Keycloak 26.8.2 in Docker, and a form client completes the pages of Keycloak. So you need no browser and no developer account.

1. Prepare Docker, Python 3.10 or later, and OpenSSL 3 or later. On Linux, use a disposable host where `sudo -n docker` works.
2. Keep the loopback port 8443 free, and run one provider example at a time.
3. In the root of the checkout, run:

   ```sh
   cargo xtask test -p web --test journey --run-ignored only -E 'test(keycloak::)'
   ```

The test signs in with the same verified email first, and the site refuses it, because an email address never links an account.
Then the person links the provider from the session of the passkey, and both ways open the same account. A sign-out at Keycloak ends
only the session of the provider.

After an interrupted run, remove the container that `docker ps -a --filter name=rsauthnz-keycloak-` shows. The test ran on Linux.

## Check a browser and passkey provider

1. Start the TLS listener of [the HTTPS steps](#use-https-on-localhost), and then the provider example:

   ```sh
   cargo run --locked -p web --example providers -- --https "$HOME/.rsauthnz-provider-issuer"
   ```

2. Open `https://localhost:8443/run`, and use the test name that the page shows.
3. Make an account with this name, sign out, and select **Sign in with a passkey**. Note the provider and how it verifies you.

The terminal shows the algorithm of the passkey, the result of the server, and each signal that the browser sent. When you finish,
delete the test passkeys from the provider, and delete the key directory.

## Support

These browsers ran on macOS 27.2.1 over HTTPS on 2026-12-11, with Apple Passwords and Touch ID. Each one was offered ML-DSA-65
first, and selected ES256. The pages of that day called the [browser adapter](browser-adapter.md). The
[components](components.md#tested-browsers), which call it now, ran with a test authenticator.

| Browser | Passed | Not available |
| --- | --- | --- |
| Chrome 159 | Sign-up, sign-in, autofill, an added passkey, an invitation, a CLI approval, a recovery, and the signal for a removed passkey. Also with the passkeys of the Chrome profile | A passkey with no prompt. Google Password Manager did not run |
| Safari 27.2 | Sign-up, sign-in, autofill, a new name, and the removal of a passkey | A passkey with no prompt |
| Firefox 162 | Sign-up, sign-in, autofill, and an invitation | A passkey with no prompt, and the signals to the password manager |

Windows did not run. The tests of the server pass on macOS aarch64 and on Ubuntu 26.04 x86_64, over HTTP/1.1 and HTTP/2.
