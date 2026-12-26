# Connect a CLI

A person connects a CLI to their account in the browser, with a passkey. The CLI makes its own key, and proves that key at
each call. A stolen credential gives nothing without the key, and a captured call cannot repeat.

[Run the native CLI example](native-cli-example.md) first to see the whole flow. For a tool that administers one host with
no site, see [Open a local authority](local-authority.md).

## Prepare the site

1. Give the site an [issuer key](custody.md#give-a-custody-to-a-site) with `.issuer(custody)`.
2. Serve an approval page, such as `/cli`. It takes the code from its address, or from a form, and shows the request:

   ```js
   import { cliApprove, cliDecline, cliRequest } from '/rsauthnz.js';

   const cli = await cliRequest(code);
   details.textContent = `${cli.name} asks to act for ${cli.account}. Key: ${cli.fingerprint}`;
   approve.onclick = async () => {
     const { redirect } = await cliApprove(code, cli.accountId);
     if (redirect) location.href = redirect;
   };
   decline.onclick = () => cliDecline(code);
   ```

Anyone can send a person the code of their own CLI. So ask the person to compare the key with the one in their terminal, and
to approve only a CLI that they started. When `cli.loopback` is false, the CLI can run on any computer. Then show a warning.

## Enroll the CLI from a browser

The CLI sends CBOR arrays to the site. The [route set](../../rsauthnz-http/src/routes.rs) gives the form of each one. The
[example](../../examples/native-cli/src/browser.rs) has this code, with its time limits and the recovery of a lost answer, so
start from a copy of it.

1. Make a key in the [custody](#select-the-custody-of-the-cli-key) of the computer.
2. Listen on `127.0.0.1` at a free port. Send `POST /cli/enroll` with the name of the computer, the public key, and the
   address of the listener. The answer holds a user code and a device code.
3. Open `/cli?code=<user code>` in the browser, and show the SHA-256 fingerprint of the key.
4. After the approval, the browser brings a one-use code to the listener. Answer that request, and close the listener.
5. Send `POST /cli/poll` with the three codes. Save the account and the serial from the answer.
6. Send `POST /cli/finish`, and save the credential from the answer. It is not a secret, and it is valid for 365 days.

When the browser is on another computer, for example over SSH, send `null` in place of the address. Show the user code, and
poll every 5 seconds. Use this only when the CLI has no browser, because it lets a person approve the CLI of another person
by mistake.

A request ends after 10 minutes, or after 5 wrong user codes.

## Make a call

```rust
let signed = Value::Array(vec![Value::Text("/deploy"), Value::Text("staging")]);
let call = Call::new(challenge, operation, &signed, Limits::default())?;
let site = auth::audience();
let proof = credential::prove(&custody, &key, &credential, &site, call.binding(), now, &mut random).await?;
```

Send `POST /deploy` with the CBOR array `[credential, proof, challenge, operation, "staging"]`. The operation is an identity
that you make for this call, such as 32 random bytes.

The first challenge comes from `POST /cli/challenge`, and is valid for 60 seconds. A CLI has one open challenge, so make one
call at a time.

In your application, one call admits the CLI:

```rust
let (admitted, target) = routes.cli(&request).await?;
let person = admitted.subject();
let next = admitted.next().to_bytes();
```

The proof names the path and the input, so a call refuses at another route. Check what the person can do with
`routes.auth().check(admitted.evidence(), &action, &resource)`, as for [a person](authorization.md#check-a-person). Give
`next` to the CLI in the answer, and its next call needs no other request.

## List and disconnect a CLI

`GET /clis` gives the CLIs of the signed-in person, each with its name, key fingerprint, and end. `POST /clis/disconnect` with
`{"serial":…}` ends one. It needs a sign-in in the last 5 minutes. A [recovery of the account](recovery.md) ends each CLI.

## Select the custody of the CLI key

Give [`credential::prove`](../../src/credential/mod.rs) one of these. The key never leaves it:

| Computer | Custody |
| --- | --- |
| A Mac with a Secure Enclave | `EnclaveCustody`. It shows no dialog |
| Another Mac | `KeychainCustody`, or `FileCustody` for a CLI with no user session |
| Linux or Windows | `FileCustody`, in a directory that only the user can read |

[Hold keys in custody](custody.md#select-a-custody) compares them, and also gives the TPM of a Linux host.

## When a call or an enrollment fails

| What happened | What the CLI does |
| --- | --- |
| No answer to `/cli/enroll` | Starts again |
| No answer to `/cli/finish` | Sends `/cli/credential` with the saved account and serial, and the public key |
| No answer to a call | The call can have run. Read the state of your application before you send another one |
| `restart` | Asks for a new challenge, and makes a new call. A [restore](restore.md) of the site also ends each challenge |
| `refuse` at each call | Connects again. The person disconnected the CLI or recovered the account, or the credential ended |

## Without `Auth`

[`rsauthnz::local`](../../src/local/mod.rs) gives the same operations for one authority, and
[`rsauthnz::cli`](../../src/cli/mod.rs) has an example of the calls. Limit the rate of enrollment requests, because they
authenticate no one.
