# Run the native agent example

The native agent example is a regional health record on [axum](https://docs.rs/axum/0.8.9). A nurse of North General
enrolls a ward agent that runs on the computer of the nurse. The nurse grants it the actions of the record on one ward
until the end of the shift. The agent then works through each presentation profile:

- It streams the vital signs of the ward over one TLS connection to the bedside port of the record. It signs once
  when the connection opens: a native session ([Authenticate an agent on a TLS connection](native-sessions.md)).
- It records doses and reads the chart with signed requests ([Sign the requests of an agent](http-signatures.md)).
- A clinical assistant, an OAuth client that holds no key, reads the chart with an access token that the nurse
  approves ([Issue access tokens to an MCP client](bearer-bridge.md)).

Each entry of the chart names the agent and the nurse apart. A revocation, the end of the shift, or a ward that the
grant does not name stops the agent at its next request, also in the middle of a stream. The patients are synthetic.
The example claims no compliance with a regulation of health data.

The record is on the short path: one `Auth` and its [route set](http-binding.md#the-route-set), and
`auth.native_session` with `auth.native_agent` on the bedside port. It keeps each account, grant, and chart entry in
memory, so a restart of the record loses them. Its site secret and its issuer key stay in file custody in
`.rsauthnz-health-record` in your home directory. The agent keeps its key and its identity in `.rsauthnz-ward-agent`
in your home directory.

## The actions of the record

| Action | Resource | Profile of the agent |
| --- | --- | --- |
| `ehr:chart.read` | A ward, such as `ehr:north-general/ward-4b` | A signed `GET /chart?ward=…`, or a bearer token of the assistant |
| `ehr:vitals.record` | A ward | A reading on the bedside port |
| `ehr:dose.record` | A ward | A signed `POST /doses` |

The policy of the record gives each account the three actions on the wards of North General: `north-general/ward-4b`
and `north-general/ward-5a`. The ward `south-regional/ward-1` is of another hospital, so each grant and each request on
it refuses.

## Before you start

- A checkout of the repository and the toolchain that `rust-toolchain.toml` pins.
- The HTTPS setup of [Use HTTPS on localhost](web-example.md#use-https-on-localhost): a certificate for `localhost`
  that your browser trusts, and `socat` with OpenSSL. The bearer bridge needs an `https` origin.
- OpenSSL, for the certificate of the bedside port. The commands below ran with OpenSSL 4.1.1.
- A browser with a passkey provider.
- On Linux, a synchronized clock: the record and the agent refuse to start with a clock that has no bound. On macOS
  and Windows, the bound of the clock is 1 second.
- No `.rsauthnz-ward-agent` directory from an earlier run: an enrollment makes a new one.

## Make the certificate of the bedside port

The bedside port ends TLS itself, with the hybrid key exchange `X25519MLKEM768` only. The agent trusts the root that
you give it. Make a root and a certificate for `localhost` in DER, in a new directory:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 30 \
  -subj /CN=bedside-root -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout bedside.key -out bedside.csr -subj /CN=localhost
printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > bedside.ext
openssl x509 -req -in bedside.csr -CA ca.pem -CAkey ca.key -out bedside.pem -days 30 -extfile bedside.ext
openssl x509 -in ca.pem -outform DER -out ca.der
openssl x509 -in bedside.pem -outform DER -out bedside.der
openssl pkcs8 -topk8 -nocrypt -in bedside.key -outform DER -out bedside.key.der
```

The record takes `bedside.der` and `bedside.key.der`. The agent takes `ca.der`.

## Run the example

Run each `cargo` command from the root of the repository. Give the paths of the certificate files.

1. Start the TLS listener of the pages in a terminal, from the directory of `localhost.pem`. It sends each request on
   port `8445` to the record:

   ```sh
   socat 'OPENSSL-LISTEN:8445,bind=127.0.0.1,reuseaddr,fork,max-children=16,cert=localhost.pem,key=localhost.key,verify=0' 'TCP4:127.0.0.1:8095'
   ```

2. Start the record in a second terminal:

   ```sh
   cargo run --locked -p native-agent --bin health-record -- bedside.der bedside.key.der
   ```

   It prints `Serving https://localhost:8445 through 127.0.0.1:8095, and the bedside port 127.0.0.1:8446.` and serves
   until you stop it with Ctrl-C.
3. Open `https://localhost:8445`. Sign up with a name and a passkey.
4. In a third terminal, enroll the agent:

   ```sh
   cargo run --locked -p native-agent --bin ward-agent -- enroll
   ```

   The agent prints `Approve the agent with the code …` and the address of the approval page, and opens it in your
   browser. On the page, sign in, check that the fingerprint is the one of your agent, and select
   **Approve this agent**. The browser goes back to the agent, which prints `Enrolled as …`.
5. Reload the page of the record, and select **Grant ward 4B for this shift** for `ward-agent`. A grant needs a recent
   sign-in: select **Sign in with a passkey** first when the page asks for it.
6. Stream vital signs:

   ```sh
   cargo run --locked -p native-agent --bin ward-agent -- vitals ca.der north-general/ward-4b 4b-01
   ```

   The agent prints `Kept pulse 68, SpO2 95.` and one more reading every 2 seconds. Keep it running.
7. In a fourth terminal, record a dose and read the chart:

   ```sh
   cargo run --locked -p native-agent --bin ward-agent -- dose north-general/ward-4b 4b-02 paracetamol 1000
   cargo run --locked -p native-agent --bin ward-agent -- chart north-general/ward-4b
   ```

   The first command prints `Recorded dose` and the 22 characters of the dose identity. The chart gives each reading
   and the dose, each with `"agent"` and `"nurse"`. A chart of `north-general/ward-5a` gets `403`.
8. Select **Add ward 5A** on the page of the record. The agent gets a credential of the new grant at its next
   command, and a chart of `north-general/ward-5a` gets `200`.
9. Connect the clinical assistant:

   ```sh
   cargo run --locked -p native-agent --bin clinical-assistant -- north-general/ward-4b
   ```

   It opens the consent page. Choose the ward, and select **Allow chart reads for this shift**. The browser goes back
   to the assistant, which prints the chart.
10. Select **Revoke access** for `ward-agent`. The stream of step 6 prints
    `The record refused the reading: the agent has no grant` and stops.

The agent signs its first request 32 seconds or more after the start of the record: the memory binding refuses each
signature from before its start plus the skew of an agent and twice the bound of its clock. Steps 3 to 5 take longer
than that.

## Doses and lost replies

A dose is a one-use operation. The agent draws a dose identity of 16 random bytes for each dose, and the record
commits at most one dose for each identity. The commit runs to its end also when the agent stops waiting.

| Answer | What the agent does |
| --- | --- |
| `{"outcome":"recorded"}` | It prints `Recorded dose` |
| A refusal, such as `403` for a ward of another grant, or for a ward whose chart holds 1,024 doses | It prints the status and the body. The dose never commits |
| No answer in 10 seconds, or a lost connection | It prints `The reply was lost. Do not give the dose again.` and the `outcome` command of the dose. It never sends the dose again |

The `outcome` command sends the same dose to `POST /doses/outcome`. The record looks up the operation of the dose and
commits nothing:

```sh
cargo run --locked -p native-agent --bin ward-agent -- outcome DOSE north-general/ward-4b 4b-02 paracetamol 1000
```

| Outcome | Meaning |
| --- | --- |
| `The record has the dose.` | The dose committed once, and the chart shows it |
| `The record refused the dose: it never commits.` | The store has another request with this identity, or a recovery closed it |
| `The outcome is still unknown. Ask the nurse before a new dose.` | No retained outcome establishes the dose. A new dose is a decision of the nurse |

The record itself looks up a commit whose reply the store lost, before it answers
([Outcomes and recovery](transitions.md#outcomes-and-recovery)).

## The bedside protocol

The bedside port carries frames on one TLS stream. A frame is a 4-byte big-endian length, a tag byte, and its payload:

| Tag | From | Payload |
| --- | --- | --- |
| `I` | Record | The 32 bytes of a challenge instance |
| `P` | Agent | A 4-byte length, the credential, and the signature of the agent over `to_be_signed` |
| `N` | Agent | None: a request for a renewal on this connection |
| `V` | Agent | `{"ward","patient","pulse","spo2"}` |
| `A` | Record | None: the proof or the reading is accepted |
| `R` | Record | The text of the refusal. The record then ends the stream |

The record sends an instance after the handshake. A challenge ends 30 seconds after its issue. The record checks the
grant for `ehr:vitals.record` on the ward of each reading before it keeps it. The agent renews the session every 10
minutes with a new credential, because a credential lives 15 minutes. The bedside port keeps at most 64 connections
(`bedside::CONNECTIONS_MAX`), and closes each connection over it at once.

## Run the check

```sh
cargo xtask test -p native-agent
```

The check runs the journeys with the test authenticator of the core in place of a person: the record on a socket,
the bedside port with the public test certificate of rsnetwork, the agent and the assistant over HTTP/2, and the steps
of the pages in process.

- An enrolled agent has no access before a grant. With a grant on ward 4B, a reading on the bedside port and a dose
  enter the chart, each with the agent and the nurse apart. Ward 5A and the ward of another hospital get `403`.
- After the nurse adds ward 5A, the session renews on the same connection, and a reading of ward 5A enters the chart.
  The assistant reads the chart of its approved ward, and gets `403` for another ward.
- A revocation refuses the next reading of an open session with `the agent has no grant`.
- A lost reply of the store at the commit of a dose resolves through the lookup of the record. A lost reply to the
  agent gives an unknown answer, and the lookup finds the dose once. A lookup commits nothing, and a dose that never
  reached the record stays unknown.
- At the end of the shift, an open session refuses with `the deadline of the grant passed`, a signed read gets `403`,
  and a token of the assistant gets `401`.

[Check a host at its limits](host-limits.md#the-agents-of-the-health-record) gives one flood run for each profile of
the agent: forged signatures, forged tokens, and forged native sessions.

## Support

The journeys of `cargo xtask test -p native-agent` pass on macOS arm64, and on Ubuntu 26.04 x86_64 and aarch64, each with glibc and with musl. A run of the binaries with a person, a
browser, and a passkey provider is not recorded yet. A start of `health-record` with the certificate of this page
passed on macOS arm64: OpenSSL 4.1.1 verified the chain for `localhost`, and the handshake negotiated
`X25519MLKEM768`. The agent side of that certificate ran in no check.

## Clean up

Stop the record, the agent, and `socat` with Ctrl-C. To enroll a new agent, remove `.rsauthnz-ward-agent` in your
home directory. To start the record with a new site secret and issuer key, remove `.rsauthnz-health-record`, or give
another directory: `cargo run --locked -p native-agent --bin health-record -- bedside.der bedside.key.der DIRECTORY`.
