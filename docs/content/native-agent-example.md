# Run the native agent example

The native agent example is a regional health record. A nurse enrolls a ward agent that runs on the computer of the nurse, and
grants it one ward until the end of the shift. The agent then uses each way to present its identity:

- It streams vital signs over one TLS connection, and proves its key once ([Native sessions](native-sessions.md)).
- It records doses and reads the chart with [signed requests](http-signatures.md).
- A clinical assistant, an OAuth client with no key, reads the chart with an [access token](bearer-bridge.md) that the nurse
  approves.

Each entry of the chart names the agent and the nurse apart. The patients are synthetic, and the example claims no compliance
with a regulation of health data.

The record keeps its accounts, grants, and chart in memory. Its site secret and its issuer key are in
`.rsauthnz-health-record` in your home directory. The key of the agent is in `.rsauthnz-ward-agent`.

## Before you start

- The HTTPS setup of [Use HTTPS on localhost](web-example.md#use-https-on-localhost): `localhost.pem`, `localhost.key`, and
  `socat`.
- OpenSSL, and a browser with a passkey provider.
- On Linux, a synchronized clock.

## Make the certificate of the bedside port

The bedside port is the TLS server of the ward agent, with the key exchange `X25519MLKEM768` only. Make a root and a certificate
for `localhost` in a new directory:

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

## Run the example

Run each `cargo` command from the root of the repository, with the paths of the certificate files.

1. Start the TLS listener of the pages in a terminal, from the directory of `localhost.pem`:

   ```sh
   socat 'OPENSSL-LISTEN:8445,bind=127.0.0.1,reuseaddr,fork,max-children=16,cert=localhost.pem,key=localhost.key,verify=0' 'TCP4:127.0.0.1:8095'
   ```

2. Start the record in a second terminal:

   ```sh
   cargo run --locked -p native-agent --bin health-record -- bedside.der bedside.key.der
   ```

   It prints `Serving https://localhost:8445 through 127.0.0.1:8095, and the bedside port 127.0.0.1:8446.` and serves
   until you stop it with Ctrl-C.
3. Open `https://localhost:8445`, and make an account with a name and a passkey.
4. In a third terminal, enroll the agent:

   ```sh
   cargo run --locked -p native-agent --bin ward-agent -- enroll
   ```

   The agent prints its code, the address of the approval page, and `Key fingerprint …`, and it opens the page in your
   browser. Compare the key on the page with the one in the terminal. Select **Allow** for the three actions of Ward 4B,
   and the end of the access **in 12 hours**. Then select **Approve**. The browser goes back to the agent, which prints
   `Enrolled as …`.
5. Stream vital signs:

   ```sh
   cargo run --locked -p native-agent --bin ward-agent -- vitals ca.der north-general/ward-4b 4b-01
   ```

   The agent prints `Kept pulse 68, SpO2 95.` and one more reading every 2 seconds. Keep it running.
6. In a fourth terminal, record a dose and read the chart:

   ```sh
   cargo run --locked -p native-agent --bin ward-agent -- dose north-general/ward-4b 4b-02 paracetamol 1000
   cargo run --locked -p native-agent --bin ward-agent -- chart north-general/ward-4b
   ```

   The first command prints `Recorded dose` and the 22 characters of the dose identity. The chart gives each reading
   and the dose, each with `"agent"` and `"nurse"`. A chart of `north-general/ward-5a` gets `403`.
7. On the page of the record, select **Change** for `ward-agent`, and **Allow** for the actions of Ward 5A. Then select
   **Give this access**. The agent gets a credential of the new grant at its next command, and a chart of
   `north-general/ward-5a` gets `200`.
8. Connect the clinical assistant:

   ```sh
   cargo run --locked -p native-agent --bin clinical-assistant -- north-general/ward-4b
   ```

   It opens the consent page. Select **Allow** for the chart of Ward 4B, and then the button **Allow**. The browser goes
   back to the assistant, which prints the chart.
9. Select **Change** for `ward-agent`, and then **End the access**. The stream of step 5 prints
   `The record refused the reading: the agent has no grant` and stops.

The record refuses a signed request in the first 32 seconds after its start. Steps 3 and 4 take longer than that.

## A lost answer

The agent draws an identity for each dose, and the record commits at most one dose for each identity. When no answer comes, the
agent prints `The reply was lost. Do not give the dose again.` and an `outcome` command. Run that command:

| It prints | Meaning |
| --- | --- |
| `The record has the dose.` | The dose committed once |
| `The record refused the dose: it never commits.` | The nurse can give a new dose |
| `The outcome is still unknown. Ask the nurse before a new dose.` | Nothing shows whether the dose committed |

## Read the code

- [`site.rs`](../../examples/native-agent/src/site.rs) is the record: one `Auth`, its route set, and the policy.
- [`bedside.rs`](../../examples/native-agent/src/bedside.rs) and [`link.rs`](../../examples/native-agent/src/link.rs) are the
  bedside port and its frames.
- [`agent.rs`](../../examples/native-agent/src/agent.rs) is the ward agent, and
  [`assistant.rs`](../../examples/native-agent/src/assistant.rs) is the clinical assistant.

`cargo xtask test -p native-agent` runs the journeys with a test authenticator in place of a person. It passes on macOS aarch64,
and on Ubuntu 26.04 x86_64 and aarch64, with glibc and with musl. The steps of this guide passed in Chrome 159 on macOS aarch64,
with the virtual authenticator of Chrome. No run with a person and a passkey provider is recorded.

## Clean up

Stop the record, the agent, and `socat` with Ctrl-C. Then remove `.rsauthnz-ward-agent` and `.rsauthnz-health-record` in your home
directory. An enrollment refuses while `.rsauthnz-ward-agent` exists.
