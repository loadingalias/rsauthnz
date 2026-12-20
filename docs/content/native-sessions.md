# Authenticate an agent on a TLS connection

A native agent signs once when it opens a session and once when it renews. Each resource action still needs current authority.
Use `rsauthnz-rsnetwork`: `Tls` wraps a caller-driven `rsnetwork::tls::Stream`, and `Quic` wraps an
`rsnetwork::quic::Connection`. The steps are the same on each. Browser JavaScript has no access to the TLS exporter.

The client needs an agent credential and its composite signing key. The server needs the trusted issuer key and its own audience.
Give both peers the same application profile name, an `Id<Purpose>`.
For TLS and QUIC, set `profile.key_exchange` to `KeyExchangeProfile::Strict` in both `ClientOptions` and `ServerOptions`.
Use `profile.cipher_suites = None` to keep the provider's suite list.
Keep each connection with one principal. [Issue an agent credential](grants.md).

## Establish the session through `Auth`

A server that has an `Auth` with an issuer key and a policy checks the session with the issuer keys of the `Auth`.
The credential is the one that the agent gets from `/agents/credential` for the audience of the site.

1. Complete the TLS 1.3 handshake.
2. Call `Challenge::new(profile, until, random)`, and send the 32 bytes of `challenge.instance()` to the agent.
3. Read the credential and the signature of the agent. Refuse a credential over `credential::MAX_BYTES` and a
   signature over `session_binding::PROOF_BYTES_MAX` before you read them.
4. Open the session, and check each action before its use:

   ```rust
   let session = auth.native_session(challenge, &Tls(&server), &credential, &signature).await?;
   let granted = auth.native_agent(&session, &action, &resource).await?;
   ```

`native_session` refuses with `auth::Error::Credential` for a credential that does not verify, and with
`auth::Error::Native` for a proof that refuses, such as a proof for another connection or after the deadline of the
challenge. After a credential of an issuer key that this server did not load yet, it reads the issuer record once and
checks again. `native_agent` reads the identity, the grant, and the policy at each call. A revocation, the end of the
grant, or a permission that the owner lost refuses the next use with `auth::Error::Grant`. To renew on the same
connection, give `session.renewal(until, random)` to `native_session`, and keep the new session.
[Run the native agent example](native-agent-example.md) shows a server and an agent on the bedside port of a health
record.

## Establish the session with explicit verifiers

1. Complete the TLS 1.3 handshake.
2. On the server, call `Challenge::new(profile, until, random)`. Set an absolute Unix deadline and keep the challenge on this connection.
3. Send the 32 bytes of `challenge.instance()` with the protocol's challenge or greeting.
4. On the client, call `to_be_signed(&Tls(&client), &profile, &instance, credential_bytes, &agent_key)`.
5. Sign the returned 32 bytes with the agent's composite key. Send the credential and the detached signature on this connection.
6. On the server, enforce `credential::MAX_BYTES` for the credential and `session_binding::PROOF_BYTES_MAX` for the signature before buffering them.
7. Verify the credential with `grants.profile(issuer_key, &audience)`. Consume the outstanding challenge with the verified credential and the complete signature.

Make one `SignatureBudget` for each artifact: the credential, and the proof. A composite signature uses the complete
default budget of one artifact.

```rust
let verified = credentials.verify(&credential_bytes, now, &mut SignatureBudget::new(&limits))?;
let session = challenge.verify(&Tls(&server), &verified, &signature, now, &mut SignatureBudget::new(&limits))?;
```

`session.evidence()` identifies the agent and its owner. `session.negotiated()` reports the key exchange and peer certificate authentication separately.
For each action, pass the evidence to `authz::check_agent` with the current time. Enforce the returned scope at each use.
Discard the session when the connection ends. Use `session.renewal(until, random)` to renew on the same connection.
It checks the new credential against the established issuer, audience, agent, and owner.
[Check the request of an agent](authorization.md#check-the-request-of-an-agent).

## Send the proof and read the reply

After writing the complete proof, the client can call `client.finish(instant)`. Drive the stream and keep reading.
The server can process the authenticated `close_notify` before calling `challenge.verify`. It can still send its reply on that stream.
A partial signature or an expired challenge fails. A reset or a transport end without `close_notify` prevents derivation.

Run the loopback example from the workspace. The client sends its proof, closes its TLS write side, and reads the server's reply.

```sh
cargo xtask test -p rsauthnz-rsnetwork -E 'test(a_complete_proof_verifies_after_the_peer_alert_and_the_client_reads_the_reply)'
```

## Bind another transport

Implement `session_binding::Connection` on a trusted connection handle. Derive 32 bytes with `session_binding::LABEL` and the supplied 32-byte context.
Read the negotiated facts and the regular exporter from that same completed handshake. Return the output in `Material`, which clears it on drop.
Refuse early data, unavailable evidence, and a closed local write side. If the transport cannot distinguish authentication instances, require a fresh connection for renewal.
[TLS 1.3 exporters](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5).

## Support

The four loopback TLS tests of `rsauthnz-rsnetwork` run on macOS arm64. They cover a proof after the peer alert and the
reply, a partial proof at the alert, an expired challenge, and a renewal that reuses the initial instance. They also
cover a swapped artifact, key, profile, or connection, and an early-exporter proof. The same four tests pass on x86_64
Linux with musl, on an AWS c8i.2xlarge host with Ubuntu 26.04.

On a QUIC connection over two UDP sockets on loopback, no proof derives before the handshake. After it, a proof for
the instance of the server verifies, a proof that the agent made on another QUIC connection refuses, and a closed
connection derives nothing (`Error::Closed`). A QUIC connection has no half-close, so the server reads the proof
before either end closes. This QUIC test and the four TLS tests pass on macOS arm64, and on Ubuntu 26.04 x86_64 and
aarch64, each with glibc and with musl.

`Auth::native_session` and `Auth::native_agent` run in the journeys of the native agent example on macOS arm64: an
open, a renewal after a change of the grant, a refusal after a revocation, and a refusal at the end of the grant. After a
routine rotation of the issuer key, a server that has not read the new record opens a session with a credential of the
new key.
