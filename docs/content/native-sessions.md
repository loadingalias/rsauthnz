# Authenticate an agent on a TLS connection

A native agent signs once when it opens a session and once when it renews. Each resource action still needs current authority.
Use `rsauthnz-rsnetwork` with a caller-driven `rsnetwork::tls::Stream`. Browser JavaScript has no access to the TLS exporter.

The client needs an agent credential and its composite signing key. The server needs the trusted issuer key and its own audience.
Configure both peers with the same application profile name, an `Id<Purpose>`. Configure TLS with `KeyExchangeProfile::Strict`.
Keep each connection with one principal. [Issue an agent credential](grants.md).

## Establish the session

1. Complete the TLS 1.3 handshake.
2. On the server, call `Challenge::new(profile, until, random)`. Set an absolute Unix deadline and keep the challenge on this connection.
3. Send the 32 bytes of `challenge.instance()` with the protocol's challenge or greeting.
4. On the client, call `to_be_signed(&Tls(&client), &profile, &instance, credential_bytes, &agent_key)`.
5. Sign the returned 32 bytes with the agent's composite key. Send the credential and the detached signature on this connection.
6. On the server, enforce `credential::MAX_BYTES` for the credential and `session_binding::PROOF_BYTES_MAX` for the signature before buffering them.
7. Verify the credential with `grants.profile(issuer_key, &audience)`. Consume the outstanding challenge with the verified credential and the complete signature.

```rust
let verified = credentials.verify(&credential_bytes, now, &mut budget)?;
let session = challenge.verify(&Tls(&server), &verified, &signature, now, &mut budget)?;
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
Linux with musl, on an AWS c8i.2xlarge host with Ubuntu 26.04. QUIC connections are not supported yet.
