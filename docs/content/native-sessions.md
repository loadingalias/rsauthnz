# Authenticate an agent on a TLS connection

An agent that sends many small messages can prove its key once for the connection, and not for each message. The proof holds
only on that TLS or QUIC connection. Each action still asks for the current grant, so a revocation stops the next message.
Browser JavaScript has no access to the TLS exporter, so it cannot use this path.

[Run the native agent example](native-agent-example.md) shows a complete server and agent.

## Prepare both ends

- The agent has a credential for the audience of the site ([Get an agent credential](grants.md#get-an-agent-credential)).
- Both ends use [`rsauthnz-rsnetwork`](crates.md#add-postgresql-or-rsnetwork): `Tls` wraps an `rsnetwork::tls::Stream`, and `Quic` wraps an
  `rsnetwork::quic::Connection`.
- Set `key_exchange: KeyExchangeProfile::Strict` in the TLS profile of both ends. A classical key exchange refuses.
- Both ends know one name of your protocol, such as `acme:telemetry.v1`.

## Open the session

After the TLS handshake, the server sends the 32 bytes of a challenge:

```rust
let until = auth.now().estimate() + Duration::from_secs(30);
let challenge = Challenge::new(Id::new("acme", "telemetry.v1")?, until, &mut random);
send(challenge.instance()).await?;
```

The agent signs them with its key, and answers with its credential and the signature:

```rust
let key = handle.trusted().ok_or("the key signs no proof")?;
let input = to_be_signed(&Tls(&stream), &profile, &instance, &credential, &key)?;
let proof = custody.sign(&handle, handle.algorithm(), &input, &mut random).await?;
```

The server opens the session, and checks each action before its work:

```rust
let session = auth.native_session(challenge, &Tls(&stream), &credential, &proof).await?;
let scope = auth.agent(session.evidence(), &[(&action, &resource)]).await?;
```

Read at most `credential::MAX_BYTES` for the credential and `session_binding::PROOF_BYTES_MAX` for the proof. Keep the session
with its connection, and discard it when the connection ends.

To renew on the same connection, give `session.renewal(until, &mut random)` to the same steps in place of a new challenge. The
new credential must name the same agent and owner. A credential lives 15 minutes, and the session ends with it.

## Close the connection

After the complete proof, the agent can close its side of a TLS stream and read the answer. On QUIC, keep both ends open until
the server read the proof, because a QUIC connection has no half-close.

## Use another transport

Implement [`session_binding::Connection`](../../src/session_binding/mod.rs) for the established connection. It derives 32 bytes
with the regular [TLS 1.3 exporter](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5), and gives the negotiated key
exchange of the same handshake. Refuse early data.

## Tested platforms

The tests run on loopback, on macOS aarch64 and on Ubuntu 26.04 x86_64 and aarch64, with glibc and with musl.
