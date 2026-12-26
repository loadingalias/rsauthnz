# Verify and sign JOSE tokens

[`rsauthnz::jose`](../../src/jose/mod.rs) checks the JWT of an outside issuer, and signs a JWT for another service. A site
with `Auth` does not need this page: [provider sign-in](provider-sign-in.md) and the [MCP bridge](bearer-bridge.md) make these
calls. The credentials of rsauthnz have [another format](credential-format.md).

## Verify a token

```rust
let profile = Profile::new(Algorithm::Es256, Kind::Access, "https://issuer.example", "https://api.example", limits)?
    .with_key_set(jwks)?;
let jwt = profile.verify_jwt(token, now)?;
let subject = jwt.claims().sub.as_deref();
```

The profile fixes the algorithm, the keys, the issuer, and the audience. A token can only match it. A token with `none`, an
HMAC algorithm, or a key in its header refuses.

- `Kind::Access` is a JWT access token ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)), `Kind::Jwt` is another JWT, and
  `Kind::Svid` is a SPIFFE JWT-SVID. For an SVID, give the trust domain as the issuer, such as `spiffe://prod.example`.
- Keep one `Profile` for each issuer. Its keys remember an access token or an SVID that they verified, so the next check of the
  same token does no signature work. The times still count at each check.
- Read a claim of your own with `jwt.claim("name")`.
- `profile.verify(token)` checks a JWS with another payload.
- A `KeySet` keeps the keys of the issuer [fresh](trust-snapshots.md#refresh-the-key-set-of-an-outside-issuer).

A valid token gives no permission: your policy decides. Refuse the request after each
[`jose::Error`](../../src/jose/mod.rs).

A token can have ML-DSA-65 with ECDSA P-256 or with Ed25519, ML-DSA-65, Ed25519, ES256, RS256, or PS256. The last two only
verify. [Identifiers](profiles.md#identifiers) gives the names in `alg`.

## Sign a token

```rust
let input = jose::signing_input(key.algorithm(), Some("key-1"), Some("JWT"), &payload)?;
let signature = custody.sign(&key, key.algorithm(), input.as_bytes(), &mut random).await?;
let token = jose::compact(&input, &signature);
```

`payload` is the JSON of your claims.

## Publish the key set of a client key

Another service, such as an OpenID provider, needs the public keys of your client. `jose::key_set(&[&key])` gives their JWK
set. Each `kid` is the thumbprint of its key. During a rotation, give the current key and the next key.

## Tested with

The published cases of RFC 7515, RFC 8037, RFC 7520 (PS256), and RFC 9964 (ML-DSA-65) pass. There is no published case with
a composite key, and no test uses a token of a SPIRE server.
