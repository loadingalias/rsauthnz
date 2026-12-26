# Verify a COSE or CWT artifact

Verify a signed CWT ([RFC 8392](https://www.rfc-editor.org/rfc/rfc8392)) or another `COSE_Sign1`
([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052)) of an issuer that you trust. For the credentials that rsauthnz issues, use
[credential::Profile](credential-format.md#verify-a-credential). For a JWT, see [Verify and sign JOSE tokens](jose.md).

## Verify a CWT

1. Decode the public key of the issuer, and make a profile. It fixes the key, the algorithm, the issuer, the audience, and the
   purpose:

   ```rust
   let key = Key::decode(&issuer_key, limits)?;
   let profile = Profile {
       key: TrustedKey::new(Algorithm::Es256, &key)?,
       issuer: "coap://as.example.com".into(),
       audience: "coap://light.example.com".into(),
       purpose: Id::new("example", "light.access")?,
       limits,
   };
   ```

   Take the key from your configuration, never from the artifact. A header cannot select another key or algorithm.
2. Verify each artifact with the time of the check:

   ```rust
   let mut budget = SignatureBudget::new(&limits);
   let verified = profile.verify(&artifact, now, &mut budget)?;
   let person = verified.claims().sub;
   ```

3. Decide with the claims and your current policy. A valid signature gives no permission.

Give each purpose its own key. The claims of a CWT do not name a purpose, so another artifact of the same key can verify.

For a `COSE_Sign1` that is not a CWT, call `Sign1::decode` and then `sign1.verify(&key, &mut budget)`, which gives the payload.
Do not use a decoded value before it verifies. [`rsauthnz::cose`](../../src/cose/mod.rs) gives an example that runs, the supported
keys, and each error. For each error, refuse the artifact.

## Bound the signature checks

Make one `SignatureBudget` for each artifact, and give it to each signature check of that artifact. The default is two checks,
which is one composite signature. A check over the budget refuses before its work.

## What does not verify

- An encoding that is not [deterministic CBOR](parser-limits.md#change-a-limit). Some issuers, and the example key of RFC 8392,
  do not sort the map keys.
- `COSE_Sign`, `COSE_Mac0`, `COSE_Encrypt0`, a CWT in a CWT, and a detached payload.
- An artifact with no `exp`, or with a critical header that rsauthnz does not process.
