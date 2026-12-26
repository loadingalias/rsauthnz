# Issue and check X.509 certificates

[`rsauthnz::x509`](../../src/x509/mod.rs) issues the certificate of a TLS key of your own services, and the certificate of
an issuer key under a [trust root](profiles.md#the-trust-root). It also checks a certificate that another issuer made, such
as the certificate of a Sigstore build. Your TLS stack uses the certificate: rsauthnz opens no connection.

## Issue a certificate

```rust
let fields = Fields {
    serial: Serial::random(&mut random),
    issuer: &[(Attribute::Organization, "acme"), (Attribute::CommonName, "issuer")],
    subject: &[(Attribute::Organization, "acme"), (Attribute::CommonName, "build")],
    validity: Validity { not_before, not_after },
    key: &service_key,
    usage: Usage::Identity { names: &[AltName::Dns("build.app.example")], purposes: &[Purpose::Server] },
};
let draft = Draft::new(&fields, &issuer_key, &authority)?;
let signature = custody.sign(&key, key.algorithm(), draft.to_be_signed(), &mut random).await?;
draft.record(&mut proposal)?;
proposal.prepare(draft.finish(&signature, &mut SignatureBudget::new(&limits))?)?;
let outcome = driver.commit(&mut store, proposal, Plan::default(), now).await?;
```

Only the receipt of the accepted commit gives the DER bytes, with `receipt.artifact()`. After a lost answer the bytes are
gone, so issue again with a new serial.

The issuer key selects the signature algorithm. Select [one](profiles.md) that your TLS stack verifies. A classical key cannot sign a certificate of a post-quantum key, and the reverse also
refuses. An SLH-DSA key signs and holds only issuer certificates.

For an issuer certificate, give `Usage::Issuer` with a path length and the purposes that it can issue for.

## Read and verify a certificate

`Certificate::parse(der)` reads a certificate of this module, and a strict profile of other issuers. It refuses more than
16 KiB, each critical extension that it does not know, and each form outside the profile. It checks no signature:

```rust
let certificate = Certificate::parse(&der)?;
certificate.verify(&issuer_key, &mut SignatureBudget::new(&limits))?;
```

## Check a certificate of another issuer

This check proves who built a release, such as a GitHub Actions workflow with a Sigstore certificate. The
[example](../../src/x509/mod.rs) of `Certificate::verify_path` runs it with a published release. rsauthnz gives the
evidence, and your policy decides. It does not read the Sigstore bundle, the DSSE envelope, or the Rekor entry: verify them
in your application.

1. Parse the root and the issuer certificates of your trusted root, and the leaf of the bundle.
2. Call `leaf.verify_path(&issuers, &anchor, at, Purpose::CodeSigning, &mut budget)`. Give the issuer of the leaf first.
   The leaf is valid for only 10 minutes. Thus `at` is a time that a log proved, such as the `integratedTime` of the
   Rekor entry.
3. Make the key of each trusted log with `PublicKey::from_spki(Algorithm::Es256, spki)`, and call
   `leaf.timestamps(&issuers[0], &logs, &mut budget)`. Check that you trusted each log at its time, and that you have as
   many timestamps as your policy needs. A timestamp of an unknown log has no effect.
4. Compare the claims of `leaf.fulcio()` with your policy. For a GitHub Actions build, compare at least `issuer`,
   `source_repository_uri`, `source_repository_ref`, and `build_signer_uri`.

Each certificate below the anchor costs one signature check, and so does each timestamp of a trusted log. The default budget
has two checks, so set `limits.signature_checks`.

## Tested with

- OpenSSL 3.5.9 verified certificates of this module with ML-DSA-65, SLH-DSA, Ed25519, and ES256. It has no composite
  signature. The composite certificates of the LAMPS draft 19 pass.
- The Fulcio certificate of one GitHub Actions release passes along the public Sigstore chain.
- No test uses a certificate of this module in a TLS stack.
