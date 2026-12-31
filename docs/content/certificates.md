# Issue and check X.509 certificates

[`rsauthnz::x509`](../../src/x509/mod.rs) issues the certificate of a TLS key of your own services, and the certificate of
an issuer key under a [trust root](profiles.md#the-trust-root). It also checks a certificate that another issuer made, and
[who built a file](#check-who-built-a-file). Your TLS stack uses the certificate: rsauthnz opens no connection.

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

`Certificate::verify_path` checks the path of a certificate to your trust anchor, at the time and for the purpose that you give.
Its [example](../../src/x509/mod.rs) uses the certificate of a published release. `Certificate::timestamps` gives the timestamps of
the Certificate Transparency logs that you trust. A timestamp of another log has no effect, so compare the count with your policy.

Each certificate below the anchor costs one signature check, and so does each timestamp of a trusted log. The default budget
has two checks, so set `limits.signature_checks`.

## Check who built a file

An updater must install only what your release workflow built. [`rsauthnz::sigstore`](../../src/sigstore.rs) checks the GitHub
attestation of a file, with no request. Version 0.1.0 does not have it.

1. Attest the archives in your release workflow with [`actions/attest`](https://github.com/actions/attest). Publish the file at its
   output `bundle-path` with the archives, for example as `app.sigstore.json`. One bundle names each archive.
2. Put the trusted root of Sigstore in your repository, and include it in your program with `include_bytes!`:

   ```sh
   gh attestation trusted-root | head -1 >trusted_root.json
   ```

3. In your program, download the archive and the bundle. Check them before you use the archive:

   ```rust
   let root = TrustedRoot::parse(trusted_root)?;
   let tag = format!("refs/tags/{version}");
   let workflow = format!("https://github.com/acme/app/.github/workflows/release.yml@{tag}");
   root.verify(&bundle, &sha256, |claims| {
       claims.issuer == Some("https://token.actions.githubusercontent.com")
           && claims.source_repository_uri == Some("https://github.com/acme/app")
           && claims.source_repository_ref == Some(tag.as_str())
           && claims.build_signer_uri == Some(workflow.as_str())
   })?;
   ```

The closure is your policy. Each repository can attest each file, so compare these four claims. An old release also has a valid
attestation, so compare the tag with the version that you expect. A workflow that runs on a branch names no tag. Then also compare
`source_repository_digest` with the commit of the release.

`Error::Untrusted` shows that Sigstore has a new key. A program with an old trusted root refuses each release after that, so renew
the file with your releases. For each error, do not use the archive.

The check takes the build provenance of a public repository. It refuses the attestation of a private repository, an SBOM, and an
entry of Rekor v2 with `Error::Unsupported`.

## Tested with

- OpenSSL 3.5.9 verified certificates of this module with ML-DSA-65, SLH-DSA, Ed25519, and ES256. It has no composite
  signature. The composite certificates of the LAMPS draft 19 pass.
- The attestations of two archives of ripgrep 16.0.0 pass. `gh attestation verify` 2.108.0 accepts the same bundles.
- No test uses a certificate of this module in a TLS stack.
