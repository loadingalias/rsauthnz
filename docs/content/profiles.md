# Choose a signature profile

Each key of rsauthnz signs with ML-DSA-65 and ECDSA P-256 together, unless you select another profile. A forgery must
break both. A quantum computer cannot forge a signature, and neither can a person who finds a defect in only one of the
two. Keep this default, unless a verifier cannot check it.

NIST [disallows](https://csrc.nist.gov/projects/crypto-transitions/timelines) a new signature with P-256 or Ed25519 alone after
2027-12-31. It permits each one as a part of a dual signature, as in this default.

| [`Algorithm`](../../src/crypto/mod.rs) | Guarantee | Bytes of a signature | Use |
| --- | --- | --- | --- |
| `MlDsa65EcdsaP256` | Hybrid | 3,381 | The default. A Secure Enclave, a TPM, or StrongBox can hold its P-256 half |
| `MlDsa65Ed25519` | Hybrid | 3,373 | Credentials that use it already. Its JOSE and COSE draft dropped it |
| `MlDsa65` | Post-quantum | 3,309 | A verifier that has ML-DSA and not the composite |
| `Ed25519`, `Es256` | Classical | 64 | A verifier that has nothing else |
| `SlhDsaSha2_128s` | Post-quantum | 7,856 | [The trust root](#the-trust-root) only |
| `Rs256`, `Ps256`, `Es384` | Classical | — | Verification only: a passkey of Windows Hello, an ID token, and the [certificate of another issuer](certificates.md#check-a-certificate-of-another-issuer) |

A quantum computer that breaks P-256 or Ed25519 can forge a classical signature. rsauthnz never selects a classical
profile for you, and it never reports one as post-quantum. `evidence.authentication()` gives the guarantee of a check:
`Hybrid`, `PostQuantum`, or `Classical`. It covers the signature, and not the key exchange of your connection.

## The profile of an audience

The algorithm of the issuer key is the profile of each audience of that issuer. An artifact of another algorithm refuses,
and rsauthnz tries no other key. The key of the holder must have the same guarantee as the issuer key.

`Auth` signs its credentials with the default profile. For an audience with another profile, make another
[issuer](workload.md), with its own authority. To change a profile, issue new credentials, and verify each earlier one under
its own profile until it ends.

## The trust root

A trust root signs [issuer certificates](certificates.md) and [trust snapshots](trust-snapshots.md), and nothing else. It
signs rarely, and its signatures must stay sound longest. The security of SLH-DSA rests only on SHA-256.

`SlhDsaSha2_128s` is in NIST security category 1, and ML-DSA-65 is in category 3. If your rules require category 3 for each
key, use a composite key as the root.

## Identifiers

| `Algorithm` | COSE | JOSE | X.509 |
| --- | --- | --- | --- |
| `MlDsa65EcdsaP256` | -55, draft | `ML-DSA-65-ES256`, draft | 1.3.6.1.5.5.7.6.45, draft |
| `MlDsa65Ed25519` | -59, draft | `ML-DSA-65-Ed25519`, draft | 1.3.6.1.5.5.7.6.48, draft |
| `MlDsa65` | -49 | `ML-DSA-65` | 2.16.840.1.101.3.4.3.18 |
| `Ed25519` | -19 | `Ed25519` | 1.3.101.112 |
| `Es256` | -7 | `ES256` | 1.2.840.10045.4.3.2 |
| `SlhDsaSha2_128s` | — | — | 2.16.840.1.101.3.4.3.20 |

IANA did not assign the draft identifiers yet, so another library can use other values
([draft 06](https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs-06),
[draft 07](https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs-07)).

[RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) defines the composite signature. Both parts sign the same
message, with an empty context, and both must verify. The key is the ML-DSA-65 key, then the uncompressed P-256 point or
the Ed25519 key. The signature is the ML-DSA-65 signature, then the DER ECDSA signature or the Ed25519 signature.
