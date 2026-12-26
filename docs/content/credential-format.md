# Issue and verify credentials

Each credential and receipt of rsauthnz has one format: a `COSE_Sign1` ([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052))
over CWT claims ([RFC 8392](https://www.rfc-editor.org/rfc/rfc8392)). A credential names the key of its holder in a `cnf`
claim ([RFC 8747](https://www.rfc-editor.org/rfc/rfc8747)), so a stolen copy is of no use without that key.

rsauthnz issues these credentials for you:

| Credential | Purpose | Guide |
| --- | --- | --- |
| Of an agent | `rsauthnz:agent` | [Give an agent a grant](grants.md#get-an-agent-credential) |
| Of a workload | `rsauthnz:workload` | [Issue credentials to workloads](workload.md) |
| Of a CLI | `rsauthnz:cli` | [Connect a CLI](cli.md) |
| An access token of an MCP client | `rsauthnz:bridge` | [Connect an MCP client](bearer-bridge.md) |

Use this page to issue a credential or a receipt with a purpose of your own, or to verify one in another language. The
purpose is signed, so an artifact of one purpose never verifies for another one.
[`rsauthnz::credential`](../../src/credential/mod.rs) gives the operations, with one example of the whole flow.

## Issue a credential

```rust
let serial = Serial(driver.allocate()?);
let claims = Claims::new(issuer, audience, subject, purpose, serial, expires);
let draft = Draft::credential(&issuer_key, &claims, Some(holder_key), now)?;
let signature = custody.sign(&key, key.algorithm(), &draft.to_be_signed(), &mut random).await?;
draft.record(&mut proposal)?;
proposal.prepare(draft.finish(&signature, &mut SignatureBudget::new(&limits))?)?;
let outcome = driver.commit(&mut store, proposal, Plan::default(), now).await?;
```

For a receipt, give `None` in place of the holder key. Take each serial from the driver, so that no restore gives one
serial twice.

Only the receipt of the accepted commit gives the bytes, with `receipt.artifact()`. Thus a credential has its audit record
before it has any authority. After a lost answer the bytes are gone, so issue again as a
[new operation](transitions.md#outcomes-and-recovery).

## Verify a credential

```rust
let profile = Profile::new(issuer_key, issuer, audience, purpose, limits)?;
let verified = profile.verify(&credential, now, &mut SignatureBudget::new(&limits))?;
let evidence = verified.possession(&proof, &challenge, now, &mut SignatureBudget::new(&limits))?;
```

Your configuration fixes the issuer key, the issuer, the audience, and the purpose. The credential can only match them, so
it never selects an algorithm or a key. Keep one `Profile`: its key remembers a signature that it checked, and the next
check of the same bytes costs much less.

A valid signature gives no permission. Give `evidence` to your [policy](authorization.md#without-auth), and make sure that
no revocation ended the credential.

When the issuer rotates its key, add the other key with `profile.with_key(key, until)`. From `until`, no artifact of that
key verifies.

## Prove possession

The holder proves its key for each use of the credential:

1. The verifier makes a challenge of 32 random bytes, for one proof.
2. The holder signs it with
   `credential::prove(&custody, &key, &credential, &audience, &challenge, now, &mut random).await?`.
3. The verifier checks the proof with `verified.possession`, and ends the challenge in the commit that uses the evidence.

An agent can sign each HTTP request instead, and needs no challenge ([Sign the requests of an agent](http-signatures.md)).

The evidence shows only that the holder has the key. It shows no user verification and no hardware.

## The format

An artifact is a `COSE_Sign1` with the tag 18 and an empty unprotected bucket. The payload is
[deterministic CBOR](parser-limits.md).

- The protected bucket holds `alg` (1) and `kid` (4). The [profile](profiles.md#identifiers) gives `alg`. The `kid` is the
  SHA-256 COSE Key Thumbprint of the issuer key ([RFC 9679](https://www.rfc-editor.org/rfc/rfc9679)).
- The signature covers the `Sig_structure` of RFC 9052, section 4.4, with an empty external AAD.
- An artifact has at most 8,192 bytes. A credential of the default profile has about 5,600 bytes, and a proof about 3,500.

The claims map holds these claims, and no others:

| Key | Claim | Value |
| --- | --- | --- |
| 1 | `iss` | The authority, as the text `namespace:value` |
| 3 | `aud` | The audience, as the text `namespace:value` |
| 4 | `exp` | Whole seconds since the Unix epoch. The artifact is not valid at this time and after it |
| 5 | `nbf` | Whole seconds, only for a credential with a start |
| 6 | `iat` | The whole seconds of the issue |
| 7 | `cti` | The 16 bytes of the serial |
| 8 | `cnf` | A `COSE_Key` (1) with its `alg`, only in a credential. For a token that a DPoP key binds, the 32-byte `jkt` (323) |
| -65537 | Subject | `[kind, namespace, value]` of the principal |
| -65538 | Owner | The human owner, only for an agent |
| -65539 | Purpose | The purpose |
| -65542 | Grant | The revision of the grant, only for an agent: `[clock, identity]` |

[Vocabulary](vocabulary.md#cbor-forms) gives the CBOR form of an identifier.

A proof has the same envelope, with only `alg` in the protected bucket. The key of the holder signs it. Its claims are
`aud` (3), `iat` (6), the SHA-256 digest of the bytes of the credential (-65540), and the challenge (-65541).

A verifier must refuse each other form, also with a valid signature. Examples are another tag or header, an `aud` array, a
float time, an unknown claim, and an encoding that is not deterministic.
