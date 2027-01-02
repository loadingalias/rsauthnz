# Prove the audit log to an auditor

A customer or a regulator can check that you changed no record of the [audit log](storage.md#read-the-audit-log). They need only
public keys, and no access to your store. For the decision of one person, use a [proof](proofs.md).

- A **checkpoint** is a signed state of the log. The proof between two checkpoints shows that no earlier record changed.
- A **receipt** shows that one audit record is in the log. It stays valid after the retention of the record.

No commit waits for a signature. One checkpoint signs all the records since the last one.

## Turn on the receipts

1. Make one secret for each auditor with `bridge::introspection_secret(&mut random)?`. Give the text to the auditor, and the digest
   to the builder. The site needs an issuer key, which signs the checkpoints:

   ```rust
   let builder = builder.issuer(custody).receipts(Duration::from_secs(60), vec![digest]);
   ```

   The first value is the least time between two checkpoints.
2. Run this loop in at least one server. A second one does no harm:

   ```rust
   loop {
       match auth.append_log().await {
           // The log has more records now.
           Ok(true) => {}
           Ok(false) => sleep(interval).await,
           Err(error) => {
               report(error);
               sleep(interval).await;
           }
       }
   }
   ```

The [route set](http-binding.md) answers the auditors. An auditor can ask for each record, and a record names the person and the
agent.

## Check the log

An auditor keeps the keys of the site, the receipts, and the last checkpoint. The file `auditor.txt` holds the line
`Authorization: Bearer <secret>`.

1. Get the keys over a connection to the site that you trust. Get them again after each rotation, and keep each receipt with the
   keys that verified it:

   ```sh
   curl https://app.example/audit/keys --output keys.cbor
   ```

2. Get the receipt of a commit. Its name is the `txn` of its [security events](events.md#read-an-event). `size` is the number of
   records of your last checkpoint, here 21, and asks for the proof that the log extends it:

   ```sh
   curl "https://app.example/audit/receipt?txn=$txn&size=21" --header @auditor.txt --output receipt.cbor
   ```

   After `204`, no checkpoint covers the record yet. Ask again after the seconds of `Retry-After`. After `404`, the log has no such
   record, or its retention ended.

3. Check the receipt, and keep its checkpoint as the next `last`. For the first receipt, send no `size`, and give `None`:

   ```rust
   let verifier = Verifier::new("https://app.example", &keys, Limits::default())?;
   let receipt = verifier.receipt(&receipt, Some(&last))?;
   let last = receipt.checkpoint;
   ```

   The verifier also runs in a browser ([Run the portable core](portable-core.md)). [`rsauthnz::receipt`](../../src/receipt/mod.rs)
   has an example of the complete path.

4. Get a checkpoint at least one time in each audit retention of the site, also when you need no receipt. After a longer time, the
   site can have no proof from your last one:

   ```sh
   curl 'https://app.example/audit/checkpoint?size=21' --header @auditor.txt --output checkpoint.cbor
   ```

   ```rust
   let last = verifier.checkpoint(&checkpoint, Some(&last))?;
   ```

| `receipt::Error` | Cause | What to do |
| --- | --- | --- |
| `Log` | The site lost records in a [restore](restore.md), or no server ran the loop for longer than the audit retention. It started a new log | Ask the site. Then follow the new log: check the bytes again with `None` |
| `Proof` | An earlier record changed, the receipt is of another log than yours, or the site gave no proof from your last checkpoint | Keep the bytes and your last checkpoint as evidence, and ask the site |
| `Cose` | The bytes changed, or they are of another site or key | Get the keys again |

After an emergency [rotation of the issuer key](custody.md#rotate-the-issuer-key), drop each earlier key and get your receipts
again. A thief of these keys can sign a false one.

## What a receipt does not prove

- That the application ran the operation. It shows the origin and the order of a record.
- That the log is complete. A check that commits nothing has no record, and the site can drop a record before the first checkpoint
  that covers it.
- That each auditor sees one log. Compare your checkpoints with another auditor: the same name and number of records must have the
  same root.

## Verify in another language

The receipts are COSE Receipts ([RFC 9942](https://www.rfc-editor.org/rfc/rfc9942)) with the tree of
[RFC 9162](https://www.rfc-editor.org/rfc/rfc9162) and SHA-256, in deterministic CBOR.

- A receipt is `[entry, COSE_Sign1]`. The leaf is the hash of the bytes `entry`:
  `["rsauthnz.receipt.entry.1", txn, audit record]`. The `COSE_Sign1` has one inclusion proof, and at most one consistency proof.
  Its payload is detached: it is the root that the inclusion proof gives.
- A checkpoint is a `COSE_Sign1` with the root as its payload, and at most one consistency proof.
- The protected header of both has these items:

  | Label | Value |
  | --- | --- |
  | `alg` (1), `kid` (4) | The algorithm and the thumbprint of the issuer key |
  | CWT claims (15) | `iss` (1) is the origin of the site, `sub` (2) the name of the log, `iat` (6) the time, and -65543 the number of records |
  | `typ` (16) | `application/vnd.rsauthnz.checkpoint.1` |
  | `vds` (395) | 1: `RFC9162_SHA256` |

- Compare the number of records of each proof with the claim -65543. RFC 9942 does not sign the number in a proof
  ([erratum 9316](https://www.rfc-editor.org/errata/eid9316)).
