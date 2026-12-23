# Prove the audit log to an auditor

An auditor, such as a customer of the site, checks the [audit log](storage.md#read-the-audit-log) with public keys
alone, and with no access to the store.

- A **checkpoint** is the signed state of the log: its name, its number of records, and one hash over all of them. The
  proof between two checkpoints shows that no earlier record changed.
- A **receipt** shows that one audit record is in the log, and its place. It stays valid after the retention of the
  record.

No commit waits for a signature. The host appends the committed records to the log, and signs one checkpoint for all of
them.

A receipt shows the origin and the order of a record. It does not show that the application ran the operation. A check
that commits nothing has no record.

## Turn on the receipts

1. Build the site as an [`Auth`](quickstart.md) with an issuer: `.issuer(custody)`. The issuer key signs the
   checkpoints.
2. Make one secret for each auditor with `bridge::introspection_secret`. Give the text to the auditor, and the digest to
   `.receipts(interval, vec![digest])`. The `interval` is the least time between two checkpoints, such as one minute.
3. Run this loop in at least one server. When two servers append at one time, each record still enters the log one time:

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

4. Mount the [route set](http-binding.md), which gives the answers to the auditors.

A receipt gives its auditor the whole [audit record](storage.md#audit-and-outcome-records), with the identifiers of the
person and of the agent. An auditor with a secret can ask for each record.

## Check the log

An auditor keeps the keys of the site, its last checkpoint, and its receipts. The file `auditor.txt` holds the line
`Authorization: Bearer <secret>`.

1. Get the keys over a connection to the site that you trust. Get them again after each rotation, and keep the earlier
   ones, because a receipt needs the key that signed it:

   ```sh
   curl https://app.example/audit/keys --output keys.cbor
   ```

2. Get the last checkpoint. Give the number of records of your last one, here 21, to get the proof from it:

   ```sh
   curl 'https://app.example/audit/checkpoint?size=21' --header @auditor.txt --output checkpoint.cbor
   ```

3. Get the receipt of a commit. Its name is the `txn` of its [security events](events.md#read-an-event):

   ```sh
   curl "https://app.example/audit/receipt?txn=$txn" --header @auditor.txt --output receipt.cbor
   ```

   `204` means that no checkpoint covers the record yet. Ask again after the seconds of `Retry-After`. `404` means that
   the log has no such record, or that its retention ended.

4. Check the files. Keep `now` as the next `last`:

   ```rust
   let verifier = Verifier::new("https://app.example", &keys, Limits::default())?;
   let now = verifier.checkpoint(&checkpoint, Some(&last))?;
   let receipt = verifier.receipt(&receipt)?;
   ```

   The verifier runs in the [portable core](portable-core.md), thus also in a browser. The example of `rsauthnz::receipt`
   shows the whole path from the build of a site.

Get a checkpoint at least one time in each audit retention of the site. After that time the site can have no proof from
your last one. A [move](export.md) of the site keeps the log, but it can change the issuer key.

| `receipt::Error` | Cause | What to do |
| --- | --- | --- |
| `Log` | The log has another name, because the site lost records. A [restore](restore.md) lost them, or no server ran the loop for longer than the audit retention | Ask the site. Follow the new log: check the bytes again with `None` |
| `Proof` | An earlier record changed, or the site gave no proof from your last checkpoint | Keep both checkpoints as evidence, and ask the site |
| `Cose` | The bytes changed, or they are of another site or another key | Get the keys again |

After an emergency [rotation of the issuer key](custody.md#rotate-the-issuer-key), drop the replaced key and get your
receipts again: its thief can sign a false one.

A checkpoint does not show these:

- The site can drop a record before the first checkpoint that covers it.
- The site can give two auditors two different logs. Compare your checkpoints: one name and one number of records have
  one root.

## Verify in another language

The receipts are COSE Receipts ([RFC 9942](https://www.rfc-editor.org/rfc/rfc9942)) with the tree of
[RFC 9162](https://www.rfc-editor.org/rfc/rfc9162) and SHA-256. All items are deterministic CBOR.

- A receipt is `[entry, COSE_Sign1]`. The leaf is the hash of the bytes `entry`:
  `["rsauthnz.receipt.entry.1", txn, audit record]`. The `COSE_Sign1` has one inclusion proof, and its payload is
  detached: it is the root that the proof gives.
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
