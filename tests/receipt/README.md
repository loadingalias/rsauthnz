# Receipt test data

## The tree

`merkle.json` holds the test tree and the proof cases of
[transparency-dev/merkle](https://github.com/transparency-dev/merkle), an independent implementation of the tree of
RFC 9162 in Go. `src/receipt/tests.rs` reads it.

- Source: commit `6287513ca898db91fa5e4b151c7a4622714dac2c` (2026-12-21). `leaves` and `roots` are the leaf inputs and
  the root hashes of `testonly/constants.go`, whose SHA-256 is
  `6faf1957b5727c99593412ca0375f7e1f90ba10d7747dc42624585f948da32a8`. `inclusion` and `consistency` are the files of
  `testdata/inclusion` and `testdata/consistency`, and `file` is the path of each case.
- License: Apache-2.0, Copyright 2019 Google LLC.
- Changes: the cases are in one file with no `desc`, and a `null` proof is `[]`. The case
  `consistency/additional/sizes-are-equal-one-and-proof-is-empty` is not in the file: its roots are the text
  `don't care 2`, and a root here has 32 bytes.

## The receipt of a site

`receipt.cbor`, `checkpoint.cbor`, and `keys.cbor` are the answers of `GET /audit/receipt`, `GET /audit/checkpoint`, and
`GET /audit/keys` of a site at `https://app.example`. A test of this repository made them on 2026-12-23, and deleted the
private key. The receipt is of the third record of 21. The checkpoint covers 34 records, with the proof from 21.
`xtask/portable` reads them. Auditors keep receipts, so each later version must read these files: never make them again.

A Python reader of RFC 9942 and RFC 9162 with `hashlib` alone computed one root for the 21 records from both proofs:
`f47a17b7f625cbf7255a3bd303236b261d9bf747333fa2496bb702f85869aafb`.

```text
8379dbb3a6145fef8f678b35adbea392fd23c2f6a3fc14ae1a92a0bf40f259eb  merkle.json
711b459cb8c55f34b292011d5bc15373612058676d2f408b19b66c4d730d7a30  keys.cbor
1fc1a14412080b2119a7f07bf32019165065ed857bca1307ca30bd5296100f6b  receipt.cbor
b8e567f2dfa78bf8f23df1975eef27e8fb7502c5eeaecbe23124ed6afbb2df63  checkpoint.cbor
```

## The proof of a person

`proof.txt` is the file that a person saved with `<rsauthnz-activity>` at a site at `https://app.example`. `proof-keys.cbor`
is the answer of `GET /audit/keys` of that site. A test of this repository made the keys, the decision, and the
signatures on 2027-01-02, and deleted the private keys. The person approved a set of two payments with an ES256 passkey.
The proof is about one of them, and its operation has each kind of field. `xtask/portable` reads both files. People keep
proofs, so each later version must read these files: never make them again.

A Python reader with `hashlib` calculated the digest of the payment, the digest of its set, and the challenge of the
passkey from the signed record. OpenSSL 4.1.1 verified three signatures: the one of the passkey, and the ML-DSA-65 and
P-256 halves of the one of the site, with the label of [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html).

```text
cbd333d3b5567ab2dec9c22e0aec2e10af7b86764a6cc08e3cec36113e35dcc9  proof.txt
244b9a0a4b39a7ea07761a35cf4cbfdc512543e6aa2ce1184dba9eaea327f293  proof-keys.cbor
```
