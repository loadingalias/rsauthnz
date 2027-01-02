# Prove what a person decided

A person saves a file for each decision about an agent, such as an approved payment. Anyone can check the file with only the
public keys of your site, also years later. So a customer can show a bank or a court what they approved, and a changed file
refuses.

Each other [change of the account](accounts.md#show-the-activity-of-an-account) has a proof too, such as the end of the access of
an agent.

## Save a proof

Give the site a [custody for its issuer key](custody.md#give-a-custody-to-a-site). Then serve two
[elements](components.md). [`rsauthnz-site`](site.md) has both:

| Element | Page |
| --- | --- |
| `<rsauthnz-activity>` | The first page of a signed-in person. Each change has **Save a proof** |
| `<rsauthnz-proof>` | `/proof`, for each person who has a file. It needs no account |

The site signs the proof when the person saves it. The file is a text. Its first part is for people, and its last part is the
proof:

```text
Approved: Pay an invoice, 4,200.00 EUR

Account: alice
Account of the payee: DE89 3704 0044 0532 0130 00
Amount: 4,200.00 EUR
…
The site signed only the lines below. Anyone can check this file at https://app.example/proof.

-----BEGIN RSAUTHNZ PROOF-----
0oRYqaQBODYEWCAhWhhQCp8jFXX5kVXkoKkJkx0MUZ4zj8q0pFWDb4CdOw+kAXNo
…
-----END RSAUTHNZ PROOF-----
```

[`proof.txt`](../../tests/receipt/proof.txt) is a complete file. On a page of your own, `change("/activity/proof", { key })` gives
`{ proof }`. Take the `key` from [`activity()`](accounts.md#show-the-activity-of-an-account).

## Check a proof

Do not trust the first part of the file. Each check shows only what the site signed.

**On the page of the site.** Enter the address of the site yourself, because a false file can name another one. Open `/proof`, and
select the file.

**On your own computer.** This check does not trust the page of the site. Get the keys one time over a connection that you trust,
and keep them with the file:

```sh
curl https://app.example/audit/keys --output keys.cbor
rsauthnz-site proof https://app.example proof.txt keys.cbor
```

The command prints what the site signed:

```json
{"account":"rsauthnz:account-34a2…","name":"alice","signed":1800000130,
 "activity":{"action":"rsauthnz:approval.approve","time":1800000070,"client":"Chrome on macOS",
  "agent":"rsauthnz:_Mm7_D1P…","name":"build-agent",
  "decision":{"status":"approved",…,"operation":{…,"title":"Pay an invoice",…,"fields":[…,
   {"name":"amount","label":"Amount","unit":"iso4217:EUR","decimals":2,"kind":"amount","value":"420000"},…]}}}}
```

A changed file, and a file of another site, give an error and the exit status 1. Without `keys.cbor`, the command gets the keys
from the address that you enter.

**In your program.** The verifier needs no network and no store:

```rust
let verifier = Verifier::new("https://app.example", &keys, Limits::default())?;
let proof = verifier.proof(&file)?;
```

## What a proof shows

For an approval, the check calculates again what the passkey signed. So the site itself cannot put another operation under the
signature of a person.

| Who signed it | Facts |
| --- | --- |
| The passkey, and then the site | The title, each label, and each value of the operation, the agent, and the end of its request |
| The site alone | The account, the time, the browser, the name of the agent, a denial with its reason, and each other change |

A proof does not show:

- That your application ran the operation.
- Who held the device.
- That the passkey is of this person. The site says so.

Compare the ID of the account, and not only its name. After the end of an account, another person can take its name.

## Keep a proof

- A site keeps each change for 90 days. The person saves the proof before that.
- Keep the keys with the file. After a routine [rotation](custody.md#rotate-the-issuer-key), the site gives the earlier key for
  365 days. After a [replacement of lost keys](custody.md#replace-lost-keys), it gives only the new key.
- After an emergency rotation, do not trust a proof of an earlier key. The person saves the proof again.
- After the end of an account, its site makes no new proof. A saved one stays valid.
- The site signs with [ML-DSA-65 and P-256](profiles.md). So a proof of a P-256 passkey holds also after a quantum computer breaks
  P-256.

## Verify in another language

A proof is a `COSE_Sign1` in base64. Each value of it is in deterministic CBOR. Use only the last block of a file, because a text
of an agent can hold one.

| Part | Value |
| --- | --- |
| `alg` (1), `kid` (4) | The algorithm and the thumbprint of the issuer key |
| CWT claims (15) | `iss` (1) is the origin of the site, `sub` (2) the ID of the account, `iat` (6) the time of the signature, and -65544 the name of the account |
| `typ` (16) | `application/vnd.rsauthnz.activity.1` |
| Payload | `["rsauthnz.account.activity.2", action, time in nanoseconds, number of the browser, agent, name of the agent, decision]` |
| Decision | `[id, nonce, end, request, descriptor of its type, answer]`, or null |
| Answer | `[digests, [public key, authenticator data, client data, signature]]` for an approval. The reason or null for a denial |

Check an approval in this order:

1. The signature of the site over the header and the payload.
2. The request names the account and the agent of the proof.
3. The SHA-256 digest of the descriptor is in the operation of the request. The descriptor has the title and each label.
4. The SHA-256 digest of `["rsauthnz.approval.instance.2", id, nonce, end, request]` is one of the digests.
5. The SHA-256 digest of `["rsauthnz.approval.challenge.2", digests]` is the `challenge` of the client data.
6. The signature of the passkey, its user verification, and the domain of the site, as in
   [WebAuthn](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion).

[`rsauthnz::approval`](../../src/approval/mod.rs) has the form of a request and of a descriptor. OpenSSL 4.1.1 verified each
signature of [`proof.txt`](../../tests/receipt/README.md#the-proof-of-a-person).
