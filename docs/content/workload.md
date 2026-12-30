# Issue credentials to workloads

A service or a host asks your issuer for a short credential for one audience. The credential works only with the key of
that workload. The audience checks it with no call to the issuer.
[`rsauthnz::workload`](../../src/workload/mod.rs) gives the operations, and its example runs each step of this page on
the memory binding.

`Auth` issues no workload credential, so you commit each proposal with the [commit driver](transitions.md#without-auth).
An agent that acts for a person needs an [enrollment and a grant](agent-enrollment.md) instead.

## Register the issuer and a workload

The store holds one record for the issuer and one for each workload. Write them in one commit, for example after an
administrator approves the workload:

```rust
let ceiling = Ceiling { lifetime_max: Duration::from_secs(3_600), not_after };
let issuer = Issuer::new(authority.clone(), issuer_key, vec![build_api], ceiling)?;
let version = policy.version().clone();
proposal.write(store::policy_key(&authority), None, version, None, Box::default())?;
issuer.register(&mut proposal, &mut driver)?;
Registration::register(&mut proposal, runner, runner_key, &issuer, &mut driver)?;
driver.commit(&mut store, proposal, Plan::default(), now).await?;
```

- The workload makes its key in its own [custody](custody.md), and gives you the public key. Both keys need the same
  [kind of signature](profiles.md), such as the default composite.
- The third line writes the version of your policy. Each later commit reads it. When you change the rules, write the new
  version, and work that an earlier version permitted no longer commits.
- An issuer has at most 16 audiences. A request past `lifetime_max` or `not_after` refuses. The issuer gives no shorter
  credential in its place.

## Issue a credential

```rust
let keys = [Issuer::store_key(&authority), Registration::store_key(&runner), retire::key(&authority)];
let [Some(issuer), Some(registration), retired] = store.read_keys(keys.each_ref()).await? else {
    return Err("the workload is not registered".into());
};
let request = Request { operation, by: By::Issue(&operator), audience: &build_api, lifetime: None, replace: None };
let retired = retired.as_ref();
let pending = Pending::new(request, &issuer, &registration, retired, &policy, &mut driver, now, limits)?;
let signature = custody.sign(&key, key.algorithm(), &pending.to_be_signed(), &mut random).await?;
let (proposal, plan, awaiting) = pending.finish(&signature, &mut SignatureBudget::new(&limits))?;
let credential = awaiting.release(driver.commit(&mut store, proposal, plan, now).await?)?;
```

`operator` is the evidence of the person or service that asks, and [your policy](#the-policy) decides. With no
`lifetime`, the credential lives for one hour, or for `lifetime_max` when it is shorter. Send `credential.as_bytes()` to
the workload. Only the commit releases the credential, so each credential has its audit record first.

Two issuances for one workload at the same time conflict. After `Release::Conflict`, read the records again, and ask as a
new operation.

## Renew, replace, and revoke

| Job | Call | Effect |
| --- | --- | --- |
| Renew a credential | `By::Renew` | A new credential for the same key. The earlier one stays valid until it ends |
| Replace the key of a workload | `By::Renew` with `replace` | A credential for the new key. Each earlier credential ends |
| Move a workload to a new host | `By::Issue` with `replace` | The same, when the old host and its key are lost |
| Revoke one credential | `Revocation` with `Target::Credential` | That credential ends. A workload has at most 16 such credentials that did not reach their end |
| Revoke each credential | `Revocation` with `Target::All` | Each earlier credential ends. The key stays, so the issuer can issue again |
| Replace the issuer key | `IssuerRotation` with `Retire::AfterLifetime` | The replaced key verifies its credentials until they end. Another such rotation before that time refuses |
| Replace a stolen issuer key | `IssuerRotation` with `Retire::Now` | The replaced key refuses at once at each verifier that reads the issuer record |

The workload renews at `credential.renew_at()`, half of the lifetime. It asks for a challenge, and it proves its key over
that challenge and its request:

```rust
let bound = workload::binding(&challenge, &operation, &authority, &runner, &build_api, None);
let proof = credential::prove(&custody, &key, &credential, &build_api, &bound, now, &mut random).await?;
```

rsauthnz stores no challenge of a workload. Make 32 random bytes for each proof, and write them to a record of your
store. End that record in the proposal of the issuance, so that a second use of the proof refuses.

A new key also needs a proof of its own ([`Replace`](../../src/workload/mod.rs)), with its own challenge. It signs
`workload::key_binding` in place of a credential, and each proof of the request binds the new key.

## The policy

Your [policy](authorization.md#without-auth) permits each operation. The resource is `workload::resource(&workload)`, and
`workload::issuer_resource(&authority)` for a rotation of the issuer key. The check reads no store, so a policy that
decides from records refuses here.

| Action | Who asks |
| --- | --- |
| `rsauthnz:workload.issue` | The person or service that you permit |
| `rsauthnz:workload.renew`, `rsauthnz:workload.rotate` | The workload, from its proof |
| `rsauthnz:workload.recover`, `rsauthnz:workload.revoke`, `rsauthnz:workload.issuer.rotate` | An operator |

## Verify a credential at the audience

```rust
let profile = issuer.profile(&build_api, limits)?;
let verified = profile.verify(&credential, now, &mut SignatureBudget::new(&limits))?;
workload::admits(&verified, registration.as_ref(), retired.as_ref(), limits)?;
let evidence = verified.possession(&proof, &challenge, now, &mut SignatureBudget::new(&limits))?;
```

The audience makes its own challenge for each proof. `evidence` names the workload. It gives no permission, so give it to
the [policy of the audience](authorization.md#without-auth).

What the audience reads decides how fast an ended credential refuses there:

| The audience reads | An ended credential refuses |
| --- | --- |
| The issuer, the registration, and the retired set, from the store with one `read_keys` | At once |
| A [trust snapshot](trust-snapshots.md) | After the refresh that brings the change |
| Nothing. It makes the issuer from its configuration, and calls no `admits` | At its end. Choose a short lifetime |

With a snapshot, a new workload and a new key of the issuer also work only after that refresh.

## Lost answers and restore

- **A lost answer.** `driver.commit` finds the outcome of the original operation. `Release::Committed` means that the
  commit landed and its credential is lost, so ask as a new operation. After `Release::Unknown`, look up the
  [operation](transitions.md#outcomes-and-recovery) first. Never ask again before the lookup answers.
- **A restore.** A snapshot of the store from before a rotation, a move, or a revocation loses that registration or
  issuer record. The issuer then refuses to issue. Register the workload or the issuer again. An ended credential never
  becomes valid again.
