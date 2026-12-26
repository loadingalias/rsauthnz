# Refresh trust with snapshots

A verifier with no access to the store of the issuer keeps a signed snapshot of it. The verifier checks each
[workload credential](workload.md) locally. It refuses a credential that a rotation, a move, or a revocation ended before
the snapshot. [`rsauthnz::trust`](../../src/trust/mod.rs) gives the operations. rsauthnz starts no task and does no I/O:
your application fetches the bytes.

A device can also keep the [grant of one agent](#check-the-grant-of-an-agent-offline).

## Choose the times

```rust
let freshness = Freshness::within(Duration::from_secs(605), Duration::from_secs(5));
```

The first time is your objective. A revocation reaches each verifier within this time, also when no refresh works. The
second time is the largest error of your clocks. A check with a less certain clock refuses.

Here a snapshot ends 10 minutes after its issue, a refresh is due after 5 minutes, and a failed fetch waits for
10 seconds. Publish more often than a refresh is due, so that each refresh finds a newer snapshot.

## Publish a snapshot

```rust
let draft = Draft::read(&mut store, &authority, &root, now, limits).await?;
let signature = custody.sign(&root, root.algorithm(), &draft.to_be_signed(), &mut random).await?;
let snapshot = draft.finish(&signature, &mut SignatureBudget::new(&limits))?;
```

Serve the bytes at an address that each verifier reads. The snapshot has its own signature, so a cache or a mirror can
serve it.

The root is a composite key or an [SLH-DSA key](profiles.md#the-trust-root) in [custody](custody.md). Give its public
`Handle` to each verifier with the configuration. By default, a snapshot holds at most 64 issuer keys and 1,024 workloads.
For more, raise the same [limits](../../src/limits/mod.rs) at the publisher and at each verifier.

## Verify with a snapshot

At startup, make the trust with `Trust::new(Profile::new(authority, root, freshness, limits)?)`. Then refresh it before a
check, or on a timer:

```rust
if let Refresh::Fetch(ticket) = trust.refresh(clock())? {
    match fetch(url).await {
        Ok(bytes) => trust.install(ticket, &bytes, clock())?,
        Err(_) => trust.fail(ticket),
    }
}
```

Only one fetch runs at a time. Another request gets `Refresh::Pending`, and uses the installed snapshot. Check a
credential with that snapshot:

```rust
let view = trust.view(clock())?;
let issuer = view.issuer(&authority).ok_or("the snapshot has no such issuer")?;
let profile = issuer.profile(&build_api, limits)?;
let verified = profile.verify(&credential, clock(), &mut SignatureBudget::new(&limits))?;
view.admits(&verified)?;
```

Then check the proof of the workload, as [the audience](workload.md#verify-a-credential-at-the-audience) does. Do not use
the result after `view.end()`.

Share one `Trust` in an `RwLock`. A check needs only the read lock.

A device that restarts with no network can keep its snapshot. Save `trust.checkpoint()` in storage that an attacker cannot
roll back, before you use a decision. After the restart, `Trust::resume` accepts no older snapshot and no earlier clock.

## Refresh the key set of an outside issuer

A cloud or a SPIFFE trust domain publishes its keys as a JWK set. A `KeySet` refreshes it in the same way, for example to
[enroll a hosted agent](agent-enrollment.md#enroll-a-hosted-agent):

1. Make `KeySet::new(profile, freshness)` with the [profile of its tokens](jose.md#verify-a-token).
2. Refresh it as above. Fetch over TLS from the address that you configure for the issuer. Never use an address from a
   token, because the set has no signature.
3. Verify each token with the profile that `keys.view(now)` gives.
4. When a token names a key that the set does not have, call `keys.unknown_key(now)`. It gives a fetch, but not more often
   than the retry time. Then verify the token again.

A key that the issuer removes can verify until the set ends.

## Check the grant of an agent offline

A device with no connection to the site can check one agent with a signed snapshot of its grant.

1. At the site, read the grant of the agent. Then sign and finish the draft [as above](#publish-a-snapshot):

   ```rust
   let grants = Grants::new(auth.authority().clone(), limits);
   let draft = Draft::agent(&mut auth.store(), &grants, &owner, &agent, &root, auth.now()).await?;
   ```

2. On the device, make the profile with `.for_agent(owner, agent)`, and install the snapshot.
3. Verify the credential of the agent, and its proof for a new challenge of the device. Then check the grant:

   ```rust
   let checked = trust.check_agent(&evidence, &audience, &action, &resource, &policy, clock())?;
   ```

Check the grant again before each part of a long answer. The result ends at `checked.end`. A revocation reaches the device
with the next snapshot, and at the latest within the objective of its `Freshness`.

The site alone can answer for a permission with a budget or an approval, so the check refuses with `OfflineError::Online`. A
[policy that reads records](authorization.md#decide-from-records-of-the-store) and the grant of a child agent also refuse
offline.

## When a refresh fails

A refused snapshot keeps the installed one, and the next fetch waits for the retry time.

| `trust::Error` | Do this |
| --- | --- |
| `Missing`, `Stale` | Refuse the check. Find why no fetch works |
| `Time`, `Uncertain` | Correct the clock of the verifier |
| `Rollback`, `Inconsistent` | Find the old cache, or the second publisher |
| `Future` | Correct the clock of the publisher |
| `Signature`, `Authority`, `Cose`, `Form` | Correct the address, or the root of the verifier |
| `Limit` | Raise the limits at the publisher and at the verifier |
| `Retired` | Configure a root of an [accepted algorithm](algorithm-retirement.md) |
| `KeySet` | Correct the address of the issuer, or the algorithm of the profile |
