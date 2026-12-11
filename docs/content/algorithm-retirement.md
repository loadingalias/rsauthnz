# Retire a broken algorithm

When a signature primitive breaks, such as ECDSA P-256, the operator retires it. After one commit, each passkey,
session, CLI call, agent request, workload credential, and trust root that depends only on that primitive refuses at
its next check. No record is scanned or rewritten. Each person keeps a path back that does not depend on the retired
primitive. Module `rsauthnz::retire` gives the operations.

## What a retirement changes

A retirement names one primitive (`crypto::Primitive`) and an optional time of compromise. The primitives are
`Ed25519`, `EcdsaP256`, `EcdsaP384`, `Rsa` (each padding), `MlDsa65`, and `SlhDsaSha2_128s`. Each algorithm of the
registry has one primitive, or two for a composite (`algorithm.primitives()`).

| What | At its next check |
| --- | --- |
| A passkey of a retired algorithm | Its sign-in refuses with `passkey::Error::Retired`. The registration options no longer offer the algorithm, and a registration of it refuses |
| A session | Its check refuses with `session::Error::Retired`, and `Auth` treats it as signed out. With a time of compromise, a session whose sign-in was before that time keeps its validity |
| A CLI call | Its admission refuses with `local::Error::Retired` when each primitive of the CLI key or of the issuer key is retired |
| An agent request or credential | `authz::check_agent`, `scope.enforce`, and the issue of a credential refuse with `grant::Error::Retired` |
| A workload credential | `workload::admits`, an issuance, and `view.admits` of a trust snapshot refuse with `workload::Error::Retired` |
| A trust root | A snapshot whose retired set retires its root does not install: `trust::Error::Retired` |

A composite, such as the default ML-DSA-65 + ECDSA P-256, stays valid while one of its components is accepted, because
both signatures must verify. The evidence then names the remaining guarantee: `Authentication::PostQuantum` after a
retirement of Ed25519, or `Authentication::Classical` after a retirement of ML-DSA-65 (`evidence.authentication()`,
`granted.authentication()`). So the default profile turns the break of one component into a planned rotation, not an
outage.

The time of compromise applies only to a session. A signature that a check verifies now, such as a passkey assertion or
a credential, cannot prove when it was made. So it refuses after any retirement of its primitive.

## Before you start

- An authorization policy that permits the operator `retire::action()` (`rsauthnz:algorithm.retire`) on the site
  (`auth::invite_resource()`, `rsauthnz:site`) ([Authorization](authorization.md)).
- A recovery code for each account, so that a person whose passkeys all use the retired algorithm can come back
  ([Recover an account](recovery.md)).

## Retire an algorithm through `Auth`

Call `auth.retire(&access, retirement)` from a route of your operator page, with the session of the operator. It needs
a fresh user verification, and the policy decides the permit.

```rust
use core::time::Duration;

use rsauthnz::crypto::Primitive;
use rsauthnz::retire::Retirement;

let (access, _) = routes.session(&request).await?;
let retirement = Retirement {
    primitive: Primitive::EcdsaP256,
    // The time since the Unix epoch at which the break became possible, or `None` to end each session of P-256.
    compromise: Some(Duration::from_secs(1_800_000_000)),
};
routes.auth().retire(&access, retirement).await?;
```

`auth.retired()` gives the current `Retired` set, for the operator page. The route set gives it on the account page:
`GET /account` answers `"retired":["ecdsa-p256"]`, and `"retired":true` for each passkey of a retired algorithm. Show
the statement of the next section there.

A retirement only removes authority, and it cannot be undone. One commit retires one primitive. A second retirement of
the same primitive refuses with `retire::Error::Already`, and a time of compromise after now refuses with
`retire::Error::Compromise`.

## Paths to enroll again

- **A person.** A passkey of another accepted algorithm still signs in. A recovery code is a keyed digest, so it
  depends on no public-key algorithm: it installs a passkey of an accepted algorithm, and its session depends on no
  signature algorithm. If each authenticator of an account offers only retired algorithms, the account can recover but
  cannot add a passkey. Tell the person this on the account page.
- **An agent.** An agent of the default composite keeps serving on its other component. It rotates its key, or enrolls
  again ([Enroll an agent](agent-enrollment.md)).
- **A CLI.** A CLI enrolls again with a key of an accepted algorithm ([Connect a CLI](cli.md)).
- **A workload.** A workload renews under a rotated issuer key, or registers a key of an accepted algorithm
  ([Issue and manage workload credentials](workload.md)).
- **A trust root.** Configure a root of an accepted algorithm at each verifier, and publish its snapshots
  ([Trust snapshots](trust-snapshots.md)).

## The explicit path

`Retirements::new(authority, limits)` gives the retirements of one authority. Each authority has its own retired set.
`Auth` retires in the set of the site, and the CLIs of the site read that set (`local::Authority::with_retired`).

1. Check the permit of the operator: `authz::check(evidence, &retire::action(), &resource, &policy, now)` gives the
   `Checked` scope. For a policy that reads records, use `authz::check_stored(store, …).await`.
2. Call `retirements.retire(store, &checked, retirement, now, random, driver)`. Add your other gates, such as
   `fresh.gate(&mut proposal)`, and commit the proposal with its plan. The commit reads the set and the reads of the scope
   (`checked.gate`), and its deadline is the deadline of the scope.

A check on the explicit path reads the set in the same store call as its own records:
`store.read_keys([&own_key, &retire::key(&authority)])` ([Storage contract](storage.md)). Then `retire::read(record,
limits)` gives the `Retired` set, and `retired.check(algorithm, established)` gives the remaining `Authentication`, or
the retired primitive that refuses. `established` is the time at which a signature established a stored authority, or
`None` for a signature that you verify now. `workload::admits` and `workload::Pending::new` take the record of the set
of the issuer as an input.

## Restore and remote verifiers

The retired set is one record of the authority (`Kind::Retired`), and an anchor of the authority
(`journal::Role::Retired`). Each retirement writes a new version of it, and the creation entry of the restore journal
holds the new version. So a restore from a snapshot before a retirement keeps the retirement ([Restore
journal](restore.md)). The record has no end, and no expiry removes it.

A remote verifier gets the set in its trust snapshot (`view.retired()`). It refuses from its next snapshot, within
the stated window of that snapshot: until a refresh, the installed snapshot still admits a credential.

## Operations

| Operation | Result |
| --- | --- |
| `auth.retire(&access, retirement)` | The commit of the retirement by a permitted person with a fresh user verification |
| `auth.retired()` | The current `Retired` set of the site |
| `Retirements::new(authority, limits)` | The retirements of one authority |
| `retirements.retire(store, &checked, retirement, now, random, driver)` | `(Proposal, Plan)` of a retirement |
| `retirements.read(store)` | The current `Retired` set |
| `retire::key(&authority)`, `retire::read(record, limits)` | The key of the set for a read, and the set of its record |
| `retired.check(algorithm, established)` | The remaining `Authentication`, or the retired `Primitive` |
| `retired.accepts(algorithm)`, `retired.retirements()` | Whether no primitive of the algorithm is retired, and the retirements |
| `algorithm.primitives()`, `primitive.name()`, `primitive.post_quantum()` | The primitives of an algorithm, and their names in a page |

A retirement reads one record and writes one. A check reads the set in the store call of its own records: a session
check reads three keys in one call, and writes nothing.

## Errors

| Error | Cause | Recovery |
| --- | --- | --- |
| `retire::Error::Already` | The set retires the primitive already | Refuse |
| `retire::Error::Compromise` | The time of compromise is after now | Give the time of the break |
| `retire::Error::Scope` | The scope of the operator is of another action | Check the permit of `retire::action()` |
| `retire::Error::Record` | The record of the set has no valid form | Restore the store from a snapshot |
| `auth::Error::Authorization` | The policy does not permit the person | Refuse |

## Limits

- A retirement needs at least one sound primitive. A practical, constructive proof that P = NP would leave no one-way
  function: every signature, hash, key exchange, and TLS would fail, post-quantum ones too. Only information-theoretic
  methods and an out-of-band path, such as an in-person check that the application owns, would remain. rsauthnz makes
  no claim past this limit.
- A broken hash or key exchange needs new digests or keys, which no retirement can make from stored data. It is out of
  the scope of v0.1.
- Operation approvals do not exist yet. When they do, each approval records its algorithm, and its check reads the
  set.

## Support

The retirements run in the tests on this Mac (macOS aarch64), on the memory binding: a session and a sign-in of a
retired Ed25519 passkey, a session from before a time of compromise, an agent composite with one and then both
components retired, a recovery that installs an ES256 passkey after a retirement of Ed25519, a restore from a snapshot
before a retirement, a remote verifier with an SLH-DSA root before and after its next snapshot, and a retirement
through `Auth` by a permitted person. No browser or authenticator ran a retirement.
