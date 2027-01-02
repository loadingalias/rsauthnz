# Retire a broken algorithm

When a signature algorithm breaks, such as ECDSA P-256, one commit retires it. Each passkey, session, and credential that
depends only on that algorithm refuses at its next check. No other record changes.

Retire an algorithm also when your rules end its use. NIST
[disallows](https://csrc.nist.gov/projects/crypto-transitions/timelines) a new signature with P-256 or Ed25519 alone after
2027-12-31, and most passkeys use P-256.

## What a retirement changes

The [default profile](profiles.md) has two algorithms, and it stays valid while one of them is sound. Thus the break of one
algorithm is a planned rotation for your agents, workloads, and CLIs, and not an outage.

| What | After the retirement |
| --- | --- |
| A passkey of the algorithm | It signs no one in. The site no longer offers the algorithm for a new passkey |
| A session or an approval from such a passkey | It refuses, unless it is from before the time of compromise |
| A credential of the default profile | It stays valid. `evidence.authentication()` names the guarantee that is left |
| A credential with only the algorithm | It refuses |
| A [trust snapshot](trust-snapshots.md) | A remote verifier refuses from its next snapshot. A root of the algorithm installs no snapshot |

## Before you start

- Permit your operators the action `rsauthnz:algorithm.retire` on the resource `rsauthnz:site` in
  [your policy](authorization.md).
- Ask each person to keep a [recovery code](recovery.md). A person whose passkeys all use the algorithm needs it.

## Retire the algorithm

Call this from a route of your operator page. The operator needs a sign-in in the last 5 minutes:

```rust
use core::time::Duration;

use rsauthnz::crypto::Primitive;
use rsauthnz::retire::Retirement;

let (access, _) = routes.session(&request).await?;
let retirement = Retirement {
    primitive: Primitive::EcdsaP256,
    compromise: Some(Duration::from_secs(1_800_000_000)),
};
routes.auth().retire(&access, retirement).await?;
```

`compromise` is the time at which the break became possible, in seconds since the Unix epoch. A session from before that
time stays signed in. `None` ends each session of the algorithm.

You cannot undo a retirement, and a [restore](restore.md) keeps it. `auth.retired()` gives the current set for your page.
[`Primitive`](../../src/crypto/mod.rs) names each algorithm that you can retire.

## Give each person and agent a way back

- **A person** signs in with a passkey of another algorithm, or [recovers the account](recovery.md) and makes a new passkey.
  The new passkey needs a device that offers an accepted algorithm. `GET /account` marks each retired passkey, so the
  [account page](accounts.md) can ask the person to replace it.
- **An agent** [replaces its key](agent-enrollment.md#replace-the-key-of-an-agent), or enrolls again.
- **A CLI** [connects again](cli.md).
- **A workload** renews under a rotated issuer key, or registers a new key ([Issue credentials to workloads](workload.md)).
- **A trust root**: configure a root of an accepted algorithm at each verifier.

## Without `Auth`

[`Retirements`](../../src/retire/mod.rs) retires an algorithm for one authority, and each authority has its own set. Read
`retire::key(&authority)` in the same store call as the records of your check. `local::Authority::with_retired` gives the
set of a site to its CLIs.

## What a retirement cannot do

A retirement needs one sound signature algorithm. It does not repair a broken hash or key exchange, because each stored
digest or key then needs a new value.
