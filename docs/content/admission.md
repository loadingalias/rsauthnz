# Limit the work of a site

A flood of requests must not delay each other person. `Auth` limits the work that needs its commit drivers. Your host
limits the rest: connections, the time of the header, and the size of the body.

## Set the limits of an `Auth`

```rust
let builder = builder.drivers(NonZeroUsize::new(8).ok_or("no driver")?).admission(Admission {
    waiting_max: 64,
    budget: Some(Budget {
        interval: Duration::from_millis(1),
        burst: 1_000,
    }),
});
```

| Setting | Default | What it limits |
| --- | --- | --- |
| `drivers` | 1 | The commits, and the sign-ins with their signature check, at one time. Use more with a store that commits in parallel, such as PostgreSQL |
| `waiting_max` | 64 | The requests that wait for a driver |
| `budget` | None | The commits over time: `burst` at once, and one more in each `interval` |

A request over a limit gets `503` with `Retry-After: 1` and `{"recovery":"restart"}`, before the store does work for it. A
check of a session or of an agent request takes no driver, so these limits never refuse it.

The queue is fair, and you set nothing for it. A flood with one passkey, or a burst of one agent, takes at most half of the
places, and only its first waiting request goes before the later requests of other people. The operations of one grant with a
budget or an approval also take turns, one driver at a time, so the burst leaves the other drivers to other people.

[Check a host at its limits](host-limits.md) shows how the examples stay available under a flood.

## Admit work without `Auth`

Each public operation names its cost class in its rustdoc, such as "Cost class: `Verify`". Give each
[`Class`](../../src/limits/mod.rs) its own bound and its own queue, so that slow work of one class never holds another:

| Class | Work | Where to run it |
| --- | --- | --- |
| `Parse` | Linear work on bounded input | In the request |
| `Verify` | Signatures and key derivation | In a pool with the size of your CPU |
| `Mutate` | One commit, or one bounded expiry pass | In a pool with the size of your store |
| `External` | Slow custody, or a provider | In its own pool |

A passkey sign-in has one step for each of three classes: `rp.sign_in_read` reads the store, `records.verify()` checks the
signature, and `sign_in.open` makes the commit.

[Parser limits](parser-limits.md) gives the bounds of the input, and [Bound the signature
checks](verification.md#bound-the-signature-checks) gives the bound of one artifact.
