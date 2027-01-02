# Run the core in a browser Worker and on mobile

The core runs in a dedicated browser Worker, and it compiles for iOS and Android. It needs no runtime, file, socket, or
thread. Your host gives it each input. Use it for an app that [checks grants offline](trust-snapshots.md#check-the-grant-of-an-agent-offline),
or that has a [local authority](local-authority.md) and no server.

To sign people in on a page, use a [component](components.md) instead.

## Build the module

1. Add the target with `rustup target add wasm32-unknown-unknown`.
2. Depend on `rsauthnz` with its default features. The feature `native-custody` has no effect on this target.
3. Build your library as a module:

   ```sh
   cargo rustc --locked --release --lib --target wasm32-unknown-unknown --crate-type cdylib
   ```

[`xtask/portable`](../../xtask/portable/src/lib.rs) is a complete example. Its module imports nothing and exports two
functions, and its [Worker](../../xtask/portable/www/worker.js) starts it in 15 lines.

## Give the core its inputs

| Input | In a browser Worker |
| --- | --- |
| Randomness | Seed a `ChaCha20Rng` with 32 bytes of `crypto.getRandomValues` |
| Time | Make a `Reading` from `Date.now()` and the largest error that you accept |
| Store | Use the [memory binding](memory-binding.md), which ends with the Worker, or [write a binding](storage-binding.md) |
| Custody | Implement it, because no custody of the library builds for these targets |
| Futures | Poll them in your host. A future of the memory binding is ready at its first poll |

## A custody of the host

Implement [`Custody`](custody.md#supply-a-custody), and make each handle with `Handle::new`. `HostCustody` in the example
keeps composite keys in the memory of the Worker. Such a custody has these limits:

- The keys end with the Worker. A new Worker cannot sign for the same authority, unless your app keeps the keys.
- Each script in the Worker can use the keys. So report `Isolation::User`, the weakest level.
- No future can wait for a `Promise`, so the custody cannot sign with WebCrypto.

## Check the portable core

If you change the core, run this command on a Mac:

```sh
cargo xtask portable
```

It builds the example for the Worker and for both mobile targets. Then it runs the example in Chrome, Firefox, and Safari. Each
browser also does each journey of the [components](components.md), and axe-core checks each page. The first run downloads axe-core
into `target/`. Before the first run:

1. Install Chrome and Firefox in `/Applications`.
2. Run `sudo safaridriver --enable`.
3. Add the targets `wasm32-unknown-unknown`, `aarch64-apple-ios`, and `aarch64-linux-android`.

Quit Safari before each run, and keep the Mac unlocked. Safari shows one window while the command runs.

| Failure | Cause |
| --- | --- |
| `gave another report` | A case has another result in that browser. The command prints each line that differs from `xtask/portable/report.txt` and `rsauthnz-site/examples/journeys/report.txt` |
| `closure:` | The core got another crate, or native custody. Review the crate, and add it to `CLOSURE` in `xtask/src/portable.rs` |
| `module:` | The module has an import, shared memory, or another export |
| `trap:` in a report | The module panicked |
| A time limit, or an error at `POST /session` | The browser did not start. Open Safari one time, quit it, and run the command again |

## Tested platforms

All cases pass in Chrome 159, Firefox 162.0.2, and Safari 27.2 on macOS 27.2.1 aarch64. The example compiles for
`aarch64-apple-ios` and `aarch64-linux-android`. No run on a device is recorded.
