# Run the native CLI example

The example connects a CLI to an account of the web example, and makes a signed call. You need a checkout and the toolchain
that `rust-toolchain.toml` pins.

## Connect a CLI to your account

1. [Run the web example](web-example.md#run-the-example), and make an account.
2. In a second terminal, give a new directory outside the checkout for the key of the CLI:

   ```sh
   cargo run --locked -p native-cli --features native-custody -- enroll "$HOME/.rsauthnz-laptop-cli" "Laptop"
   ```

   The browser opens the approval page. In a script, the CLI only prints the address.
3. Compare the fingerprint with your terminal, and select **Approve this CLI**. The terminal prints the account.
4. Make another call:

   ```sh
   cargo run --locked -p native-cli --features native-custody -- status "$HOME/.rsauthnz-laptop-cli"
   ```

Give a port after the name when the web example uses another port than 8080, such as `8081`. Add `--device-code` when the
browser is on another computer. Then type the user code in the page.

The directory holds the private key. The web example keeps its accounts in memory, so after its restart, connect again with
a new directory.

[Connect a CLI](cli.md) explains each step. The code is in
[`browser.rs`](../../examples/native-cli/src/browser.rs).

## Run the headless example

This run shows the [first administrator of a local authority](local-authority.md), with no browser and no site:

```sh
cargo run --locked -p native-cli --features native-custody
```

It prints each step: the owner makes a one-use value, the CLI binds its key with it, and two signed calls pass. A second use
of the value refuses, and so does a repeated proof. The program removes its keys at the end. If it fails and cannot remove
them, the error names the directory.

## Sign in with Keycloak

The [device example](../../examples/native-cli/src/device.rs) signs up and signs in with a provider, with no browser on the
device. [Prepare the provider](web-example.md#sign-in-with-keycloak), and run the example:

```sh
cargo run --locked -p native-cli --features native-custody -- keycloak
```

A form client acts for the person here. In your CLI,
[show the address and the code to the person](provider-sign-in.md#sign-in-without-a-browser-on-the-device).

## Tested platforms

The first two journeys pass on macOS aarch64, and on Ubuntu 26.04 x86_64 with glibc and with musl. No Windows run is recorded.
