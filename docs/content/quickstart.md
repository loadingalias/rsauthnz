# Quickstart: passkeys and sessions

Run a site where a person makes a passkey, signs in, and signs out. Then use the same code in your own project.

## Run it

You need a checkout of this repository, [rustup](https://rustup.rs), and a browser with a passkey provider, such as Chrome. For
Safari, first [use HTTPS on localhost](web-example.md#use-https-on-localhost): it keeps no session cookie over HTTP.

1. In the root of the checkout, make a private directory for the secret of the site, and start the server:

   ```sh
   mkdir -m 700 secrets
   cargo run --locked -p quickstart
   ```

2. Open `http://localhost:8080`. Enter `alice`, select **Sign up**, and make a passkey. A sign-up opens no session, so the page
   asks you to sign in.
3. Select **Sign in with a passkey**. The page shows `Signed in as alice`.
4. Select **Sign out**.
5. Stop the server with Ctrl+C, and delete the passkey from its provider.

The server keeps the accounts in memory, so a restart removes them. An old passkey then gives `rsauthnz: refuse (403)`. Delete it,
and sign up again.

## The server

[`examples/quickstart/src/main.rs`](../../examples/quickstart/src/main.rs) is the full server, on axum:

```rust
use axum::body::{Body, Bytes};
use axum::http::{Request, request::Parts};
use axum::{Router, response::Html, routing::get};
use core::time::Duration;
use rsasync::clock::PhysicalClock;
use rsauthnz::{auth::Auth, custody::FileCustody, custody::Isolation};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_http::Routes;

#[tokio::main]
async fn main() -> Result<(), Box<dyn core::error::Error>> {
    let clock = PhysicalClock::new()?.with_bound(Duration::from_secs(1));
    let custody = FileCustody::open("secrets", Isolation::User)?;
    let auth = Auth::builder("http://localhost:8080", "Quickstart")
        .build(Memory::new(Schedule::None), &custody, move || clock.read())
        .await?;
    let routes = Routes::new(auth)?;
    // A route of the application: the name of the account of the session. A clone of `routes` serves the same `Auth`.
    let me = routes.clone();
    let app = Router::new()
        .route("/", get(Html(include_str!("../index.html"))))
        .route(
            "/me",
            get(async move |request: Request<Body>| match me.session(&request).await {
                Ok((_, account)) => Ok(account.name().as_str().to_owned()),
                Err(problem) => Err(problem.response(me.site()).map(Body::from)),
            }),
        )
        .fallback(async move |parts: Parts, body: Bytes| {
            routes.serve(Request::from_parts(parts, body)).await.map(Body::from)
        });
    let listener = tokio::net::TcpListener::bind((core::net::Ipv4Addr::LOCALHOST, 8080)).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

- **Clock.** `Auth` needs a clock with a known error, and macOS and Windows give none. So this server states one second. On Linux,
  remove `.with_bound(…)`: the kernel gives the error, and a clock with no synchronization refuses the build.
- **Custody.** The directory `secrets` holds the secret of the site ([Hold keys in custody](custody.md)).
- **Store.** `Memory` is for tests and examples ([Choose a store](storage.md)).
- **Routes.** The fallback gives each other path to the [route set](http-binding.md). `/me` shows how a route of your application
  [checks the session](sessions.md#check-the-session-in-your-route).

## The page

[`examples/quickstart/index.html`](../../examples/quickstart/index.html) needs no build step. The route set serves the
[browser adapter](browser-adapter.md) at `/rsauthnz.js`:

```html
<!doctype html>
<meta charset="utf-8">
<title>Quickstart</title>
<p id="status"></p>
<form id="sign-up"><input name="name" required> <button>Sign up</button></form>
<button id="sign-in">Sign in with a passkey</button>
<button id="sign-out">Sign out</button>
<script type="module">
  import { signUp, signIn, signOut, session } from "/rsauthnz.js";
  const status = document.getElementById("status");
  const show = async () => {
    const account = await session();
    status.textContent = account ? `Signed in as ${account.name}` : "Signed out";
  };
  const run = (action) => action().then(show, (error) => { status.textContent = error.message; });
  document.getElementById("sign-up").onsubmit = (event) => {
    event.preventDefault();
    run(async () => {
      await signUp(new FormData(event.target).get("name"));
      event.target.replaceWith("Account made. Now sign in.");
    });
  };
  document.getElementById("sign-in").onclick = () => run(signIn);
  document.getElementById("sign-out").onclick = () => run(signOut);
  show();
</script>
```

## Use it in your own project

1. Make a project, and copy four files of the checkout into it:

   ```sh
   cargo new site && cd site
   checkout=/path/to/rsauthnz
   cp "$checkout"/{rust-toolchain.toml,Cargo.lock,examples/quickstart/index.html} .
   cp "$checkout"/examples/quickstart/src/main.rs src/
   mkdir -m 700 secrets && echo /secrets/ >> .gitignore
   ```

   The toolchain file selects the tested nightly, and the lock file selects the tested version of each dependency.

2. Give `Cargo.toml` these dependencies:

   ```toml
   [dependencies]
   axum = { version = "=0.8.9", default-features = false, features = ["http1", "tokio"] }
   rsasync = { git = "https://github.com/loadingalias/rsasync", branch = "main", default-features = false, features = ["std"] }
   rsauthnz = { git = "https://github.com/loadingalias/rsauthnz", branch = "main", features = ["native-custody"] }
   rsauthnz-conformance = { git = "https://github.com/loadingalias/rsauthnz", branch = "main" }
   rsauthnz-http = { git = "https://github.com/loadingalias/rsauthnz", branch = "main" }
   tokio = { version = "=1.54.1", default-features = false, features = ["macros", "net", "rt-multi-thread"] }
   ```

3. Run `cargo run`.

## Before production

1. Use an HTTPS origin, such as `https://www.app.example`. Passkeys belong to its host for good. If you can
   move the site to another subdomain later, [choose the domain](passkeys.md#choose-the-domain) first.
2. Replace `Memory` with a store that keeps its records, such as [PostgreSQL](postgresql.md).
3. Keep the custody on protected storage, and [keep a copy of it](custody.md#the-keys-of-a-site). Without the site secret, the
   site cannot start again.
4. Put a server in front that limits the connections of a client, and set the
   [limits of the site](admission.md#set-the-limits-of-an-auth).
5. If only invited people can join, make the first account, and then call `.sign_up(SignUp::InvitationOnly)`
   ([Issue an invitation](accounts.md#issue-an-invitation)).

If the build refuses, [`auth::Error`](../../src/auth/mod.rs) gives the cause and the correction.

## Next steps

| You want to | Read |
| --- | --- |
| Set how long people stay signed in | [Keep a person signed in](sessions.md) |
| Show passkeys, names, and activity, or invite a person | [Manage accounts](accounts.md) |
| Let a person in who lost each passkey | [Recover an account](recovery.md) |
| Sign in with Google, Microsoft, GitHub, or an enterprise | [Sign in with a provider](provider-sign-in.md) |
| Say who can do what | [Authorize an operation](authorization.md) |
| Give an AI agent or a CI job limited access | [Enroll an agent](agent-enrollment.md), and then [give it a grant](grants.md) |
| Ask the person before an important operation | [Approve operations](operation-approval.md) |
| Connect an MCP client | [Connect an MCP client](bearer-bridge.md) |
| Connect a CLI | [Call with a CLI credential](cli.md) |
| Run more than one server | [Run several servers](servers.md) |
| See each of these in one application | [Run the web example](web-example.md) |
