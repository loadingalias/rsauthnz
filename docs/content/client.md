# Write an agent or a CLI in Rust

`rsauthnz_http::client` is the client of a native program for a site that uses rsauthnz. It enrolls the key of the program,
keeps its credential current, and signs each request. A program in another language sends the requests of
[Enroll an agent](agent-enrollment.md) or [Connect a CLI](cli.md) itself.

## Make the client

The program has one key in a [custody](custody.md#select-a-custody). The client sends each request with your HTTP client, here
`reqwest`:

```rust ignore
let custody = FileCustody::open(&directory, Isolation::User)?;
let mut random = rsauthnz::random::system();
let key = custody.enroll(KeyId::random(&mut random), Algorithm::default(), &mut random).await?;

let http = reqwest::Client::builder().timeout(Duration::from_secs(60)).build()?;
let send = move |request: Request<Vec<u8>>| {
    let http = http.clone();
    async move {
        let answer = http.execute(request.try_into().ok()?).await.ok()?;
        let mut response = Response::new(Vec::new());
        *response.status_mut() = answer.status();
        *response.headers_mut() = answer.headers().clone();
        *response.body_mut() = answer.bytes().await.ok()?.into();
        Some(response)
    }
};
let client = Client::new("https://app.example", Arc::new(custody), key, clock, rsauthnz::random::system, send);
```

- Save `key.id()` and `key.public_key()`. At the next start, `Handle::new` gives `key` again.
- `send` gives `None` when no complete answer came. It must send each request one time. A request that waits for an approval
  has its answer after at most 50 seconds.
- `clock` is the clock of the [quickstart](quickstart.md#the-server).

## Enroll an agent

On the computer of its owner, the browser brings the approval back to a listener of the agent:

```rust
let listener = Listener::bind()?;
let request = client.enroll_agent("build-agent", Some(listener.address())).await?;
println!("Compare the key {} on {}", client.handle().fingerprint(), request.page);
open(&request.page)?;
let redirect = spawn_blocking(move || listener.receive(ENROLLMENT_LIFETIME)).await??;
client.finish_agent(&request, Some(&redirect)).await?;
save(&request.agent)?;
```

On another computer, the owner gives the agent a [pairing code](agent-enrollment.md#pair-an-agent):

```rust
let agent = client.pair(&code, "build-agent").await?;
```

## Sign each request

```rust
client.sign(&agent, &mut request).await?;
```

Sign just before you send, and send the request once. The client gets a new credential before the old one ends. When the owner
[changes the grant](grants.md), the site answers `403`: call `client.renew()` and sign again.

Other sites can recognize the agent by [another signature](agent-enrollment.md#sign-requests-to-other-sites). For a program that
cannot sign, `client.short_secret` gives a [short secret](short-secret.md).

## Wait for an approval

Some operations [need an approval](operation-approval.md) of the owner. The site then refuses the operation, and its answer names
the approval page:

```rust
if let Some(waiting) = Problem::of(&response).as_ref().and_then(Problem::waiting) {
    println!("Approve this on {}", waiting.page);
    let decision = loop {
        match client.approval_status(&waiting.instance).await? {
            Status::Pending => sleep(Duration::from_secs(1)).await,
            decision => break decision,
        }
    };
}
```

After `Status::Approved`, sign and send the operation again. `Status::Denied` has the reason of the owner, if they gave one.

## Connect a CLI

```rust
let request = client.enroll_cli("Laptop", Some(listener.address())).await?;
open(&format!("https://app.example/cli?code={}", request.user_code))?;
let redirect = spawn_blocking(move || listener.receive(ENROLLMENT_LIFETIME)).await??;
let cli = client.finish_cli(&request, Some(&redirect)).await?.ok_or("no approval")?;
std::fs::write(&path, cli.to_bytes())?;
```

`Cli::from_bytes` gives the CLI again at the next start. It holds no secret. Then make each call with a new operation of 32 random
bytes:

```rust
let answer = client.call(&cli, "/deploy", &operation, Value::Text("staging")).await?;
```

With no browser on the computer, give `None` in place of the address, and show the user code. Then call `finish_cli(&request, None)`
every 5 seconds until it gives the CLI. An agent does the same with `finish_agent`.

## Handle an error

Each method gives a `Problem`:

| `problem.kind()` | What to do |
| --- | --- |
| `ProblemKind::Recovery(Recovery::Wait)` | No answer came. Call the method again |
| `ProblemKind::Recovery(Recovery::Lookup)` | No answer came to `call`, which can have run. Read the state of the application first |
| `ProblemKind::Caused(_, cause)` | The site refused, for the [cause](problems.md) |
| Another one | The site refused. Correct the request, or enroll again |

The [native CLI example](native-cli-example.md) and the [native agent example](native-agent-example.md) use the client.
