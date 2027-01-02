# Serve a site without a proxy

`rsauthnz_rsnetwork::host` is one server for the [routes of a site](http-binding.md) and for your own routes. It serves HTTP/3,
HTTP/2, and HTTP/1.1 on one port. It needs no web framework.

## Start the server

[Add `rsauthnz-rsnetwork`](crates.md#add-postgresql-or-rsnetwork). You need a certificate with its chain and its key, in PEM.
Open the port on TCP and on UDP.

```rust
use core::error::Error as _;
use rsauthnz_rsnetwork::host::{Host, Limits};
use rsnetwork::tls::{CertificateDer, Identity, PemObject as _, PrivateKeyDer};

let identity = Identity {
    chain: CertificateDer::pem_file_iter("fullchain.pem")?.collect::<Result<_, _>>()?,
    key: PrivateKeyDer::from_pem_file("privkey.pem")?,
};
let host = Host::tls(identity, Limits::DEFAULT, |method, path, problem| {
    eprintln!("{method} {path}: {problem}: {:?}", problem.source());
})?;
let routes = Arc::new(routes);
let server = host.tokio("[::]:443".parse()?, move |request| {
    let routes = Arc::clone(&routes);
    async move {
        match request.uri().path() {
            "/" => page(),
            _ => routes.serve(request).await,
        }
    }
});
let server = server.await?;
```

`curl -sI https://example.com/`, with the name of your site, then shows `HTTP/2 200` and an `alt-svc` field that names HTTP/3.

- **Your routes.** The closure gets each request with its whole body. Match your own paths first, and give each other path to the
  route set. You can answer `HEAD` as `GET`, because the host then sends the length and no body.
- **Versions.** A client first connects over TCP. Each response there names HTTP/3, so its next connection can use HTTP/3. When a
  network drops UDP, the client stays on HTTP/2.
- **Problems.** The host prints nothing. It gives each [problem](http-binding.md#return-a-problem) to your function, with the
  method and the path of the request. The path has no query, because a query can hold a secret. A response that has no valid form,
  such as `204` with a body, is also a problem. Its client gets no response.
- **Runtimes.** `host.tokio` serves on Tokio. On Linux and macOS, `host.rsasync` serves in the same way on the movable pool of
  rsasync. Its [rustdoc](../../rsauthnz-rsnetwork/src/host.rs) shows the runtime.

## Replace the certificate

```rust
let config = host.config().ok_or("a host with no TLS")?;
config.rotate(renewed)?;
```

Each later connection gets the new certificate. The open connections go on. When the key is not the key of the certificate, the
call refuses, and the host keeps the old certificate.

## Stop the server

```rust
server.close(Duration::from_secs(10)).await;
```

The server takes no new request, and completes each request that it took. The call returns when each client closed its
connection, and after 10 seconds at the latest. Then the server ends each connection that remains, such as the one of a client that
reads slowly or that lost its network.

## Set the limits

| Limit | Default | At the limit |
| --- | --- | --- |
| `memory_mib_max`: the memory of the connections, the request bodies, and the responses | 512 MiB | A request with a body gets `503`. A response that does not fit becomes `500` with `{"recovery":"check"}` |
| The connections: one on TCP and one on QUIC for each MiB | 512 and 512 | One more on TCP waits. One more on QUIC gets no answer, so its client uses TCP |
| `body_bytes_max` | 64 KiB | The request gets `413` before the rest of its body arrives |
| `body_time_max` | 30 seconds | The request ends with no response |

- Give at least one MiB for each thread of the runtime.
- For a [provider API](provider-api.md), set `body_bytes_max` to 1 MiB.
- No limit ends a client that never reads its response. It holds its connection and the memory of the response until the server
  stops.

[Limit the work of a site](admission.md) bounds the commits and the signature checks.

## Serve behind a proxy

`Host::plain(limits, problems)` serves HTTP/1.1 with no TLS, for a proxy that has the certificate. Only the proxy may reach its
address, so use a loopback or a private address. The guide of the routes says [what the proxy must
pass](http-binding.md#the-route-set).
