//! The interop run of the bearer bridge with the MCP TypeScript SDK (A449): the client of `mcp_client.mjs` finds the
//! bridge from the `401` of a minimal MCP resource, names its metadata document, gets a token after the approval of the
//! owner with a test passkey, and calls the resource. Install the client in a directory outside the repository, then
//! run the test:
//!
//! ```text
//! npm install --prefix <dir> --ignore-scripts --save-exact @modelcontextprotocol/client@2.4.0
//! RSAUTHNZ_MCP_CLIENT=<dir> cargo xtask test -p rsauthnz-http --run-ignored only --no-capture -E 'test(mcp)'
//! ```

use core::mem::DropGuard;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};

use super::*;

/// Contract: an independent MCP client gets a token of the bridge for its metadata document and calls the resource.
#[test]
#[ignore = "an interop run: needs Node and the MCP client in RSAUTHNZ_MCP_CLIENT"]
fn the_mcp_typescript_sdk_gets_a_token_and_calls_the_resource() {
    let dir = std::path::PathBuf::from(std::env::var("RSAUTHNZ_MCP_CLIENT").expect("the directory of the client"));
    let document = dir.join("client.json");
    let fetched = document;
    let site = Site::with("mcp", |build| {
        build.documents(move |_url| {
            let bytes = std::fs::read(&fetched).ok();
            async move { bytes.map(|bytes| DocumentBody { bytes, max_age: None }) }
        })
    });
    let certificate = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "1",
        ])
        .args(["-subj", "/CN=app.example", "-addext", "subjectAltName=DNS:app.example"])
        .args(["-keyout", "key.pem", "-out", "cert.pem"])
        .current_dir(&dir)
        .output()
        .expect("openssl");
    assert!(certificate.status.success(), "{certificate:?}");
    std::fs::write(dir.join("client.mjs"), include_str!("mcp_client.mjs")).expect("the client script");

    host(&site, |port| {
        let mut node = Command::new("node")
            .args(["client.mjs", port, ".", "client.json"])
            .current_dir(&dir)
            .env("NODE_EXTRA_CA_CERTS", dir.join("cert.pem"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("node");
        let (mut input, output) = (node.stdin.take().expect("stdin"), node.stdout.take().expect("stdout"));
        let mut lines = BufReader::new(output)
            .lines()
            .map(|line| line.expect("a line of the client"));
        let authorize = lines.next().expect("the authorization request");
        let (_, query) = authorize
            .split_once('?')
            .expect("the query of the authorization request");
        let (status, shown) = site.review_query(query);
        assert_eq!(status, StatusCode::OK, "{shown}");
        assert!(shown.contains(r#""described":"agent.example""#), "{shown}");
        let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
        let approve = format!(
            r#"{{"query":"?{query}","deadline":{},"permissions":[{{"resource":"test:doc-1","action":"test:doc.read"}}]}}"#,
            START + 3_600
        );
        let approved = site.post(&mut browser, "/oauth/approve", approve.as_bytes());
        writeln!(input, "{}", member(&approved, "redirect")).expect("the redirect to the client");
        let rest: Vec<String> = lines.collect();
        println!("{authorize}\n{}", rest.join("\n"));
        assert!(node.wait().expect("the client ends").success(), "{rest:?}");
        assert_eq!(rest.first().map(String::as_str), Some(r#"TOOLS ["read"]"#));
        assert!(rest.iter().any(|line| line.contains("test:doc-1")), "{rest:?}");
    });
}

impl Site {
    /// The review of the consent page of the authorization request of the query `query`, with no `?`.
    fn review_query(&self, query: &str) -> (StatusCode, String) {
        let body = format!(r#"{{"query":"?{query}"}}"#);
        self.send(&mut Browser::default(), "POST", "/oauth/authorization", body.as_bytes())
    }
}

/// Runs `client` with the port of a host of `site` on this machine ([`serve`]).
pub(super) fn host<T>(site: &Site, client: impl FnOnce(&str) -> T) -> T {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("an address");
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for stream in listener.incoming() {
                if !serve(site, stream.expect("a connection")) {
                    return;
                }
            }
        });
        // The last connection ends the host, also after a panic of the client.
        let _last = DropGuard::new(address, |address| drop(TcpStream::connect(address)));
        client(&address.port().to_string())
    })
}

/// Serves the one HTTP/1.1 request of `stream`: the minimal MCP resource at `/mcp`, and the route set at each other
/// path. Gives `false` for a connection with no request.
fn serve(site: &Site, mut stream: TcpStream) -> bool {
    let mut reader = BufReader::new(stream.try_clone().expect("the stream"));
    let mut line = String::new();
    if reader.read_line(&mut line).expect("the request line") == 0 {
        return false;
    }
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next().expect("a method"), parts.next().expect("a path"));
    let mut request = Request::builder().method(method).uri(path);
    let mut length = 0;
    loop {
        let mut field = String::new();
        reader.read_line(&mut field).expect("a field");
        let Some((name, value)) = field.trim_end().split_once(':') else {
            break;
        };
        if name.eq_ignore_ascii_case("content-length") {
            length = value.trim().parse().expect("a length");
        }
        request = request.header(name, value.trim());
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).expect("the body");
    let request = request.body(body).expect("a request");
    let response = if path == "/mcp" {
        resource(site, &request)
    } else {
        ready(site.routes.serve(request))
    };
    let mut head = format!("HTTP/1.1 {}\r\nconnection: close\r\n", response.status());
    for (name, value) in response.headers() {
        head.push_str(&format!("{name}: {}\r\n", value.to_str().expect("a field value")));
    }
    head.push_str(&format!("content-length: {}\r\n\r\n", response.body().len()));
    stream.write_all(head.as_bytes()).expect("the head");
    stream.write_all(response.body()).expect("the body");
    true
}

/// The answer of the MCP resource: `401` with the address of its metadata without a valid token, and the JSON-RPC
/// answer of `initialize`, `tools/list`, and `tools/call` of the tool `read` with one. Each other method is not found.
fn resource(site: &Site, request: &Request<Vec<u8>>) -> http::Response<Vec<u8>> {
    let token = request.headers().contains_key("authorization");
    let (action, doc) = (id::<Action>("test:doc.read"), id::<Resource>("test:doc-1"));
    let Ok(_) = ready(site.routes.agent(request, &action, &doc)) else {
        let metadata = "https://app.example/.well-known/oauth-protected-resource/mcp";
        return rsauthnz_http::bridge::unauthorized(Some(metadata), token);
    };
    let body = core::str::from_utf8(request.body()).expect("JSON");
    let id = body
        .split_once(r#""id":"#)
        .map(|(_, rest)| rest.split([',', '}']).next().expect("an id"));
    let result = match (request.method().as_str(), id) {
        ("POST", None) => {
            return http::Response::builder()
                .status(202)
                .body(Vec::new())
                .expect("a response");
        }
        ("POST", Some(_)) => match member(body, "method") {
            "initialize" => format!(
                r#""result":{{"protocolVersion":"{}","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"rsauthnz","version":"1"}}}}"#,
                member(body, "protocolVersion")
            ),
            "tools/list" => r#""result":{"tools":[{"name":"read","inputSchema":{"type":"object"}}]}"#.to_owned(),
            "tools/call" => r#""result":{"content":[{"type":"text","text":"test:doc-1"}]}"#.to_owned(),
            _ => r#""error":{"code":-32601,"message":"Method not found"}"#.to_owned(),
        },
        _ => {
            return http::Response::builder()
                .status(405)
                .body(Vec::new())
                .expect("a response");
        }
    };
    let body = format!(r#"{{"jsonrpc":"2.0","id":{},{result}}}"#, id.expect("an id"));
    http::Response::builder()
        .header("content-type", "application/json")
        .body(body.into_bytes())
        .expect("a response")
}
