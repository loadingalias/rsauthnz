//! The loopback listener of a native program: the browser of the nurse comes back to it with the query of an
//! approval, and the program opens the approval page in that browser.

use std::io;
use std::process::{Command, Stdio};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::time::{Duration, Instant, timeout_at};

use super::Error;

/// The most connections with no request that the listener takes before it ends.
const CONNECTIONS_MAX: usize = 8;

/// The longest wait for the request of one connection.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The most bytes of the head of the request of the browser.
const HEAD_BYTES_MAX: usize = 8 * 1024;

/// Opens `address` in the default browser of this computer. The program does not wait for the browser.
///
/// # Errors
///
/// The error of the start of the opener.
pub fn open(address: &str) -> io::Result<()> {
    let (program, arguments): (&str, &[&str]) = cfg_select! {
        target_os = "macos" => ("open", &[]),
        windows => ("rundll32", &["url.dll,FileProtocolHandler"]),
        _ => ("xdg-open", &[]),
    };
    let mut child = Command::new(program)
        .args(arguments)
        .arg(address)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    // An opener can wait for the browser to close, so a thread reaps it, and the program goes on.
    std::thread::spawn(move || drop(child.wait()));
    Ok(())
}

/// The query of the request `GET <path>?<query>` that the browser brings to `listener`, before `deadline`. The
/// listener answers the first request and ends. A connection that closes, or sends nothing within 10 seconds, does
/// not count.
///
/// # Errors
///
/// No request before `deadline`, too many connections with no request, and a request for another path.
pub async fn receive(listener: TcpListener, path: &str, deadline: Instant) -> Result<String, Error> {
    for _ in 0..CONNECTIONS_MAX {
        let (mut stream, _) = timeout_at(deadline, listener.accept())
            .await
            .map_err(|_| "the approval did not come back before its end: start again")??;
        let until = deadline.min(Instant::now() + REQUEST_TIMEOUT);
        let mut head = vec![0; HEAD_BYTES_MAX];
        let mut len = 0;
        // Read the complete head, so that the close after the answer resets no connection that has unread bytes.
        while len < head.len() && !head[..len].ends_with(b"\r\n\r\n") {
            match timeout_at(until, stream.read(&mut head[len..])).await {
                Ok(Ok(read)) if read > 0 => len += read,
                _ => break,
            }
        }
        if len == 0 {
            continue;
        }
        let query = query(&head[..len], path);
        let (status, text) = match query {
            Some(_) => ("200 OK", "Done. Return to your terminal."),
            None => (
                "400 Bad Request",
                "This address takes only the redirect of an approval.",
            ),
        };
        let answer = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\n\
             Connection: close\r\nContent-Length: {}\r\n\r\n{text}",
            text.len()
        );
        // The answer only informs the nurse. The program goes on after a failed write.
        drop(
            timeout_at(until, async {
                stream.write_all(answer.as_bytes()).await?;
                stream.shutdown().await
            })
            .await,
        );
        return query.ok_or_else(|| "the browser brought no approval: start again".into());
    }
    Err("the listener had too many connections with no request: start again".into())
}

/// The query of the request line `GET <path>?<query> HTTP/1.1` at the start of `head`.
fn query(head: &[u8], path: &str) -> Option<String> {
    let line = head.split(|byte| *byte == b'\r').next()?;
    let line = core::str::from_utf8(line).ok()?;
    let target = line.strip_prefix("GET ")?.strip_suffix(" HTTP/1.1")?;
    let query = target.strip_prefix(path)?.strip_prefix('?')?;
    Some(query.to_owned())
}

/// The value of the parameter `name` of the query `query`, with no percent-decoding: each value of the record and of
/// the bridge is base64url, so it has no escape.
#[must_use]
pub fn parameter<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
}
