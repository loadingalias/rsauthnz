//! A host of a site, for a run with a client in another language.

use core::mem::DropGuard;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};

use super::*;

/// Runs `client` with the port of a host of `site` on this computer.
pub(super) fn serve<T>(site: &Site, client: impl FnOnce(&str) -> T) -> T {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("an address");
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for stream in listener.incoming() {
                if !answer(site, stream.expect("a connection")) {
                    return;
                }
            }
        });
        // The last connection ends the host, also after a panic of the client.
        let _last = DropGuard::new(address, |address| drop(TcpStream::connect(address)));
        client(&address.port().to_string())
    })
}

/// Serves the one HTTP/1.1 request of `stream` with the route set. Gives `false` for a connection with no request.
fn answer(site: &Site, mut stream: TcpStream) -> bool {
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
    let response = ready(site.routes.serve(request));
    let mut head = format!("HTTP/1.1 {}\r\nconnection: close\r\n", response.status());
    for (name, value) in response.headers() {
        head.push_str(&format!("{name}: {}\r\n", value.to_str().expect("a field value")));
    }
    head.push_str(&format!("content-length: {}\r\n\r\n", response.body().len()));
    stream.write_all(head.as_bytes()).expect("the head");
    stream.write_all(response.body()).expect("the body");
    true
}
