//! The load generator of the resource runs of the examples: HTTP/2 clients, an open-loop load with corrected latency,
//! and the counts of the records of the memory binding.

use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::time::Duration;

use axum::body::Bytes;
use http::{Request, StatusCode};
use rsauthnz::store::{Kind, Store as _};
use rsauthnz_conformance::memory::Memory;

/// One HTTP/2 connection of a client. Its clones share the connection.
#[derive(Clone)]
pub(crate) struct Client(h2::client::SendRequest<Bytes>);

impl Client {
    /// A new connection to `address`.
    pub(crate) async fn connect(address: SocketAddr) -> Self {
        let tcp = tokio::net::TcpStream::connect(address).await.expect("a connection");
        tcp.set_nodelay(true).expect("no delay");
        let (client, connection) = h2::client::handshake(tcp).await.expect("an HTTP/2 connection");
        tokio::spawn(async move {
            // The connection ends when the server stops.
            let _closed = connection.await;
        });
        Self(client)
    }

    /// The status and the body of the response to a `POST` of `body` to `path`, with the headers `headers`.
    pub(crate) async fn post(&self, path: &str, headers: &[(&str, &str)], body: Bytes) -> (StatusCode, Vec<u8>) {
        let mut request = Request::post(format!("http://localhost{path}"));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        self.send(request.body(()).expect("a request"), body).await
    }

    /// The status and the body of the response to `request` with `body`.
    pub(crate) async fn send(&self, request: Request<()>, body: Bytes) -> (StatusCode, Vec<u8>) {
        let mut client = self.0.clone().ready().await.expect("a ready client");
        let (response, mut stream) = client.send_request(request, body.is_empty()).expect("a stream");
        if !body.is_empty() {
            stream.send_data(body, true).expect("the body");
        }
        let response = response.await.expect("a response");
        let status = response.status();
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.expect("a chunk");
            body.flow_control().release_capacity(chunk.len()).expect("capacity");
            bytes.extend_from_slice(&chunk);
        }
        (status, bytes)
    }
}

/// One request of a load: its status, and the time from its planned start to the end of its response. The time has
/// each wait of the client too, so a late start does not hide a slow server.
pub(crate) type Sample = (StatusCode, Duration);

/// An open-loop load: `rate` requests in each second for `time`, in steps of one millisecond. Each request starts at
/// its planned time, also when an earlier response is late. `request` gives the status of the request with a number.
pub(crate) async fn load<F>(rate: u32, time: Duration, request: impl Fn(u64) -> F) -> Vec<Sample>
where
    F: Future<Output = StatusCode> + Send + 'static,
{
    let mut step = tokio::time::interval(Duration::from_millis(1));
    let steps = u64::try_from(time.as_millis()).expect("a short load");
    let mut requests = Vec::new();
    let mut sent = 0;
    for elapsed in 1..=steps {
        let planned = step.tick().await;
        let due = elapsed * u64::from(rate) / 1_000;
        for number in sent..due {
            let request = request(number);
            requests.push(tokio::spawn(async move { (request.await, planned.elapsed()) }));
        }
        sent = due;
    }
    let mut samples = Vec::with_capacity(requests.len());
    for request in requests {
        samples.push(request.await.expect("a request of the load"));
    }
    samples
}

/// The times of the samples of `samples` with a status that `keep` takes, in order.
pub(crate) fn times(samples: &[Sample], keep: impl Fn(StatusCode) -> bool) -> Vec<Duration> {
    let mut times: Vec<_> = samples
        .iter()
        .filter(|(status, _)| keep(*status))
        .map(|(_, time)| *time)
        .collect();
    times.sort_unstable();
    times
}

/// The percentile `percent` of the ordered `times`: the smallest time that is at least as large as that share of
/// them. No time gives zero.
pub(crate) fn percentile(times: &[Duration], percent: usize) -> Duration {
    let rank = (times.len() * percent).div_ceil(100).max(1);
    times.get(rank - 1).copied().unwrap_or_default()
}

/// The records of `memory` that have an end: the retained state that the expiry pass removes.
pub(crate) async fn ending(memory: &Memory) -> usize {
    let mut records = 0;
    for kind in Kind::ALL {
        let prefix = kind.key(&[]).expect("a prefix");
        let page = memory.clone().range(&prefix, None, NonZeroUsize::MAX).await;
        records += page
            .expect("a range")
            .iter()
            .filter(|(_, record)| record.end.is_some())
            .count();
    }
    records
}

/// The records of `memory`.
pub(crate) async fn records(memory: &Memory) -> usize {
    let mut records = 0;
    for kind in Kind::ALL {
        let prefix = kind.key(&[]).expect("a prefix");
        let page = memory.clone().range(&prefix, None, NonZeroUsize::MAX).await;
        records += page.expect("a range").len();
    }
    records
}
