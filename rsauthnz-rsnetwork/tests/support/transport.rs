//! Two caller-driven TLS streams on a loopback TCP connection. The public test identity comes
//! from rsnetwork's TLS fixtures at `c7a87e5`.

use core::alloc::Layout;
use core::net::Ipv4Addr;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::time::Duration;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use rsnetwork::body::{Outcome, Part};
use rsnetwork::buffer::{Buffer as _, Lease, Pool};
use rsnetwork::capacity::Budget;
use rsnetwork::diagnostic::Sinks;
use rsnetwork::drive::{Ecn, Endpoint, Received, TurnLimits};
use rsnetwork::host::Io as _;
use rsnetwork::time::{ClockDomain, Instant, Suspend};
use rsnetwork::tls::{
    CertificateDer, ChaCha20Rng, ClientConfig, ClientOptions, Entropy, Identity, KeyExchangeProfile, Limits,
    PrivateKeyDer, Profile, Resumption, ServerConfig, ServerOptions, Stream, StreamLimits, TimeProvider, Trust,
    UnixTime,
};

const TURN_LIMIT: usize = 32;
/// 2027-01-01, within the certificate's validity.
pub(super) const VALID: u64 = 1_798_761_600;

#[derive(Debug)]
struct Clock;

impl TimeProvider for Clock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(VALID)))
    }
}

pub(super) fn now() -> Instant {
    Instant::new(ClockDomain::new(1, Suspend::Pauses), 0)
}

pub(super) struct Pair {
    pub(super) client: Stream,
    pub(super) server: Stream,
    client_socket: TcpStream,
    server_socket: TcpStream,
    pool: Pool,
}

impl Pair {
    pub(super) fn new(seed: u8, exchange: KeyExchangeProfile) -> Self {
        let budget = Budget::new(NonZeroU64::new(1 << 24).expect("positive budget"));
        let client = ClientConfig::new(ClientOptions {
            profile: Profile {
                key_exchange: exchange,
                cipher_suites: None,
            },
            trust: Trust::Roots(&[CertificateDer::from(include_bytes!("ca.der").as_slice())]),
            identity: None,
            protocols: &[b"native"],
            resumption: Resumption::Off,
            budget: &budget,
            clock: Arc::new(Clock),
            entropy: Entropy::Seeded(ChaCha20Rng::from_seed([seed; 32])),
            diagnostics: Sinks::default(),
        })
        .expect("client configuration");
        let server = ServerConfig::new(ServerOptions {
            profile: Profile::default(),
            identity: Identity {
                chain: vec![CertificateDer::from(include_bytes!("server.der").to_vec())],
                key: PrivateKeyDer::try_from(include_bytes!("server.key.der").to_vec()).expect("the public test key"),
            },
            client_roots: None,
            protocols: &[b"native"],
            resumption: Resumption::Off,
            budget: &budget,
            clock: Arc::new(Clock),
            entropy: Entropy::Seeded(ChaCha20Rng::from_seed([!seed; 32])),
            diagnostics: Sinks::default(),
        })
        .expect("server configuration");
        let limits = StreamLimits {
            tls: Limits {
                input_bytes: 32 * 1024,
                key_records_max: 1 << 20,
                turn: TurnLimits {
                    bytes: 1 << 20,
                    frames: 1 << 10,
                    visits: 1 << 12,
                },
            },
            queue: NonZeroUsize::new(16).expect("positive queue"),
            handshake_timeout: Some(Duration::from_secs(5)),
        };
        let domain = ClockDomain::new(1, Suspend::Pauses);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("loopback listener");
        let client_socket =
            TcpStream::connect(listener.local_addr().expect("listener address")).expect("client socket");
        let (server_socket, _) = listener.accept().expect("server socket");
        for socket in [&client_socket, &server_socket] {
            let timeout = Some(Duration::from_secs(5));
            socket.set_read_timeout(timeout).expect("read timeout");
            socket.set_write_timeout(timeout).expect("write timeout");
        }
        Self {
            client: Stream::connect(&client, "server.test", limits, domain, &budget).expect("client stream"),
            server: Stream::accept(&server, limits, domain, &budget).expect("server stream"),
            client_socket,
            server_socket,
            pool: Pool::new(&budget, NonZeroU32::MIN, Layout::new::<u8>()).expect("output pool"),
        }
    }

    /// Drive the handshake and the records until neither socket has output.
    pub(super) fn drive(&mut self) {
        for turn in 1..=TURN_LIMIT {
            self.client.drive(now()).expect("client drive");
            self.server.drive(now()).expect("server drive");
            let client = transfer(
                &mut self.client,
                &mut self.server,
                &mut self.client_socket,
                &mut self.server_socket,
                &mut self.pool,
            );
            let server = transfer(
                &mut self.server,
                &mut self.client,
                &mut self.server_socket,
                &mut self.client_socket,
                &mut self.pool,
            );
            if !client && !server {
                return;
            }
            assert!(turn < TURN_LIMIT, "TLS did not settle within the turn limit");
        }
    }
}

fn transfer(from: &mut Stream, to: &mut Stream, send: &mut TcpStream, recv: &mut TcpStream, pool: &mut Pool) -> bool {
    let Some(output) = from.output(pool) else { return false };
    let n = output.region.initialized();
    send.write_all(output.region.bytes()).expect("send TLS record");
    let mut bytes = vec![0; n];
    recv.read_exact(&mut bytes).expect("receive TLS record");
    from.ack(output.id, n).expect("acknowledge the write");
    let endpoint = Endpoint {
        peer: recv.peer_addr().expect("peer"),
        local: recv.local_addr().expect("local"),
        ecn: Ecn::NotEct,
        segment: None,
    };
    to.receive(Received {
        region: Lease::from(bytes),
        endpoint,
        capacity: 1 << 20,
    })
    .expect("the receiving TLS stream takes the record");
    true
}

/// Read available application bytes, including a clean end when the writer sent one.
pub(super) fn read(stream: &mut Stream) -> (Vec<u8>, Option<Outcome>) {
    let mut bytes = Vec::new();
    let mut turns = 0;
    loop {
        assert!(turns < TURN_LIMIT, "TLS application data exceeded the turn limit");
        turns += 1;
        match stream.next(now()).expect("TLS read") {
            Some(Part::Data(part)) => bytes.extend_from_slice(part.bytes()),
            Some(Part::End(end)) => return (bytes, Some(end)),
            None => return (bytes, None),
        }
    }
}
