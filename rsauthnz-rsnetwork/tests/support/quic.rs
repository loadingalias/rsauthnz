//! Two QUIC connections on loopback UDP sockets: each datagram goes through the sockets. The public test identity
//! comes from rsnetwork's TLS fixtures at `c7a87e5`.

use core::net::{Ipv4Addr, SocketAddr};
use core::num::{NonZeroU64, NonZeroUsize};
use core::time::Duration;
use std::net::UdpSocket;
use std::sync::Arc;

use rsnetwork::buffer::Backing;
use rsnetwork::capacity::Budget;
use rsnetwork::diagnostic::Sinks;
use rsnetwork::quic::packet::{Datagrams, Header};
use rsnetwork::quic::{Connection, Limits, Path};
use rsnetwork::time::{ClockDomain, Instant, Suspend};
use rsnetwork::tls::{
    CertificateDer, ChaCha20Rng, ClientConfig, ClientOptions, Entropy, Identity, KeyExchangeProfile, PrivateKeyDer,
    Resumption, ServerConfig, ServerOptions, TimeProvider, Trust, UnixTime,
};

use super::transport::VALID;

/// The most rounds of datagrams before the connections settle.
const ROUNDS_MAX: usize = 64;

/// The most datagrams that one end sends in one round.
const DATAGRAMS_MAX: usize = 512;

#[derive(Debug)]
struct Clock;

impl TimeProvider for Clock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(VALID)))
    }
}

fn now() -> Instant {
    Instant::new(ClockDomain::new(1, Suspend::Pauses), 0)
}

fn budget() -> Budget {
    Budget::new(NonZeroU64::new(1 << 24).expect("positive budget"))
}

/// A QUIC client and the server that its first datagram makes, each on its own UDP socket.
pub(super) struct QuicPair {
    pub(super) client: Connection,
    server: Option<Connection>,
    config: ServerConfig,
    client_socket: UdpSocket,
    server_socket: UdpSocket,
}

impl QuicPair {
    pub(super) fn new(seed: u8) -> Self {
        let client = ClientConfig::with_key_exchange(
            ClientOptions {
                trust: Trust::Roots(&[CertificateDer::from(include_bytes!("ca.der").as_slice())]),
                identity: None,
                protocols: &[b"native"],
                resumption: Resumption::Off,
                budget: &budget(),
                clock: Arc::new(Clock),
                entropy: Entropy::Seeded(ChaCha20Rng::from_seed([seed; 32])),
                diagnostics: Sinks::default(),
            },
            KeyExchangeProfile::Strict,
        )
        .expect("client configuration");
        let config = ServerConfig::with_key_exchange(
            ServerOptions {
                identity: Identity {
                    chain: vec![CertificateDer::from(include_bytes!("server.der").to_vec())],
                    key: PrivateKeyDer::try_from(include_bytes!("server.key.der").to_vec())
                        .expect("the public test key"),
                },
                client_roots: None,
                protocols: &[b"native"],
                resumption: Resumption::Off,
                budget: &budget(),
                clock: Arc::new(Clock),
                entropy: Entropy::Seeded(ChaCha20Rng::from_seed([!seed; 32])),
                diagnostics: Sinks::default(),
            },
            KeyExchangeProfile::Strict,
        )
        .expect("server configuration");
        let socket = || {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a loopback socket");
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("read timeout");
            socket
        };
        let (client_socket, server_socket) = (socket(), socket());
        let path = Path {
            local: client_socket.local_addr().expect("client address"),
            peer: server_socket.local_addr().expect("server address"),
        };
        let client = Connection::client(&client, "server.test", path, Limits::DEFAULT, &budget(), now())
            .expect("client connection");
        Self {
            client,
            server: None,
            config,
            client_socket,
            server_socket,
        }
    }

    /// The server connection, which the first datagram of the client made.
    pub(super) fn server(&self) -> &Connection {
        self.server
            .as_ref()
            .expect("the first datagram of the client made the server")
    }

    /// Moves the datagrams of both ends through the sockets until neither end sends one.
    pub(super) fn drive(&mut self) {
        for round in 1..=ROUNDS_MAX {
            let to_server = send(&mut self.client, &self.client_socket, self.server_socket.local_addr());
            let to_client = match &mut self.server {
                Some(server) => send(server, &self.server_socket, self.client_socket.local_addr()),
                None => 0,
            };
            if to_server + to_client == 0 {
                return;
            }
            for _ in 0..to_server {
                let (datagram, from) = receive(&self.server_socket);
                let server = self.server.get_or_insert_with(|| {
                    let header = Header::parse(&datagram, 0).expect("an Initial packet");
                    let path = Path {
                        local: self.server_socket.local_addr().expect("server address"),
                        peer: from,
                    };
                    Connection::server(&self.config, &header, path, Limits::DEFAULT, &budget(), now())
                        .expect("server connection")
                });
                give(server, datagram);
            }
            for _ in 0..to_client {
                let (datagram, _) = receive(&self.client_socket);
                give(&mut self.client, datagram);
            }
            assert!(
                round < ROUNDS_MAX,
                "the connections still send datagrams after {ROUNDS_MAX} rounds"
            );
        }
    }
}

/// Sends each datagram that `connection` has now from `socket` to `peer`, and gives their number.
fn send(connection: &mut Connection, socket: &UdpSocket, peer: std::io::Result<SocketAddr>) -> usize {
    let peer = peer.expect("peer address");
    let mut out = vec![0; 65_527];
    for sent in 0..=DATAGRAMS_MAX {
        let Some(datagram) = connection
            .transmit(&mut out, NonZeroUsize::MIN, now())
            .expect("transmit")
        else {
            return sent;
        };
        assert!(
            sent < DATAGRAMS_MAX,
            "a connection sends at most {DATAGRAMS_MAX} datagrams at once"
        );
        socket.send_to(&out[..datagram.len], peer).expect("send a datagram");
    }
    DATAGRAMS_MAX
}

/// The next datagram of `socket`, and its source.
fn receive(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buffer = vec![0; 65_527];
    let (len, from) = socket.recv_from(&mut buffer).expect("a datagram on loopback");
    buffer.truncate(len);
    (buffer, from)
}

/// Gives `datagram` to `connection` on its path.
fn give(connection: &mut Connection, datagram: Vec<u8>) {
    let len = connection.local_cid().as_bytes().len();
    let mut datagrams = Datagrams::new(Backing::from(datagram), None, len);
    connection.receive(&mut datagrams, connection.path(), now());
}
