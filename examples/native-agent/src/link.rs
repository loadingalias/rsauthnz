//! The bedside link: one rsnetwork TLS stream over a TCP socket of tokio, and the frames of the bedside protocol on
//! it. Both ends use it: the bedside listener of the record ([`crate::bedside`]) and the ward agent.
//!
//! A frame is a 4-byte big-endian length, then a tag byte and its payload:
//!
//! | Tag | From | Payload |
//! | --- | --- | --- |
//! | [`Frame::Instance`] | Record | The 32 bytes of a challenge instance |
//! | [`Frame::Proof`] | Agent | A 4-byte length, the credential, and the detached signature of the agent |
//! | [`Frame::Renew`] | Agent | None: a request for a new instance on this connection |
//! | [`Frame::Vitals`] | Agent | The JSON `{"ward","patient","pulse","spo2"}` |
//! | [`Frame::Accepted`] | Record | None: the proof or the reading is accepted |
//! | [`Frame::Refused`] | Record | The text of the refusal. The record then ends the stream |

use core::alloc::Layout;
use core::net::SocketAddr;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::time::Duration;
use std::sync::Arc;

use rsauthnz::credential;
use rsauthnz::session_binding::PROOF_BYTES_MAX;
use rsnetwork::body::Part;
use rsnetwork::buffer::{Buffer as _, Lease, Pool};
use rsnetwork::capacity::Budget;
use rsnetwork::diagnostic::Sinks;
use rsnetwork::drive::{Blocked, Ecn, Endpoint, Received, TurnLimits};
use rsnetwork::host::{Io as _, Wait};
use rsnetwork::time::{ClockDomain, Instant, Suspend};
use rsnetwork::tls::{
    CertificateDer, ChaCha20Rng, ClientConfig, ClientOptions, Entropy, KeyExchangeProfile, Limits, Profile, Resumption,
    Stream, StreamLimits, TimeProvider, Trust, UnixTime,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use super::{Clock, Error};

/// The ALPN protocol of the bedside link.
pub const PROTOCOL: &[u8] = b"rsauthnz-bedside";

pub(super) const TLS_PROFILE: Profile<'static> = Profile {
    key_exchange: KeyExchangeProfile::Strict,
    cipher_suites: None,
};

/// The most bytes of one frame: a proof frame with the largest credential and signature.
pub const FRAME_BYTES_MAX: usize = 1 + 4 + credential::MAX_BYTES + PROOF_BYTES_MAX;

/// The longest wait for the next bytes of the peer.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// The most bytes of one read of the socket.
const READ_BYTES: usize = 16 * 1024;

/// The most bytes that the TLS stream of one link holds.
const BUDGET_BYTES: u64 = 1 << 24;

/// The most turns of the stream with no progress before the link ends.
const TURNS_MAX: usize = 1 << 16;

/// The kind of a frame of the bedside protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame {
    /// A challenge instance of the record.
    Instance = b'I' as isize,
    /// A credential and a proof of the agent.
    Proof = b'P' as isize,
    /// A request of the agent for a new instance.
    Renew = b'N' as isize,
    /// A reading of vital signs.
    Vitals = b'V' as isize,
    /// The record accepted the last frame.
    Accepted = b'A' as isize,
    /// The record refused the last frame, and ends the stream.
    Refused = b'R' as isize,
}

impl Frame {
    fn of(tag: u8) -> Option<Self> {
        [
            Self::Instance,
            Self::Proof,
            Self::Renew,
            Self::Vitals,
            Self::Accepted,
            Self::Refused,
        ]
        .into_iter()
        .find(|frame| *frame as u8 == tag)
    }
}

/// The time of a clock of the host for the certificate checks of rsnetwork.
#[derive(Clone)]
pub struct Time(pub Clock);

impl core::fmt::Debug for Time {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Time")
    }
}

impl TimeProvider for Time {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch((self.0)().estimate()))
    }
}

/// The budget of the TLS stream of one link.
///
/// # Panics
///
/// Never: the bound is not zero.
#[must_use]
pub fn budget() -> Budget {
    Budget::new(NonZeroU64::new(BUDGET_BYTES).expect("not zero"))
}

/// The limits of the TLS stream of one link.
///
/// # Panics
///
/// Never: the queue is not zero.
#[must_use]
pub fn limits() -> StreamLimits {
    StreamLimits {
        tls: Limits {
            input_bytes: 32 * 1024,
            key_records_max: 1 << 20,
            turn: TurnLimits {
                bytes: 1 << 20,
                frames: 1 << 10,
                visits: 1 << 12,
            },
        },
        queue: NonZeroUsize::new(16).expect("not zero"),
        handshake_timeout: Some(Duration::from_secs(10)),
    }
}

/// The monotonic clock domain of the links of this process.
#[must_use]
pub const fn domain() -> ClockDomain {
    ClockDomain::new(1, Suspend::Pauses)
}

/// One TLS stream over one TCP socket.
pub struct Link {
    stream: Stream,
    socket: TcpStream,
    pool: Pool,
    endpoint: Endpoint,
    start: std::time::Instant,
    /// The received bytes that no frame took yet.
    received: Vec<u8>,
}

impl core::fmt::Debug for Link {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Link")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl Link {
    /// The link of `stream` on `socket`, with the budget `budget` of the stream.
    ///
    /// # Errors
    ///
    /// The errors of the socket and of the budget.
    pub fn new(stream: Stream, socket: TcpStream, budget: &Budget) -> Result<Self, Error> {
        socket.set_nodelay(true)?;
        let endpoint = Endpoint {
            peer: socket.peer_addr()?,
            local: socket.local_addr()?,
            ecn: Ecn::NotEct,
            segment: None,
        };
        // A slot of one byte is smaller than a record, so the stream seals into regions of its own.
        let pool = Pool::new(budget, NonZeroU32::MIN, Layout::new::<u8>())?;
        Ok(Self {
            stream,
            socket,
            pool,
            endpoint,
            start: std::time::Instant::now(),
            received: Vec::new(),
        })
    }

    /// The link of a new TLS connection to the bedside port `address`, whose certificate has the name `name` under the
    /// roots of `config`, after its handshake.
    ///
    /// # Errors
    ///
    /// The errors of the connection and of TLS.
    pub async fn connect(config: &ClientConfig, name: &str, address: SocketAddr) -> Result<Self, Error> {
        let budget = budget();
        let stream = Stream::connect(config, name, limits(), domain(), &budget)?;
        let mut link = Self::new(stream, TcpStream::connect(address).await?, &budget)?;
        link.handshake().await?;
        Ok(link)
    }

    /// The TLS stream of the link, for the exporter of the native session.
    #[must_use]
    pub const fn stream(&self) -> &Stream {
        &self.stream
    }

    fn now(&self) -> Instant {
        let nanos = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        Instant::new(domain(), nanos)
    }

    /// Drives the stream, writes each output, and reads the socket once when the stream still waits for input.
    async fn turn(&mut self) -> Result<(), Error> {
        self.flush().await?;
        match self.stream.wait() {
            Wait::Until {
                blocked: Blocked::Input,
                ..
            }
            | Wait::Linger { .. } => self.input().await,
            Wait::Ended(Err(error)) => Err(error.into()),
            _ => Ok(()),
        }
    }

    /// Drives the stream, and writes each output to the socket.
    async fn flush(&mut self) -> Result<(), Error> {
        self.stream.drive(self.now())?;
        while let Some(output) = self.stream.output(&mut self.pool) {
            let len = output.region.initialized();
            self.socket.write_all(output.region.bytes()).await?;
            self.stream
                .ack(output.id, len)
                .map_err(|_| "the TLS stream refused an acknowledgment")?;
        }
        Ok(())
    }

    /// Reads the socket once, and gives the bytes to the stream.
    async fn input(&mut self) -> Result<(), Error> {
        let mut bytes = vec![0; READ_BYTES];
        let read = tokio::time::timeout(IDLE_TIMEOUT, self.socket.read(&mut bytes)).await??;
        if read == 0 {
            self.stream.end_input();
            return Ok(());
        }
        bytes.truncate(read);
        let received = Received {
            region: Lease::from(bytes),
            endpoint: self.endpoint,
            capacity: 1 << 20,
        };
        self.stream
            .receive(received)
            .map_err(|_| "the TLS stream took no more input")?;
        Ok(())
    }

    /// Completes the TLS handshake.
    ///
    /// # Errors
    ///
    /// The errors of the socket and of TLS, and a handshake that does not end.
    pub async fn handshake(&mut self) -> Result<(), Error> {
        for _ in 0..TURNS_MAX {
            // The flush takes the last input of the handshake, so the check comes before the next read.
            self.flush().await?;
            if self.stream.negotiated().is_some() {
                return Ok(());
            }
            self.turn().await?;
        }
        Err("the TLS handshake did not end".into())
    }

    /// Sends the frame `frame` with `payload`.
    ///
    /// # Errors
    ///
    /// The errors of the socket and of TLS.
    pub async fn send(&mut self, frame: Frame, payload: &[u8]) -> Result<(), Error> {
        let len = u32::try_from(1 + payload.len())?;
        let mut bytes = Vec::with_capacity(5 + payload.len());
        bytes.extend_from_slice(&len.to_be_bytes());
        bytes.push(frame as u8);
        bytes.extend_from_slice(payload);
        self.stream.write(&Lease::from(bytes), self.now())?;
        self.flush().await
    }

    /// The next frame of the peer, or `None` at the end of its stream.
    ///
    /// # Errors
    ///
    /// The errors of the socket and of TLS, a frame over [`FRAME_BYTES_MAX`], and an unknown tag.
    pub async fn receive(&mut self) -> Result<Option<(Frame, Vec<u8>)>, Error> {
        for _ in 0..TURNS_MAX {
            if let Some(frame) = self.take()? {
                return Ok(Some(frame));
            }
            match self.stream.next(self.now())? {
                Some(Part::Data(part)) => {
                    (self.received.len() + part.bytes().len() <= 4 + FRAME_BYTES_MAX)
                        .then_some(())
                        .ok_or("a frame of the peer is too long")?;
                    self.received.extend_from_slice(part.bytes());
                }
                Some(Part::End(_)) => return Ok(None),
                None => self.turn().await?,
            }
        }
        Err("the peer sent no complete frame".into())
    }

    /// The first complete frame of the received bytes.
    fn take(&mut self) -> Result<Option<(Frame, Vec<u8>)>, Error> {
        let Some((len, rest)) = self.received.split_first_chunk::<4>() else {
            return Ok(None);
        };
        let len = usize::try_from(u32::from_be_bytes(*len))?;
        (1..=FRAME_BYTES_MAX)
            .contains(&len)
            .then_some(())
            .ok_or("a frame of the peer has no valid length")?;
        let Some(frame) = rest.get(..len) else {
            return Ok(None);
        };
        let (tag, payload) = frame.split_first().ok_or("a frame with no tag")?;
        let frame = (Frame::of(*tag).ok_or("a frame with an unknown tag")?, payload.to_vec());
        self.received.drain(..4 + len);
        Ok(Some(frame))
    }

    /// Ends the writes of this end with `close_notify`, and reads the peer until its end, so the close resets no
    /// bytes that the peer did not read yet.
    ///
    /// # Errors
    ///
    /// The errors of the socket and of TLS.
    pub async fn finish(mut self) -> Result<(), Error> {
        self.stream.finish(self.now())?;
        for _ in 0..TURNS_MAX {
            match self.stream.next(self.now())? {
                Some(Part::End(_)) => return Ok(()),
                Some(Part::Data(_)) => {}
                None => self.turn().await?,
            }
            if matches!(self.stream.wait(), Wait::Ended(_)) {
                return Ok(());
            }
        }
        Ok(())
    }
}

/// The TLS configuration of an agent: the root certificate `root` in DER, the hybrid key exchange X25519MLKEM768
/// only, the clock `clock`, and a generator from `seed`.
///
/// # Errors
///
/// The errors of the TLS configuration, such as a root that is no certificate.
pub fn client(root: Vec<u8>, clock: &Clock, seed: [u8; 32]) -> Result<ClientConfig, Error> {
    let budget = budget();
    let roots = [CertificateDer::from(root)];
    let options = ClientOptions {
        profile: TLS_PROFILE,
        trust: Trust::Roots(&roots),
        identity: None,
        protocols: &[PROTOCOL],
        resumption: Resumption::Off,
        budget: &budget,
        clock: time(clock),
        entropy: Entropy::Seeded(ChaCha20Rng::from_seed(seed)),
        diagnostics: Sinks::default(),
    };
    Ok(ClientConfig::new(options)?)
}

/// The time provider of the TLS configurations of `clock`.
#[must_use]
pub fn time(clock: &Clock) -> Arc<Time> {
    Arc::new(Time(Arc::clone(clock)))
}
