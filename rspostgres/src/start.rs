//! The start of the connection of a binding: the TLS of the client, and the SSLRequest.

use core::alloc::Layout;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::time::Duration;
use std::sync::Arc;

use rsnetwork::capacity::Budget;
use rsnetwork::diagnostic::Sinks;
use rsnetwork::drive::TurnLimits;
use rsnetwork::host::Pools;
use rsnetwork::time::ClockDomain;
use rsnetwork::tls::{
    self, Anchors, CertificateDer, ClientConfig, ClientOptions, DefaultTimeProvider, Entropy, PemObject as _,
    Resumption, StreamLimits, Trust,
};

use crate::{ALPN, Error};

/// The code of the SSLRequest.
const SSL_REQUEST_CODE: i32 = 80_877_103;

/// The SSLRequest: its length and its code.
pub(crate) const SSL_REQUEST: [u8; 8] = {
    let length = 8_i32.to_be_bytes();
    let code = SSL_REQUEST_CODE.to_be_bytes();
    [
        length[0], length[1], length[2], length[3], code[0], code[1], code[2], code[3],
    ]
};

/// The limits of the TLS stream of each connection.
const STREAM_LIMITS: StreamLimits = StreamLimits {
    tls: tls::Limits {
        // A record, and the certificate chain of the server.
        input_bytes: 64 * 1024,
        key_records_max: u64::MAX,
        turn: TurnLimits {
            bytes: 256 * 1024,
            frames: 1024,
            visits: 4096,
        },
    },
    queue: NonZeroUsize::new(16).expect("not zero"),
    handshake_timeout: Some(Duration::from_secs(10)),
};

/// The most bytes of the records of the connections of one [`Tls::trusting`].
const RECORDS_BYTES_MAX: NonZeroU64 = NonZeroU64::new(64 << 20).expect("not zero");

/// The most records that a thread holds for the connections of one [`Tls::trusting`].
const RECORDS_MAX: NonZeroU32 = NonZeroU32::new(16).expect("not zero");

/// The TLS of the connections to one set of servers: the trust roots, the identity of the client for a server that
/// asks for one, and the pools of the records. Its clones share them.
#[derive(Clone, Debug)]
pub struct Tls {
    config: ClientConfig,
    budget: Budget,
    pub(crate) pools: Pools,
}

impl Tls {
    /// The TLS that trusts only `roots`, the PEM text of one or more certificates, or the anchors of the operating
    /// system for `None`. The client shows no identity, and no session resumes. [`Self::new`] takes each other choice.
    ///
    /// # Errors
    ///
    /// [`Error::Roots`] for a text with no certificate, or with a section that is not valid PEM. [`Error::Transport`]
    /// for a root that rsnetwork refuses, or if it cannot read the anchors of the operating system.
    pub fn trusting(roots: Option<&[u8]>) -> Result<Self, Error> {
        let budget = Budget::new(RECORDS_BYTES_MAX);
        // Each stream decrypts a record in place in a slot, so a slot holds the largest record.
        let slot = Layout::new::<[u8; tls::RECORD_BYTES_MAX]>();
        let (listed, system);
        let trust = if let Some(pem) = roots {
            let certificates = CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>();
            listed = certificates.map_err(|_| Error::Roots)?;
            (!listed.is_empty()).ok_or(Error::Roots)?;
            Trust::Roots(&listed)
        } else {
            system = Anchors::system().map_err(Error::Transport)?;
            Trust::System(&system)
        };
        let options = ClientOptions {
            profile: tls::Profile::default(),
            trust,
            identity: None,
            protocols: &[],
            resumption: Resumption::Off,
            budget: &budget,
            clock: Arc::new(DefaultTimeProvider),
            entropy: Entropy::System,
            diagnostics: Sinks::default(),
        };
        Self::new(options, Pools::new(&budget, RECORDS_MAX, slot))
    }

    /// The TLS of `options`, which offers the ALPN `postgresql` in place of `options.protocols`. `pools` give the
    /// regions that each stream decrypts its records in and seals its records into.
    ///
    /// # Errors
    ///
    /// [`Error::Transport`] when rsnetwork refuses `options`, for example a root that is no certificate.
    pub fn new(options: ClientOptions<'_>, pools: Pools) -> Result<Self, Error> {
        let budget = options.budget.clone();
        let config = ClientConfig::new(ClientOptions {
            protocols: &[ALPN],
            ..options
        })
        .map_err(Error::Transport)?;
        Ok(Self { config, budget, pools })
    }

    /// A TLS stream of the core to `server`, on the clock of a binding.
    pub(crate) fn stream(&self, server: &str, clock: ClockDomain) -> Result<tls::Stream, Error> {
        tls::Stream::connect(&self.config, server, STREAM_LIMITS, clock, &self.budget).map_err(Error::Transport)
    }
}

/// Checks the answer of the server to the SSLRequest: `S` and no byte after it.
pub(crate) fn answer(bytes: &[u8]) -> Result<(), Error> {
    match bytes {
        b"S" => Ok(()),
        b"N" => Err(Error::TlsRefused),
        [] => Err(Error::Closed),
        _ => Err(Error::Protocol),
    }
}
