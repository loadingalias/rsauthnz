//! What the native examples share: the key of a program in file custody, and its HTTP/2 connection to the site.

use core::net::SocketAddr;
use core::time::Duration;
use std::fs::{self, File};
use std::io::{self, Write as _};
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use http::{Request, Response};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody as _, FileCustody, Handle, Isolation, KeyId};
use rsauthnz::random;
use rsauthnz::time::Reading;
use rsauthnz_http::client::Client;

type Error = Box<dyn core::error::Error + Send + Sync>;

/// The most bytes of an answer of the site.
const ANSWER_BYTES_MAX: usize = 512 * 1024;

/// The file in the directory of a program that holds the custody ID and the public key.
const HANDLE_FILE: &str = "handle";

/// An HTTP/2 connection to the site. A clone uses the same connection.
#[derive(Clone, Debug)]
pub struct Connection {
    sender: h2::client::SendRequest<Bytes>,
    timeout: Duration,
}

impl Connection {
    /// A connection to the site at `address`, which waits at most `timeout` for each answer.
    ///
    /// # Errors
    ///
    /// The error of the connection or of the HTTP/2 handshake.
    pub async fn connect(address: SocketAddr, timeout: Duration) -> Result<Self, Error> {
        let tcp = tokio::net::TcpStream::connect(address).await?;
        let (sender, connection) = h2::client::handshake(tcp).await?;
        tokio::spawn(connection);
        Ok(Self { sender, timeout })
    }

    /// The answer to `request`, which goes to the site one time.
    ///
    /// # Errors
    ///
    /// The errors of the connection, an answer over 512 KiB, and no answer in time.
    pub async fn send(&self, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, Error> {
        let (parts, body) = request.into_parts();
        let send = async {
            let mut sender = self.sender.clone().ready().await?;
            let (answer, mut stream) = sender.send_request(Request::from_parts(parts, ()), body.is_empty())?;
            if !body.is_empty() {
                stream.send_data(body.into(), true)?;
            }
            let (parts, mut body) = answer.await?.into_parts();
            let mut bytes = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk?;
                (chunk.len() <= ANSWER_BYTES_MAX - bytes.len()).ok_or("the answer is too long")?;
                bytes.extend_from_slice(&chunk);
                body.flow_control().release_capacity(chunk.len())?;
            }
            Ok::<_, Error>(Response::from_parts(parts, bytes))
        };
        tokio::time::timeout(self.timeout, send).await?
    }

    /// The client of the site at `origin` over this connection, with the key in `directory`, and the custody of the
    /// key. A new directory gets a new key.
    pub(crate) async fn client(
        &self,
        origin: &str,
        directory: &Path,
        clock: impl Fn() -> Reading + Send + Sync + 'static,
    ) -> Result<(Client, Arc<FileCustody>), Error> {
        let (custody, handle) = key(directory).await?;
        let (custody, connection) = (Arc::new(custody), self.clone());
        let send = move |request| {
            let connection = connection.clone();
            async move { connection.send(request).await.ok() }
        };
        let held: Arc<FileCustody> = Arc::clone(&custody);
        Ok((Client::new(origin, held, handle, clock, random::system, send), custody))
    }
}

/// The key of `directory`: a new one in a new directory, which only the user of the process opens. An enrollment that
/// failed needs another directory.
async fn key(directory: &Path) -> Result<(FileCustody, Handle), Error> {
    // On Windows, each key file of the custody has its own owner-only DACL.
    let made = cfg_select! {
        unix => std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700).create(directory),
        _ => fs::create_dir(directory),
    };
    let path = directory.join(HANDLE_FILE);
    match made {
        Ok(()) => {
            let (custody, mut random) = (FileCustody::open(directory, Isolation::User)?, random::system());
            let id = KeyId::random(&mut random);
            let handle = custody.enroll(id, Algorithm::default(), &mut random).await?;
            let mut file = File::create_new(path)?;
            file.write_all(&[&id.to_bytes()[..], &handle.public_key()].concat())?;
            file.sync_all()?;
            Ok((custody, handle))
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let bytes = fs::read(path)?;
            let (id, public) = bytes.split_first_chunk().ok_or("the file of the key is not complete")?;
            let handle = Handle::new(KeyId::from_bytes(*id), Algorithm::default(), public)?;
            Ok((FileCustody::open(directory, Isolation::User)?, handle))
        }
        Err(error) => Err(error.into()),
    }
}
