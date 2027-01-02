//! The move of a store to a new memory binding through an authority export: the cut-over, the export, the import, and
//! the activation, as an operator runs them.

use core::pin::pin;
use core::task::{Context, Poll, Waker};

use rsauthnz::custody::Handle;
use rsauthnz::export::{self, Checked, Exporter, Importer};
use rsauthnz::id::{Authority, Id};
use rsauthnz::limits::Limits;
use rsauthnz::passkey::RelyingParty;
use rsauthnz::store::driver::{self, Driver, Status};
use rsauthnz::store::{Profile, Store as _};
use rsauthnz::time::Reading;
use rsauthnz_conformance::memory::{Memory, Schedule};
use rscrypto::ChaCha20Rng;

/// The bytes that a host reads from the stream at once.
const CHUNK: usize = 4_096;

/// The output of `future`, which the memory binding makes ready at its first poll.
fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
    .expect("the memory binding does no I/O")
}

/// Executes each effect of `driver` on `memory` until it has none.
fn run(driver: &mut Driver, memory: &mut Memory) {
    ready(driver.run(memory)).expect("the driver takes each output");
}

/// The source of a move: the store of `memory` and its driver `driver`, the authority `authority`, and its relying
/// party `rp`.
pub(super) struct Source<'a> {
    pub(super) memory: &'a mut Memory,
    pub(super) driver: &'a mut Driver,
    pub(super) authority: Id<Authority>,
    pub(super) rp: &'a RelyingParty,
}

/// Moves the store of `source` to a new memory binding: the cut-over at `cut`, the export under `key`, whose signatures
/// `sign` gives, with the items of the custody keys that `keys` adds, and the import and its activation at `at`. Then the
/// source holds the binding and the driver of the destination. Gives the stream and the checked import.
pub(super) fn moved(
    source: Source<'_>,
    key: &Handle,
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
    keys: impl FnOnce(&mut Exporter) -> Vec<u8>,
    cut: Reading,
    at: Reading,
) -> (Vec<u8>, Checked) {
    source.driver.cut_over(cut);
    run(source.driver, source.memory);
    assert_eq!(source.driver.status(), Status::Refused(driver::Error::Closed));
    let mut exporter = Exporter::new(source.authority, source.rp, key, Limits::default()).expect("an export");
    let mut stream = Vec::new();
    while let Some(effect) = exporter.effect() {
        let output = ready(driver::execute(source.memory, effect)).expect("a read");
        stream.extend(exporter.give(output).expect("the export takes the read"));
    }
    stream.extend(keys(&mut exporter));
    let unsigned = exporter.finish(cut).expect("a manifest");
    let signature = sign(unsigned.message());
    let (last, exported) = unsigned.sign(&signature).expect("the key of the export signs");
    stream.extend(last);

    let mut destination = Memory::new(Schedule::None);
    let checked = import(&mut destination, &stream, source.rp, key, at).expect("the whole stream checks");
    assert_eq!(*checked.report(), exported);
    let profile = Profile::new(destination.declaration()).expect("a profile");
    let mut driver = Driver::new(profile, Limits::default(), &mut ChaCha20Rng::from_seed([13; 32])).expect("a driver");
    driver.import(&checked, at).expect("the binding has a journal");
    run(&mut driver, &mut destination);
    assert_eq!(driver.status(), Status::Serving);
    *source.memory = destination;
    *source.driver = driver;
    (stream, checked)
}

/// Imports `stream`, which `key` signed for `rp`, into `destination` at `at`, as a host reads it in chunks.
pub(super) fn import(
    destination: &mut Memory,
    stream: &[u8],
    rp: &RelyingParty,
    key: &Handle,
    at: Reading,
) -> Result<Checked, export::Error> {
    let mut importer = Importer::new(rp.id(), export::fingerprint(key), Limits::default());
    let mut buffer = Vec::new();
    let mut chunks = stream.chunks(CHUNK);
    loop {
        while let Some(effect) = importer.effect() {
            let installed = ready(export::install(destination, effect)).expect("the write lands");
            importer.give(installed)?;
        }
        match importer.read(&buffer)? {
            Some(read) => {
                buffer.drain(..read);
            }
            None => match chunks.next() {
                Some(chunk) => buffer.extend_from_slice(chunk),
                None => break,
            },
        }
    }
    assert!(buffer.is_empty(), "the stream ends after an item");
    importer.finish(at)
}
