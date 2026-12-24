//! The move of the site of an [`Auth`] to another store and custody, with one call on each side ([`crate::export`]).

use alloc::vec::Vec;
use core::fmt;

use super::issuer::Issuer;
use super::{Auth, Builder, Error, IssuerCustody, Slot, names_key, serving, site_secret, system};
use crate::clear::cleared;
use crate::custody::{self, Custody, Handle, Item, KeyId, Recipient, Sealed};
use crate::export::{self, Exporter, Importer, Report};
use crate::store::driver::{self, Driver, Status};
use crate::store::{Journal, Profile, Store};
use crate::time::Reading;

impl<S: Store + Journal + Clone> Auth<S> {
    /// The export of the site to the recipient `to` of the destination custody ([`Custody::recipient`]), with the site
    /// secret in `custody`: the cut-over, then the stream of the move from [`Export::next`]. The export seals the site
    /// secret, the key of the names ([`names_key`]), and the issuer key first. A key that cannot leave its custody
    /// ([`custody::Error::Bound`]), such as a key of a Secure Enclave, stays behind, and the destination makes a new one
    /// ([`Builder::import`]). The key of the names always moves, because no new key finds the name of an account. After
    /// the cut-over, each commit of the site refuses ([`driver::Error::Closed`]).
    ///
    /// Cost class: [`External`](crate::limits::Class::External). Three seals, and the cut-over.
    ///
    /// # Errors
    ///
    /// [`Error::NoIssuer`] with no issuer key, which signs the manifest. [`Error::Custody`] if a custody refuses a seal
    /// for another cause. The errors of [`Auth::slot`], and [`Error::Driver`] if the cut-over does not close the store.
    ///
    /// ```
    /// use core::time::Duration;
    ///
    /// use rsauthnz::auth::Auth;
    /// use rsauthnz::custody::{Custody, FileCustody, Isolation, KeyId};
    /// use rsauthnz::time::{Reading, ReadingSource};
    /// use rsauthnz_conformance::memory::{Memory, Schedule};
    ///
    /// # fn ready<T>(future: impl Future<Output = T>) -> T {
    /// #     let core::task::Poll::Ready(output) = core::pin::pin!(future).poll(&mut core::task::Context::from_waker(core::task::Waker::noop())) else { unreachable!() };
    /// #     output
    /// # }
    /// # let dir = |name: &str| std::env::temp_dir().join(format!("rsauthnz-move-example-{}-{name}", std::process::id()));
    /// # let (source_dir, destination_dir) = (dir("source"), dir("destination"));
    /// # std::fs::create_dir(&source_dir)?;
    /// # std::fs::create_dir(&destination_dir)?;
    /// // A clock at `seconds`. A real host reads its system clock, which moves on during the move.
    /// let at = |seconds| move || Reading::new(Duration::from_secs(seconds), Some(Duration::from_secs(1)), ReadingSource::Caller);
    /// let custody = |dir| FileCustody::open(dir, Isolation::User);
    /// let source = custody(&source_dir)?;
    /// let builder = Auth::builder("https://app.example", "Example").issuer(custody(&source_dir)?);
    /// let auth = ready(builder.build(Memory::new(Schedule::None), &source, at(1_800_000_000)))?;
    ///
    /// // 1. The destination gives the recipient of its custody. Carry its bytes to the source.
    /// let destination = custody(&destination_dir)?;
    /// let with = KeyId::from_bytes(*b"move recipient 1");
    /// let recipient = ready(destination.recipient(with, &mut rsauthnz::random::system()))?;
    ///
    /// // 2. The source closes its store and gives the stream. Carry the stream and the fingerprint to the destination.
    /// let mut export = ready(auth.export(&recipient, &source))?;
    /// let mut stream = Vec::new();
    /// while let Some(part) = ready(export.next())? {
    ///     stream.extend(part);
    /// }
    /// let pin = export.fingerprint();
    ///
    /// // 3. The destination imports the stream, opens both keys, and builds. Its issuer keeps its key in the same custody.
    /// let builder = Auth::builder("https://app.example", "Example").issuer(custody(&destination_dir)?);
    /// let mut import = builder.import(Memory::new(Schedule::None), &destination, with, pin);
    /// for part in stream.chunks(64 * 1024) {
    ///     ready(import.read(part))?;
    /// }
    /// let moved = ready(import.finish(at(1_800_000_010)))?;
    /// assert_eq!(moved.authority(), auth.authority());
    /// # std::fs::remove_dir_all(&source_dir)?;
    /// # std::fs::remove_dir_all(&destination_dir)?;
    /// # Ok::<(), Box<dyn core::error::Error>>(())
    /// ```
    pub async fn export<'a>(
        &'a self,
        to: &Recipient,
        custody: &dyn Custody,
    ) -> Result<Export<'a, S>, Error<<S as Store>::Error>> {
        let issuer = self.issuer()?;
        let now = self.now();
        let signer = self.signing(now).await?.signer.clone();
        let mut random = self.random()?;
        let rp = &self.inner.rp;
        let key = Item::Key(signer.algorithm());
        let names = Sealed::seal(names_key(rp.id()), Item::Secret, rp.names.as_bytes(), to, &mut random)?;
        let keys = [
            Carried::new(custody, site_secret(rp.id()), Item::Secret, to, &mut random).await?,
            Carried::Sealed(names),
            Carried::new(&*issuer.custody, signer.id(), key, to, &mut random).await?,
        ];
        let exporter =
            Exporter::new(self.authority().clone(), &self.inner.rp, &signer, self.limits()).map_err(Error::Export)?;
        let mut slot = self.take(None, now).await?;
        let (store, driver, _) = slot.parts();
        driver.cut_over(now);
        driver.run(store).await?;
        match driver.status() {
            Status::Refused(driver::Error::Closed) => {}
            Status::Refused(error) => return Err(Error::Driver(error)),
            Status::Down | Status::Starting | Status::Serving => return Err(Error::Driver(driver::Error::Down)),
        }
        Ok(Export {
            slot,
            issuer,
            signer,
            exporter: Some(exporter),
            keys,
            report: None,
        })
    }
}

/// A site key in the stream of a move: sealed to the recipient of the destination, or staying behind in a custody that
/// cannot seal it.
enum Carried {
    Sealed(Sealed),
    Stays(KeyId, Item),
}

impl Carried {
    /// The key `id` of `item` in `custody`, sealed to `to`, or staying behind when the custody keeps it
    /// ([`custody::Error::Bound`]).
    async fn new<E>(
        custody: &dyn Custody,
        id: KeyId,
        item: Item,
        to: &Recipient,
        random: &mut rscrypto::ChaCha20Rng,
    ) -> Result<Self, Error<E>> {
        match custody.seal(id, item, to, random).await {
            Ok(sealed) => Ok(Self::Sealed(sealed)),
            Err(custody::Error::Bound) => Ok(Self::Stays(id, item)),
            Err(error) => Err(Error::Custody(error)),
        }
    }
}

/// The export of the site of an [`Auth`] ([`Auth::export`]): the stream of the move, in parts. It holds the driver of
/// the cut-over until it drops.
pub struct Export<'a, S: Store + Journal + Clone> {
    slot: Slot<'a, S>,
    issuer: &'a Issuer,
    /// The issuer key that signs the stream: the key that signed at the cut-over.
    signer: Handle,
    /// The export, until the last part.
    exporter: Option<Exporter>,
    keys: [Carried; 3],
    report: Option<Report>,
}

impl<S: Store + Journal + Clone> fmt::Debug for Export<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Export")
            .field("report", &self.report)
            .finish_non_exhaustive()
    }
}

impl<S: Store + Journal + Clone> Export<'_, S> {
    /// The next part of the stream, which can be empty, or `None` after the last part. Write each part in order. A part
    /// holds the records of at most one page of the store.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). One read of the store, or at the end one signature of
    /// the issuer key.
    ///
    /// # Errors
    ///
    /// [`Error::Export`] if the export refuses, and [`Error::Custody`] if the custody of the issuer refuses the signature.
    /// Then export again.
    pub async fn next(&mut self) -> Result<Option<Vec<u8>>, Error<<S as Store>::Error>> {
        let Some(exporter) = self.exporter.as_mut() else {
            return Ok(None);
        };
        let now = self.slot.auth.now();
        let (store, _, random) = self.slot.parts();
        if let Some(effect) = exporter.effect() {
            let output = driver::execute(store, effect).await;
            return exporter.give(output).map(Some).map_err(Error::Export);
        }
        let mut part = Vec::new();
        for key in &self.keys {
            let item = match key {
                Carried::Sealed(sealed) => exporter.sealed(sealed),
                Carried::Stays(id, item) => exporter.stays(*id, *item),
            };
            part.extend(item.map_err(Error::Export)?);
        }
        let unsigned = self
            .exporter
            .take()
            .expect("the export has a part to give")
            .finish(now)
            .map_err(Error::Export)?;
        // The export holds the driver of the cut-over: the store is closed, so no commit of the site waits for it.
        let signature = self.issuer.sign(&self.signer, unsigned.message(), random).await?;
        let (last, report) = unsigned.sign(&signature).map_err(Error::Export)?;
        part.extend(last);
        self.report = Some(report);
        Ok(Some(part))
    }

    /// The fingerprint of the issuer key, which signs the stream. Give it to the import of the destination
    /// ([`Builder::import`]).
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        export::fingerprint(&self.signer)
    }

    /// The count of each case of the move, after the last part: the records of each kind, and each site key that moved
    /// sealed or stays behind.
    #[must_use]
    pub const fn report(&self) -> Option<&Report> {
        self.report.as_ref()
    }
}

impl Builder {
    /// The import of the stream of a move ([`Auth::export`]) into `store`, which no start opened, under the issuer key
    /// with the fingerprint `pin` ([`Export::fingerprint`]). `custody` is the custody of the site secret. It and the
    /// custody of the issuer ([`Builder::issuer`]) hold the secret `with` of the recipient of the export, so both keep
    /// their key in one custody. Give the stream to [`Import::read`] in parts, then build with [`Import::finish`].
    ///
    /// A site key that stayed behind in the custody of the source needs no person. So does a sealed key that the custody
    /// of the destination cannot take ([`custody::Error::Bound`]), such as a custody of a Secure Enclave. For a site
    /// secret, the custody makes a new one, and the build writes its check value. The build also keeps the key of the
    /// names of the stream, under the seal of the new secret, so each account keeps its name. Each session and each
    /// recovery code needs no site key, so each one serves. For an issuer key, the custody of the issuer makes a new one, and the build rotates to it. The key
    /// of the stream then verifies each CLI and agent credential that it signed, until that credential ends.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn import<S>(self, store: S, custody: &dyn Custody, with: KeyId, pin: [u8; 32]) -> Import<'_, S>
    where
        S: Store + Journal + Clone + crate::store::Import,
    {
        let rp_id = self.rp_id.as_deref().or_else(|| super::host(&self.origin));
        let rp_id = rp_id.unwrap_or_default();
        Import {
            importer: Importer::new(rp_id, pin, self.limits),
            secret: site_secret(rp_id),
            names: names_key(rp_id),
            store,
            custody,
            with,
            buffer: Vec::new(),
            builder: self,
        }
    }
}

/// The import of the stream of a move ([`Builder::import`]). It holds at most one item of the stream and one part.
pub struct Import<'a, S> {
    builder: Builder,
    store: S,
    custody: &'a dyn Custody,
    with: KeyId,
    /// The custody ID of the site secret of the site.
    secret: KeyId,
    /// The ID of the key of the names in the stream.
    names: KeyId,
    importer: Importer,
    buffer: Vec<u8>,
}

impl<S> fmt::Debug for Import<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Import").finish_non_exhaustive()
    }
}

impl<S: Store + Journal + Clone + crate::store::Import> Import<'_, S> {
    /// Takes the next part of the stream, and writes the records of each item that it completes into the store.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). The writes of the records of the part.
    ///
    /// # Errors
    ///
    /// [`Error::Export`] for a stream that the import refuses, and [`Error::Store`] for a write that fails. Then import
    /// again into a new store.
    pub async fn read(&mut self, part: &[u8]) -> Result<(), Error<<S as Store>::Error>> {
        self.buffer.extend_from_slice(part);
        loop {
            while let Some(effect) = self.importer.effect() {
                let installed = export::install(&mut self.store, effect).await.map_err(Error::Store)?;
                self.importer.give(installed).map_err(Error::Export)?;
            }
            match self.importer.read(&self.buffer).map_err(Error::Export)? {
                Some(read) => drop(self.buffer.drain(..read)),
                None => return Ok(()),
            }
        }
    }

    /// The `Auth` of the destination with the time of `clock`. The import checks the whole stream, opens each sealed site
    /// key in its custody, and activates the store. Then it builds as [`Builder::build`] does, and recovers each site key
    /// that stayed behind.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). At most three opens, the activation, and the build.
    ///
    /// # Errors
    ///
    /// [`Error::Export`] for a stream that is not whole, or a clock that is not after the export, also with
    /// [`export::Error::Keys`] for a site secret that stays behind with no key of the names. [`Error::NoIssuer`]
    /// for an issuer key, sealed or staying behind, with no custody of the issuer. [`Error::Custody`] for an open that
    /// refuses.
    /// [`Error::Profile`] and [`Error::Driver`] for an activation that refuses. Then the errors of [`Builder::build`].
    pub async fn finish<C>(self, clock: C) -> Result<Auth<S>, Error<<S as Store>::Error>>
    where
        C: Fn() -> Reading + Send + Sync + 'static,
    {
        self.finish_with_report(clock).await.map(|(auth, _)| auth)
    }

    /// Activate the destination and report the records, keys and provider grants that need new consent.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The work of [`Self::finish`].
    ///
    /// # Errors
    ///
    /// The errors of [`Self::finish`].
    pub async fn finish_with_report<C>(mut self, clock: C) -> Result<(Auth<S>, Report), Error<<S as Store>::Error>>
    where
        C: Fn() -> Reading + Send + Sync + 'static,
    {
        self.buffer.is_empty().ok_or(Error::Export(export::Error::Incomplete))?;
        let now = clock();
        let checked = self.importer.finish(now).map_err(Error::Export)?;
        let mut random = match &self.builder.random {
            Some(root) => root.child(b"import\0\0", 0),
            None => system().ok_or(Error::Random)?,
        };
        let mut kept = Vec::new();
        let mut names = None;
        for sealed in checked.sealed() {
            let custody = match (sealed.id(), &self.builder.issuer) {
                (id, _) if id == self.names => {
                    names = Some(sealed);
                    continue;
                }
                (id, _) if id == self.secret => self.custody,
                (_, Some(IssuerCustody(issuer))) => &**issuer,
                (_, None) => return Err(Error::NoIssuer),
            };
            match custody.open(sealed, self.with, &mut random).await {
                // A custody that takes no key, such as a custody of the Secure Enclave, makes its own: as for a key
                // that stays behind.
                Err(custody::Error::Bound) => kept.push(sealed.id()),
                opened => opened?,
            }
        }
        for id in checked.report().stayed.iter().map(|(id, _)| *id).chain(kept) {
            if id == self.secret {
                let names = names.ok_or(Error::Export(export::Error::Keys))?;
                let secret = self.custody.secret(self.with, &mut random).await?;
                self.builder.moved.names = Some(cleared(|| names.open(&secret))?);
            } else {
                self.builder.issuer.as_ref().ok_or(Error::NoIssuer)?;
                self.builder.moved.issuer = true;
            }
        }
        let profile = Profile::new(self.store.declaration()).map_err(Error::Profile)?;
        let mut driver = Driver::new(profile, self.builder.limits, &mut random)?;
        driver.import(&checked, now)?;
        driver.run(&mut self.store).await?;
        serving(driver.status())?;
        let mut report = checked.report().clone();
        if self.builder.moved.names.is_some() {
            report.ended_provider_grants = report
                .records
                .iter()
                .find(|(kind, _)| *kind == crate::store::Kind::ProviderTokens)
                .map_or(0, |(_, count)| *count);
        }
        let auth = self.builder.build(self.store, self.custody, clock).await?;
        Ok((auth, report))
    }
}

/// The site keys of a move that stayed behind in the custody of the source ([`Builder::import`]). The build of the
/// destination recovers each one.
#[derive(Debug, Default)]
pub(super) struct Moved {
    /// The site secret stayed behind: the custody makes a new one, and the build writes its check value and this key of
    /// the names, which the earlier secret derived.
    pub(super) names: Option<rscrypto::SecretVec>,
    /// The issuer key that signs stayed behind: the build rotates to a new key of the custody, as an emergency rotation
    /// whose time of compromise is the import.
    pub(super) issuer: bool,
}
