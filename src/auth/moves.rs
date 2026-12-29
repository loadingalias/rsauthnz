//! The move of the site of an [`Auth`] to another store and custody, with one call on each side ([`crate::export`]), and
//! the replacement of the site keys that are lost ([`Builder::replace_lost_keys`]).

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroUsize;

use super::issuer::Issuer;
use super::pool::Driven;
use super::{Auth, Builder, Error, IssuerCustody, SITE_ATTEMPTS, Slot, names_key, site_id, site_records, site_secret};
use crate::account::Rekeyed;
use crate::cbor::Value;
use crate::clear::cleared;
use crate::custody::{self, Custody, Handle, Item, KeyId, Recipient, Sealed};
use crate::export::{self, Exporter, Importer, Report};
use crate::id::{AuthorityVersion, Principal};
use crate::passkey::RelyingParty;
use crate::store::driver::{self, Driver, Plan, Status};
use crate::store::journal::Role;
use crate::store::{self, Journal, Kind, Store};
use crate::time::Reading;
use crate::transition::{Audit, Dependency, Key, OperationId, Outcome, Proposal, Recovery};

/// The audit action of a commit that replaces a site key.
pub(super) const REPLACE: &str = "site.keys.replace";

/// The most name records of one commit of a replacement, which the default of `Limits::dependencies` permits. The bytes
/// of the owner turns of a commit grow with the square of this number.
const PAGE_MAX: usize = 63;

impl<S: Store + Journal + Clone> Auth<S> {
    /// The export of the site to the recipient `to` of the destination custody ([`Custody::recipient`]), with the site
    /// secret in `custody`: the cut-over, then the stream of the move from [`Export::next`]. The export seals the site
    /// secret, the key of the names ([`names_key`]), and the issuer key first. A key that cannot leave its custody
    /// ([`custody::Error::Bound`]), such as a key of a Secure Enclave, stays behind, and the destination makes a new one
    /// ([`Builder::import`]). The key of the names always moves, because no new key finds the name of an account. After
    /// the cut-over, each commit of the site refuses ([`driver::Error::Closed`]). When the move stops,
    /// [`Builder::reopen`] opens the store again.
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
    /// let (moved, report) = ready(import.finish(at(1_800_000_010)))?;
    /// assert_eq!(moved.authority(), auth.authority());
    /// assert!(report.stayed.is_empty(), "each site key moved");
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
        let loaded = self.signing(now).await?;
        let signer = loaded.signer.clone();
        let mut random = self.random()?;
        let rp = &self.inner.rp;
        let names = Sealed::seal(names_key(rp.id()), Item::Secret, rp.names.as_bytes(), to, &mut random)?;
        let mut keys = vec![
            Carried::new(custody, site_secret(rp.id()), Item::Secret, to, &mut random).await?,
            Carried::Sealed(names),
        ];
        for key in loaded.keys.signing(now) {
            let item = Item::Key(key.algorithm());
            keys.push(Carried::new(&*issuer.custody, key.id(), item, to, &mut random).await?);
        }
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
    keys: Vec<Carried>,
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
    /// Builds the `Auth` of a site whose site secret or issuer key is lost, such as with the hardware of a TPM. It replaces
    /// each key that its custody does not hold, and then it builds as [`Builder::build`] does. When each custody holds its
    /// key, it only builds.
    ///
    /// 1. Stop each server of the store.
    /// 2. Give the site a custody that keeps its keys, such as a [`FileCustody`](custody::FileCustody) on a new empty
    ///    directory.
    /// 3. Call this once. After an error or a crash, call it again after 30 seconds ([`driver::TURN_PATIENCE`]): it
    ///    continues. Until it completes, each build refuses with [`Error::Secret`] or [`Error::Issuer`].
    /// 4. Start the servers with [`Builder::build`].
    ///
    /// No person enrolls again: each passkey, session, recovery code, provider link, CLI, and agent stays. What changes is
    /// what a move changes whose keys stayed behind ([`Builder::import`]), and each grant of a provider API ends. The
    /// audit action is `rsauthnz:site.keys.replace`.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). For a lost site secret, one pass over the names and the
    /// provider links of the site, with two commits for each page of 63 names or of 21 links. Then the build.
    ///
    /// # Errors
    ///
    /// The errors of [`Builder::build`]. [`Error::Driver`] and [`Error::Outcome`] for a commit that refuses, such as for a
    /// server that still runs.
    pub async fn replace_lost_keys<S, C>(
        mut self,
        store: S,
        custody: &dyn Custody,
        clock: C,
    ) -> Result<Auth<S>, Error<<S as Store>::Error>>
    where
        S: Store + Journal + Clone,
        C: Fn() -> Reading + Send + Sync + 'static,
    {
        self.moved.lost = true;
        self.build(store, custody, clock).await
    }

    /// The import of the stream of a move ([`Auth::export`]) into `store`, which no start opened, under the issuer key
    /// with the fingerprint `pin` ([`Export::fingerprint`]). `custody` is the custody of the site secret. It and the
    /// custody of the issuer ([`Builder::issuer`]) hold the secret `with` of the recipient of the export, so both keep
    /// their key in one custody. Give the stream to [`Import::read`] in parts, then build with [`Import::finish`].
    ///
    /// A site key that stayed behind in the custody of the source needs no person. So does a sealed key that the custody
    /// of the destination cannot take ([`custody::Error::Bound`]), such as a custody of a Secure Enclave. For a site
    /// secret, the custody makes a new one, and the build writes its check value. The build also keeps the key of the
    /// names of the stream, under the seal of the new secret, so each account keeps its name. Each session and each
    /// recovery code needs no site key, so each one serves. For an issuer key, the custody of the issuer makes a new one,
    /// and the build rotates to it. The key of the stream then verifies each CLI credential that it signed, until that
    /// credential ends, and each agent gets a new credential with its own key. A custody that both sites share, such as a
    /// key service, keeps its issuer key.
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
        let mut start = 0;
        loop {
            while let Some(effect) = self.importer.effect() {
                let installed = export::install(&mut self.store, effect).await.map_err(Error::Store)?;
                self.importer.give(installed).map_err(Error::Export)?;
            }
            match self.importer.read(&self.buffer[start..]).map_err(Error::Export)? {
                Some(read) => start += read,
                None => break,
            }
        }
        self.buffer.drain(..start);
        Ok(())
    }

    /// The `Auth` of the destination with the time of `clock`, and the report of the import. The import checks the whole
    /// stream, opens each sealed site key in its custody, and activates the store. Then it builds as [`Builder::build`]
    /// does, and recovers each site key that stayed behind.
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
    pub async fn finish<C>(mut self, clock: C) -> Result<(Auth<S>, Report), Error<<S as Store>::Error>>
    where
        C: Fn() -> Reading + Send + Sync + 'static,
    {
        self.buffer.is_empty().ok_or(Error::Export(export::Error::Incomplete))?;
        let now = clock();
        let checked = self.importer.finish(now).map_err(Error::Export)?;
        let mut random = self.builder.draw(b"import\0\0")?;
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
            self.builder.moved.lost = true;
            if id == self.secret {
                let names = names.ok_or(Error::Export(export::Error::Keys))?;
                let secret = self.custody.secret(self.with, &mut random).await?;
                self.builder.moved.names = Some(cleared(|| names.open(&secret))?);
            } else {
                self.builder.issuer.as_ref().ok_or(Error::NoIssuer)?;
            }
        }
        let activation = |driver: &mut Driver| driver.import(&checked, now);
        self.builder.activate(&mut self.store, &mut random, activation).await?;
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

/// The site keys that the build replaces: those that stayed behind in a move ([`Builder::import`]), or that are lost
/// ([`Builder::replace_lost_keys`]).
#[derive(Debug, Default)]
pub(super) struct Moved {
    /// The build replaces each key that its custody does not hold. It writes the check value of a new site secret, and it
    /// rotates to a new issuer key, as an emergency rotation whose time of compromise is the build.
    pub(super) lost: bool,
    /// The key of the names of a move, which the earlier site secret derived. With none, the build gives each record its
    /// key under the new secret ([`rekey`]).
    pub(super) names: Option<rscrypto::SecretVec>,
}

/// Replaces the lost site secret in the store of `driven` with the secret of `rp`, whose check value is `check`. The lost
/// secret gave the key of each name record and of each provider link, so each one gets its key under the new secret. With
/// the check value `check` in the store, it does nothing.
///
/// First the store gets the check value with one more byte, so each start refuses until the last commit, also one with the
/// lost secret. Each commit reads that record at its version, so of two runs only the last one can commit. A page commits
/// its new records and then ends the earlier ones. A run after a crash goes over the pages again, and it finds each new
/// record.
pub(super) async fn rekey<S: Store + Journal + Clone>(
    driven: &mut Driven<S>,
    form: &[u8],
    check: &[u8; 32],
    rp: &RelyingParty,
    now: Reading,
) -> Result<(), Error<<S as Store>::Error>> {
    let mut store = driven.store.clone();
    let [check_key, names_key, _] = site_records(form);
    let [held, names] = store.read_keys([&check_key, &names_key]).await.map_err(Error::Store)?;
    let Some(held) = held.filter(|held| *held.data != *check) else {
        return Ok(());
    };
    let mut commit =
        async |fence: &AuthorityVersion, writes: &[(Key, Role, Box<[u8]>)], ends: &[(Key, AuthorityVersion)]| {
            for _ in 0..SITE_ATTEMPTS {
                let audit = Audit::of(Principal::Workload(site_id()), REPLACE, now);
                let operation = OperationId::random(&mut driven.random);
                let mut proposal = Proposal::new(operation, audit, &Value::Bytes(check_key.as_bytes()), rp.limits)?;
                proposal.read(Dependency::Version(check_key.clone(), fence.clone()))?;
                let mut plan = Plan::default();
                let version = driven.driver.allocate_after(Some(fence))?.version(site_id());
                for (key, role, data) in writes {
                    let previous = (*key == check_key).then_some(fence);
                    proposal.write(key.clone(), previous, version.clone(), None, data.clone())?;
                    plan.replaced.extend(previous.map(|_| key.clone()));
                    plan.anchors.push((key.clone(), role.clone()));
                }
                for (key, version) in ends {
                    proposal.end(key.clone(), version.clone())?;
                }
                match driven.driver.commit(&mut driven.store, proposal, plan, now).await? {
                    Outcome::Accepted(_) => return Ok(version),
                    // The driver now gives a version above each one that an earlier run ended.
                    Outcome::Conflict => {}
                    outcome => return Err(Error::Outcome(outcome.recovery().unwrap_or(Recovery::Restart))),
                }
            }
            Err(Error::Outcome(Recovery::Restart))
        };
    // A restore keeps an anchor, so no snapshot from before the loss brings the check value of the lost secret back.
    let checked = |data: &[u8]| [(check_key.clone(), Role::Authority(site_id()), data.into())];
    let waits = [check.as_slice(), &[0]].concat();
    let mut fence = held.version;
    if *held.data != *waits {
        // The lost secret also seals the key of the names of an earlier move.
        let names = names.map(|record| (names_key, record.version));
        fence = commit(&fence, &checked(&waits), names.as_slice()).await?;
    }
    // A row of the names is one record. A row of the links has the link, its pair, and its grant.
    for (kind, width) in [(Kind::Name, 1), (Kind::AccountLink, 3)] {
        let rows = rp.limits.dependencies.saturating_sub(1).min(PAGE_MAX) / width;
        let rows = NonZeroUsize::new(rows).unwrap_or(NonZeroUsize::MIN);
        let all = kind.key(&[]).expect("the key of a kind alone is valid");
        let mut after = None;
        loop {
            let page = store.range(&all, after.as_ref(), rows).await.map_err(Error::Store)?;
            let Some((last, _)) = page.last() else { break };
            after = Some(last.clone());
            let Rekeyed { writes, ends } = match kind {
                Kind::Name => rp.rekey_names(&mut store, page).await?,
                _ => rp.rekey_links(&mut store, page).await?,
            };
            let keys: Vec<Key> = writes.keys().cloned().collect();
            let made = store::read_all(&mut store, &keys).await.map_err(Error::Store)?;
            let new = writes.into_iter().zip(made).filter(|(_, made)| made.is_none());
            let new: Vec<_> = new.map(|((key, (role, data)), _)| (key, role, data)).collect();
            if !new.is_empty() {
                commit(&fence, &new, &[]).await?;
            }
            if !ends.is_empty() {
                commit(&fence, &[], &ends).await?;
            }
        }
    }
    commit(&fence, &checked(check), &[]).await?;
    Ok(())
}
