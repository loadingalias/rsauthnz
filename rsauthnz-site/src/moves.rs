//! The operations on the store of a site that does not run: a restore, new keys, and a move.

use std::io::{Read, Write};
use std::path::Path;

use rsasync::clock::PhysicalClock;
use rsauthnz::auth::Import;
use rsauthnz::custody::{Custody as _, KeyId, Recipient};
use rsauthnz::export::Report;
use rsauthnz::random::system;
use rsauthnz::store::{Instance, Store as _};
use rscodec::base64::Profile::Url;
use tokio::time::sleep;

use crate::host::{Failure, Host, Parts, refused};
use crate::store::SiteStore;
use crate::{Site, digest};

/// The secret of a move in the custody of its destination.
const WITH: KeyId = KeyId::from_bytes(*b"move recipient 1");

impl Host {
    /// Applies the journal to the store of `site` after the restore of a backup, so nothing that ended after the backup
    /// serves again. For a store in a directory, it first puts the file `backup` in its place.
    ///
    /// # Errors
    ///
    /// A server that runs, a file that is no backup, and a journal that does not reach back to the backup.
    pub async fn restore(&self, site: &Site, backup: Option<&Path>) -> Result<(), Failure> {
        let Parts {
            builder,
            mut store,
            clock,
            ..
        } = self.parts(site, |_| {}).await?;
        match (&store, backup) {
            (SiteStore::Directory(files), Some(backup)) => files.put_back(backup)?,
            (SiteStore::Databases(_), Some(_)) => {
                return Err("PostgreSQL restores its own backup: do that first, and then give no file".into());
            }
            (_, None) => {}
        }
        Ok(builder.restore(&mut store, clock.read()).await?)
    }

    /// Replaces the lost journal of `site` and ends each session. Check the clock before this operation.
    ///
    /// # Errors
    ///
    /// The errors of [`Builder::replace_lost_journal`](rsauthnz::auth::Builder::replace_lost_journal).
    pub async fn replace_journal(&self, site: &Site) -> Result<(), Failure> {
        let Parts {
            builder,
            mut store,
            clock,
            ..
        } = self.parts(site, |_| {}).await?;
        builder
            .replace_lost_journal(&mut store, clock.read())
            .await
            .map_err(refused)
    }

    /// Serves `site` again on this host, when its move to another store stopped. Never call it after the move completed,
    /// because two stores would then serve one site.
    ///
    /// # Errors
    ///
    /// The errors of [`Builder::reopen`](rsauthnz::auth::Builder::reopen).
    pub async fn reopen(&self, site: &Site) -> Result<(), Failure> {
        let Parts {
            builder,
            mut store,
            clock,
            ..
        } = self.parts(site, |_| {}).await?;
        Ok(builder.reopen(&mut store, clock.read()).await?)
    }

    /// Makes a new key for each key of `site` that the directory of the keys does not have. No person enrolls again.
    ///
    /// # Errors
    ///
    /// The errors of [`Builder::replace_lost_keys`](rsauthnz::auth::Builder::replace_lost_keys).
    pub async fn replace_keys(&self, site: &Site) -> Result<(), Failure> {
        let Parts {
            builder,
            store,
            custody,
            clock,
        } = self.parts(site, |_| {}).await?;
        builder
            .replace_lost_keys(store, &*custody, move || clock.read())
            .await?;
        Ok(())
    }

    /// The text of the recipient of a move to this host ([`Self::export`]).
    ///
    /// # Errors
    ///
    /// A directory of the keys that this program cannot use.
    pub async fn recipient(&self) -> Result<String, Failure> {
        let recipient = self.custody()?.recipient(WITH, &mut system()).await?;
        encode(recipient.as_bytes())
    }

    /// Closes the store of `site`, and writes the site to `stream` for the host that gave `recipient`. It gives the
    /// fingerprint for [`Self::import`].
    ///
    /// # Errors
    ///
    /// A server that runs, a text that is no recipient, and a store or a stream that fails. When the store is closed,
    /// export again, or call [`Self::reopen`].
    pub async fn export(&self, site: &Site, recipient: &str, stream: &mut impl Write) -> Result<String, Failure> {
        let text = recipient.trim_ascii_end().as_bytes();
        let mut bytes = vec![0; text.len()];
        let bytes = Url.decode(text, &mut bytes)?;
        let recipient = Recipient::from_bytes(bytes)?;
        let Parts {
            builder,
            store,
            custody,
            clock,
        } = self.parts(site, |_| {}).await?;
        let auth = builder.build(store, &*custody, move || clock.read()).await;
        let auth = auth.map_err(refused)?;
        let mut export = auth.export(&recipient, &*custody).await?;
        while let Some(part) = export.next().await? {
            stream.write_all(&part)?;
        }
        encode(&export.fingerprint())
    }

    /// Takes `site` from the `stream` of [`Self::export`] with the `fingerprint` into the new store of this host.
    ///
    /// # Errors
    ///
    /// A store that is not new, and a stream that changed, that is from another site, or that is not whole. Then import
    /// again into another new store.
    pub async fn import(&self, site: &Site, fingerprint: &str, stream: &mut impl Read) -> Result<Report, Failure> {
        let pin = digest(fingerprint).ok_or("this is not the fingerprint that the export gave")?;
        let Parts {
            builder,
            store,
            custody,
            clock,
        } = self.parts(site, |_| {}).await?;
        let mut import = builder.import(store, &*custody, WITH, pin);
        let mut part = vec![0; 64 * 1024];
        loop {
            let read = stream.read(&mut part)?;
            match part.get(..read) {
                None | Some([]) => return finish(import, clock).await,
                Some(part) => import.read(part).await?,
            }
        }
    }

    /// Moves `site` to the new store of the host `new` on this computer, which can have the same directory of the keys, and
    /// closes the store of this host.
    ///
    /// # Errors
    ///
    /// A server that runs, and a store of `new` that is not new: then nothing changed. After each other error, the text
    /// tells how to continue.
    pub async fn move_to(&self, site: &Site, new: &Self) -> Result<Report, Failure> {
        let mut to = new.parts(site, |_| {}).await?;
        if to.store.instance().await? != Instance(0) {
            return Err("the store of the new host file is not new".into());
        }
        let Parts {
            builder,
            store,
            custody,
            clock,
        } = self.parts(site, |_| {}).await?;
        let auth = builder.build(store, &*custody, move || clock.read()).await;
        let auth = auth.map_err(refused)?;
        let recipient = to.custody.recipient(WITH, &mut system()).await?;
        let mut export = auth.export(&recipient, &*custody).await?;
        let moved = async {
            let mut import = to.builder.import(to.store, &*to.custody, WITH, export.fingerprint());
            while let Some(part) = export.next().await? {
                import.read(&part).await?;
            }
            finish(import, to.clock).await
        };
        moved.await.map_err(|error| {
            let next = "The site is closed. Delete the new store, and run \"rsauthnz-site reopen SITE HOST\"";
            format!("the move stopped: {error}. {next}").into()
        })
    }
}

/// Activates an import. Its time must be after the time of the export, so it waits for the error of both clocks.
async fn finish(import: Import<'_, SiteStore>, clock: PhysicalClock) -> Result<Report, Failure> {
    sleep(3 * clock.read().bound().unwrap_or_default()).await;
    let (_, report) = import.finish(move || clock.read()).await?;
    Ok(report)
}

fn encode(bytes: &[u8]) -> Result<String, Failure> {
    let mut text = vec![0; bytes.len() * 2];
    Ok(str::from_utf8(Url.encode(bytes, &mut text)?)?.to_owned())
}
