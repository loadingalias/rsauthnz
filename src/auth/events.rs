//! The event streams of an [`Auth`]: the stream of each receiver, a poll, and a push through the host. Each delivery
//! reads the audit log from the place of the stream, and one commit moves that place after an answer.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::num::NonZeroUsize;
use core::pin::Pin;

use rscrypto::SecretVec;

use super::issuer::{EventKey, Loaded};
use super::{Auth, Error, site_id};
use crate::cbor::Value;
use crate::event::{
    Change as StreamChange, Cursor, EVENTS_MAX, Error as Refused, Event, Owed, Push, Receiver, Sets, Status, Stream,
    Type, VERIFY_INTERVAL,
};
use crate::id::{AuthorityVersion, Principal};
use crate::jose;
use crate::oidc;
use crate::receipt::commit;
use crate::seal::SiteSeal;
use crate::store::driver::Plan;
use crate::store::{self, Journal, Store};
use crate::time::Reading;
use crate::transition::{Audit, Key, OperationId, Proposal};

/// The most audit records that one delivery of events, or one append to the log of receipts, reads.
pub(super) const PAGE: NonZeroUsize = NonZeroUsize::new(256).expect("256 is not zero");

/// The most bytes of the `state` of a verification event.
const STATE_BYTES_MAX: usize = 1024;

/// The push of the host: the status and the body of the answer, or `None` for no complete answer.
pub(super) type Pushing = dyn Fn(Push) -> Pin<Box<dyn Future<Output = Option<(u16, Vec<u8>)>> + Send>> + Send + Sync;

/// The events that a stream owes, from one read of the audit log.
struct Page {
    owed: Vec<Owed>,
    /// The first event is a gap that the read found, so the place moves only after its answer.
    gap: bool,
    /// The last record of the read.
    end: Option<Key>,
    /// The log can have more records now.
    more: bool,
    /// The read is full, or the place of the stream is in the last half of the retention: the place moves past records
    /// with no event for the stream.
    due: bool,
    /// The keys that sign the events, for a read that found one.
    keys: Option<Arc<Loaded>>,
}

impl<S: Store + Journal + Clone> Auth<S> {
    /// The receiver of the site ([`Builder::events`](super::Builder::events)) with the bearer secret `secret`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One SHA-256 digest.
    ///
    /// # Errors
    ///
    /// [`Error::Event`] with [`event::Error::Off`](Refused::Off) for a site with no receiver, and with
    /// [`event::Error::Secret`](Refused::Secret) for another secret.
    pub fn event_receiver(&self, secret: &[u8]) -> Result<&Receiver, Error<<S as Store>::Error>> {
        let receivers = &self.inner.receivers;
        (!receivers.is_empty()).ok_or(Error::Event(Refused::Off))?;
        let digest = crate::clear::cleared(|| crate::crypto::sha256(secret));
        let mut receivers = receivers.iter();
        receivers
            .find(|receiver| crate::crypto::digest_eq(&receiver.secret, &digest))
            .ok_or(Error::Event(Refused::Secret))
    }

    /// The stream of `receiver`, or `None` before its first one and after its end.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed lookup.
    ///
    /// # Errors
    ///
    /// [`Error::Event`] with [`event::Error::Record`](Refused::Record) for a record with no valid form, and
    /// [`Error::Store`] if the read fails.
    pub async fn event_stream(&self, receiver: &Receiver) -> Result<Option<Stream>, Error<<S as Store>::Error>> {
        Ok(self.stream(receiver).await?.1)
    }

    /// The change `change` of the stream `id` of `receiver`, and the stream after it, or `None` after its end.
    /// [`event::Change::Create`](StreamChange::Create) ignores `id`: the new stream has a random one.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One keyed lookup and one commit. A stream that starts also
    /// reads the settled mark of the audit log.
    ///
    /// # Errors
    ///
    /// [`Error::Event`] with the refusal of `change`. The errors of [`Auth::slot`] and
    /// [`Slot::commit`](super::Slot::commit).
    pub async fn change_stream(
        &self,
        receiver: &Receiver,
        id: &str,
        change: StreamChange<'_>,
    ) -> Result<Option<Stream>, Error<<S as Store>::Error>> {
        let now = self.now();
        let (version, held) = self.stream(receiver).await?;
        let mut stream = match (held, &change) {
            (Some(_), StreamChange::Create(_)) => return Err(Error::Event(Refused::Exists)),
            (None, StreamChange::Create(_)) => {
                let id = jose::jti(&mut self.random()?);
                Stream::new(id, self.settled_place().await?)
            }
            (Some(stream), _) if stream.id == id => stream,
            _ => return Err(Error::Event(Refused::Unknown)),
        };
        let (mut verification, ends) = (None, matches!(change, StreamChange::Delete));
        let action = match change {
            StreamChange::Create(config) => {
                stream.configure(config, receiver)?;
                "stream.create"
            }
            StreamChange::Update(config) => {
                stream.configure(config, receiver)?;
                "stream.update"
            }
            StreamChange::Status(status) => {
                if stream.status == Status::Disabled && status != Status::Disabled {
                    stream.cursor = self.settled_place().await?;
                }
                stream.status = status;
                "stream.status"
            }
            StreamChange::Verify(state) => {
                let (state, time) = (state.unwrap_or_default(), now.estimate().as_secs());
                (state.len() <= STATE_BYTES_MAX).ok_or(Error::Event(Refused::Config))?;
                (time >= stream.verified.saturating_add(VERIFY_INTERVAL.as_secs()))
                    .ok_or(Error::Event(Refused::Early))?;
                stream.verified = time;
                let members: [(&str, &dyn core::fmt::Display); 2] = [("stream", &stream.id), ("state", &state)];
                verification = Some(Event::new(Type::Verification, &members));
                "stream.verify"
            }
            StreamChange::Delete => "stream.delete",
        };
        let stream = (!ends).then_some(stream);
        self.keep(receiver, version.as_ref(), stream.as_ref(), (action, verification), now)
            .await?;
        Ok(stream)
    }

    /// The answer to a poll of `receiver` ([RFC 8936]): at most `events_max` events, and at most [`EVENTS_MAX`], in the
    /// order of the log. `answered` holds the `jti` of each event that the receiver took or refused (`ack` and
    /// `setErrs`). The stream moves past the answered events at its start. Thus the first event with no answer comes
    /// again with each later poll, and so do the events after it. The poll answers at once, also with no event.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). One keyed lookup, one bounded read of the audit log,
    /// one signature of custody for each event, and one commit after an answer.
    ///
    /// # Errors
    ///
    /// [`Error::Event`] with [`event::Error::Unknown`](Refused::Unknown) for a receiver with no stream that polls. The
    /// errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit), and [`Error::Custody`] if the custody
    /// refuses a signature. After each one, the receiver polls again.
    ///
    /// [RFC 8936]: https://www.rfc-editor.org/rfc/rfc8936
    pub async fn poll_events(
        &self,
        receiver: &Receiver,
        answered: &[String],
        events_max: usize,
    ) -> Result<Sets, Error<<S as Store>::Error>> {
        let now = self.now();
        let (version, stream) = self.stream(receiver).await?;
        let stream = stream.filter(|stream| !stream.pushes());
        let stream = stream.ok_or(Error::Event(Refused::Unknown))?;
        let page = self.page(&stream, now).await?;
        let enabled = stream.status == Status::Enabled;
        let has_answer = |owed: &&Owed| answered.contains(&owed.jti);
        let first = page.owed.iter().take_while(has_answer).count();
        self.advance(receiver, version.as_ref(), stream, &page, first, now)
            .await?;
        let mut sets = Sets::default();
        if enabled {
            let mut owed = page.owed.iter().filter(|owed| !has_answer(owed));
            for owed in owed.by_ref().take(events_max.min(EVENTS_MAX)) {
                let token = self.event_token(receiver, &page, owed, now).await?;
                sets.sets.push((owed.jti.clone(), token));
            }
            sets.more = page.more || owed.next().is_some();
        }
        Ok(sets)
    }

    /// One pass of the push of the events of the receiver with the audience `audience`, through the effect of
    /// [`Builder::push_events`](super::Builder::push_events) ([RFC 8935]): at most [`EVENTS_MAX`] events, one after the
    /// other. It gives whether the stream has more events now. The host runs one loop for each such receiver, and waits
    /// before the next pass after `false` and after an error.
    ///
    /// An answer `202` takes an event. An answer `400` with the code `invalid_request` or `invalid_state` refuses that
    /// event for good. Each other answer stops the pass at its event, and the next pass sends it again.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). One keyed lookup, one bounded read of the audit log,
    /// one signature of custody and one push for each event, and one commit after an answer.
    ///
    /// # Errors
    ///
    /// [`Error::Event`] with [`event::Error::Push`](Refused::Push) after a stop, and with
    /// [`event::Error::Off`](Refused::Off) for a receiver that the site does not push to. The errors of [`Auth::slot`]
    /// and [`Slot::commit`](super::Slot::commit), and [`Error::Custody`] if the custody refuses a signature.
    ///
    /// [RFC 8935]: https://www.rfc-editor.org/rfc/rfc8935
    pub async fn push_events(&self, audience: &str) -> Result<bool, Error<<S as Store>::Error>> {
        let mut receivers = self.inner.receivers.iter();
        let receiver = receivers.find(|receiver| receiver.audience == audience);
        let push =
            receiver.and_then(|receiver| Some((receiver, receiver.push.as_ref()?, self.inner.pushing.as_ref()?)));
        let (receiver, address, send) = push.ok_or(Error::Event(Refused::Off))?;
        let now = self.now();
        let (version, stream) = self.stream(receiver).await?;
        let Some(stream) = stream.filter(|stream| stream.status == Status::Enabled) else {
            return Ok(false);
        };
        let Some(authorization) = &stream.push else {
            return Ok(false);
        };
        let page = self.page(&stream, now).await?;
        let (mut answered, mut stopped) = (0, None);
        for owed in page.owed.iter().take(EVENTS_MAX) {
            let field = authorization.as_bytes();
            let push = Push {
                address: address.clone(),
                authorization: (!field.is_empty()).then(|| SecretVec::from_vec(field.to_vec())),
                token: self.event_token(receiver, &page, owed, now).await?,
            };
            match send(push).await {
                Some((202, _)) => {}
                Some((400, body))
                    if matches!(
                        oidc::refusal(&body, "err").as_deref(),
                        Some("invalid_request" | "invalid_state")
                    ) => {}
                answer => {
                    stopped = Some(answer.map(|(status, _)| status));
                    break;
                }
            }
            answered += 1;
        }
        self.advance(receiver, version.as_ref(), stream, &page, answered, now)
            .await?;
        match stopped {
            Some(status) => Err(Error::Event(Refused::Push(status))),
            None => Ok(page.more || page.owed.len() > EVENTS_MAX),
        }
    }

    /// The JWK set of the keys that sign the events of the receivers, for the `jwks_uri` of the transmitter: for each
    /// algorithm the key that signs, the key before it, and the next key of a routine rotation.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed lookup, and after a change of the issuer key the
    /// operations of custody that open these keys.
    ///
    /// # Errors
    ///
    /// [`Error::Event`] with [`event::Error::Off`](Refused::Off) for a site with no receiver, [`Error::Custody`] if the
    /// custody refuses a key, and [`Error::Store`] if the read fails.
    pub async fn event_keys(&self) -> Result<String, Error<<S as Store>::Error>> {
        (!self.inner.receivers.is_empty()).ok_or(Error::Event(Refused::Off))?;
        let now = self.now();
        let loaded = self.event_signing(now).await?;
        let keys = loaded.events.get().into_iter().flatten();
        let listed: Vec<_> = keys
            .filter(|key| key.until.is_none_or(|until| now.estimate() < until))
            .map(|key| &key.handle)
            .collect();
        jose::key_set(&listed).map_err(|_| Error::Issuer)
    }

    /// The version of the stream record of `receiver`, and its stream.
    async fn stream(
        &self,
        receiver: &Receiver,
    ) -> Result<(Option<AuthorityVersion>, Option<Stream>), Error<<S as Store>::Error>> {
        let key = receiver.key();
        let record = Store::read(&mut self.store(), &key).await.map_err(Error::Store)?;
        let Some(record) = record else {
            return Ok((None, None));
        };
        let stream = Stream::read(&record, &key, self.seal(), self.inner.limits);
        Ok((Some(record.version), stream.ok_or(Error::Event(Refused::Record))?))
    }

    fn seal(&self) -> &SiteSeal {
        let seal = self.inner.rp.seal.as_deref();
        seal.expect("the build makes the site seal")
    }

    /// The place after each record that has committed.
    async fn settled_place(&self) -> Result<Cursor, Error<<S as Store>::Error>> {
        let mark = self.store().settle(None).await.map_err(Error::Store)?;
        // The first build commits, so only a busy log gives no mark.
        Ok(Cursor {
            record: mark.ok_or(Error::Overload)?,
            answered: None,
        })
    }

    /// Writes `stream`, or the end of the stream, as the record of `receiver` after `version`, in one commit with the
    /// audit action `action` and its event.
    async fn keep(
        &self,
        receiver: &Receiver,
        version: Option<&AuthorityVersion>,
        stream: Option<&Stream>,
        (action, event): (&str, Option<Event>),
        now: Reading,
    ) -> Result<(), Error<<S as Store>::Error>> {
        let key = receiver.key();
        let audit = Audit::of(Principal::Workload(receiver.actor()?), action, now);
        let mut slot = self.take(None, now).await?;
        let (_, driver, random) = slot.parts();
        let id = OperationId::random(random);
        let mut proposal = Proposal::new(id, audit, &Value::Bytes(key.as_bytes()), self.inner.limits)?;
        let next = driver.allocate_after(version)?.version(site_id());
        let data = Stream::form(stream, &key, &next, self.seal(), random).ok_or(Refused::Record)?;
        proposal.write(key, version, next, None, data)?;
        proposal.events.extend(event);
        slot.commit(proposal, Plan::default(), now).await?;
        Ok(())
    }

    /// The events that `stream` owes now.
    async fn page(&self, stream: &Stream, now: Reading) -> Result<Page, Error<<S as Store>::Error>> {
        let (store, cursor) = (&mut self.store(), &stream.cursor);
        let read = store::settled(store, Some(&cursor.record), PAGE);
        let store::Settled { mut gap, mut records } = read.await.map_err(Error::Store)?;
        let more = records.len() == PAGE.get();
        if cursor.answered.is_some() && !gap {
            match Store::read(store, &cursor.record).await.map_err(Error::Store)? {
                Some(record) => records.insert(0, (cursor.record.clone(), record)),
                None => gap = true,
            }
        }
        let due = more || self.due(&records, now);
        let mut owed = Vec::new();
        if let (true, Some((key, _))) = (gap, records.first()) {
            owed.push(Owed::lost(format!("{}-gap", commit(&cursor.record)), key));
        }
        for (key, record) in &records {
            let commit = commit(key);
            // Such as the form of a peer with a later version.
            let Some((time, action, events)) = store::audit_events(record, self.inner.limits) else {
                owed.push(Owed::lost(format!("{commit}-lost"), key));
                continue;
            };
            let answered = cursor.answered.filter(|_| *key == cursor.record).unwrap_or(0);
            let events = (0..).zip(events);
            owed.extend(
                events
                    .filter(|(index, event)| *index >= answered && stream.takes(event))
                    .map(|(index, event)| Owed {
                        jti: format!("{commit}-{index:03}"),
                        place: (key.clone(), index),
                        audit: (!event.is(Type::Verification)).then(|| (time, action.clone())),
                        event,
                    }),
            );
        }
        let keys = match owed.first() {
            Some(_) => Some(self.event_signing(now).await?),
            None => None,
        };
        Ok(Page {
            owed,
            gap,
            end: records.pop().map(|(key, _)| key),
            more,
            due,
            keys,
        })
    }

    /// Whether the first of the audit records `records` after the place of a reader is in the last half of its retention.
    /// The reader then moves its place, so a site with no change does not lose it.
    pub(super) fn due(&self, records: &[(Key, store::Record)], now: Reading) -> bool {
        let half = self.inner.store.declaration().retention.audit / 2;
        let end = records.first().and_then(|(_, record)| record.end);
        end.is_some_and(|end| end <= now.estimate().saturating_add(half))
    }

    /// Moves the place of `stream` past the first `answered` events of `page`.
    async fn advance(
        &self,
        receiver: &Receiver,
        version: Option<&AuthorityVersion>,
        mut stream: Stream,
        page: &Page,
        answered: usize,
        now: Reading,
    ) -> Result<(), Error<<S as Store>::Error>> {
        let place = match (page.owed.get(answered), &page.end) {
            (Some(next), _) => Cursor {
                record: next.place.0.clone(),
                answered: Some(next.place.1),
            },
            (None, Some(end)) => Cursor {
                record: end.clone(),
                answered: None,
            },
            (None, None) => return Ok(()),
        };
        if place == stream.cursor || (answered == 0 && (page.gap || !page.due)) {
            return Ok(());
        }
        stream.cursor = place;
        let kept = self.keep(receiver, version, Some(&stream), ("stream.advance", None), now);
        match kept.await {
            // A peer changed the stream, or the outcome is unknown. A place that did not move gives its events again.
            Ok(()) | Err(Error::Outcome(_)) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// The Security Event Token of the event `owed` of `page` for `receiver`, signed in the custody of the issuer.
    async fn event_token(
        &self,
        receiver: &Receiver,
        page: &Page,
        owed: &Owed,
        now: Reading,
    ) -> Result<String, Error<<S as Store>::Error>> {
        let keys = page.keys.as_ref().and_then(|loaded| loaded.events.get());
        let mut keys = keys.into_iter().flatten();
        let key = keys.find(|key| key.signs && key.handle.algorithm() == receiver.algorithm);
        let EventKey { handle, kid, .. } = key.ok_or(Error::Issuer)?;
        let alg = jose::alg(handle.algorithm()).ok_or(Error::Issuer)?;
        let header = format!(r#"{{"alg":"{alg}","kid":"{kid}","typ":"secevent+jwt"}}"#);
        let (origin, page) = (self.inner.rp.origin(), &self.inner.page);
        let claims = owed.claims(origin, page, &receiver.audience, now.estimate());
        let claims = claims.map_err(|_| Error::Event(Refused::Record))?;
        let mut random = self.random()?;
        let custody = &*self.issuer()?.custody;
        jose::sign_with(custody, handle, &header, claims.as_bytes(), &mut random)
            .await
            .map_err(Error::Custody)
    }
}
