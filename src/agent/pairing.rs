//! Pairing: a remote agent enrolls with a code that its owner makes. The owner signs in with a passkey and makes an
//! offer with a fresh user verification ([`Agents::offer`]). The human copies its code into the agent, and the agent
//! submits its key, its name, and the code ([`Agents::pair`]). One commit consumes the offer and writes the agent
//! identity, owned by the account of the offer. An attacker cannot start a pairing: to get a code, the attacker must
//! ask the human to give away a secret that the page tells the human to keep.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use rscodec::hex;
use rscrypto::{ChaCha20Rng, SecretBytes};

use super::{Agents, Error, Failure, Holder, Identity, KEY_BYTES, Route, base64url, encode, members, name_valid, read};
use crate::account::Fresh;
use crate::account::generation::Epoch;
use crate::cbor::{self, Value};
use crate::clear::cleared;
use crate::crypto;
use crate::grant::Decided;
use crate::id::{Agent, Human, Id, Principal};
use crate::limits::Limits;
use crate::store::driver::{Driver, Plan};
use crate::store::{Kind, Record, Store};
use crate::time::{Reading, TimeError};
use crate::transition::{Change, Dependency, Key, OperationId, Prepared, Proposal};

/// The random bytes of a pairing code: 128 bits.
pub const PAIRING_CODE_BYTES: usize = 16;

/// The characters of the text of a pairing code: `pair_` and 32 hexadecimal digits.
pub const PAIRING_CODE_CHARS: usize = PREFIX.len() + 2 * PAIRING_CODE_BYTES;

/// The lifetime of a pairing offer: 10 minutes.
pub const PAIRING_LIFETIME: Duration = Duration::from_secs(10 * 60);

/// The start of the text of a pairing code. It tells a person, an agent, and a secret scanner what the code is. With an
/// underscore, the text is one word, so a double-click selects all of it.
const PREFIX: &[u8; 5] = b"pair_";

/// The record form of a pairing offer, and the domain of its key.
const OFFER_FORM: &str = "rsauthnz.agent.pairing.1";

/// The form of an offer with a first grant, or with null for none.
const GRANT_OFFER_FORM: &str = "rsauthnz.agent.pairing.2";

/// The domain of the operation identity of a pairing.
const OPERATION_FORM: &str = "rsauthnz.agent.pairing.operation.1";

/// The domain of the agent identifier of a pairing.
const AGENT_FORM: &str = "rsauthnz.agent.pairing.agent.1";

/// The actions of the audit records.
const OFFER: &str = "agent.offer";
const PAIR: &str = "agent.pair";

/// A pairing code: [`PAIRING_CODE_BYTES`] random bytes. Its text is `pair_` and 32 lowercase hexadecimal digits, such
/// as `pair_3f9a08c17d2e55b0c4a91e63f0872b5d`. Until its offer ends, it is a bearer secret, so `Debug` shows nothing of
/// it, and its memory is cleared when it drops. Send it only in a request body, never in an address.
pub struct PairingCode(SecretBytes<PAIRING_CODE_BYTES>);

impl PairingCode {
    /// Reads the text `text` of a pairing code: `pair_` and 32 hexadecimal digits, in either case, with any spaces and
    /// line breaks around it.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Offer`] for another text: no offer has it. [`Error::Dit`] if this build on this CPU cannot decode the
    /// code with data-independent timing.
    pub fn parse(text: &[u8]) -> Result<Self, Error> {
        let text = text.trim_ascii();
        let (prefix, digits) = text.split_at_checked(PREFIX.len()).ok_or(Error::Offer)?;
        (prefix.eq_ignore_ascii_case(PREFIX) && digits.len() == 2 * PAIRING_CODE_BYTES).ok_or(Error::Offer)?;
        cleared(|| {
            let Ok(lower) = SecretBytes::<{ 2 * PAIRING_CODE_BYTES }>::try_fill_with(|lower| {
                for (slot, digit) in lower.iter_mut().zip(digits) {
                    *slot = digit.to_ascii_lowercase();
                }
                Ok::<_, !>(())
            });
            let code = SecretBytes::try_fill_with(|code| {
                rscodec::with_dit(|dit| hex::decode_secret(dit, lower.as_bytes(), code).map(|_| ()))
                    .map_err(|_| Error::Dit)?
                    .map_err(|_| Error::Offer)
            })?;
            Ok(Self(code))
        })
    }

    /// A new code from `random`.
    fn random(random: &mut ChaCha20Rng) -> Self {
        let Ok(code) = SecretBytes::try_fill_with(|code| {
            random.fill_bytes(code);
            Ok::<_, !>(())
        });
        Self(code)
    }

    /// The text of the code, in an allocation of its exact length, which the artifact of the offer keeps and clears.
    fn text(&self) -> Result<Vec<u8>, Error> {
        cleared(|| {
            let digits = SecretBytes::<{ 2 * PAIRING_CODE_BYTES }>::try_fill_with(|digits| {
                rscodec::with_dit(|dit| {
                    hex::encode_secret(dit, self.0.as_bytes(), digits).expect("32 digits hold the text of 16 bytes");
                })
                .map_err(|_| Error::Dit)
            })?;
            let mut text = Vec::with_capacity(PAIRING_CODE_CHARS);
            text.extend_from_slice(PREFIX);
            text.extend_from_slice(digits.as_bytes());
            Ok(text)
        })
    }
}

impl fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingCode(..)")
    }
}

/// The JSON body of a pairing of an agent: `{"code","key","name"}`, with the text of the pairing code, the base64url of
/// the public key of the agent, and its name. The reader ignores each other member, so a member that names an owner
/// names none. After a lost reply, the agent sends the same body to the lookup ([`Agents::paired`]).
#[derive(Debug)]
pub struct Pairing {
    /// The pairing code that the owner gave the agent.
    pub code: PairingCode,
    /// The public key of the agent.
    pub key: Box<[u8; KEY_BYTES]>,
    /// The name of the agent. [`Agents::pair`] checks it.
    pub name: String,
}

impl Pairing {
    /// Reads the body `json`, of at most [`BODY_BYTES_MAX`](super::BODY_BYTES_MAX) bytes.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `json` is not a JSON object with a code, a key of [`KEY_BYTES`] bytes, and a name, or is
    /// longer than its bound. The errors of [`PairingCode::parse`].
    pub fn parse(json: &[u8]) -> Result<Self, Error> {
        let [code, key, name] = members(json, ["code", "key", "name"])?;
        let key = base64url(&key.ok_or(Error::Malformed)?)?;
        Ok(Self {
            code: PairingCode::parse(code.ok_or(Error::Malformed)?.as_bytes())?,
            key: Box::new(key.as_slice().try_into().map_err(|_| Error::Malformed)?),
            name: name.ok_or(Error::Malformed)?,
        })
    }
}

impl Agents {
    /// Proposes a pairing offer of the account of `fresh`, a fresh user verification of a passkey session. Its pairing
    /// code has [`PAIRING_CODE_BYTES`] random bytes from `random`, and the human copies it into the agent
    /// ([`Self::pair`]). The commit writes only the keyed digest of the code, as the key of the offer, and the offer ends
    /// after [`PAIRING_LIFETIME`]. Only the accepted commit releases the text of the code, as the artifact of its
    /// receipt ([`PairingCode::parse`] reads it). Show it to the human once, and tell them to give it only to their own
    /// agent. The operation identity is new: after a lost response, make a new offer, because the receipt of a lookup
    /// has no artifact.
    ///
    /// An offer pays for no anchor: a restore ends each pending offer.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One keyed hash, and its commit.
    ///
    /// # Errors
    ///
    /// [`Error::PairingKey`] with no pairing key. [`Error::Time`] if `now` has no bound or the end overflows.
    /// [`Error::Dit`] if this build on this CPU cannot encode the code with data-independent timing.
    /// [`Error::Transition`] for the proposal.
    pub fn offer(
        &self,
        fresh: &Fresh,
        grant: Option<&Decided>,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<(Proposal, Plan), Error> {
        let secret = self.pairing.as_deref().ok_or(Error::PairingKey)?;
        now.latest().map_err(Error::Time)?;
        let end = now
            .estimate()
            .checked_add(PAIRING_LIFETIME)
            .ok_or(Error::Time(TimeError::Overflow))?;
        let owner = fresh.account();
        let domain = self.domain(OFFER_FORM);
        let (code, key) = cleared(|| {
            let code = PairingCode::random(random);
            let key = offer_key(secret, &domain, &code);
            (code, key)
        });
        let text = code.text()?;
        let actor = Principal::Human(owner.clone());
        let request = Value::Bytes(key.as_bytes());
        let mut proposal = self.proposal(OperationId::random(random), actor, OFFER, request, now)?;
        fresh.gate(&mut proposal).map_err(Error::Transition)?;
        proposal
            .read(Dependency::Absent(key.clone()))
            .map_err(Error::Transition)?;
        let grant = grant.map_or(Value::Null, Decided::form);
        let data = encode(&[
            Value::Text(GRANT_OFFER_FORM),
            owner.to_cbor(),
            fresh.epoch.form(),
            grant,
        ]);
        let data = data.into_boxed_slice();
        let version = self.version(1, &crypto::sha256(&data));
        proposal
            .change(Change::Write {
                key: key.clone(),
                version: version.clone(),
                end: Some(end),
                data,
            })
            .map_err(Error::Transition)?;
        proposal
            .prepare(Prepared::new(text, key, version))
            .map_err(Error::Transition)?;
        Ok((proposal, Plan::default()))
    }

    /// Proposes the pairing of the agent of `pairing` with the open offer of its code. One commit consumes the offer,
    /// and writes the agent identity with the key and the name of `pairing`, owned by the account of the offer, and its
    /// entry under the owner. Thus of two pairings with one code, one commits and the other refuses. The proposal reads
    /// the account revision of the offer, so a recovery of the owner account stops it. Its deadline is the end of the
    /// offer. The new identity has no access until its owner grants it. It binds the anchor record of the agents of the
    /// owner ([`Agents::anchor`]), or a new one at a version from `driver`, so a stop of the owner before the commit makes
    /// it conflict.
    ///
    /// The operation identity and the agent identifier are keyed digests of the code and of the key. So after a lost
    /// reply of the commit, the server looks up the operation. After a lost reply to the agent, the agent sends the same
    /// body to [`Self::paired`]. A second submit of a consumed code refuses.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). Three keyed hashes, one offer lookup, one account revision
    /// lookup, and one anchor lookup.
    ///
    /// # Errors
    ///
    /// [`Error::PairingKey`] with no pairing key, and [`Error::Name`] for a name that is not valid. [`Error::Offer`] if no
    /// open offer has the code, or a recovery of the owner account ended it, and [`Error::Expired`] after its end.
    /// [`Error::Time`] if `now` has no bound, [`Error::Record`] if the record has no valid form, and [`Failure::Store`] if
    /// a read fails. [`Error::Transition`] for the proposal.
    pub async fn pair<S: Store>(
        &self,
        store: &mut S,
        pairing: &Pairing,
        now: Reading,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan, Identity), Failure<S::Error>> {
        let secret = self.pairing.as_deref().ok_or(Error::PairingKey)?;
        name_valid(&pairing.name)?;
        let latest = now.latest().map_err(Error::Time)?;
        let domain = self.domain(OFFER_FORM);
        let key = cleared(|| offer_key(secret, &domain, &pairing.code));
        let record = read(store, &key).await?.ok_or(Error::Offer)?;
        let end = record.end.ok_or(Error::Record)?;
        (latest < end).ok_or(Error::Expired)?;
        let (owner, epoch, grant) = offer_parse(&record, self.limits).ok_or(Error::Record)?;
        epoch
            .holds(read(store, &epoch.key()).await?.as_ref())
            .ok_or(Error::Offer)?;
        let (operation, agent) = self.derive(secret, pairing);
        let anchor = self.anchor(store, &owner, driver).await?;
        let identity = Identity {
            agent,
            owner,
            holder: Holder::Key(pairing.key.clone()),
            name: pairing.name.clone(),
            workload: None,
            created: Duration::from_secs(now.estimate().as_secs()),
            generation: 1,
            version: self.version(1, &crypto::sha256(&*pairing.key)),
            anchor: anchor.version().clone(),
        };
        let request = Value::Array(vec![Value::Bytes(key.as_bytes()), identity.agent.to_cbor()]);
        let actor = Principal::Human(identity.owner.clone());
        let mut proposal = self.proposal(operation, actor, PAIR, request, now)?;
        proposal.read(epoch.dependency()).map_err(Error::Transition)?;
        proposal
            .read(Dependency::Version(key.clone(), record.version))
            .map_err(Error::Transition)?;
        proposal.change(Change::End(key)).map_err(Error::Transition)?;
        proposal.until(end);
        self.bind(&mut proposal, &identity, Route::Pairing, &anchor)
            .map_err(Error::Transition)?;
        if let Some(grant) = &grant {
            self.first(
                store,
                &identity.owner,
                &identity.agent,
                grant,
                now,
                driver,
                &mut proposal,
            )
            .await?;
        }
        Ok((proposal, Plan::default(), identity))
    }

    /// The current identity that a pairing with the code and the key of `pairing` bound. Use it after a lost reply of
    /// [`Self::pair`]: it reads, and commits nothing.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). Two keyed hashes and one keyed lookup.
    ///
    /// # Errors
    ///
    /// [`Error::PairingKey`] with no pairing key. [`Error::NotEnrolled`] if no pairing with the code and the key
    /// committed, the owner revoked the agent, or a rotation replaced the key. [`Error::Record`] and [`Failure::Store`]
    /// as for [`Self::identity`].
    pub async fn paired<S: Store>(&self, store: &mut S, pairing: &Pairing) -> Result<Identity, Failure<S::Error>> {
        let secret = self.pairing.as_deref().ok_or(Error::PairingKey)?;
        let (_, agent) = self.derive(secret, pairing);
        let identity = self.identity(store, &agent).await?;
        (identity.key() == Some(&*pairing.key)).ok_or(Error::NotEnrolled)?;
        Ok(identity)
    }

    /// The operation identity and the agent identifier of `pairing`: keyed digests under `secret` of its code and of the
    /// digest of its key, each in its own domain.
    fn derive(&self, secret: &SecretBytes<32>, pairing: &Pairing) -> (OperationId, Id<Agent>) {
        let key = crypto::sha256(&*pairing.key);
        let [operation, agent] = [OPERATION_FORM, AGENT_FORM].map(|form| {
            let domain = self.domain(form);
            cleared(|| crypto::blake3_keyed(secret.as_bytes(), &[&domain, pairing.code.0.as_bytes(), &key]))
        });
        let operation = OperationId::new(&operation).expect("a digest of 32 bytes is a valid operation identity");
        (
            operation,
            self.agent_id(agent.first_chunk().expect("a digest has 32 bytes")),
        )
    }

    /// The domain `["form", authority]` of a keyed digest of this module.
    fn domain(&self, form: &str) -> Vec<u8> {
        encode(&[Value::Text(form), self.authority.to_cbor()])
    }
}

/// The key of the offer of `code`: [`Kind::AgentEnrollment`] with the keyed digest under `secret` of the offer domain
/// `domain` and the code. Only a holder of the secret finds an offer, or makes one whose code it knows.
fn offer_key(secret: &SecretBytes<32>, domain: &[u8], code: &PairingCode) -> Key {
    let digest = crypto::blake3_keyed(secret.as_bytes(), &[domain, code.0.as_bytes()]);
    Kind::AgentEnrollment.key(&digest).expect("a key of 33 bytes is valid")
}

/// The owner and the account revision of the offer record `record`, `["rsauthnz.agent.pairing.1", owner, epoch]`, or
/// `None` for another form within `limits`.
fn offer_parse(record: &Record, limits: Limits) -> Option<(Id<Human>, Epoch, Option<Decided>)> {
    let value = cbor::decode(&record.data, limits).ok()?;
    let Value::Array(items) = &value else {
        return None;
    };
    let (owner, epoch, grant) = match items.as_slice() {
        [Value::Text(OFFER_FORM), owner, epoch] => (owner, epoch, None),
        [Value::Text(GRANT_OFFER_FORM), owner, epoch, Value::Null] => (owner, epoch, None),
        [Value::Text(GRANT_OFFER_FORM), owner, epoch, grant] => (owner, epoch, Some(Decided::parse(grant, limits)?)),
        _ => return None,
    };
    Some((Id::from_cbor(owner).ok()?, Epoch::parse(epoch)?, grant))
}
