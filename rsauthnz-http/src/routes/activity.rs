//! The activity routes of the route set ([`rsauthnz::account::Activity`]): each change of the access of an account, and
//! the proof of one change, which its person saves and another person checks.

use http::Request;
use rsauthnz::account::Activity;
use rsauthnz::approval::{self, Decision};
use rsauthnz::limits::Limits;
use rsauthnz::receipt::{Proof, Verifier};
use rsauthnz::store::{Journal, Store};
use rsauthnz::transition::Key;
use rscodec::json;

use super::approvals::instance;
use super::{Answer, BODY_BYTES_MAX, FIELDS, Routes, after, fields, fields_within, key, next, reply, written};

/// The most bytes of the body of a check of a proof: 64 KiB. A proof of a payment has about 5 KiB.
pub const PROOF_BYTES_MAX: usize = 64 * 1024;

/// The limits of that body: one text, and the same bound.
const CHECK: json::Limits = json::Limits {
    input_bytes_max: 64 * 1024,
    string_bytes_max: 64 * 1024,
    ..FIELDS
};

impl<S: Store + Journal + Clone> Routes<S> {
    pub(super) async fn activity<B>(&self, request: &Request<B>) -> Answer {
        let after = after(request)?;
        let (access, _) = self.session(request).await?;
        let page = self.auth.activity(&access, after.as_ref()).await;
        let (changes, after) = page?;
        reply(|place| {
            place.object(|object| {
                object.member("activity").array(|items| activity(items, &changes))?;
                next(object, after.as_ref())
            })
        })
    }

    /// The proof of the change `{"key"}` of the account of the session: `{"proof"}`.
    pub(super) async fn activity_proof<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [change] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["key"])?;
        let change = key(&change)?;
        let (_, account) = self.session(request).await?;
        let proof = self.auth.activity_proof(&account, &change).await?;
        reply(|place| place.object(|out| out.member("proof").str(&proof)))
    }

    /// What the last proof in the text `{"proof"}` says, as [`proof_json`]. It needs no session: the reader can be a person
    /// with no account.
    pub(super) async fn activity_check<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let body = self.site.json_change(request, PROOF_BYTES_MAX)?;
        let [file] = fields_within(body, &CHECK, ["proof"])?;
        let keys = self.auth.receipt_keys().await?;
        let verifier = Verifier::new(self.auth.relying_party().origin(), &keys, Limits::default())?;
        let proof = verifier.proof(&file)?;
        reply(|place| place.object(|out| proved(out, &proof)))
    }
}

/// The JSON of the checked proof `proof`, as `POST /activity/check` gives it: `{"account","name","signed","activity"}`, with
/// the change as an item of `GET /activity` with no `"key"`.
///
/// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
#[must_use]
pub fn proof_json(proof: &Proof) -> Vec<u8> {
    written(|place| place.object(|out| proved(out, proof))).expect("a proof is shorter than the longest answer")
}

fn proved(out: &mut json::Object<'_>, proof: &Proof) -> Result<(), json::Error> {
    out.member("account").str(&proof.account.to_string())?;
    out.member("name").str(&proof.name)?;
    out.member("signed").u64(proof.time.as_secs())?;
    out.member("activity").object(|out| change(out, &proof.activity))
}

/// The items of `changes`, each with its `"key"` and the members of [`change`].
pub(super) fn activity(items: &mut json::Array<'_>, changes: &[(Key, Activity)]) -> Result<(), json::Error> {
    changes.iter().try_for_each(|(key, entry)| {
        items.item().object(|out| {
            out.member("key").base64url(key.as_bytes())?;
            change(out, entry)
        })
    })
}

/// The members of a change: `{"action","time","client","agent","name","decision"}`. Each of the last four is null for a
/// change with none.
fn change(out: &mut json::Object<'_>, change: &Activity) -> Result<(), json::Error> {
    out.member("action").str(&change.action.to_string())?;
    out.member("time").u64(change.time.as_secs())?;
    let mut label = |name, label: Option<String>| match label {
        Some(label) => out.member(name).str(&label),
        None => out.member(name).null(),
    };
    label("client", change.client.map(|client| client.to_string()))?;
    label("agent", change.agent.as_ref().map(ToString::to_string))?;
    label("name", change.name.clone())?;
    match &change.decision {
        Some(taken) => out.member("decision").object(|out| decision(out, taken)),
        None => out.member("decision").null(),
    }
}

/// The members of a decision: its `"status"`, `"approved"` or `"denied"`, the `"reason"` of a denial that has one, and the
/// members of [`instance`].
fn decision(out: &mut json::Object<'_>, decision: &Decision) -> Result<(), json::Error> {
    match &decision.answer {
        approval::Answer::Approved { .. } => out.member("status").str("approved")?,
        approval::Answer::Denied(reason) => {
            out.member("status").str("denied")?;
            reason
                .as_deref()
                .map_or(Ok(()), |reason| out.member("reason").str(reason))?;
        }
    }
    instance(out, &decision.id, &decision.request, decision.expires)
}
