//! The native agent example: a regional health record where a nurse enrolls a ward agent and lets it work on the
//! wards of the nurse until the end of the shift.
//!
//! The record serves the hospitals of one region. The staff of North General hold three actions on its two wards:
//! [`CHART_READ`], [`VITALS_RECORD`], and [`DOSE_RECORD`]. A nurse enrolls an agent on the loopback route, approves it
//! with a passkey, and grants it some of these actions on one ward until the end of the shift. The agent then works
//! through each presentation profile:
//!
//! - **Native session.** The agent streams the vital signs of a ward over one TLS connection to the bedside port
//!   ([`bedside`]). It signs once when the connection opens, and the record checks the grant before it keeps each
//!   reading.
//! - **HTTP message signatures.** The agent records a dose (`POST /doses`) and reads the chart (`GET /chart`). Each
//!   request carries its own signature.
//! - **Bearer bridge.** A clinical assistant, an OAuth client that holds no key, reads the chart with an access token
//!   that the nurse approves ([`assistant`]).
//!
//! The record keeps the agent and the nurse apart in each entry of the chart. A revocation, the end of the shift, or
//! a ward that the grant does not name stops the agent at its next request, also in the middle of a stream. A dose is
//! a one-use operation: after a lost reply, the agent looks up its outcome ([`agent::Agent::outcome`]) and never sends
//! it again. The patients are synthetic, and the example claims no compliance with a regulation of health data.

pub mod agent;
pub mod assistant;
pub mod bedside;
pub mod link;
pub mod loopback;
mod site;

use core::time::Duration;
use std::sync::Arc;

use rsauthnz::authz::{Permit, Policy, Requirements};
use rsauthnz::id::{Action, AuthorityVersion, Id, Purpose, Resource};
use rsauthnz::time::Reading;
use rscodec::json::{self, Profile::Rfc8259, Slot};

pub use site::{Chart, HealthRecord};

/// The origin of the record: a TLS listener on this computer that sends each request to [`HTTP_PORT`].
pub const ORIGIN: &str = "https://localhost:8445";

/// The port of the HTTP server of the record on the loopback interface. The agent and the assistant connect to it
/// with the `https` URIs of [`ORIGIN`].
pub const HTTP_PORT: u16 = 8095;

/// The port of the bedside TLS listener of the native session.
pub const BEDSIDE_PORT: u16 = 8446;

/// The action that reads the chart of a ward.
pub const CHART_READ: (&str, &str) = ("ehr", "chart.read");

/// The action that records the vital signs of a patient of a ward.
pub const VITALS_RECORD: (&str, &str) = ("ehr", "vitals.record");

/// The action that records a dose that a patient of a ward got.
pub const DOSE_RECORD: (&str, &str) = ("ehr", "dose.record");

/// The wards of the region. Each one is a resource `ehr:<ward>`. The staff of North General hold the actions on
/// its wards, and no one of the example works at South Regional.
pub const WARDS: [&str; 3] = [
    "north-general/ward-4b",
    "north-general/ward-5a",
    "south-regional/ward-1",
];

/// The hospital of the staff of the example.
const HOSPITAL: &str = "north-general/";

/// The synthetic patients of each ward: their identifiers in the chart.
pub const PATIENTS: [(&str, &[&str]); 3] = [
    ("north-general/ward-4b", &["4b-01", "4b-02", "4b-03"]),
    ("north-general/ward-5a", &["5a-01", "5a-02"]),
    ("south-regional/ward-1", &["s1-01"]),
];

/// The application profile of the native session: both ends name it, so a proof for another protocol refuses.
///
/// # Panics
///
/// Never: the identifier is valid.
#[must_use]
pub fn bedside_profile() -> Id<Purpose> {
    Id::new("ehr", "bedside").expect("a purpose")
}

/// The identifier of `(namespace, value)`, such as an action of the record.
///
/// # Panics
///
/// Never for the constants of the record.
#[must_use]
pub fn action((namespace, value): (&str, &str)) -> Id<Action> {
    Id::new(namespace, value).expect("an action of the record")
}

/// The resource of the ward `ward`, or `None` for a ward that the region does not have.
#[must_use]
pub fn ward(ward: &str) -> Option<Id<Resource>> {
    WARDS.contains(&ward).then(|| Id::new("ehr", ward).ok()).flatten()
}

/// A clock of the host.
pub type Clock = Arc<dyn Fn() -> Reading + Send + Sync>;

/// A refusal of the example.
pub type Error = Box<dyn core::error::Error + Send + Sync>;

/// The authorization policy of the record: each account is a nurse of North General, and holds each action of the
/// record on each ward of North General. A ward of another hospital refuses.
#[derive(Debug)]
struct Staff(AuthorityVersion);

impl Policy for Staff {
    fn version(&self) -> &AuthorityVersion {
        &self.0
    }

    fn resolve(&self, request: &rsauthnz::authz::Request<'_>) -> Option<Permit> {
        let actions = [CHART_READ, VITALS_RECORD, DOSE_RECORD];
        let action = (request.action.namespace(), request.action.value());
        let staff = actions.contains(&action)
            && request.resource.namespace() == "ehr"
            && request.resource.value().starts_with(HOSPITAL)
            && WARDS.contains(&request.resource.value());
        staff.then(|| Permit {
            principal: request.principal.clone(),
            action: request.action.clone(),
            resource: request.resource.clone(),
            version: self.0.clone(),
            requires: Requirements {
                user_verified: true,
                phishing_resistant: true,
                max_age: Duration::from_secs(24 * 60 * 60),
            },
            expires: Duration::MAX,
        })
    }
}

/// The JSON object of the string members `members`.
///
/// # Errors
///
/// A value that does not fit the JSON writer.
pub fn object(members: &[(&str, &str)]) -> Result<Vec<u8>, Error> {
    let bytes = 64
        + members
            .iter()
            .map(|(name, value)| name.len() + 6 * value.len() + 8)
            .sum::<usize>();
    let mut out = vec![0; bytes];
    let len = json::write(&mut out, |place| {
        place.object(|object| {
            members
                .iter()
                .try_for_each(|(name, value)| object.member(name).str(value))
        })
    })?;
    out.truncate(len);
    Ok(out)
}

/// The string members `names` of the JSON object `json`, in their order, each `None` when it is missing, or `None`
/// for another form.
#[must_use]
pub fn members<const N: usize>(json: &[u8], names: [&str; N]) -> Option<[Option<String>; N]> {
    const LIMITS: json::Limits = json::Limits {
        input_bytes_max: 64 * 1024,
        depth_max: 4,
        string_bytes_max: 16 * 1024,
        members_max: 16,
        elements_max: 256,
        number_digits_max: 20,
    };
    let mut scratch = [Slot::EMPTY; 1024];
    let found = json::read(json, &LIMITS, Rfc8259, &mut scratch, |reader| {
        let mut found: [Option<String>; N] = [const { None }; N];
        let mut members = reader.value().members()?;
        while let Some((key, value)) = members.next()? {
            if let Some(at) = names.iter().position(|name| key == *name) {
                let mut buffer = vec![0; 16 * 1024];
                found[at] = Some(value.str()?.decode(&mut buffer)?.to_owned());
            }
        }
        Ok(found)
    });
    found.ok()
}

/// The string members `names` of the JSON object `json`, in their order, or `None` for a missing member or another
/// form.
#[must_use]
pub fn strings<const N: usize>(json: &[u8], names: [&str; N]) -> Option<[String; N]> {
    let found = members(json, names)?;
    found
        .iter()
        .all(Option::is_some)
        .then(|| found.map(Option::unwrap_or_default))
}
