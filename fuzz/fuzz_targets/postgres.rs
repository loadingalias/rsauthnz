//! The messages of a PostgreSQL server to `rspostgres::Engine`, in splits that the input draws: from the startup, or
//! as the replies to queries after a valid SCRAM exchange. Each result stays inside its limits.
#![no_main]

#[path = "../../rspostgres/tests/support/server.rs"]
mod server;

use core::time::Duration;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use rspostgres::{Limits, Param};
use server::{opening, started};

const PASSWORD: &str = "the password of the fuzz target";
/// The most queries of one input.
const QUERIES_MAX: usize = 16;
const ROWS_MAX: u32 = 64;
const LIMITS: Limits = Limits {
    message_bytes_max: 64 * 1024,
    rows_max: ROWS_MAX,
    result_bytes_max: 256 * 1024,
    scram_iterations_max: 4096,
    // The engine has no clock.
    reply_time_max: Duration::MAX,
};

fuzz_target!(|input: &[u8]| {
    let Some((&control, data)) = input.split_first() else {
        return;
    };
    let chunk = usize::from(control >> 1) + 1;
    let mut engine = started(PASSWORD, LIMITS);
    let open = control & 1 == 1;
    if open {
        static OPENING: OnceLock<Vec<u8>> = OnceLock::new();
        engine
            .receive(OPENING.get_or_init(|| opening(PASSWORD)))
            .expect("the opening of a server that knows the password");
        assert!(matches!(engine.outcome(), Some(Ok(_))));
        engine.query("SELECT $1", &[Param::I64(1)]).expect("a query");
    }
    let mut queries = 1;
    for piece in data.chunks(chunk) {
        if engine.receive(piece).is_err() {
            return;
        }
        if let Some(outcome) = engine.outcome() {
            if let Ok(response) = outcome {
                assert!(u32::try_from(response.rows.len()).is_ok_and(|rows| rows <= ROWS_MAX));
            }
            if !open || queries == QUERIES_MAX || engine.query("SELECT 1", &[]).is_err() {
                return;
            }
            queries += 1;
        }
    }
});
