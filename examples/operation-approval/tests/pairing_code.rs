//! The payment agent takes no pairing code from its process arguments, where another process of the host can read it.

use std::process::Command;

/// A pairing code of the form that the page of the bank gives.
const CODE: &str = "pair_0123456789abcdef0123456789abcdef";

#[test]
fn a_pairing_code_in_the_arguments_refuses_before_any_connection() {
    let output = Command::new(env!("CARGO_BIN_EXE_payment-agent"))
        .args(["pair", CODE])
        .output()
        .expect("the agent runs");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Use: payment-agent pair, with the pairing code on standard input"),
        "{stderr}"
    );
    for stream in [&output.stdout, &output.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains(CODE));
    }
}
