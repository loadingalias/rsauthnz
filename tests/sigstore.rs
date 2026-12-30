//! Build attestations: the bundle that GitHub gives for a published release proves its workflow and the time of its log
//! entry, and each changed part refuses with its error. `tests/sigstore/README.md` gives the source of each file, and
//! the program that read the expected claims and times.

use core::time::Duration;

use rsauthnz::sigstore::{BYTES_MAX, Error, TrustedRoot};
use rsauthnz::x509::{self, Fulcio};
use rscodec::base64::Profile::Standard;
use rscodec::hex;

const ROOT: &str = include_str!("sigstore/trusted_root.json");

/// The attestations of two archives of one release run, with 18 seconds between their log entries.
const MACOS: &str = include_str!("sigstore/ripgrep-16.0.0-aarch64-apple-darwin.json");
const LINUX: &str = include_str!("sigstore/ripgrep-16.0.0-aarch64-unknown-linux-gnu.json");

const MACOS_DIGEST: &str = "5a145656d5067144001bfce6648767fd3254599aa736f1ffdb7fb907760b8ca1";
const LINUX_DIGEST: &str = "0b0bddcfaf42be1f3c56bf929d70defd1a2d96f2577aecbd7029a3734ddb4740";

/// 2026-11-22 22:56:49 UTC and 22:57:07 UTC.
const MACOS_TIME: Duration = Duration::from_secs(1_795_388_209);
const LINUX_TIME: Duration = Duration::from_secs(1_795_388_227);

const COMMIT: &str = "669cb4c755db20b26c3af3d923c042ae224c7496";
const WORKFLOW: &str = "https://github.com/BurntSushi/ripgrep/.github/workflows/release.yml@refs/tags/16.0.0";
const CLAIMS: Fulcio<'_> = Fulcio {
    issuer: Some("https://token.actions.githubusercontent.com"),
    build_signer_uri: Some(WORKFLOW),
    build_signer_digest: Some(COMMIT),
    runner_environment: Some("github-hosted"),
    source_repository_uri: Some("https://github.com/BurntSushi/ripgrep"),
    source_repository_digest: Some(COMMIT),
    source_repository_ref: Some("refs/tags/16.0.0"),
    source_repository_identifier: Some("53631945"),
    source_repository_owner_uri: Some("https://github.com/BurntSushi"),
    source_repository_owner_identifier: Some("456674"),
    build_config_uri: Some(WORKFLOW),
    build_config_digest: Some(COMMIT),
    build_trigger: Some("push"),
    run_invocation_uri: Some("https://github.com/BurntSushi/ripgrep/actions/runs/45080355946/attempts/1"),
    source_repository_visibility: Some("public"),
};

fn verify(root: &str, bundle: &str, digest: &str) -> Result<Duration, Error> {
    let mut bytes = [0; 32];
    hex::decode(digest.as_bytes(), &mut bytes).unwrap();
    TrustedRoot::parse(root.as_bytes())?.verify(bundle.as_bytes(), &bytes, |claims| *claims == CLAIMS)
}

/// The text of the first member `name` of `json`, which has no escape.
fn member<'a>(json: &'a str, name: &str) -> &'a str {
    let (_, rest) = json.split_once(&format!(r#""{name}":""#)).unwrap();
    rest.split_once('"').unwrap().0
}

/// `json` with `change` in the bytes of its base64 member `name`.
fn changed(json: &str, name: &str, change: impl FnOnce(&mut Vec<u8>)) -> String {
    let text = member(json, name);
    let mut bytes = vec![0; Standard.decoded_len(text.as_bytes()).unwrap()];
    Standard.decode(text.as_bytes(), &mut bytes).unwrap();
    change(&mut bytes);
    let mut out = vec![0; Standard.encoded_len(bytes.len()).unwrap()];
    Standard.encode(&bytes, &mut out).unwrap();
    json.replacen(text, str::from_utf8(&out).unwrap(), 1)
}

/// The change of the one text `from` to `to`.
fn text(from: &str, to: &str) -> impl FnOnce(&mut Vec<u8>) {
    move |bytes| {
        let old = str::from_utf8(bytes).unwrap();
        assert_eq!(old.matches(from).count(), 1, "{from}");
        *bytes = old.replace(from, to).into_bytes();
    }
}

#[test]
fn the_attestation_of_a_published_release_proves_its_workflow_and_its_time() {
    assert_eq!(verify(ROOT, MACOS, MACOS_DIGEST), Ok(MACOS_TIME));
    assert_eq!(verify(ROOT, LINUX, LINUX_DIGEST), Ok(LINUX_TIME));
}

#[test]
fn a_changed_part_of_an_attestation_refuses_with_its_error() {
    assert_eq!(verify(ROOT, MACOS, LINUX_DIGEST), Err(Error::Digest));

    let entry = |bundle: &'static str| {
        let (_, rest) = bundle.split_once(r#""tlogEntries":["#).unwrap();
        rest.split_once("}]").unwrap().0
    };
    let hash = MACOS.split_once(r#""hashes":[""#).unwrap().1.split_once('"').unwrap().0;
    let cases = [
        (
            "the statement",
            changed(
                MACOS,
                "payload",
                text("ripgrep-16.0.0-aarch64-apple", "ripgrep-16.0.1-aarch64-apple"),
            ),
            Error::Signature,
        ),
        (
            "the certificate",
            changed(MACOS, "rawBytes", |der| *der.last_mut().unwrap() ^= 1),
            Error::Certificate(x509::Error::Signature),
        ),
        (
            "the entry of another file",
            MACOS.replace(entry(MACOS), entry(LINUX)),
            Error::Entry,
        ),
        (
            "the proof of the entry",
            MACOS.replace(hash, member(MACOS, "rootHash")),
            Error::Entry,
        ),
        (
            "the signed checkpoint of the log",
            MACOS.replace("rekor.sigstore.dev - 1", "rekor.sigstore.dev - 2"),
            Error::Entry,
        ),
        (
            "the time",
            MACOS.replace(r#""1795388209""#, r#""1795388210""#),
            Error::Time,
        ),
        (
            "an entry of Rekor v2",
            changed(
                MACOS,
                "canonicalizedBody",
                text(r#""apiVersion":"0.0.1""#, r#""apiVersion":"0.0.2""#),
            ),
            Error::Unsupported,
        ),
        (
            "an SBOM",
            changed(
                MACOS,
                "payload",
                text("slsa.dev/provenance/v1", "spdx.dev/Document/v2.3"),
            ),
            Error::Unsupported,
        ),
        ("no entry", MACOS.replace("tlogEntries", "entries"), Error::Unsupported),
        ("no JSON", MACOS.replacen('{', "[", 1), Error::Malformed),
        ("the size of the document", " ".repeat(BYTES_MAX) + MACOS, Error::Bytes),
    ];
    for (part, bundle, error) in cases {
        assert_ne!(bundle, MACOS, "{part}");
        assert_eq!(verify(ROOT, &bundle, MACOS_DIGEST), Err(error), "{part}");
    }

    let mut digest = [0; 32];
    hex::decode(MACOS_DIGEST.as_bytes(), &mut digest).unwrap();
    let root = TrustedRoot::parse(ROOT.as_bytes()).unwrap();
    assert_eq!(root.verify(MACOS.as_bytes(), &digest, |_| false), Err(Error::Policy));
}

#[test]
fn a_key_of_the_trusted_root_counts_only_in_its_window() {
    // The starts of the log, of the authority, and of the Certificate Transparency log that the attestation needs.
    for start in ["2021-01-12T11:53:27Z", "2022-04-13T20:06:15Z", "2022-10-20T00:00:00Z"] {
        let old = format!(r#"{{"start":"{start}"}}"#);
        assert_eq!(ROOT.matches(&old).count(), 1, "{start}");
        let window = |start: &str, end: &str| {
            let root = ROOT.replace(&old, &format!(r#"{{"start":"{start}","end":"{end}"}}"#));
            verify(&root, MACOS, MACOS_DIGEST)
        };
        assert_eq!(
            window("2026-11-22T22:56:40Z", "2026-11-22T22:56:49Z"),
            Ok(MACOS_TIME),
            "{start}"
        );
        assert_eq!(
            window(start, "2026-11-22T22:56:40.999Z"),
            Err(Error::Untrusted),
            "{start}"
        );
        assert_eq!(
            window("2026-11-22T22:56:50Z", "2027-01-01T00:00:00Z"),
            Err(Error::Untrusted),
            "{start}"
        );
        assert_eq!(
            window("2026-11-22T22:56:40+00:00", "2027-01-01T00:00:00Z"),
            Err(Error::Malformed),
            "{start}"
        );
    }
    assert_eq!(verify(MACOS, MACOS, MACOS_DIGEST), Err(Error::Unsupported));
}
