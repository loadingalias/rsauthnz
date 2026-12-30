# Sigstore fixtures

These files are public data of 2026-12-30.

| File | What it is | Source |
| --- | --- | --- |
| `ripgrep-16.0.0-aarch64-apple-darwin.json`, `ripgrep-16.0.0-aarch64-unknown-linux-gnu.json` | The build attestation of the archive with this name in the release 16.0.0 of `BurntSushi/ripgrep` | The `bundle` of `gh api repos/BurntSushi/ripgrep/attestations/sha256:<digest of the archive>` |
| `trusted_root.json` | The trusted root of the Sigstore public-good instance | The first line of `gh attestation trusted-root` |

`gh attestation verify <archive> --bundle <file> --repo BurntSushi/ripgrep --format json` (gh, sigstore-go) accepted both
bundles. It printed the claims and the times that `tests/sigstore.rs` expects.

```text
a23f430a09120a8333826db40fbb628c1c9097c42ab20416ef125d464584b9f4  ripgrep-16.0.0-aarch64-apple-darwin.json
992dbcd4caa2b1c0a42554f1e9b52ffb83f2633443db32a078a23f032bbe6365  ripgrep-16.0.0-aarch64-unknown-linux-gnu.json
3c2cc7f357dc064ec527fdcd78da6e9245c21a381e1abaa0f2b62b186bcac1a1  trusted_root.json
```
