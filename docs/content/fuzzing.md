# Fuzz the parsers

The targets in [`fuzz/fuzz_targets/`](../../fuzz/fuzz_targets) give hostile bytes to each parser of untrusted input. The first lines
of each target name its parsers and its checks. A target fails on a panic, a report of AddressSanitizer, or one allocation of more
than 16 MB. It also fails when an input that does not decode causes signature work.

A campaign is a heavy check. Run one only for a named risk, and with the approval of the owner. `cargo xtask check` lints the targets
and builds no C++.

## Run a target

You need cargo-fuzz 0.13.2. Give the target of your computer to each command, which `rustc -vV` names as `host`. cargo-fuzz can
select another one.

1. Run the target for 3 minutes from its seeds:

   ```sh
   mkdir -p fuzz/corpus/x509
   cargo fuzz run --target aarch64-apple-darwin x509 fuzz/corpus/x509 fuzz/seeds/x509 -- \
     -max_total_time=180 -max_len=70000 -malloc_limit_mb=16 -timeout=10
   ```

   A run with no finding prints `Done` and its statistics. New inputs go to `fuzz/corpus/`, which Git ignores.
2. A finding stops the run, and libFuzzer writes its input to `fuzz/artifacts/<target>/`. Run it again with that file:

   ```sh
   cargo fuzz run --target aarch64-apple-darwin x509 fuzz/artifacts/x509/crash-<digest>
   ```

3. Correct the defect in the parser, and add a regression test with the input beside the tests of that parser.

## Reach the limits

A short run makes no input of 64 KiB, so it does not reach a limit by itself:

- `cbor`, `cose`, `credential`, `export`, and `httpsig` take their limits from the last 8 bytes of the input
  ([`drawn`](../../fuzz/src/lib.rs)). Thus a short input reaches each limit. End a new seed of these targets with eight `0xff` bytes,
  which give the default limits.
- For the targets with a fixed limit, make two inputs from a seed: one at the limit, and one a byte over it. Then run each target
  with `-max_len=131074`:

  ```sh
  pad() { cat "fuzz/seeds/$1"; head -c "$(($2 - $(wc -c <"fuzz/seeds/$1")))" /dev/zero | tr '\0' ' '; }
  for seed in discovery/discovery:65537 discovery/key-set:131073 jose/jwt:16384 jose/key-set:131072 \
    callback/code:17408 token/response:32768 user_info/response:16384 device/response:8192 logout/event:16397 federation/leaf:16384; do
    name="${seed%:*}" bytes="${seed#*:}"
    mkdir -p "fuzz/corpus/${name%/*}"
    pad "$name" "$bytes" >"fuzz/corpus/${name%/*}/at-bound-${name#*/}"
    pad "$name" "$((bytes + 1))" >"fuzz/corpus/${name%/*}/past-bound-${name#*/}"
  done
  ```

## The last campaign

On 2026-12-20, each target ran for 3 minutes on rsauthnz `1cbc175`, with these inputs and `-len_control=0`, on one EC2 c8g.4xlarge
(aarch64, Ubuntu 26.04.1). Each one ran between 218,613 (`device`) and 7,993,707 (`bootstrap`) inputs, with no finding. No campaign
has run `cache_control`, `receipt`, or `sigstore`.
