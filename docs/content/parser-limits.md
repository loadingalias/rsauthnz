# Parser limits

Each rsauthnz parser bounds its untrusted input before it does work on it. The caller supplies the bounds, and
each bound has a stated default. A refusal names the bound that refused the input. [Admit rsauthnz
work](admission.md) gives the cost class of each operation.

rsauthnz has one CBOR codec: `rsauthnz::cbor`. Use it for each CBOR input, so one set of rules and bounds applies to
all of them. A text that a page shows to a person passes [one check](#text-shown-to-a-person) before other work.

The X.509 reader has fixed bounds of its own: at most `CERTIFICATE_BYTES_MAX` (16,384) bytes, refused before a read,
and lengths that fit in the input, so it allocates nothing for the DER ([Read and verify a
certificate](certificates.md#read-and-verify-a-certificate)). It reads at most 64 extensions, `ALT_NAMES_MAX` (16)
alternative names, and URIs of `URI_BYTES_MAX` (1,024) bytes. A path has at most `PATH_ISSUERS_MAX` (4) issuer
certificates, and a certificate at most `TIMESTAMPS_MAX` (8) Certificate Transparency timestamps ([Check a certificate
of another issuer](certificates.md#check-a-certificate-of-another-issuer)). [Fuzz the parsers](fuzzing.md) gives hostile input to each
parser with these bounds.

## The limit set

Set the bounds of the CBOR decoder in a `rsauthnz::limits::Limits` value: the one limit set of the crate. Build it
from `Limits::default()`, and set each field that you change. A refusal names its bound with
`rsauthnz::limits::Limit`, in `Error::Limit` of the codec.

| `Limits` field | Default | Bound | Refusal |
| --- | --- | --- | --- |
| `bytes` | 65,536 | Bytes in the encoded item. `decode` refuses a longer input before it reads a byte. For `decode_prefix`, the bound applies to the item, not to the bytes after it | `Limit::Bytes` |
| `depth` | 16 | Levels of nested arrays, maps, and tags. Each array, map, or tag adds one level | `Limit::Depth` |
| `items` | 1,024 | Data items. The outer item counts, and so does each array element, map key, map value, and tagged item | `Limit::Items` |
| `map_keys` | 64 | Keys in one map | `Limit::MapKeys` |
| `string_bytes` | 16,384 | Bytes in one byte string or text string | `Limit::StringBytes` |
| `keys` | 64 | Keys in one key set, such as the issuer keys of a [trust snapshot](trust-snapshots.md). The check counts them before it makes a trusted key | `Limit::Keys` |

The fields `dependencies` and `intents` bound a transition proposal, not a codec. [Propose a
transition](transitions.md#make-your-own-proposal) gives them. The field `signature_checks` bounds the signature checks of one
artifact. [Bound the signature checks](verification.md#bound-the-signature-checks) gives it. The fields `audiences`
(8) and `permissions` (32) bound a grant: [Grant an agent access](grants.md#give-a-grant) gives them.

Each limit refuses before the decoder allocates memory. Each error value is a small `Copy` value that holds no
input text and no allocation.

The type of `depth` is `u8`, so the decoder recurses 255 levels or fewer.

A decoded value has at most `items` items, and its strings borrow the input. Thus the decode does not expand the
input past `items` times the size of one item.

## CBOR

`rsauthnz::cbor` decodes and encodes the CBOR of WebAuthn attestation objects and authenticator data, COSE
structures, and CWT claims. [Verify COSE and CWT artifacts](verification.md) gives the rules of the COSE verifier.

- `decode(input, limits)` decodes one item that fills `input`.
- `decode_prefix(input, limits)` decodes the item at the start of `input` and gives the bytes after it. Use it
  for WebAuthn authenticator data, where the extensions follow the credential public key.
- `encode(value, limits)` writes the deterministic encoding of a value. It sorts map keys, so the order of the map
  entries in the value has no effect on the output.

`encode` applies each bound of `limits` that `decode` applies, and it refuses at the same bound with the same
`Error::Limit`. Thus a value encodes within `limits` if and only if its encoding decodes within them. The encoder
checks each bound before it writes the item, so a deep or long value that you build costs bounded work and stack.
The operations that take a CBOR value of yours, such as `transition::Proposal::new` and `cli::Call::new`, encode it
within the limits that you give them.

The decoder accepts only the deterministic encoding of
[RFC 8949, section 4.2.1](https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1). Thus each value has one
encoding. The decoder checks the whole item before it builds the value, so a refused input allocates no memory.
Byte and text strings in the value borrow the input.

This example is also the example of the `rsauthnz::cbor` module documentation, and `cargo xtask test` runs it:

```rust
use rsauthnz::cbor::{self, Value};
use rsauthnz::limits::Limits;

// {1: 2, 3: -7}: the key type and the algorithm of a COSE key.
let bytes = [0xa2, 0x01, 0x02, 0x03, 0x26];
let mut limits = Limits::default();
limits.string_bytes = 4096;
let value = cbor::decode(&bytes, limits)?;
assert_eq!(
    value,
    Value::Map(vec![
        (Value::Unsigned(1), Value::Unsigned(2)),
        (Value::Unsigned(3), Value::Negative(6)),
    ])
);
assert_eq!(cbor::encode(&value, limits)?, bytes);
```

The decoder checks the bound of an array, map, or string at its head, before it reads the contents. For each
other input that it refuses, it returns one of these errors:

| Error | Cause |
| --- | --- |
| `Error::Truncated` | The input ends in the item |
| `Error::TrailingBytes` | Bytes follow the item. Only `decode` returns it |
| `Error::Malformed` | The item is not well-formed CBOR, or a text string in it is not UTF-8. A head that is not well-formed has a reserved value, a break code outside an indefinite-length item, or a two-byte simple value less than 32 |
| `Error::IndefiniteLength` | An item has an indefinite length |
| `Error::NonShortest` | A head argument or a float has a longer form than its shortest form |
| `Error::KeyOrder` | The map keys do not increase in bytewise order of their encodings |
| `Error::DuplicateKey` | A map has two equal keys |

`encode` returns `Error::DuplicateKey` for a map with two equal keys. It returns `Error::Malformed` for
`Value::Simple` with 20 to 22, which are `Value::Bool` and `Value::Null`, or with 24 to 31, which have no
encoding.

The debug output of a `Value` shows only the length of each string, because a string can hold a credential, a
challenge, or a key.

## Text shown to a person

A page shows text that a party other than the application gives: the `Text` field of a typed operation, the labels of
a type, a display name, the name of an agent, the name of a passkey, the name of a CLI, and the verified workload of a
hosted agent. Such a text must not change what the person sees around it. `rsauthnz::text::check(text)` admits the text only when each of these is true:

- The text is in NFC (Unicode Normalization Form C). The check is exact: a text that the quick check of UAX #15 marks
  "Maybe", such as Bengali "কা", is normalized and compared.
- The text holds no character of the general category C: control, format, surrogate, private use, and unassigned,
  with the noncharacters. It also holds no line separator (U+2028) and no paragraph separator (U+2029). The format
  characters hold each bidirectional control, such as U+202E, which reverses the text after it.
- The text is in the Stream-Safe Text Format of UAX #15: its NFKD form holds no run of more than `NON_STARTERS_MAX`
  (30) non-starters. A non-starter is a code point with a canonical combining class other than 0, such as a combining
  accent. The count includes the non-starters that the NFKD form adds: "ế" ends in two, and U+FF9E (HALFWIDTH KATAKANA
  VOICED SOUND MARK) is one. So each later normalization of the text, also an NFKC that compares names, works in a
  fixed buffer. No written language needs a longer run.

Call the check before any other work on the text. It refuses, and it never maps or repairs a text. Give the text in
NFC: normalize it where the person enters it, as the [browser module](browser-adapter.md) does for the names that it
renames. Each operation of rsauthnz that writes one of these names calls the check one time, before the write.
A read of a stored name bounds only its length. The check is in the cost class `Parse`. Its work is in proportion to
the length of the text, and it allocates nothing. It normalizes a "Maybe" text one run at a time, in a fixed buffer.

This example is also the example of the `rsauthnz::text` module documentation, and `cargo xtask test` runs it:

```rust
use rsauthnz::text::{self, Error};

assert_eq!(text::check("Ana María"), Ok(()));
// A right-to-left override reverses the text after it on the page.
assert_eq!(text::check("invoice\u{202E}fdp.exe"), Err(Error::Character('\u{202E}')));
// "e" and a combining acute accent is "é" in NFD, not in NFC.
assert_eq!(text::check("Jose\u{301}"), Err(Error::Nfc));
```

| Error | Cause |
| --- | --- |
| `Error::Character(c)` | The text holds `c`, a character of the general category C, U+2028, or U+2029 |
| `Error::Nfc` | The text is not in NFC |
| `Error::NonStarters` | The NFKD form of the text holds a run of more than 30 non-starters |

The tables of the check are of one Unicode version: `text::UNICODE_VERSION`, now 18.0.0. A character of a later
version is unassigned in them, so it refuses with `Error::Character` until the tables move to that version. The
tables hold 20,130 bytes, and the check with its tables adds about 31 KB to the WebAssembly module of the
[portable core](portable-core.md). The tables come from the Unicode Character Database, so the Unicode License v3 in
`src/text/UNICODE-LICENSE.txt` applies to their data. The code of rsauthnz stays under Apache-2.0.

### Move the tables to a new Unicode version

1. Make a new empty directory. Download these files of `https://www.unicode.org/Public/<version>/ucd/` into it, and
   keep the `extracted/` directory: `UnicodeData.txt`, `DerivedNormalizationProps.txt`, `NormalizationTest.txt`, and
   `extracted/DerivedGeneralCategory.txt`. Also download `https://www.unicode.org/license.txt` into it.
2. Run `cargo xtask unicode <directory>`. It writes `src/text/tables.rs`, copies `NormalizationTest.txt` to
   `tests/unicode/`, and copies `license.txt` to `src/text/UNICODE-LICENSE.txt`. Do not edit the tables.
3. If the command refuses files of two versions, download them again. If it names a rule of the check that a code
   point breaks, stop: the design owner decides how the check changes.
4. Run `cargo xtask test -E 'binary(text)'`. The conformance test checks the NFC check against each line of the new
   `NormalizationTest.txt`.
5. Write the new version and the new table size in this section.
6. Run the gate of the change: `cargo xtask check`, `cargo xtask test`, and `cargo xtask portable`. Then delete the
   directory.
