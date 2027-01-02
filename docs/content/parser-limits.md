# Limit untrusted input

Each parser of rsauthnz checks its input against a set of limits before it does other work. The defaults fit each operation of
a site. A refusal names the limit that refused, such as `Limit::Items`.

## Change a limit

Start from the default, and set the field that you need. For example, to give an agent more than 32 permissions:

```rust
let mut limits = Limits::default();
limits.permissions = 64;
let builder = Auth::builder("https://app.example", "Example").limits(limits);
```

[`Limits`](../../src/limits/mod.rs) gives each field and its default. Give the same limits to each process that reads the data:
each server, a [restore](restore.md), a [move](export.md), and each verifier of a [snapshot](trust-snapshots.md). A process with
lower limits refuses a record that another one wrote.

The CBOR reader accepts only the deterministic encoding of
[RFC 8949, section 4.2.1](https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1). So sort the map keys, and use the shortest form
of each number and length. [`rsauthnz::cbor`](../../src/cbor/mod.rs) writes this encoding.

The readers of [certificates and build attestations](certificates.md) have fixed limits. The [route set](http-binding.md) also
limits the bytes of each request body.

## Text shown to a person

A name or a message of another party must not change what a person sees around it. For example, a hidden character can reverse the
text after it. So rsauthnz refuses these characters in each name of an account, a passkey, an agent, or a CLI, and in each text of
an [operation](operation-approval.md):

- A control or format character, such as U+202E, and a line separator.
- A character that a page shows as nothing or as a blank, such as U+3164. A variation selector passes only after a character that
  is not ASCII, as in ❤️.
- A character that is not in Unicode 18.0.0.
- A text that is not in the normal form NFC, or that has more than 30 accents in a row.

A text of several lines can also have line breaks and tabs, with at most 3 line breaks and 80 characters of white space in a row.
So no part of it is out of view below an empty area. A carriage return refuses.

Check your own text from another party in the same way, before you show or store it:

```rust
text::check(&label)?;
```

Normalize a text where the person types it, with `text.normalize('NFC')` in a page. The [browser adapter](browser-adapter.md)
does this for the names that it renames. Never repair a refused text. Show the refusal, so that the person can type another one.

## Move to a new Unicode version

This procedure is for a contributor. The tables of the check are of one Unicode version.

1. Make a new empty directory. Download `UnicodeData.txt`, `DerivedNormalizationProps.txt`, `DerivedCoreProperties.txt`,
   `NormalizationTest.txt`, and `extracted/DerivedGeneralCategory.txt` from `https://www.unicode.org/Public/<version>/ucd/`. Keep
   the directory `extracted/`. Also download `https://www.unicode.org/license.txt`.
2. Run `cargo xtask unicode <directory>`. It writes the tables, the conformance file, and the license. Do not edit them.
3. If the command names a rule that a character breaks, stop. The check itself must change first.
4. Run the tests with `cargo xtask test -E 'binary(text)'`. They check each line of the new conformance file.
5. Change the version on this page, and delete the directory.
