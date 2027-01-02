//! The contract of the check of text shown to a person (`rsauthnz::text`): the exact NFC check against the conformance
//! file of its Unicode version, the characters that a page does not show, and the bound of a run of non-starters.

use std::collections::HashSet;
use std::fs;

use rsauthnz::text::{self, Error, UNICODE_VERSION};

/// The lines of the conformance file `NormalizationTest.txt` of the version of the tables, each as its five columns.
fn conformance() -> Vec<(String, [String; 5])> {
    let file = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/unicode/NormalizationTest.txt"
    ))
    .expect("the conformance file");
    assert_eq!(
        file.lines().next(),
        Some(format!("# NormalizationTest-{UNICODE_VERSION}.txt").as_str()),
        "the conformance file is of the version of the tables"
    );
    let mut part = String::new();
    let mut lines = Vec::new();
    for line in file.lines() {
        let data = line.split('#').next().unwrap_or_default().trim();
        if let Some(name) = data.strip_prefix('@') {
            name.clone_into(&mut part);
        } else if !data.is_empty() {
            let columns = data.split(';').take(5).map(|column| {
                column
                    .split(' ')
                    .map(|hex| char::from_u32(u32::from_str_radix(hex, 16).unwrap()).unwrap())
                    .collect()
            });
            lines.push((part.clone(), columns.collect::<Vec<String>>().try_into().unwrap()));
        }
    }
    assert!(lines.len() > 1_000, "the conformance file has {} lines", lines.len());
    lines
}

/// For each line of the conformance file, the check admits a column exactly when the column equals its NFC: c2 is the
/// NFC of c1, c2, and c3, and c4 is the NFC of c4 and c5. The lines of the Hangul fillers are out, because a page shows them
/// as a blank.
#[test]
fn each_column_of_the_conformance_file_passes_exactly_when_it_equals_its_nfc() {
    let shown = |(_, columns): &(String, [String; 5])| !columns[0].contains(['\u{3164}', '\u{FFA0}']);
    for (_, columns) in conformance().into_iter().filter(shown) {
        for (at, column) in columns.iter().enumerate() {
            let nfc = if at < 3 { &columns[1] } else { &columns[3] };
            let expected = if column == nfc { Ok(()) } else { Err(Error::Nfc) };
            assert_eq!(text::check(column), expected, "c{} of {columns:?}", at + 1);
        }
    }
}

/// A code point that part 1 of the conformance file does not list is its own NFC. Alone, it passes, or it refuses as a
/// character that a page does not show, but never as a text out of NFC.
#[test]
fn each_code_point_that_part_1_does_not_list_is_in_nfc() {
    let listed: HashSet<String> = conformance()
        .into_iter()
        .filter(|(part, _)| part.starts_with("Part1"))
        .map(|(_, [source, ..])| source)
        .collect();
    let mut passed = 0;
    for c in (0..=0x10_FFFF).filter_map(char::from_u32) {
        let alone = c.to_string();
        if listed.contains(&alone) {
            continue;
        }
        match text::check(&alone) {
            Ok(()) => passed += 1,
            refused => assert_eq!(refused, Err(Error::Character(c)), "U+{:04X}", u32::from(c)),
        }
    }
    assert!(passed > 100_000, "{passed} code points pass");
}

/// A bidirectional control can reverse or reorder the text around it on the page, so each one refuses, also between
/// other characters. Each one is a format character, not a control character.
#[test]
fn a_bidirectional_control_refuses() {
    for c in ['\u{202E}', '\u{200E}', '\u{200F}', '\u{2066}', '\u{2069}', '\u{061C}'] {
        assert_eq!(
            text::check(&format!("ab{c}cd")),
            Err(Error::Character(c)),
            "U+{:04X}",
            u32::from(c)
        );
    }
}

/// Each other character of the general category C, U+2028, and U+2029 refuse: controls, format characters, private
/// use, unassigned code points, and noncharacters. A letter, a mark, or a symbol that shows nothing or a blank refuses too:
/// U+034F, the Hangul fillers, an inherent vowel of Khmer, and the blank Braille pattern.
#[test]
fn each_other_character_that_a_page_does_not_show_refuses() {
    for c in [
        '\u{0000}',
        '\u{007F}',
        '\u{0085}',
        '\u{00AD}',
        '\u{FEFF}',
        '\u{E000}',
        '\u{F0000}',
        '\u{0378}',
        '\u{FFFF}',
        '\u{2028}',
        '\u{2029}',
        '\u{034F}',
        '\u{115F}',
        '\u{1160}',
        '\u{17B4}',
        '\u{2800}',
        '\u{3164}',
        '\u{FFA0}',
    ] {
        assert_eq!(
            text::check(&format!("ab{c}cd")),
            Err(Error::Character(c)),
            "U+{:04X}",
            u32::from(c)
        );
    }
}

/// A variation selector selects the form of one character: the red heart, a kanji of a family name, or a letter of
/// Mongolian. After a letter of ASCII, at the start, or after another selector, it shows nothing, so it refuses.
#[test]
fn a_variation_selector_passes_only_after_the_character_that_it_selects() {
    for text in [
        "I \u{2764}\u{FE0F} tea",
        "\u{845B}\u{E0100}\u{57CE}",
        "\u{1820}\u{180B}",
    ] {
        assert_eq!(text::check(text), Ok(()), "{text}");
    }
    for (text, refused) in [
        ("left-pad\u{FE0F}", '\u{FE0F}'),
        ("\u{FE0F}tea", '\u{FE0F}'),
        ("\u{2764}\u{FE0F}\u{E0100}", '\u{E0100}'),
    ] {
        assert_eq!(text::check(text), Err(Error::Character(refused)), "{text:?}");
    }
}

/// Text in NFC of many scripts passes, also where the quick check says "Maybe": a vowel sign of Bengali, Tamil, or
/// Malayalam can compose with a preceding character, but not with these. U+1FADD (PICKLE) is an emoji of Unicode 18.0.
#[test]
fn text_in_nfc_of_many_scripts_passes() {
    for text in ["কা", "கா", "കാ", "한", "字", "ế", "\u{00A0}", "\u{3000}", "\u{1FADD}"] {
        assert_eq!(text::check(text), Ok(()), "{text}");
    }
}

/// The NFD form of "ế" shows as "ế" but has other code points, so it refuses.
#[test]
fn a_text_in_nfd_refuses() {
    assert_eq!(text::check("e\u{0302}\u{0301}"), Err(Error::Nfc));
}

/// A run of 30 non-starters in the NFKD form passes, and a run of 31 refuses: the Stream-Safe Text Format of UAX #15.
/// The NFKD form of "ᾂ" ends in three non-starters, and the starter U+FF9E (HALFWIDTH KATAKANA VOICED SOUND MARK) is
/// one non-starter, U+3099, in it. A run of 30 fills the buffer of the exact NFC check.
#[test]
fn a_run_of_more_than_30_non_starters_in_nfkd_refuses() {
    for (starter, before, mark) in [
        ("x", 0, "\u{0301}"),
        ("\u{1F82}", 3, "\u{0301}"),
        ("\u{FF76}", 0, "\u{FF9E}"),
    ] {
        let run = |count| format!("{starter}{}", mark.repeat(count));
        assert_eq!(text::check(&run(30 - before)), Ok(()), "{starter}");
        assert_eq!(text::check(&run(31 - before)), Err(Error::NonStarters), "{starter}");
    }
}
