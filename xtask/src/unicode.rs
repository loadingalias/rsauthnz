//! `cargo xtask unicode <ucd-dir>`: writes the tables of the text check, `src/text/tables.rs`, from one version of the
//! Unicode Character Database. It copies the conformance file of that version to `tests/unicode/`, and the Unicode
//! License v3 to `src/text/`.
//!
//! The directory holds these files of `https://www.unicode.org/Public/<version>/ucd/`: `UnicodeData.txt`,
//! `DerivedNormalizationProps.txt`, `DerivedCoreProperties.txt`, `NormalizationTest.txt`, and
//! `extracted/DerivedGeneralCategory.txt`. It also holds `license.txt` of `https://www.unicode.org/`. The command refuses
//! files of two versions. It also refuses data that breaks a rule that the check relies on, and writes nothing.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use super::{Failure, Repo};

/// The number of code points.
const CODE_POINTS: usize = 0x11_0000;

/// The tables that the command writes.
const TABLES: &str = "src/text/tables.rs";

/// The conformance file that the command copies.
const CONFORMANCE: &str = "tests/unicode/NormalizationTest.txt";

/// The license of the Unicode data, which the command copies next to the tables.
const LICENSE: &str = "src/text/UNICODE-LICENSE.txt";

/// The blank Braille pattern. A page shows it as a blank, and no property of the database tells this.
const BLANK: usize = 0x2800;

/// The value of `STREAM_SAFE` in `src/text/tables.rs` for a starter whose NFKD form is one non-starter.
const NON_STARTER: usize = 7;

impl Repo {
    /// Writes the tables of the text check from the Unicode Character Database in the directory `args[0]`.
    pub(super) fn unicode(&self, args: &[String]) -> Result<(), Failure> {
        let [dir] = args else {
            return Err(Failure::new("usage: cargo xtask unicode <ucd-dir>".to_owned()));
        };
        let dir = Path::new(dir);
        let normalization = read(&dir.join("DerivedNormalizationProps.txt"))?;
        let categories = read(&dir.join("extracted/DerivedGeneralCategory.txt"))?;
        let core = read(&dir.join("DerivedCoreProperties.txt"))?;
        let conformance = read(&dir.join("NormalizationTest.txt"))?;
        let unicode_data = read(&dir.join("UnicodeData.txt"))?;
        let license = read(&dir.join("license.txt"))?;
        if !license.starts_with("UNICODE LICENSE V3\n") {
            return Err(Failure::new("license.txt is not the Unicode License v3".to_owned()));
        }
        let version = version_of(&normalization, "DerivedNormalizationProps")?;
        for (text, name) in [
            (&categories, "DerivedGeneralCategory"),
            (&core, "DerivedCoreProperties"),
            (&conformance, "NormalizationTest"),
        ] {
            let other = version_of(text, name)?;
            if other != version {
                return Err(Failure::new(format!(
                    "{name}.txt is of Unicode {other}, and DerivedNormalizationProps.txt is of Unicode {version}"
                )));
            }
        }
        let tables = Data::read(&unicode_data, &categories, &core, &normalization)?.tables(version)?;
        for (path, text) in [(TABLES, &tables), (CONFORMANCE, &conformance), (LICENSE, &license)] {
            let path = self.root.join(path);
            fs::write(&path, text).map_err(|error| Failure::new(format!("{}: {error}", path.display())))?;
        }
        eprintln!("wrote {TABLES}, {CONFORMANCE}, and {LICENSE} for Unicode {version}");
        Ok(())
    }
}

/// The properties of each code point that the check needs.
struct Data<'a> {
    /// The general category of each code point, from `DerivedGeneralCategory.txt`.
    category: Vec<&'a str>,
    /// Whether a page shows each code point as nothing or as a blank: the property `Default_Ignorable_Code_Point` of
    /// `DerivedCoreProperties.txt`, and [`BLANK`].
    hidden: Vec<bool>,
    /// The canonical combining class of each code point.
    ccc: Vec<u8>,
    /// The canonical decomposition mapping of each code point that has one, but the Hangul syllables.
    decomposition: BTreeMap<usize, Vec<usize>>,
    /// The compatibility decomposition mapping of each code point that has one.
    compatibility: BTreeMap<usize, Vec<usize>>,
    /// The NFC quick check of each code point: `Y`, `M`, or `N`.
    quick_check: Vec<&'a str>,
    /// Whether each code point has the property `Full_Composition_Exclusion`.
    excluded: Vec<bool>,
}

impl<'a> Data<'a> {
    fn read(
        unicode_data: &'a str,
        categories: &'a str,
        core: &'a str,
        normalization: &'a str,
    ) -> Result<Self, Failure> {
        let mut data = Self {
            category: vec!["Cn"; CODE_POINTS],
            hidden: vec![false; CODE_POINTS],
            ccc: vec![0; CODE_POINTS],
            decomposition: BTreeMap::new(),
            compatibility: BTreeMap::new(),
            quick_check: vec!["Y"; CODE_POINTS],
            excluded: vec![false; CODE_POINTS],
        };
        for (first, last, fields) in ranges(categories)? {
            let [category] = fields[..] else {
                return Err(Failure::new(format!(
                    "DerivedGeneralCategory.txt: U+{first:04X} has no one category"
                )));
            };
            data.category[first..=last].fill(category);
        }
        data.hidden[BLANK] = true;
        for (first, last, fields) in ranges(core)? {
            if fields == ["Default_Ignorable_Code_Point"] {
                data.hidden[first..=last].fill(true);
            }
        }
        for (first, last, fields) in ranges(normalization)? {
            match fields[..] {
                ["NFC_QC", value @ ("M" | "N")] => data.quick_check[first..=last].fill(value),
                ["Full_Composition_Exclusion"] => data.excluded[first..=last].fill(true),
                _ => {}
            }
        }
        // UnicodeData.txt has no version line. Its categories must equal those of DerivedGeneralCategory.txt, so a file
        // of another version refuses.
        let mut assigned = vec!["Cn"; CODE_POINTS];
        let mut range_first = None;
        for line in unicode_data.lines() {
            let fields: Vec<&str> = line.split(';').collect();
            let [point, name, category, ccc, _, decomposition, ..] = fields[..] else {
                return Err(Failure::new(format!("UnicodeData.txt: `{line}` has too few fields")));
            };
            let last = code_point(point)?;
            let ccc = ccc
                .parse()
                .map_err(|error| Failure::new(format!("UnicodeData.txt: U+{last:04X}: {error}")))?;
            if name.ends_with(", First>") {
                range_first = Some(last);
                continue;
            }
            let first = if name.ends_with(", Last>") {
                range_first
                    .take()
                    .ok_or_else(|| Failure::new(format!("UnicodeData.txt: U+{last:04X} ends no range")))?
            } else {
                last
            };
            assigned[first..=last].fill(category);
            data.ccc[first..=last].fill(ccc);
            if let Some(mapping) = decomposition.strip_prefix('<') {
                let mapping = mapping.split(' ').skip(1).map(code_point).collect::<Result<_, _>>()?;
                data.compatibility.insert(last, mapping);
            } else if !decomposition.is_empty() {
                let mapping = decomposition.split(' ').map(code_point).collect::<Result<_, _>>()?;
                data.decomposition.insert(last, mapping);
            }
        }
        if let Some(at) = (0..CODE_POINTS).find(|&at| assigned[at] != data.category[at]) {
            return Err(Failure::new(format!(
                "U+{at:04X} has the category {} in UnicodeData.txt and {} in DerivedGeneralCategory.txt: the files are \
                 of two versions",
                assigned[at], data.category[at]
            )));
        }
        Ok(data)
    }

    /// The text of `src/text/tables.rs`. It refuses data that breaks a rule that the check relies on.
    fn tables(&self, version: &str) -> Result<String, Failure> {
        let broken = |cp: usize, rule: &str| Failure::new(format!("U+{cp:04X} breaks a rule of the check: {rule}"));
        // Each primary composite, with its decomposition: the check refuses each other code point with a decomposition
        // (quick check No), so these pairs decompose each text that the quick check admits.
        let mut pairs = Vec::new();
        for (&cp, mapping) in &self.decomposition {
            if self.excluded[cp] != (self.quick_check[cp] == "N") {
                return Err(broken(cp, "an excluded composition has the quick check No"));
            }
            if self.excluded[cp] {
                continue;
            }
            let [first, second] = mapping[..] else {
                return Err(broken(cp, "an admitted decomposition has two code points"));
            };
            if self.ccc[cp] != 0 {
                return Err(broken(cp, "an admitted non-starter has no decomposition"));
            }
            pairs.push((cp, first, second));
        }
        let pair_of: BTreeMap<usize, (usize, usize)> =
            pairs.iter().map(|&(cp, first, second)| (cp, (first, second))).collect();
        for &(cp, first, second) in &pairs {
            // The check decomposes the first code point again, and never the second.
            if self.decomposition.contains_key(&second) {
                return Err(broken(cp, "the second code point of a pair has no decomposition"));
            }
            let mut root = first;
            while let Some(&(first, _)) = pair_of.get(&root) {
                root = first;
            }
            if self.decomposition.contains_key(&root) {
                return Err(broken(
                    cp,
                    "each decomposition of a pair is a pair, or has no decomposition",
                ));
            }
        }
        let mut compositions: Vec<usize> = (0..pairs.len()).collect();
        compositions.sort_by_key(|&at| (pairs[at].1, pairs[at].2));
        if let Some([_, twice]) = compositions
            .array_windows()
            .find(|[a, b]| (pairs[*a].1, pairs[*a].2) == (pairs[*b].1, pairs[*b].2))
        {
            return Err(broken(pairs[*twice].0, "each pair composes to one code point"));
        }
        if u16::try_from(pairs.len()).is_err() {
            return Err(Failure::new(format!(
                "{} pairs do not fit an index of 16 bits",
                pairs.len()
            )));
        }

        let mut properties = String::new();
        let mut entries = 0;
        let mut previous = None;
        // The value of each starter for the Stream-Safe Text Format. The check refuses each other code point first, or
        // counts it as one non-starter, so it continues the range before it.
        let mut stream_safe = String::from("    s(0x0000, 0),\n");
        let mut stream_safe_entries = 1;
        let mut previous_value = 0;
        for cp in 0..CODE_POINTS {
            let category = self.category[cp];
            let refused = category.starts_with('C') || matches!(category, "Zl" | "Zp");
            if self.hidden[cp] && self.ccc[cp] != 0 {
                return Err(broken(cp, "a hidden character is a starter"));
            }
            let property = if refused || self.hidden[cp] {
                ("R", 0)
            } else {
                (self.quick_check[cp], self.ccc[cp])
            };
            if previous != Some(property) {
                properties += &format!("    e(0x{cp:04X}, {}, {}),\n", property.0, property.1);
                entries += 1;
                previous = Some(property);
            }
            if refused || self.quick_check[cp] == "N" {
                continue;
            }
            let value = self.stream_safe(cp).map_err(|rule| broken(cp, rule))?;
            if self.ccc[cp] == 0 && value != previous_value {
                let shown = if value == NON_STARTER {
                    "NS".to_owned()
                } else {
                    value.to_string()
                };
                stream_safe += &format!("    s(0x{cp:04X}, {shown}),\n");
                stream_safe_entries += 1;
                previous_value = value;
            }
        }
        let pair_lines: String = pairs
            .iter()
            .map(|(cp, first, second)| format!("    p(0x{cp:04X}, 0x{first:04X}, 0x{second:04X}),\n"))
            .collect();
        let composition_lines: String = compositions
            .chunks(16)
            .map(|chunk| {
                format!(
                    "    {},\n",
                    chunk.iter().map(usize::to_string).collect::<Vec<_>>().join(", ")
                )
            })
            .collect();
        let count = pairs.len();
        Ok(format!(
            "//! Generated by `cargo xtask unicode` from the Unicode Character Database {version}. Do not edit.
//!
//! The Unicode License v3 in `UNICODE-LICENSE.txt` applies to the data of the tables.

use super::Class::{{Maybe as M, No as N, Refused as R, Yes as Y}};
use super::{{NON_STARTER as NS, entry as e, pair as p, stream_safe as s}};

/// The version of the Unicode Character Database of the check.
pub const UNICODE_VERSION: &str = \"{version}\";

/// The class and the canonical combining class of each code point. An entry gives the first code point of a range,
/// and the range ends before the next entry.
pub(super) const PROPERTIES: [u32; {entries}] = [
{properties}];

/// The primary composites, in the order of the composite: each entry gives a composite and its canonical decomposition
/// of two code points.
pub(super) const PAIRS: [u64; {count}] = [
{pair_lines}];

/// The indices of [`PAIRS`], in the order of the decomposition.
#[rustfmt::skip]
pub(super) const COMPOSITIONS: [u16; {count}] = [
{composition_lines}];

/// The non-starters at the end of the NFKD form of each starter, or `NS` for a starter whose NFKD form is one
/// non-starter. An entry gives the first code point of a range, and the range ends before the next entry.
pub(super) const STREAM_SAFE: [u32; {stream_safe_entries}] = [
{stream_safe}];
"
        ))
    }
}

impl Data<'_> {
    /// The value of an admitted code point for the Stream-Safe Text Format of UAX #15, which counts the non-starters of
    /// the NFKD form: the non-starters at the end of that form, or [`NON_STARTER`]. It refuses a code point that breaks
    /// a rule that the count or the fixed buffer of the NFC check relies on.
    fn stream_safe(&self, cp: usize) -> Result<usize, &'static str> {
        let (canonical, compatibility) = (self.decomposed(cp, false), self.decomposed(cp, true));
        let ([d_lead, d_trail], d_one) = self.non_starters(&canonical);
        let ([k_lead, k_trail], k_one) = self.non_starters(&compatibility);
        if k_one {
            return Ok(NON_STARTER);
        }
        if k_lead != 0 || self.ccc[cp] != 0 {
            return Err("an NFKD form is one non-starter, or starts with a starter");
        }
        // The NFC check holds the non-starters after the last starter of the NFD form, in a buffer of the size of the
        // run that the count admits.
        if d_one || d_lead > k_lead || d_trail > k_trail {
            return Err("an NFD form has no more non-starters at each end than its NFKD form");
        }
        if k_trail >= NON_STARTER {
            return Err("an NFKD form ends in fewer than 7 non-starters");
        }
        Ok(k_trail)
    }

    /// The full decomposition of a code point: its NFD form, or with `compatibility` its NFKD form. A Hangul syllable
    /// stays one starter: its decomposition holds only starters.
    fn decomposed(&self, cp: usize, compatibility: bool) -> Vec<usize> {
        let mapping = self
            .decomposition
            .get(&cp)
            .or_else(|| compatibility.then(|| self.compatibility.get(&cp)).flatten());
        mapping.map_or_else(
            || vec![cp],
            |mapping| {
                mapping
                    .iter()
                    .flat_map(|&cp| self.decomposed(cp, compatibility))
                    .collect()
            },
        )
    }

    /// The non-starters at the start and at the end of a decomposition, and whether it is one non-starter.
    fn non_starters(&self, decomposed: &[usize]) -> ([usize; 2], bool) {
        let non_starter = |cp: &&usize| self.ccc[**cp] != 0;
        let lead = decomposed.iter().take_while(non_starter).count();
        let trail = decomposed.iter().rev().take_while(non_starter).count();
        ([lead, trail], lead == decomposed.len() && lead == 1)
    }
}

/// Reads a file of the Unicode Character Database.
fn read(path: &Path) -> Result<String, Failure> {
    fs::read_to_string(path).map_err(|error| Failure::new(format!("{}: {error}", path.display())))
}

/// The version of a file whose first line is `# <name>-<version>.txt`.
fn version_of<'a>(text: &'a str, name: &str) -> Result<&'a str, Failure> {
    text.lines()
        .next()
        .and_then(|line| {
            line.strip_prefix("# ")?
                .strip_prefix(name)?
                .strip_prefix('-')?
                .strip_suffix(".txt")
        })
        .ok_or_else(|| Failure::new(format!("{name}.txt has no version line")))
}

/// A line `XXXX[..YYYY] ; field[ ; field] # comment` of a file: the first and the last code point, and the fields.
type Line<'a> = (usize, usize, Vec<&'a str>);

/// The lines of a file that give properties of code points.
fn ranges(text: &str) -> Result<Vec<Line<'_>>, Failure> {
    let mut ranges = Vec::new();
    for line in text.lines() {
        let data = line.split('#').next().unwrap_or_default().trim();
        let Some((points, fields)) = data.split_once(';') else {
            continue;
        };
        let points = points.trim();
        let (first, last) = points.split_once("..").unwrap_or((points, points));
        ranges.push((
            code_point(first)?,
            code_point(last)?,
            fields.split(';').map(str::trim).collect(),
        ));
    }
    Ok(ranges)
}

fn code_point(hex: &str) -> Result<usize, Failure> {
    usize::from_str_radix(hex, 16)
        .ok()
        .filter(|&cp| cp < CODE_POINTS)
        .ok_or_else(|| Failure::new(format!("`{hex}` is not a code point")))
}
