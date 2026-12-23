use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;

use rscodec::base64::Profile::Standard;
use rscodec::json::{self, Profile::Rfc8259, Slot, Value};

use super::tree::{self, Hash};

/// The cases of an independent implementation of the tree. `tests/receipt/README.md` gives the source.
const VECTORS: &str = include_str!("../../tests/receipt/merkle.json");

const LIMITS: json::Limits = json::Limits {
    input_bytes_max: 64 * 1024,
    depth_max: 4,
    string_bytes_max: 128,
    members_max: 8,
    elements_max: 128,
    number_digits_max: 20,
};

/// A case: its file, its two numbers, its two hashes, its path, and whether each check must refuse it.
#[derive(Default)]
struct Case {
    file: String,
    numbers: [u64; 2],
    hashes: [Vec<u8>; 2],
    path: Vec<Vec<u8>>,
    refused: bool,
}

impl Case {
    /// The hashes and the path, or `None` for a hash with another length.
    fn read(&self) -> Option<(Hash, Hash, Vec<Hash>)> {
        let hash = |bytes: &Vec<u8>| Hash::try_from(bytes.as_slice()).ok();
        let path = self.path.iter().map(hash).collect::<Option<_>>();
        Some((hash(&self.hashes[0])?, hash(&self.hashes[1])?, path?))
    }
}

#[derive(Default)]
struct Vectors {
    leaves: Vec<Vec<u8>>,
    roots: Vec<Vec<u8>>,
    inclusion: Vec<Case>,
    consistency: Vec<Case>,
}

impl Vectors {
    /// The hash over `leaves` of the tree of the vectors, from the hashes of its leaves alone.
    fn hash(&self, leaves: &Range<u64>) -> Hash {
        tree::hash(leaves, |level, index| self.complete(level, index)).unwrap()
    }

    fn complete(&self, level: u32, index: u64) -> Option<Hash> {
        if level == 0 {
            return Some(tree::leaf(self.leaves.get(usize::try_from(index).unwrap())?));
        }
        let child = |side| self.complete(level - 1, 2 * index + side);
        Some(tree::node(&child(0)?, &child(1)?))
    }
}

fn bytes(value: Value<'_, '_, '_>) -> Result<Vec<u8>, json::Error> {
    let text = value.str()?.borrowed().unwrap().as_bytes();
    let mut out = alloc::vec![0; Standard.decoded_len(text).unwrap()];
    Standard.decode(text, &mut out).unwrap();
    Ok(out)
}

fn list<T>(
    value: Value<'_, '_, '_>,
    item: fn(Value<'_, '_, '_>) -> Result<T, json::Error>,
) -> Result<Vec<T>, json::Error> {
    let (mut items, mut elements) = (Vec::new(), value.elements()?);
    while let Some(element) = elements.next()? {
        items.push(item(element)?);
    }
    Ok(items)
}

fn case(value: Value<'_, '_, '_>) -> Result<Case, json::Error> {
    let (mut case, mut members) = (Case::default(), value.members()?);
    while let Some((name, value)) = members.next()? {
        match name.borrowed().unwrap() {
            "file" => case.file = value.str()?.borrowed().unwrap().into(),
            "leafIdx" | "size1" => case.numbers[0] = value.number()?.to_u64()?,
            "treeSize" | "size2" => case.numbers[1] = value.number()?.to_u64()?,
            "leafHash" | "root1" => case.hashes[0] = bytes(value)?,
            "root" | "root2" => case.hashes[1] = bytes(value)?,
            "proof" => case.path = list(value, bytes)?,
            "wantErr" => case.refused = value.bool()?,
            name => panic!("the member {name} is not known"),
        }
    }
    Ok(case)
}

fn vectors() -> Vectors {
    let mut scratch = [Slot::EMPTY; 16];
    json::read(VECTORS.as_bytes(), &LIMITS, Rfc8259, &mut scratch, |reader| {
        let (mut vectors, mut members) = (Vectors::default(), reader.value().members()?);
        while let Some((name, value)) = members.next()? {
            match name.borrowed().unwrap() {
                "leaves" => vectors.leaves = list(value, bytes)?,
                "roots" => vectors.roots = list(value, bytes)?,
                "inclusion" => vectors.inclusion = list(value, case)?,
                "consistency" => vectors.consistency = list(value, case)?,
                name => panic!("the member {name} is not known"),
            }
        }
        Ok(vectors)
    })
    .unwrap()
}

/// A tree whose leaves and nodes have one prefix, or with the sides of a node exchanged, fails here.
#[test]
fn the_published_roots_and_proofs_hold() {
    let vectors = vectors();
    for (size, root) in (0..).zip(&vectors.roots).skip(1) {
        assert_eq!(vectors.hash(&(0..size)), root.as_slice(), "the root of {size} leaves");
    }
    assert_eq!((vectors.inclusion.len(), vectors.consistency.len()), (98, 97));
    for case in &vectors.inclusion {
        let [index, size] = case.numbers;
        let holds = case
            .read()
            .is_some_and(|(leaf, root, path)| tree::included(&leaf, index, size, &path) == Some(root));
        assert_eq!(holds, !case.refused, "{}", case.file);
    }
    for case in &vectors.consistency {
        let [first, size] = case.numbers;
        let holds = case
            .read()
            .is_some_and(|(root, later, path)| tree::extends((first, &root), (size, &later), &path));
        assert_eq!(holds, !case.refused, "{}", case.file);
    }
}

#[test]
fn a_made_proof_is_the_published_one() {
    let vectors = vectors();
    // The tree of a case that holds has the leaves of the vectors, except for the cases of other trees.
    let published = |cases: &[Case], made: fn(u64, u64) -> Vec<Range<u64>>| {
        let held = cases
            .iter()
            .filter(|case| !case.refused && case.file.ends_with("happy-path"));
        let checked = held.map(|case| {
            let [first, size] = case.numbers;
            let path: Vec<Hash> = made(first, size).iter().map(|leaves| vectors.hash(leaves)).collect();
            assert_eq!(Some(path), case.read().map(|(_, _, path)| path), "{}", case.file);
        });
        assert_eq!(checked.count(), 5);
    };
    published(&vectors.inclusion, tree::inclusion);
    published(&vectors.consistency, tree::consistency);
}
