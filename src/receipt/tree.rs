//! The Merkle tree of [RFC 9162, section 2.1](https://www.rfc-editor.org/rfc/rfc9162#section-2.1) with SHA-256: the
//! hashes of its leaves and nodes, its proofs, and their checks.
//!
//! The root and each hash of a proof cover a range of leaves. A range is a row of complete subtrees, and each of them
//! has a level and an index in its level. The level of a leaf is 0, and its index is its place in the log.

use alloc::vec::Vec;
use core::ops::Range;

use crate::crypto;

/// The hash of a leaf, a node, or a root.
pub(super) type Hash = [u8; 32];

/// The hash of the leaf with the input `entry`.
pub(super) fn leaf(entry: &[u8]) -> Hash {
    crypto::sha256_parts(&[&[0], entry])
}

/// The hash of the node over `left` and `right`.
pub(super) fn node(left: &Hash, right: &Hash) -> Hash {
    crypto::sha256_parts(&[&[1], left, right])
}

/// The level and the index of each complete subtree of `leaves`, from the last one, which is the smallest. `leaves` is
/// a whole tree, or a range of a proof.
pub(super) fn subtrees(leaves: &Range<u64>) -> impl Iterator<Item = (u32, u64)> {
    let Range { start, mut end } = *leaves;
    core::iter::from_fn(move || {
        (start < end).then(|| {
            let level = (end - start).trailing_zeros();
            end -= 1 << level;
            (level, end >> level)
        })
    })
}

/// The hash over `leaves`, from the hash that `complete` gives for each complete subtree, or `None` for no leaf and for
/// a subtree with no hash.
pub(super) fn hash(leaves: &Range<u64>, complete: impl Fn(u32, u64) -> Option<Hash>) -> Option<Hash> {
    let mut hash = None;
    for (level, index) in subtrees(leaves) {
        let left = complete(level, index)?;
        hash = Some(hash.map_or(left, |right| node(&left, &right)));
    }
    hash
}

/// Goes from the root of the tree with `size` leaves toward the leaf `index`, to the first node whose leaves `ends`
/// takes. It gives these leaves, and the leaves of the other side of each node on the way.
fn descend(index: u64, size: u64, ends: impl Fn(&Range<u64>) -> bool) -> (Range<u64>, Vec<Range<u64>>) {
    assert!(index < size, "the leaf is in the tree");
    let (mut leaves, mut path) = (0..size, Vec::new());
    while !ends(&leaves) {
        // The left side has the largest power of two of leaves that is less than the leaves of the node.
        let middle = leaves.start + (1 << (leaves.end - leaves.start - 1).ilog2());
        let (left, right) = (leaves.start..middle, middle..leaves.end);
        let (toward, other) = if index < middle { (left, right) } else { (right, left) };
        path.push(other);
        leaves = toward;
    }
    (leaves, path)
}

/// The leaves under each hash of the inclusion path of the leaf `index` in the tree with `size` leaves (RFC 9162,
/// section 2.1.3.1).
pub(super) fn inclusion(index: u64, size: u64) -> Vec<Range<u64>> {
    let (_, mut path) = descend(index, size, |leaves| leaves.end - leaves.start == 1);
    path.reverse();
    path
}

/// The leaves under each hash of the consistency path from the first `first` leaves, 1 to `size`, to the tree with
/// `size` leaves (RFC 9162, section 2.1.4.1).
pub(super) fn consistency(first: u64, size: u64) -> Vec<Range<u64>> {
    let (leaves, mut path) = descend(first - 1, size, |leaves| leaves.end == first);
    // The verifier has the hash of a first tree that is one complete subtree.
    if leaves.start > 0 {
        path.push(leaves);
    }
    path.reverse();
    path
}

/// The root of the tree with `size` leaves that `path` gives for the leaf `leaf` at `index` (RFC 9162, section
/// 2.1.3.2), or `None` for a path with another length.
pub(super) fn included(leaf: &Hash, index: u64, size: u64, path: &[Hash]) -> Option<Hash> {
    (index < size).then_some(())?;
    climb(leaf, index, size - 1, path).map(|(_, root)| root)
}

/// Whether `path` shows that the tree `later` starts with the leaves of the tree `first`, each one a size and a root
/// (RFC 9162, section 2.1.4.2).
pub(super) fn extends((first, first_root): (u64, &Hash), (size, root): (u64, &Hash), path: &[Hash]) -> bool {
    if first == size {
        return path.is_empty() && first_root == root;
    }
    if first == 0 || first > size {
        return false;
    }
    let start = if first.is_power_of_two() {
        Some((first_root, path))
    } else {
        path.split_first()
    };
    let up = (first - 1).trailing_ones();
    let roots = start.and_then(|(start, path)| climb(start, (first - 1) >> up, (size - 1) >> up, path));
    roots == Some((*first_root, *root))
}

/// Goes up `path` from the subtree with the hash `start` at the index `at` of a level whose last index is `last`. It
/// gives the root of the tree that ends with this subtree, and the root of the whole tree, or `None` for a path with
/// another length.
fn climb(start: &Hash, mut at: u64, mut last: u64, path: &[Hash]) -> Option<(Hash, Hash)> {
    let (mut first, mut root) = (*start, *start);
    for other in path {
        (last > 0).then_some(())?;
        if at % 2 == 1 || at == last {
            first = node(other, &first);
            root = node(other, &root);
            // The last subtree of a level goes up with no node until it is a right side.
            let up = at.trailing_zeros();
            (at, last) = (at >> up, last >> up);
        } else {
            root = node(&root, other);
        }
        (at, last) = (at / 2, last / 2);
    }
    (last == 0).then_some((first, root))
}
