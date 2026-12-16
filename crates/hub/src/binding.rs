//! The byte binding of a batch node (`docs/posted-batches.md`, "Guest", and `docs/spikes/S2-byte-binding.md`): how
//! the bytes of a node proof follow from what verifying it reads, so that a node which verified an aggregate can
//! rebuild the exact bytes the hub fingerprinted.
//!
//! A proof is its front, every absorbed value in transcript order (a scalar 24 bytes, a Merkle root 32), then its
//! back, the Merkle openings read from the end a token at a time. This module rebuilds the back from the verified paths two ways: [`back_native`], the native
//! reader's order run forward, and [`back_by_ties`], the rule the guest's walk can apply path by path from the level
//! at which each path parts from the one before it. Both are held to the proof's own bytes.

use verifier::MerklePath;
use verifier::Read;

/// The distinct positions of an opening, ascending, each with its path.
fn distinct(paths: &[MerklePath]) -> Vec<&MerklePath> {
    let mut sorted: Vec<&MerklePath> = paths.iter().collect();
    sorted.sort_by_key(|path| path.leaf_index);
    sorted.dedup_by_key(|path| path.leaf_index);
    sorted
}

/// A token as the back carries it: a row's words little-endian, or a 32-byte sibling.
type Token = Vec<u8>;

fn row_token(path: &MerklePath, row_words: usize) -> Token {
    let leaf = &path.leaf;
    leaf[leaf.len() - row_words..].iter().flat_map(|word| word.0.to_le_bytes()).collect()
}

/// One opening's tokens in the order the native reader reads them: the rows at the distinct positions, then level by
/// level, ascending, each sibling no path gives.
fn opening_native(paths: &[MerklePath], row_words: usize) -> Vec<Token> {
    let paths = distinct(paths);
    let mut tokens: Vec<Token> = paths.iter().map(|path| row_token(path, row_words)).collect();
    let height = paths.first().map_or(0, |path| path.siblings.len());
    for level in 0..height {
        let mut nodes: Vec<(u64, &MerklePath)> = paths.iter().map(|path| (path.leaf_index >> level, *path)).collect();
        nodes.dedup_by_key(|node| node.0);
        let mut at = 0;
        while at < nodes.len() {
            let (index, path) = nodes[at];
            if nodes.get(at + 1).is_some_and(|next| next.0 == index ^ 1) {
                at += 2;
            } else {
                tokens.push(path.siblings[level].to_vec());
                at += 1;
            }
        }
    }
    tokens
}

/// The level at which each distinct path parts from the one before it (the highest bit their positions differ in),
/// and the tree's height for the first.
fn ties(paths: &[&MerklePath], height: usize) -> Vec<usize> {
    let mut out = vec![height];
    for pair in paths.windows(2) {
        let differ = pair[0].leaf_index ^ pair[1].leaf_index;
        out.push(63 - differ.leading_zeros() as usize);
    }
    out
}

/// One opening's tokens by the tie rule: path `p` gives its sibling at level `l` when `l` is below the level it parts
/// from the path before it, and the first later path that parts at `l` or above does not part exactly at `l` (that
/// path's node is the sibling). Placed by level, then by path.
fn opening_by_ties(paths: &[MerklePath], row_words: usize) -> Vec<Token> {
    let paths = distinct(paths);
    let mut tokens: Vec<Token> = paths.iter().map(|path| row_token(path, row_words)).collect();
    let height = paths.first().map_or(0, |path| path.siblings.len());
    let tie = ties(&paths, height);
    let mut by_level: Vec<Vec<Token>> = vec![Vec::new(); height];
    for (p, path) in paths.iter().enumerate() {
        for (level, sibling) in path.siblings.iter().enumerate().take(tie[p]) {
            let next = tie[p + 1..].iter().find(|&&t| t >= level);
            if next != Some(&level) {
                by_level[level].push(sibling.to_vec());
            }
        }
    }
    tokens.extend(by_level.into_iter().flatten());
    tokens
}

/// The back's bytes from each opening's tokens in read order: the first token read is the last bytes of the proof.
fn back_of(openings: Vec<Vec<Token>>) -> Vec<u8> {
    openings.into_iter().flatten().rev().flatten().collect()
}

/// Each opening's row width in words: a deeper level's row is its whole leaf, and level 0's, the first opening's,
/// is what the back has room for beside the rest. `None` if no width fits.
fn row_widths(read: &Read, back_len: usize, rule: fn(&[MerklePath], usize) -> Vec<Token>) -> Option<Vec<usize>> {
    let mut widths: Vec<usize> = read.openings.iter().map(|o| o.first().map_or(0, |p| p.leaf.len())).collect();
    let rest: usize = read.openings.iter().zip(&widths).skip(1).map(|(o, &w)| rule(o, w).iter().map(Vec::len).sum::<usize>()).sum();
    let first = read.openings.first()?;
    let siblings: usize = rule(first, 0).iter().map(Vec::len).sum();
    let rows = distinct(first).len();
    let room = back_len.checked_sub(rest + siblings)?;
    (room % (8 * rows) == 0).then_some(())?;
    widths[0] = room / (8 * rows);
    (widths[0] <= first[0].leaf.len()).then_some(widths)
}

/// The front's bytes: every scalar read is 24 bytes, but each opening's root, which the replay records as its two
/// halves, is 32. An execution proof's roots are one an opening: the commitment's, then each later level's.
pub fn front_bytes(read: &Read) -> usize {
    24 * read.scalars.len() - 16 * read.openings.len()
}

fn back_with(read: &Read, proof: &[u8], rule: fn(&[MerklePath], usize) -> Vec<Token>) -> Option<Vec<u8>> {
    let front = front_bytes(read);
    let widths = row_widths(read, proof.len().checked_sub(front)?, rule)?;
    Some(back_of(read.openings.iter().zip(widths).map(|(o, w)| rule(o, w)).collect()))
}

/// The back as the native reader reads it, rebuilt from `read`, the replay of `proof`.
pub fn back_native(read: &Read, proof: &[u8]) -> Option<Vec<u8>> {
    back_with(read, proof, opening_native)
}

/// The back by the tie rule the guest applies.
pub fn back_by_ties(read: &Read, proof: &[u8]) -> Option<Vec<u8>> {
    back_with(read, proof, opening_by_ties)
}

/// How many siblings each opening's back gives, by the tie rule, and its distinct positions.
pub fn counts(read: &Read) -> Vec<(usize, usize)> {
    read.openings.iter().map(|o| (distinct(o).len(), opening_by_ties(o, 0).len() - distinct(o).len())).collect()
}

/// What a batch node is told of the proof it binds (`guests/binding.py`, `bind_check`): the front's 8-byte lanes, the
/// back as lanes in file order, and each opening's sibling count at each level of its tree, by the tie rule.
pub struct Layout {
    pub front_lanes: usize,
    pub lanes: Vec<u64>,
    pub levels: Vec<Vec<usize>>,
}

/// One opening's siblings at each level, by the tie rule.
fn level_counts(paths: &[MerklePath]) -> Vec<usize> {
    let paths = distinct(paths);
    let height = paths.first().map_or(0, |path| path.siblings.len());
    let tie = ties(&paths, height);
    let mut counts = vec![0; height];
    for p in 0..paths.len() {
        for (level, count) in counts.iter_mut().enumerate().take(tie[p]) {
            if tie[p + 1..].iter().find(|&&t| t >= level) != Some(&level) {
                *count += 1;
            }
        }
    }
    counts
}

/// The bytes the batch node's binding reaches: `BIND_MAX_BLOCKS` blocks of 4,096 (`guests/binding.py`). Every proof
/// inside the caps and every upload the contract takes fits, so no batch that can be posted is one no node can judge.
pub const MAX_BOUND_BYTES: usize = 128 * 4096;
const _: () = assert!(super::caps::PROOF_BYTES <= MAX_BOUND_BYTES);

/// The layout of `proof`, whose replay is `read`, or `None` if its back is not the one the tie rule rebuilds.
pub fn layout(read: &Read, proof: &[u8]) -> Option<Layout> {
    let front = front_bytes(read);
    let back = back_by_ties(read, proof)?;
    (back == proof[front..] && back.len() % 8 == 0).then_some(())?;
    Some(Layout {
        front_lanes: front / 8,
        lanes: back.chunks(8).map(|lane| u64::from_le_bytes(lane.try_into().unwrap())).collect(),
        levels: read.openings.iter().map(|o| level_counts(o)).collect(),
    })
}
