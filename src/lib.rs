//! # mmr — a Merkle Mountain Range in the wanseob/solidity-mmr dialect
//!
//! A Rust port of mmr-js, bit-for-bit compatible with the Solidity library
//! (wanseob/solidity-mmr, MIT, © 2019 Wanseob Lim) and with the JavaScript
//! library it is translated from. See README.md for provenance and dialect
//! notes.
//!
//! ## Shape
//!
//! Position 1 = leaf 1, 2 = leaf 2, 3 = parent of 1+2, 4 = leaf 3, … .
//! Leaves are appended left to right; parents interleave; completed
//! "mountains" are perfect binary trees whose roots are the peaks.
//! `peak_bagging` folds the peaks (and the node count) into the root.
//! Every hash mixes its node position in, so a proof path is
//! self-describing from the leaf ordinal.
//!
//! ## Types
//!
//! * [`Hash`] — a 32-byte value; all hashes in this dialect are keccak256.
//! * [`Pos`] — a node position (1-based, interleaved). Every position and
//!   width fits in a `u64` for any realistic tree (2^64 leaves is a width
//!   no cryptographically useful tree approaches); the JS uses BigInt and
//!   the bounds are checked at every entry point.
//! * [`Width`] — a leaf count, also `u64`.

#![deny(missing_docs)]

/// A 32-byte hash value. All hashes in this dialect are keccak256.
pub type Hash = [u8; 32];

/// A node position (1-based, interleaved) or a leaf count.
pub type Pos = u64;

/// A leaf count (the "width" of a schedule or tree).
pub type Width = u64;

/// A zeroed hash, the placeholder used where "no value" is needed.
pub const ZERO_HASH: Hash = [0u8; 32];

// ---------------------------------------------------------------------------
// Hashing
// ---------------------------------------------------------------------------

/// keccak256 of arbitrary bytes.
#[inline]
pub fn keccak256(data: &[u8]) -> Hash {
    use tiny_keccak::{Hasher, Keccak};
    let mut out = [0u8; 32];
    let mut k = Keccak::v256();
    k.update(data);
    k.finalize(&mut out);
    out
}

/// keccak256(position ++ dataHash) — the leaf hash.
///
/// The position is a `uint256` in the packed encoding: a 32-byte
/// big-endian slot followed by the 32-byte data hash.
#[inline]
pub fn hash_leaf(index: Pos, data_hash: &Hash) -> Hash {
    let mut buf = [0u8; 64];
    buf[24..32].copy_from_slice(&index.to_be_bytes());
    buf[32..].copy_from_slice(data_hash);
    keccak256(&buf)
}

/// keccak256(position ++ left ++ right) — the branch hash.
#[inline]
pub fn hash_branch(index: Pos, left: &Hash, right: &Hash) -> Hash {
    let mut buf = [0u8; 96];
    buf[24..32].copy_from_slice(&index.to_be_bytes());
    buf[32..64].copy_from_slice(left);
    buf[64..96].copy_from_slice(right);
    keccak256(&buf)
}

/// The dialect's root fold: `keccak(size ++ keccak(size ++ peaks))`,
/// where `size = get_size(width)`. The size prefix is a `uint256`, so the
/// width is bound into the root.
pub fn peak_bagging(width: Width, peaks: &[Hash]) -> Hash {
    let size = get_size(width);
    let size_be = u256_be(size);
    let mut inner = Vec::with_capacity(32 + 32 * peaks.len());
    inner.extend_from_slice(&size_be);
    for p in peaks {
        inner.extend_from_slice(p);
    }
    let inner_hash = keccak256(&inner);
    let mut outer = Vec::with_capacity(64);
    outer.extend_from_slice(&size_be);
    outer.extend_from_slice(&inner_hash);
    keccak256(&outer)
}

/// Big-endian 32-byte (uint256) encoding of a `u128`.
#[inline]
fn u256_be(v: u128) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[16..].copy_from_slice(&v.to_be_bytes());
    out
}

// ---------------------------------------------------------------------------
// Structure
// ---------------------------------------------------------------------------

/// Height of the tallest perfect mountain that fits in `size` nodes.
/// Mirrors `MMR.sol:328`.
pub fn mountain_height(size: u128) -> u32 {
    // The Solidity loop: while (1 << height) <= size + height, height++.
    let mut height: u32 = 1;
    while (1u128 << height) <= size + height as u128 {
        height += 1;
    }
    height - 1
}

/// Height of the node at `index`: leaves are 1; a parent is one more than
/// its children. Mirrors `MMR.sol:339`.
pub fn height_at(index: u128) -> u32 {
    // The loop reduces the index by the full subtree size of the previous
    // height (2^h - 1), not by the mountain apex. When the reduced index is
    // at or below the peak, the loop ends.
    let mut reduced = index;
    let mut peak_index: u128 = 0;
    let mut height: u32 = 0;
    while reduced > peak_index {
        reduced -= (1u128 << height) - 1;
        height = mountain_height(reduced);
        peak_index = (1u128 << height) - 1;
    }
    height - (peak_index - reduced) as u32
}

/// `(left, right)` node positions of a parent. The left child is the root
/// of the whole left subtree (`2^(h-1)` back); the right child is the
/// immediately preceding node. Mirrors `MMR.sol:361`.
///
/// Returns `Err("not a parent")` for a leaf position, and for position 0
/// (which has no height). In the JS, `getChildren(0)` returns `[0n, -1n]`
/// through signed BigInt arithmetic, and its caller's "not ready" check
/// skips it; Rust's unsigned positions cannot express `-1n`, so the
/// "no children" case is an error and the caller skips it.
pub fn get_children(index: u128) -> Result<(u128, u128), &'static str> {
    if index == 0 {
        return Err("not a parent");
    }
    let h = height_at(index);
    if h == 0 {
        return Err("not a parent");
    }
    let left = index - (1u128 << (h - 1));
    let right = index - 1;
    if left == right {
        return Err("not a parent");
    }
    Ok((left, right))
}

/// True when `index` is a leaf position (height 1). Mirrors `MMR.sol:355`.
pub fn is_leaf(index: u128) -> bool {
    height_at(index) == 1
}

/// Total node count for a tree holding `width` leaves: `2*width` minus
/// the peak count. Mirrors `MMR.sol:67`.
pub fn get_size(width: Width) -> u128 {
    (width as u128) * 2 - num_of_peaks(width) as u128
}

/// Node position of the leaf with 1-based ordinal `width` — the
/// `leafNode` value a blob carries. Mirrors `MMR.sol:59`.
pub fn get_leaf_index(width: Width) -> u128 {
    if width % 2 == 1 {
        get_size(width)
    } else {
        get_size(width - 1) + 1
    }
}

/// Number of peaks (= popcount of width; each set bit is one mountain).
/// Mirrors `MMR.sol:379`.
pub fn num_of_peaks(width: Width) -> u32 {
    width.count_ones()
}

/// Node positions of all peaks, leftmost first — the contract's own order
/// (walks i = 255 down to 1; the first set bit is the highest mountain),
/// which is also the order a stored `peaks` array is laid out in and the
/// order a proof's `peaks` array must follow. Mirrors `MMR.sol:366`.
///
/// The loop runs to 255 to mirror the contract; a `u64` width has no bits
/// above 64, so widths above 2^64 are outside this port's domain.
pub fn get_peak_indexes(width: Width) -> Vec<u128> {
    let mut out = Vec::new();
    let mut size: u128 = 0;
    for i in (1..=64u32).rev() {
        if (width as u128) & (1u128 << (i - 1)) != 0 {
            size += (1u128 << i) - 1;
            out.push(size);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Sign-time proofs
// ---------------------------------------------------------------------------

/// A partial inclusion proof for one leaf: the leaf's node position, its
/// mountain's summit position and hash, and the sibling path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    /// Node position of the proven leaf.
    pub leaf_position: u128,
    /// Node position of the peak (summit) covering the leaf.
    pub summit_position: u128,
    /// Hash of the summit.
    pub summit_hash: Hash,
    /// Sibling hashes, bottom-up: `siblings[i]` is the sibling at height
    /// `i+1` going up — the contract's `getMerkleProof` order.
    pub siblings: Vec<Hash>,
}

/// How a proof can be built: either from a schedule (the leaf data hash
/// per window ordinal, index 0 = window 1) or from a lazy leaf getter
/// that computes leaf `i`'s data hash on demand, plus the schedule width.
///
/// The lazy form is what keeps memory O(1): the schedule is never
/// materialised; only the leaves of the target's mountain are derived.
pub enum Leaves<'a> {
    /// A materialised schedule: `data[i]` is leaf `i+1`'s data hash.
    Schedule(&'a [Hash]),
    /// A lazy getter: `leaf(i)` returns leaf `i+1`'s data hash, and
    /// `width` is the schedule's total leaf count.
    Lazy {
        /// The width of the schedule, in leaves.
        width: Width,
        /// The leaf getter.
        leaf: &'a dyn Fn(Width) -> Hash,
    },
}

/// The proof producer. Rebuilds only the mountain containing `ordinal`
/// (a 1-based window ordinal) and walks its summit down to the leaf,
/// collecting the sibling path in the contract's order. No full tree is
/// built and the root is not consulted.
///
/// Returns an error instead of a proof that would fail later when:
///   * `ordinal` is outside the schedule;
///   * `peaks` has the wrong length for the schedule width;
///   * the recomputed summit differs from the stored peak.
///
/// That last check is the integrity guard: a corrupt schedule record or a
/// stale peaks array surfaces as an error at sign time, never as a
/// silent revert at verify time.
///
/// Memory: the mountain covering `ordinal` has `h` levels and `2^(h-1)`
/// leaves; the fold allocates a dense `Vec<Hash>` for those nodes (one
/// slot per position in `lo..=p`), so the peak allocation is
/// `(2^h - 1) * 32` bytes — for a 2^21-leaf mountain that is ~64 MB, the
/// same order as the JS Map it replaces. The lazy form avoids the
/// schedule array itself; it does not avoid the mountain fold.
pub fn partial_mountain(
    leaves: Leaves<'_>,
    ordinal: Width,
    peaks: Option<&[Hash]>,
) -> Result<Proof, String> {
    let width = match leaves {
        Leaves::Schedule(data) => data.len() as Width,
        Leaves::Lazy { width, .. } => width,
    };
    if ordinal < 1 || ordinal > width {
        return Err("ordinal out of schedule".into());
    }
    let peak_indexes = get_peak_indexes(width);
    if let Some(p) = peaks {
        if p.len() != peak_indexes.len() {
            return Err("stored peaks do not match schedule width".into());
        }
    }

    // which peak covers `ordinal`, and how many leaves sit to the left of it
    let mut summit_idx: Option<usize> = None;
    let mut leaves_before: Width = 0;
    for (i, &p) in peak_indexes.iter().enumerate() {
        let h = height_at(p);
        let span_leaves = 1u64 << (h - 1);
        if leaves_before + span_leaves >= ordinal {
            summit_idx = Some(i);
            break;
        }
        leaves_before += span_leaves;
    }
    let summit_idx = summit_idx.ok_or_else(|| "no peak covers ordinal".to_string())?;
    let p = peak_indexes[summit_idx];
    let h = height_at(p);
    // first position in the mountain: p - 2^h + 1, evaluated as (p + 1) - 2^h
    let lo = (p + 1) - (1u128 << h);

    // the leaf getter: a schedule slice or the lazy closure
    let leaf = |i: Width| -> Hash {
        match &leaves {
            Leaves::Schedule(data) => data[(i - 1) as usize],
            Leaves::Lazy { leaf, .. } => leaf(i),
        }
    };

    // the mountain's nodes, dense: index 0 is position lo, index (p - lo)
    // is the summit. A dense vector replaces the JS Map: the mountain's
    // positions are contiguous, so no hashing is needed to look a child up.
    let span = (p - lo + 1) as usize;
    let mut node: Vec<Option<Hash>> = vec![None; span];
    let index_of = |pos: u128| (pos - lo) as usize;

    // leaves of the mountain, left to right: ordinals leaves_before+1 ..
    // leaves_before + 2^(h-1)
    for k in 0..(1u64 << (h - 1)) {
        let ord = leaves_before + k + 1;
        let pos = get_leaf_index(ord);
        node[index_of(pos)] = Some(hash_leaf(pos as Pos, &leaf(ord)));
    }

    // fold bottom-up over the mountain: for each position, both children
    // must already be there (the JS "not ready yet" guard). Positions whose
    // children lie below `lo` belong to a neighbouring mountain — the JS
    // visits them but its map lookup fails and it skips them; the dense
    // window must skip them explicitly.
    let mut j = lo;
    while j <= p {
        if height_at(j) != 1 {
            if let Ok((l, r)) = get_children(j) {
                if l >= lo && r <= p {
                    if let (Some(lh), Some(rh)) = (node[index_of(l)], node[index_of(r)]) {
                        node[index_of(j)] = Some(hash_branch(j as Pos, &lh, &rh));
                    }
                }
            }
        }
        j += 1;
    }

    // walk down from the summit collecting the path siblings
    let mut siblings: Vec<Hash> = vec![ZERO_HASH; h as usize - 1];
    {
        let mut cursor = p;
        let mut height = h;
        while cursor != get_leaf_index(ordinal) {
            height -= 1;
            let (l, r) = get_children(cursor).map_err(|e| e.to_string())?;
            if get_leaf_index(ordinal) <= l {
                siblings[height as usize - 1] = node[index_of(r)].unwrap();
                cursor = l;
            } else {
                siblings[height as usize - 1] = node[index_of(l)].unwrap();
                cursor = r;
            }
        }
    }
    let summit_hash = node[index_of(p)].unwrap();
    if let Some(peaks) = peaks {
        let stored = &peaks[summit_idx];
        if &summit_hash != stored {
            return Err(format!(
                "recomputed summit {} != stored peak {}",
                hex_of(&summit_hash),
                hex_of(stored)
            ));
        }
    }
    Ok(Proof {
        leaf_position: get_leaf_index(ordinal),
        summit_position: p,
        summit_hash,
        siblings,
    })
}

/// The independent re-verifier. Hashes up from leaf `leaf_ordinal` using
/// only the `siblings` path — the same arithmetic as the contract's
/// `MMR.inclusionProof`. With correct inputs the walk lands on the peak
/// at its node position.
///
/// The parent of a node is arithmetic: a parent of height `h+1` at position
/// `p` has children `[p - 2^h, p - 1]`, so a node of height `h` at cursor
/// `c` is either the left child (`p = c + 2^h`) or the right child
/// (`p = c + 1`), decided by one height test. O(1) per level.
pub fn climb_up_from_leaf(leaf_ordinal: Width, leaf_data_hash: &Hash, siblings: &[Hash]) -> (Hash, u128) {
    let mut cursor_index = get_leaf_index(leaf_ordinal);
    let mut node = hash_leaf(cursor_index as Pos, leaf_data_hash);
    let mut height: u32 = 1; // we start at the leaf
    for sib in siblings {
        let maybe_left = cursor_index + (1u128 << height);
        let j = if height_at(maybe_left) == height + 1 {
            maybe_left
        } else {
            cursor_index + 1
        };
        let (left, _right) = get_children(j).unwrap();
        if left == cursor_index {
            node = hash_branch(j as Pos, &node, sib);
        } else {
            node = hash_branch(j as Pos, sib, &node);
        }
        cursor_index = j;
        height += 1;
    }
    (node, cursor_index)
}

// ---------------------------------------------------------------------------
// Bulk build
// ---------------------------------------------------------------------------

/// The result of folding a slice of leaves as a standalone tree.
///
/// `hashes` maps a *local* position to its hash (the position arguments —
/// what goes into the hashes — are the global ones, lifted by the shift).
#[derive(Clone, Debug)]
pub struct Chunk {
    /// local node position -> hash (only populated when the caller asked;
    /// see [`build_chunk`]).
    pub hashes: std::collections::HashMap<u128, Hash>,
    /// leaf count
    pub width: Width,
    /// peaks, most significant bit first
    pub peaks: Vec<Hash>,
    /// `peak_bagging(width, peaks)`
    pub root: Hash,
}

/// Fold a slice of leaf data standalone. `shift` = `get_size(prefix_width)`:
/// every position *argument* is shifted into global space; the hash-map
/// *keys* stay local.
///
/// The map is kept for parity with mmr-js's return shape; callers that
/// only need the peaks (the parallel build, the mine) should ignore it.
/// It is the only O(leaves) allocation here.
pub fn build_chunk(leaf_data: &[Hash], shift: u128) -> Result<Chunk, &'static str> {
    let mut hashes: std::collections::HashMap<u128, Hash> = std::collections::HashMap::new();
    let mut width: Width = 0;
    let mut peak_by_bit: [Option<Hash>; 64] = [None; 64];
    for dh in leaf_data {
        width += 1;
        let new_width = width;
        let mut cursor_index = get_leaf_index(new_width);
        let mut cursor_node = hash_leaf((cursor_index + shift) as Pos, dh);
        hashes.insert(cursor_index, cursor_node);
        let mut carried = false;
        for height in 1u32..=64 {
            if carried {
                break;
            }
            let bit_index = (64 - height) as usize;
            let peak_ref = 1u64 << (height - 1);
            let prev_peak_exist = (width - 1) & peak_ref != 0;
            let next_peak_exist = new_width & peak_ref != 0;
            cursor_index += 1;
            if prev_peak_exist {
                cursor_node = hash_branch(
                    (cursor_index + shift) as Pos,
                    peak_by_bit[bit_index].as_ref().unwrap(),
                    &cursor_node,
                );
                hashes.insert(cursor_index, cursor_node);
            }
            if next_peak_exist {
                peak_by_bit[bit_index] = Some(cursor_node);
                carried = true;
            } else {
                peak_by_bit[bit_index] = None;
            }
        }
        if !carried {
            return Err("unfolded leaf");
        }
    }
    let mut peaks = Vec::new();
    for height in (1..=64u32).rev() {
        let bit_index = (64 - height) as usize;
        if let Some(h) = peak_by_bit[bit_index] {
            peaks.push(h);
        }
    }
    let root = peak_bagging(width, &peaks);
    Ok(Chunk {
        hashes,
        width,
        peaks,
        root,
    })
}

/// The result of grafting one chunk onto a running state.
#[derive(Clone, Debug)]
pub struct Merge {
    /// `peak_bagging(new_width, new_peaks)`
    pub new_root: Hash,
    /// the merged leaf count
    pub new_width: Width,
    /// peaks of the merged tree, most significant bit first
    pub new_peaks: Vec<Hash>,
}

/// Graft one chunk onto a running state.
///
/// `width` is the leaf count accumulated so far, `peaks` its peaks (most
/// significant bit first), `summit_hash` the chunk's summit (already
/// shifted into global positions), `chunk_leaves` the chunk's leaf count.
/// The chunk summit plays one oversized leaf in the contract's peak-update
/// loop — the same algebra `SerialRootBuilder.computeRoot` runs per append.
///
/// `base_shift` = `get_size(global leaf offset of the chain's first leaf)`:
/// 0 at the origin, required nonzero for a chain rooted at a nonzero
/// offset. See the README's base-shift section (mmr-js T7).
pub fn merge_state(
    width: Width,
    peaks: &[Hash],
    summit_hash: Hash,
    chunk_leaves: Width,
    base_shift: u128,
) -> Result<Merge, &'static str> {
    let mut peak_map: [Option<Hash>; 64] = [None; 64];
    let mut count = peaks.len() as i64;
    for height in 1u32..=64 {
        let bit_index = (64 - height) as usize;
        let peak_ref = 1u64 << (height - 1);
        if width & peak_ref != 0 {
            count -= 1;
            if count < 0 {
                return Err("invalid number of peaks");
            }
            peak_map[bit_index] = Some(peaks[count as usize]);
        } else {
            peak_map[bit_index] = None;
        }
    }
    if count != 0 {
        return Err("invalid number of peaks");
    }
    let w = width;
    let new_width = w + chunk_leaves;
    let mut cursor_index = get_leaf_index(new_width) + base_shift;
    let mut cursor_node = summit_hash;
    let mut obtained = false;
    for height in 1u32..=64 {
        if obtained {
            break;
        }
        let bit_index = (64 - height) as usize;
        let peak_ref = 1u64 << (height - 1);
        let prev_peak_exist = w & peak_ref != 0;
        let next_peak_exist = new_width & peak_ref != 0;
        cursor_index += 1;
        if prev_peak_exist {
            cursor_node = hash_branch(
                cursor_index as Pos,
                peak_map[bit_index].as_ref().unwrap(),
                &cursor_node,
            );
        }
        if next_peak_exist {
            if !prev_peak_exist {
                peak_map[bit_index] = Some(cursor_node);
            }
            obtained = true;
        } else {
            peak_map[bit_index] = None;
        }
    }
    let mut new_peaks: Vec<Hash> = Vec::new();
    for h in peak_map.iter().flatten() {
        new_peaks.push(*h);
    }
    if new_peaks.len() != num_of_peaks(new_width) as usize {
        return Err("fold emitted wrong peak count");
    }
    Ok(Merge {
        new_root: peak_bagging(new_width, &new_peaks),
        new_width,
        new_peaks,
    })
}

/// Width -> its power-of-two parts, largest first (the binary expansion).
pub fn decompose(width: Width) -> Vec<Width> {
    let mut parts = Vec::new();
    let mut bit: Width = 1;
    let mut n = width;
    while n > 0 {
        if n & bit != 0 {
            parts.insert(0, bit);
            n -= bit;
        }
        bit <<= 1;
    }
    parts
}

/// The full bulk build in one call: decompose the width, fold each part
/// with the appropriate shift, merge the parts in order. Bit-for-bit equal
/// to the incremental append fold over the same leaf order.
pub fn pyramid_fold(leaf_data: &[Hash]) -> Result<Chunk, &'static str> {
    let parts = decompose(leaf_data.len() as Width);
    let mut w: Width = 0;
    let mut peaks: Vec<Hash> = Vec::new();
    let mut off: usize = 0;
    for part in parts {
        let c = get_size(w);
        let chunk = build_chunk(&leaf_data[off..off + part as usize], c)?;
        off += part as usize;
        if w == 0 {
            w = part;
            peaks = chunk.peaks.clone();
        } else {
            let m = merge_state(w, &peaks, chunk.peaks[0], part, 0)?;
            w = m.new_width;
            peaks = m.new_peaks;
        }
    }
    let root = peak_bagging(w, &peaks);
    Ok(Chunk {
        hashes: std::collections::HashMap::new(),
        width: w,
        peaks,
        root,
    })
}

/// Lower-case hex with a 0x prefix — used in error messages.
pub fn hex_of(h: &Hash) -> String {
    let mut s = String::from("0x");
    for b in h {
        s.push_str(&format!("{:02x}", b));
    }
    s
}
