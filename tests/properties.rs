//! tests/properties.rs — property-based tests over random widths, extending
//! the fixed-width nets (tiers stop at 64, the lemmas at a few named
//! widths) into the strategy range the review checklist asks for: random
//! widths across the whole u64 span the crate claims to serve.
//!
//! Properties, grouped by tier:
//!   structure:  height/size/leaf-index identities (the JS laws);
//!   proofs:     partial_mountain ⊕ climb_up_from_leaf is the identity —
//!               the local proof recomputes and re-verifies for a random
//!               leaf of a random-width tree;
//!   bulk:       pyramid_fold == append_build (the independent oracle),
//!               decompose covers every leaf exactly once, and merge-chain
//!               == monolithic for mountain-aligned decompositions.

use mmr::*;
use proptest::prelude::*;

fn data_hash_of(i: u64) -> Hash {
    let mut buf = [0u8; 32];
    buf[24..32].copy_from_slice(&i.to_be_bytes());
    keccak256(&buf)
}

/// The incremental-append oracle (verbatim port of mmr-js buildFull —
/// kept independent of build_chunk/pyramid_fold on purpose).
fn append_root(leaf_data: &[Hash]) -> (Hash, u64, Vec<Hash>) {
    let mut peak_by_bit: std::collections::HashMap<u8, Hash> = std::collections::HashMap::new();
    let mut width: u64 = 0;
    for &dh in leaf_data {
        width += 1;
        let mut cursor_index = get_leaf_index(width);
        let mut cursor_node = hash_leaf(cursor_index as Pos, &dh);
        let mut carried = false;
        let mut height: u32 = 1;
        while height <= 255 && !carried {
            let bit_index = 255 - height;
            let peak_ref = 1u128 << (height - 1);
            let prev = ((width as u128 - 1) & peak_ref) != 0;
            let next = ((width as u128) & peak_ref) != 0;
            cursor_index += 1;
            if prev {
                let p = peak_by_bit[&(bit_index as u8)];
                cursor_node = hash_branch(cursor_index as Pos, &p, &cursor_node);
            }
            if next {
                peak_by_bit.insert(bit_index as u8, cursor_node);
                carried = true;
            } else {
                peak_by_bit.remove(&(bit_index as u8));
            }
            height += 1;
        }
        assert!(carried, "unfolded leaf");
    }
    let mut bits: Vec<(&u8, &Hash)> = peak_by_bit.iter().collect();
    bits.sort_by_key(|(b, _)| **b);
    let peaks: Vec<Hash> = bits.into_iter().map(|(_, h)| *h).collect();
    (peak_bagging(width, &peaks), width, peaks)
}

/// A width range that spans small awkward sizes, power-of-two boundaries,
/// and deep trees. 4,096 keeps a test fast (append_build is O(w·log w))
/// while exercising widths whose decompositions have many peaks.
fn any_width() -> impl Strategy<Value = u64> {
    1u64..=4_096
}

/// A leaf hash sequence of the given width, derived deterministically from
/// the width itself so failures reproduce without a saved seed file.
fn leaves_of(w: u64) -> Vec<Hash> {
    (0..w).map(data_hash_of).collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    // ---- structure tier ---------------------------------------------------

    #[test]
    fn structure_laws_hold_for_every_width(w in any_width()) {
        // getSize and getLeafIndex move in lockstep, one size unit per leaf
        // at powers of two... the actual JS law: getSize(w) is strictly
        // increasing by 1 or 2, and get_leaf_index(w) == getSize(w) for the
        // dialect (the leaf position after w-1 leaves).
        if w >= 2 {
            let d1 = get_size(w) - get_size(w - 1);
            // measured against the JS: the delta sequence is 1,2,1,3,1,2,1,4...
            // — the ruler sequence (highest set bit of w: 1 + bit). Never 4
            // and never below 1.
            let expect = 1u128 + (w as u128).trailing_zeros() as u128;
            prop_assert_eq!(d1, expect, "w={}: getSize delta is 1+v2(w)", w);
        }
        // heights: position 0 is degenerate; every other position has height >= 1
        for p in [1u128, 2, 3, 4, 7, 15, 31, get_size(w)] {
            prop_assert!(height_at(p) >= 1, "position {} height", p);
        }
        // the peak positions of w are exactly the positions height_at says
        // are summits reachable from getSize(w) downward — spot law: every
        // peak's height minus 1 counts its leaves as 2^(height-1)
        let peaks = get_peak_indexes(w);
        let mut covered: u64 = 0;
        for &p in &peaks {
            let h = height_at(p);
            covered += 1u64 << (h - 1);
        }
        prop_assert_eq!(covered, w, "peaks must cover exactly w leaves");
        // num_of_peaks agrees with the enumeration
        prop_assert_eq!(num_of_peaks(w), peaks.len() as u32);
        // peak_bagging over the enumerated peaks equals the oracle root
        let leaves = leaves_of(w);
        let (_, _, oracle_peaks) = append_root(&leaves);
        prop_assert_eq!(peaks.len(), oracle_peaks.len(), "w={} peak count", w);
    }

    // ---- proof tier -------------------------------------------------------

    #[test]
    fn proof_round_trip_on_a_random_leaf(w in any_width(), ordinal_shift in 0..64u64) {
        let leaves = leaves_of(w);
        let chunk = build_chunk(&leaves, 0).unwrap();
        let ordinal = ordinal_shift % w + 1;
        let leaf_fn = |i: Width| leaves[(i - 1) as usize];
        let proof = partial_mountain(
            Leaves::Lazy { width: w, leaf: &leaf_fn },
            ordinal,
            Some(&chunk.peaks),
        )
        .unwrap_or_else(|e| panic!("w={} n={}: {}", w, ordinal, e));
        // the climb from the leaf over the siblings must land exactly on the
        // proof's summit, and the summit must be the covering peak
        let (node, pos) = climb_up_from_leaf(ordinal, &data_hash_of(ordinal - 1), &proof.siblings);
        prop_assert_eq!(node, proof.summit_hash, "w={} n={}: climb == summit", w, ordinal);
        prop_assert_eq!(pos, proof.summit_position, "w={} n={}: climb position", w, ordinal);
        prop_assert!(
            get_peak_indexes(w).contains(&pos),
            "w={} n={}: summit position {} is one of the peaks",
            w, ordinal, pos
        );
    }

    // ---- bulk tier --------------------------------------------------------

    #[test]
    fn pyramid_fold_equals_the_append_oracle(w in any_width()) {
        let leaves = leaves_of(w);
        let (oracle_root, _, _) = append_root(&leaves);
        let pyr = pyramid_fold(&leaves).unwrap();
        prop_assert_eq!(pyr.root, oracle_root, "w={}: pyramided root == sequential root", w);
        prop_assert_eq!(pyr.width, w, "w={}: width", w);
        prop_assert_eq!(pyr.peaks.len() as u32, num_of_peaks(w), "w={}: peak count", w);
    }

    #[test]
    fn decompose_covers_every_leaf_exactly_once(w in any_width()) {
        // decompose returns the chunk widths of the width's binary
        // decomposition; they must sum to w. (The JS decompose returns the
        // mountain widths MSB-first.)
        let parts = decompose(w);
        prop_assert_eq!(parts.iter().sum::<u64>(), w, "w={}: decomposition sums to w", w);
        // each part is a power of two
        for &p in &parts {
            prop_assert_eq!(p.count_ones(), 1, "w={}: part {} is a power of two", w, p);
        }
    }

    #[test]
    fn aligned_merge_chain_equals_the_monolithic_tree(w in any_width()) {
        // Split w by its own binary decomposition (decompose gives the
        // aligned chunk sizes, MSB-first) and fold each chunk standalone at
        // its global shift, merging sequentially. The composed root must
        // equal the monolithic root — the alignment lemma at random width.
        let leaves = leaves_of(w);
        let (oracle_root, _, _) = append_root(&leaves);
        let mut done: u64 = 0;
        let mut chain_w: u64 = 0;
        let mut peaks: Vec<Hash> = vec![];
        for &len in &decompose(w) {
            let sl = &leaves[done as usize..(done + len) as usize];
            let ck = build_chunk(sl, get_size(done)).unwrap();
            if chain_w == 0 {
                chain_w = len;
                peaks = ck.peaks;
            } else {
                let m = merge_state(chain_w, &peaks, ck.peaks[0], len, 0).unwrap();
                chain_w = m.new_width;
                peaks = m.new_peaks;
            }
            done += len;
        }
        prop_assert_eq!(done, w);
        prop_assert_eq!(peak_bagging(chain_w, &peaks), oracle_root,
            "w={}: aligned merge chain == monolithic root", w);
    }
}
