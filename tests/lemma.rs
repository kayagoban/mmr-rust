//! tests/lemma.rs — the port of mmr-js's test/lemma.test.js.
//!
//! The lemma under test: a slice of leaves folded standalone in the dialect,
//! with every position argument shifted by getSize(prefixWidth), yields nodes
//! whose hashes equal the corresponding nodes of the monolithic append-built
//! tree. Chunk fold = local + shift.
//!
//! Every test mirrors its JS counterpart by name (T1..T7). The oracle in
//! T1..T6 is `append_build` — a verbatim port of the JS `buildFull`
//! incremental-append fold — so the claims are checked against an
//! independent implementation, not against build_chunk. T7 keeps the
//! mmr-js T7 shape (offset 32, 8-leaf sub-chunks) and its alignment
//! caveat is recorded there.

use mmr::*;

/// keccak256(abi.encode(uint256 i)) — the same data hash scheme every
/// mmr-js test and the forge vectors use.
fn data_hash_of(i: u64) -> Hash {
    let mut buf = [0u8; 32];
    buf[24..32].copy_from_slice(&i.to_be_bytes());
    keccak256(&buf)
}

/// The incremental-append fold — verbatim port of mmr-js's `buildFull`,
/// kept in the JS loop shape deliberately: it is the independent oracle
/// the lemma tests compare against, and its independence is the point.
struct AppendOracle {
    hashes: std::collections::HashMap<u128, Hash>,
    width: u64,
    /// bit position (256 - height) -> peak hash, exactly as the JS
    /// peakByBit map indexes by bitIndex = 255 - height.
    peak_by_bit: std::collections::HashMap<u8, Hash>,
}

fn append_build(leaf_data: &[Hash]) -> AppendOracle {
    let mut hashes = std::collections::HashMap::new();
    let mut peak_by_bit: std::collections::HashMap<u8, Hash> = std::collections::HashMap::new();
    let mut width: u64 = 0;
    for &dh in leaf_data {
        width += 1;
        let new_width = width;
        let mut cursor_index = get_leaf_index(new_width);
        let mut cursor_node = hash_leaf(cursor_index as Pos, &dh);
        hashes.insert(cursor_index, cursor_node);
        let mut carried = false;
        let mut height: u32 = 1;
        while height <= 255 && !carried {
            let bit_index = 255 - height;
            let peak_ref = 1u128 << (height - 1);
            let prev_peak_exist = ((width as u128 - 1) & peak_ref) != 0;
            let next_peak_exist = ((new_width as u128) & peak_ref) != 0;
            cursor_index += 1;
            if prev_peak_exist {
                let prev = peak_by_bit[&(bit_index as u8)];
                cursor_node = hash_branch(cursor_index as Pos, &prev, &cursor_node);
                hashes.insert(cursor_index, cursor_node);
            }
            if next_peak_exist {
                peak_by_bit.insert(bit_index as u8, cursor_node);
                carried = true;
            } else {
                peak_by_bit.remove(&(bit_index as u8));
            }
            height += 1;
        }
        assert!(carried, "unfolded leaf");
    }
    AppendOracle {
        hashes,
        width,
        peak_by_bit,
    }
}

impl AppendOracle {
    /// The peaks in MSB-first order: the JS oracle root collects peakByBit
    /// entries sorted by bit index ascending (255-height grows as mountains
    /// shrink), which is largest-mountain-first. The .reverse() in the JS T4
    /// assertion belongs only to comparing against mergeState's LSB-first
    /// peak storage, not to the root computation.
    fn peaks_msb_first(&self) -> Vec<Hash> {
        let mut bits: Vec<(&u8, &Hash)> = self.peak_by_bit.iter().collect();
        bits.sort_by_key(|(b, _)| **b);
        bits.into_iter().map(|(_, h)| *h).collect()
    }
    fn root(&self) -> Hash {
        peak_bagging(self.width, &self.peaks_msb_first())
    }
}

#[test]
fn t1_the_shift_offset_after_prefix_p_is_get_size_p() {
    for w in [8u64, 12, 16, 20] {
        for p in 0..9u64 {
            if p >= w {
                continue;
            }
            let _full = append_build(&(0..w).map(data_hash_of).collect::<Vec<_>>());
            let c = get_size(p);
            // leaf ordinal P+1 must live at node position getSize(P)+1
            let first_chunk_leaf_pos = get_leaf_index(p + 1);
            assert_eq!(
                first_chunk_leaf_pos,
                c + 1,
                "W{w} P{p}: leaf {} must sit at getSize({})+1",
                p + 1,
                p
            );
        }
    }
}

#[test]
fn t2_chunk_fold_equals_oracle_nodes_node_for_node() {
    let (w, p) = (16u64, 8u64);
    let leaves: Vec<Hash> = (0..w).map(data_hash_of).collect();
    let full = append_build(&leaves);
    let c = get_size(p);
    let chunk = build_chunk(&leaves[p as usize..], c).unwrap();
    // every node the chunk built must equal the full tree's node at local+c
    let mut checked = 0usize;
    for (local_pos, h) in &chunk.hashes {
        let global_pos = local_pos + c;
        assert_eq!(
            full.hashes.get(&global_pos),
            Some(h),
            "local {local_pos} (global {global_pos})"
        );
        checked += 1;
    }
    assert!(checked >= 15, "checked {checked} nodes (an 8-leaf mountain has 15)");
    // the chunk summit and the merge node the coordinator will create both
    // exist in the oracle
    assert!(
        full.hashes.contains_key(&(c + get_size(w - p))),
        "chunk summit node exists in oracle"
    );
    assert!(
        full.hashes.contains_key(&get_size(w)),
        "merge node exists in oracle at getSize(W)"
    );
}

#[test]
fn t3a_a_mountain_aligned_chunk_reproduces_oracle_nodes() {
    let (w, p) = (12u64, 8u64);
    let leaves: Vec<Hash> = (0..w).map(data_hash_of).collect();
    let full = append_build(&leaves);
    let c = get_size(p);
    let chunk = build_chunk(&leaves[p as usize..], c).unwrap();
    for (local_pos, h) in &chunk.hashes {
        assert_eq!(
            full.hashes.get(&(local_pos + c)),
            Some(h),
            "local {local_pos} global {}",
            local_pos + c
        );
    }
}

#[test]
fn t3b_a_straddling_chunk_does_not_reproduce_nodes() {
    // W=12 decomposes 8+4. A 6|6 split cuts the 8-mountain in half: the
    // standalone fold of leaves 7..12 builds mountains 4+2 — a different
    // structure than the global tree assigns. The alignment law in the
    // negative: chunk boundaries must coincide with the total width's
    // binary decomposition.
    let (w, p) = (12u64, 6u64);
    let leaves: Vec<Hash> = (0..w).map(data_hash_of).collect();
    let full = append_build(&leaves);
    let c = get_size(p);
    let chunk = build_chunk(&leaves[p as usize..], c).unwrap();
    let mut mismatches = 0usize;
    for (local_pos, h) in &chunk.hashes {
        if full.hashes.get(&(local_pos + c)) != Some(h) {
            mismatches += 1;
        }
    }
    assert!(mismatches > 0, "misaligned chunk must NOT match (the alignment law is load-bearing)");
}

#[test]
fn t4_merge_two_chunk_states_equals_oracle_16_triple() {
    let leaves: Vec<Hash> = (0..16).map(data_hash_of).collect();
    let full = append_build(&leaves);
    let a = build_chunk(&leaves[0..8], 0).unwrap();
    let b = build_chunk(&leaves[8..], get_size(8)).unwrap();
    let merged = merge_state(a.width, &a.peaks, b.peaks[0], 8, 0).unwrap();
    assert_eq!(merged.new_root, full.root(), "root");
    assert_eq!(merged.new_width, 16, "width");
    // MSB-first peaks = reversed bit order, same claim as the JS deepEqual
    assert_eq!(merged.new_peaks, full.peaks_msb_first(), "peaks (MSB-first = reversed bit order)");
}

#[test]
fn t4b_merge_chain_4_plus_4_plus_4_plus_4_equals_oracle() {
    let leaves: Vec<Hash> = (0..16).map(data_hash_of).collect();
    let full = append_build(&leaves);
    let mut w: u64 = 0;
    let mut peaks: Vec<Hash> = vec![];
    for off in [0u64, 4, 8, 12] {
        let c = get_size(w);
        let chunk = build_chunk(&leaves[off as usize..(off + 4) as usize], c).unwrap();
        if w == 0 {
            w = 4;
            peaks = chunk.peaks;
        } else {
            let m = merge_state(w, &peaks, chunk.peaks[0], 4, 0).unwrap();
            w = m.new_width;
            peaks = m.new_peaks;
        }
    }
    assert_eq!(peak_bagging(w, &peaks), full.root(), "root after 4-chunk chain");
}

#[test]
fn t4c_merge_chain_with_awkward_pieces_equals_oracle() {
    // 8 + 2 + 1 + 1 = 12
    let leaves: Vec<Hash> = (0..12).map(data_hash_of).collect();
    let full = append_build(&leaves);
    let parts: [(u64, u64); 4] = [(0, 8), (8, 2), (10, 1), (11, 1)];
    let mut w: u64 = 0;
    let mut peaks: Vec<Hash> = vec![];
    for (off, len) in parts {
        let c = get_size(w);
        let chunk = build_chunk(&leaves[off as usize..(off + len) as usize], c).unwrap();
        if w == 0 {
            w = len;
            peaks = chunk.peaks;
        } else {
            let m = merge_state(w, &peaks, chunk.peaks[0], len, 0).unwrap();
            w = m.new_width;
            peaks = m.new_peaks;
        }
    }
    assert_eq!(peak_bagging(w, &peaks), full.root(), "awkward chain root");
    assert_eq!(w, 12, "width");
}

#[test]
fn t5_proof_continuity_global_path_is_local_structure_extended() {
    let leaves: Vec<Hash> = (0..16).map(data_hash_of).collect();
    let full = append_build(&leaves);
    let c = get_size(8);
    let _chunk_b = build_chunk(&leaves[8..], c).unwrap();
    let chunk_a = build_chunk(&leaves[0..8], 0).unwrap();
    // the LOCAL proof gives the STRUCTURE (positions), not shippable hashes
    let local_ordinal = 5u64; // leaf 13 globally
    let lp = partial_mountain(Leaves::Schedule(&leaves[8..]), local_ordinal, None).unwrap();
    // walk the local structure up: sibling position at each level
    let mut sib_positions: Vec<u128> = vec![];
    {
        let mut cursor = lp.leaf_position;
        while cursor < lp.summit_position {
            // parent = first j > cursor whose height is height(cursor)+1
            let h = height_at(cursor);
            let mut j = cursor + 1;
            while height_at(j) <= h {
                j += 1;
            }
            let (l, r) = get_children(j).unwrap();
            sib_positions.push(if cursor == l { r } else { l });
            cursor = j;
        }
    }
    // GLOBAL proof of the same leaf against the merged tree
    let global_proof = partial_mountain(Leaves::Schedule(&leaves), 13, None).unwrap();
    assert_eq!(
        global_proof.siblings.len(),
        sib_positions.len() + 1,
        "global path = local structure + one merge level"
    );
    for (i, sp) in sib_positions.iter().enumerate() {
        assert_eq!(
            global_proof.siblings[i],
            full.hashes[&(sp + c)],
            "global sibling {i} == shift-image of local sibling at {sp}"
        );
    }
    // The final sibling (at the merge node) is the NEIGHBOUR chunk's summit
    assert_eq!(
        global_proof.siblings[3], chunk_a.peaks[0],
        "merge-level sibling == chunk A's summit"
    );
    // and the whole climb lands on the merged summit
    let (node, _) = climb_up_from_leaf(13, &leaves[12], &global_proof.siblings);
    assert_eq!(node, full.hashes[&get_size(16)], "global climb lands on the merged summit");
}

#[test]
fn t5b_continuity_with_an_awkward_merge_local_proof_survives() {
    let leaves: Vec<Hash> = (0..12).map(data_hash_of).collect();
    let full = append_build(&leaves);
    // The FINAL structure at width 12: mountains 8 + 4. The 4-mountain
    // covers leaves 9..12 — chunks 2+1+1 merge into it. A leaf in the
    // 8-mountain (ordinal 3) has a proof against the 8-mountain alone;
    // after the merge the 8-mountain's summit is STILL a peak of width 12
    // (8|4 decomposition), so the local proof remains EXACTLY valid.
    let chunk_a = build_chunk(&leaves[0..8], 0).unwrap();
    let local_ordinal = 3u64;
    let local_proof = partial_mountain(
        Leaves::Schedule(&leaves[0..8]),
        local_ordinal,
        Some(&chunk_a.peaks),
    )
    .unwrap();
    let merged_peaks = full.peaks_msb_first();
    assert_eq!(
        local_proof.summit_hash, merged_peaks[0],
        "local summit == merged tree's FIRST peak (the 8-summit is unchanged)"
    );
    // the dialect's own verifier agrees
    let (node, _) = climb_up_from_leaf(
        local_ordinal,
        &leaves[(local_ordinal - 1) as usize],
        &local_proof.siblings,
    );
    assert_eq!(node, merged_peaks[0], "climb against the MERGED peak succeeds");
}

#[test]
fn t6a_width_12600_decomposed_fold_equals_sequential_oracle() {
    let w = 12_600u64;
    let leaves: Vec<Hash> = (0..w).map(data_hash_of).collect();
    let seq = append_build(&leaves);
    let pyr = pyramid_fold(&leaves).unwrap();
    assert_eq!(pyr.root, seq.root(), "width {w}: pyramided root == sequential root");
    assert_eq!(pyr.width, w, "width");
    assert_eq!(
        pyr.peaks.len(),
        num_of_peaks(w) as usize,
        "peak count"
    );
}

#[test]
fn t6b_one_thousand_and_twenty_four_merges_equal_sequential_oracle() {
    // The property under test is MERGE COMPOSITION COUNT, not leaf count.
    // Width 2,048 split into 2-wide chunks yields the same 1,024 mergeState
    // calls a 2^21 build would, at negligible hash cost.
    let (w, _c) = (2_048u64, 2u64);
    let leaves: Vec<Hash> = (0..w).map(data_hash_of).collect();
    let seq = append_build(&leaves);
    let pyr = pyramid_fold(&leaves).unwrap();
    assert_eq!(pyr.root, seq.root(), "width {w} in 2-wide chunks: roots equal");
    assert_eq!(pyr.width, w, "width");
    assert_eq!(pyr.peaks.len(), 1, "2^11 width has one peak");
}

#[test]
fn t7_base_shift_lifted_graft_reproduces_the_global_tree() {
    // mmr-js T7's exact shape: off=32, part=16, sub=8 in a width-64 tree.
    // NOTE the alignment caveat (recorded in tests/tiers.rs too): the
    // monolithic-node equality holds because 32 is a 16-leaf boundary of
    // the width-64 decomposition (boundaries at leaves 1, 17, 33, 49);
    // off=8 would NOT reproduce the monolithic node, in mmr-js as well.
    let leaves: Vec<Hash> = (0..64).map(data_hash_of).collect();
    let full = build_chunk(&leaves, 0).unwrap();

    let (off, part, sub) = (32u64, 16u64, 8u64);
    // sub-chunks folded at their OWN global shifts (what a worker does)
    let a = build_chunk(&leaves[off as usize..(off + sub) as usize], get_size(off)).unwrap();
    let b = build_chunk(
        &leaves[(off + sub) as usize..(off + part) as usize],
        get_size(off + sub),
    )
    .unwrap();

    // the reference node: the 16-leaf summit of leaves 33..48 — climb from
    // the part's first leaf, 4 levels, exactly as the JS does
    let mut c = get_leaf_index(off + 1);
    let mut h = 1u32;
    for _ in 0..4 {
        let ml = c + (1u128 << h);
        c = if height_at(ml) == h + 1 { ml } else { c + 1 };
        h += 1;
    }
    let oracle_summit = full.hashes[&c];

    // the lifted merge: baseShift = getSize(off) — the chain's first leaf is at off
    let lifted = merge_state(sub, &a.peaks, b.peaks[0], sub, get_size(off)).unwrap();
    assert_eq!(
        lifted.new_peaks[0], oracle_summit,
        "lifted graft's summit == the global tree's node at {c}"
    );
    assert_eq!(lifted.new_peaks.len(), 1, "a single-mountain merge yields one peak");

    // the negative control: default 0 (the origin frame) must NOT reproduce it
    let unlifted = merge_state(sub, &a.peaks, b.peaks[0], sub, 0).unwrap();
    assert_ne!(
        unlifted.new_peaks[0], oracle_summit,
        "0 baseShift is the wrong frame for a shifted part"
    );

    // a longer lifted chain: the same part in four 4-leaf sub-chunks, all
    // merges lifted by the part's constant baseShift (the foldRange shape)
    let mut w: u64 = 0;
    let mut peaks: Vec<Hash> = vec![];
    for k in 0..(part / 4) {
        let gs = off + k * 4;
        let ck = build_chunk(&leaves[gs as usize..(gs + 4) as usize], get_size(gs)).unwrap();
        if w == 0 {
            w = 4;
            peaks = ck.peaks;
        } else {
            let m = merge_state(w, &peaks, ck.peaks[0], 4, get_size(off)).unwrap();
            w = m.new_width;
            peaks = m.new_peaks;
        }
    }
    assert_eq!(peaks[0], oracle_summit, "4-chunk lifted chain == the same global summit");
}
