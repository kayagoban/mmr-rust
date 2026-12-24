//! Tier-by-tier differential tests against mmr-js (the oracle dump in
//! vectors/oracle-tiers.json). Tier 1 = hashing, tier 2 = structure.
//! Bottom-up: a tier may only be trusted once the one below it passes.

use mmr::*;
use serde_json::Value;

fn oracle() -> Value {
    let raw = std::fs::read_to_string("vectors/oracle-tiers.json").expect("oracle file");
    serde_json::from_str(&raw).expect("oracle json")
}

fn hx(s: &str) -> Hash {
    let b = hex::decode(s.strip_prefix("0x").unwrap_or(s)).expect("hex");
    let mut out = [0u8; 32];
    out.copy_from_slice(&b);
    out
}

fn dh(i: u64) -> Hash {
    // the oracle's data hash: keccak256(abi.encode(uint256 i))
    let mut buf = [0u8; 32];
    buf[24..32].copy_from_slice(&i.to_be_bytes());
    keccak256(&buf)
}

#[test]
fn tier1_hash_functions_match_the_js_library() {
    let o = oracle();
    for (p, h) in o["hashLeaf"].as_object().unwrap() {
        let pos: u64 = p.parse().unwrap();
        let data = dh(pos); // the oracle hashed dh(p) at position p
        assert_eq!(
            hash_leaf(pos, &data),
            hx(h.as_str().unwrap()),
            "hashLeaf position {}",
            pos
        );
    }
    for (p, h) in o["hashBranch"].as_object().unwrap() {
        let pos: u64 = p.parse().unwrap();
        assert_eq!(
            hash_branch(pos, &dh(pos), &dh(pos + 1)),
            hx(h.as_str().unwrap()),
            "hashBranch position {}",
            pos
        );
    }
    for (w, h) in o["peakBagging"].as_object().unwrap() {
        let width: u64 = w.parse().unwrap();
        let n = num_of_peaks(width);
        let peaks: Vec<Hash> = (0..n).map(|_| dh(width * 1000 + 1)).collect();
        assert_eq!(
            peak_bagging(width, &peaks),
            hx(h.as_str().unwrap()),
            "peakBagging width {} ({} identical peaks)",
            width,
            n
        );
    }
}

#[test]
fn tier2_structure_functions_match_the_js_library() {
    let o = oracle();
    for (i, h) in o["heightAt"].as_object().unwrap() {
        let idx: u64 = i.parse().unwrap();
        assert_eq!(
            height_at(idx as u128),
            h.as_u64().unwrap() as u32,
            "heightAt {}",
            idx
        );
    }
    for (w, s) in o["getSize"].as_object().unwrap() {
        let width: u64 = w.parse().unwrap();
        assert_eq!(
            get_size(width),
            s.as_str().unwrap().parse::<u128>().unwrap(),
            "getSize {}",
            width
        );
    }
    for (w, s) in o["getLeafIndex"].as_object().unwrap() {
        let width: u64 = w.parse().unwrap();
        assert_eq!(
            get_leaf_index(width),
            s.as_str().unwrap().parse::<u128>().unwrap(),
            "getLeafIndex {}",
            width
        );
    }
    for (w, arr) in o["getPeakIndexes"].as_object().unwrap() {
        let width: u64 = w.parse().unwrap();
        let expect: Vec<u128> = arr
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().parse().unwrap())
            .collect();
        assert_eq!(get_peak_indexes(width), expect, "getPeakIndexes {}", width);
    }
}

#[test]
fn tier3_partial_mountain_matches_the_js_library() {
    // One JS proof per (width, ordinal) for widths 1..64: fields must agree
    // field-for-field, and the Rust climb must re-verify each path.
    let entries: Vec<Value> =
        serde_json::from_str(&std::fs::read_to_string("vectors/oracle-proofs.json").unwrap())
            .unwrap();
    let mut cur_w = 0u64;
    let mut data: Vec<Hash> = Vec::new();
    for e in &entries {
        let w = e["w"].as_u64().unwrap();
        if w != cur_w {
            data = (0..w).map(dh).collect();
            cur_w = w;
        }
        let n = e["n"].as_u64().unwrap();
        // the JS proof was made against buildChunk's peaks; rebuild them
        let peaks = build_chunk(&data, 0).unwrap().peaks;
        let p = partial_mountain(Leaves::Schedule(&data), n, Some(&peaks))
            .unwrap_or_else(|err| panic!("w{} n{}: Rust refused: {}", w, n, err));
        assert_eq!(
            p.leaf_position as u64,
            e["leafPosition"].as_str().unwrap().parse::<u64>().unwrap(),
            "w{} n{}: leafPosition",
            w,
            n
        );
        assert_eq!(
            p.summit_position as u64,
            e["summitPosition"].as_str().unwrap().parse::<u64>().unwrap(),
            "w{} n{}: summitPosition",
            w,
            n
        );
        assert_eq!(
            p.summit_hash,
            hx(e["summitHash"].as_str().unwrap()),
            "w{} n{}: summitHash",
            w,
            n
        );
        let sibs: Vec<Hash> = e["siblings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| hx(s.as_str().unwrap()))
            .collect();
        assert_eq!(p.siblings, sibs, "w{} n{}: siblings", w, n);
        let (climbed, pos) = climb_up_from_leaf(n, &data[(n - 1) as usize], &p.siblings);
        assert_eq!(climbed, p.summit_hash, "w{} n{}: climb", w, n);
        assert_eq!(pos, p.summit_position, "w{} n{}: climb position", w, n);
    }
}

#[test]
fn tier4_bulk_build_matches_the_js_library() {
    // (a) buildChunk and pyramidFold for widths 1..64: peaks and root agree.
    let o: Value = serde_json::from_str(
        &std::fs::read_to_string("vectors/oracle-bulk.json").unwrap(),
    )
    .unwrap();
    for (e, ro) in o["buildChunk"].as_array().unwrap().iter().zip(
        o["pyramidFold"].as_array().unwrap().iter(),
    ) {
        let w = e["w"].as_u64().unwrap();
        let data: Vec<Hash> = (0..w).map(dh).collect();
        let c = build_chunk(&data, 0).unwrap();
        let expect_peaks: Vec<Hash> = e["peaks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| hx(x.as_str().unwrap()))
            .collect();
        assert_eq!(c.peaks, expect_peaks, "buildChunk w{}: peaks", w);
        assert_eq!(c.root, hx(e["root"].as_str().unwrap()), "buildChunk w{}: root", w);
        assert_eq!(c.width, e["width"].as_str().unwrap().parse::<u64>().unwrap(), "buildChunk w{}: width", w);
        // pyramidFold must equal buildChunk bit for bit
        let pf = pyramid_fold(&data).unwrap();
        assert_eq!(pf.peaks, expect_peaks, "pyramidFold w{}: peaks", w);
        assert_eq!(pf.root, hx(ro["root"].as_str().unwrap()), "pyramidFold w{}: root", w);
        assert_eq!(pf.root, c.root, "pyramidFold w{} == buildChunk w{}", w, w);
    }

    // (b) mergeState chains at nonzero offsets — the base-shift shape
    //     (mmr-js lemma.test.js T7). Three claims:
    //       1. a lifted merge's single peak == the monolithic tree's node at
    //          the same range (climbed from the part's first leaf);
    //       2. the unlifted merge (0n) does NOT reproduce it — the lift is
    //          load-bearing;
    //       3. an extended lifted chain reproduces the JS's chain state
    //          state-for-state (whatever frame those peaks live in — the JS
    //          dump is the oracle there, as in T7's extended probe).
    let leaves64: Vec<Hash> = (0..64).map(dh).collect();
    let full = build_chunk(&leaves64, 0).unwrap();
    for e in o["merges"].as_array().unwrap() {
        let off = e["off"].as_u64().unwrap();
        let g = |s: &str| hx(s);
        let sub = e["sub"].as_u64().unwrap();
        let a = build_chunk(&leaves64[off as usize..(off + sub) as usize], get_size(off)).unwrap();
        let b = build_chunk(
            &leaves64[(off + sub) as usize..(off + 2 * sub) as usize],
            get_size(off + sub),
        )
        .unwrap();
        let lifted = merge_state(sub, &a.peaks, b.peaks[0], sub, get_size(off)).unwrap();

        // claim 1: summit == the monolithic tree's node above the part's first leaf
        let mut c = get_leaf_index(off + 1);
        let mut h = 1u32;
        for _ in 0..4 {
            let ml = c + (1u128 << h);
            c = if height_at(ml) == h + 1 { ml } else { c + 1 };
            h += 1;
        }
        let oracle_summit = hx(e["oracleSummit"].as_str().unwrap());
        // Cross-check against our own full build's internal node: full.hashes
        // is exposed; look the position up.
        //
        // THE ALIGNMENT CAVEAT (found by differential testing here): the
        // "lifted summit == monolithic node" claim holds only when the part
        // starts on a boundary of the total width's binary decomposition
        // (width 64: 16-leaf boundaries at leaves 1, 17, 33, 49 — so offsets
        // 16 and 32 qualify; offset 8 does not, and mmr-js agrees: its own
        // lifted merge at off 8 differs from the monolithic node). Claim 1 is
        // therefore asserted only for aligned offsets; every other value is
        // pinned as JS parity (the dump), which is the port's actual contract.
        let aligned = (off + 1).count_ones() == 1 && (off >= sub);
        if aligned {
            assert_eq!(
                full.hashes.get(&c),
                Some(&oracle_summit),
                "off {}: the climbed position holds the summit in the full tree",
                off
            );
            assert_eq!(
                lifted.new_peaks[0], oracle_summit,
                "off {}: lifted summit == monolithic summit",
                off
            );
        }
        // JS parity at every offset (the dump carries the JS's own lifted
        // value under liftedPeaks).
        assert_eq!(
            lifted.new_peaks,
            e["liftedPeaks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| g(x.as_str().unwrap()))
                .collect::<Vec<_>>(),
            "off {}: lifted state == JS lifted state",
            off
        );
        assert_eq!(lifted.new_peaks.len(), 1, "off {}: one peak", off);

        // claim 2: the unlifted merge does not reproduce the summit
        let unlifted = merge_state(sub, &a.peaks, b.peaks[0], sub, 0).unwrap();
        assert_ne!(
            unlifted.new_peaks[0], oracle_summit,
            "off {}: 0n baseShift must not reproduce the summit",
            off
        );
        assert_eq!(
            unlifted.new_peaks,
            e["unliftedPeaks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| g(x.as_str().unwrap()))
                .collect::<Vec<_>>(),
            "off {}: unlifted state == JS unlifted state",
            off
        );

        // claim 3: the extended chain matches the JS state-for-state
        let mut w = lifted.new_width;
        let mut peaks = lifted.new_peaks.clone();
        for (k, s) in ((off + 2 * sub)..(off + 4 * sub)).step_by(4).enumerate() {
            let ck = build_chunk(&leaves64[s as usize..(s + 4) as usize], get_size(s)).unwrap();
            let mm = merge_state(w, &peaks, ck.peaks[0], 4, get_size(off)).unwrap();
            w = mm.new_width;
            peaks = mm.new_peaks;
            let ext_e = &e["ext"][k + 1];
            assert_eq!(
                w,
                ext_e["w"].as_str().unwrap().parse::<u64>().unwrap(),
                "off {}: ext chain width step {}",
                off,
                k
            );
            let expect_peaks: Vec<Hash> = ext_e["peaks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| g(x.as_str().unwrap()))
                .collect();
            assert_eq!(peaks, expect_peaks, "off {}: ext chain peaks step {}", off, k);
        }
        assert_eq!(
            peak_bagging(w, &peaks),
            hx(e["extRoot"].as_str().unwrap()),
            "off {}: ext chain root == JS ext root",
            off
        );
    }
}
