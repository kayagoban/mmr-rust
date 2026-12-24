//! The bit-for-bit pin: the dialect reproduces the Solidity library's
//! output exactly, across all exported widths.
//!
//! Vector shape: `{ width, peaks, root, size, leafNodeIndexes, leaves }`
//! where `leaves[i] = { ordinal, node, siblings }` is the proof the
//! Solidity exporter produced.

use mmr::*;
use serde_json::Value;

fn vectors() -> Vec<Value> {
    let raw = std::fs::read_to_string("vectors/forge-vectors.json").expect("vectors file");
    serde_json::from_str(&raw).expect("vectors json")
}

fn hex_hash(s: &str) -> Hash {
    let h = s.strip_prefix("0x").unwrap_or(s);
    let bytes = hex::decode(h).expect("hex");
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

fn data_hash_of(i: u64) -> Hash {
    // keccak256(abi.encode(uint256 i))
    let mut buf = [0u8; 32];
    buf[24..32].copy_from_slice(&i.to_be_bytes());
    keccak256(&buf)
}

#[test]
fn vectors_cover_the_awkward_widths() {
    let v = vectors();
    assert!(v.len() >= 11);
    let widths: Vec<u64> = v.iter().map(|e| e["width"].as_u64().unwrap()).collect();
    for w in [5, 6, 7] {
        assert!(widths.contains(&w), "width {} missing", w);
    }
}

#[test]
fn every_width_matches_solidity_bit_for_bit() {
    for v in vectors() {
        let width = v["width"].as_u64().unwrap();
        let peaks: Vec<Hash> = v["peaks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| hex_hash(p.as_str().unwrap()))
            .collect();
        let root = hex_hash(v["root"].as_str().unwrap());
        let size = v["size"].as_u64().unwrap();

        assert_eq!(get_size(width) as u64, size, "width {}: size", width);
        assert_eq!(
            num_of_peaks(width) as usize,
            peaks.len(),
            "width {}: npeaks",
            width
        );
        assert_eq!(
            peak_bagging(width, &peaks),
            root,
            "width {}: peakBagging(root) == vector root",
            width
        );

        let data: Vec<Hash> = (0..width).map(data_hash_of).collect();
        let leaf_node_indexes: Vec<u64> = v["leafNodeIndexes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_u64().unwrap())
            .collect();
        for expected in v["leaves"].as_array().unwrap() {
            let n = expected["ordinal"].as_u64().unwrap();
            let proof =
                partial_mountain(Leaves::Schedule(&data), n, Some(&peaks)).unwrap();
            assert_eq!(
                proof.leaf_position as u64,
                expected["node"].as_u64().unwrap(),
                "width {} leaf {}: node",
                width,
                n
            );
            assert_eq!(
                proof.leaf_position as u64,
                leaf_node_indexes[(n - 1) as usize],
                "width {} leaf {}: leafNodeIndex",
                width,
                n
            );
            assert!(peaks.contains(&proof.summit_hash));
            let exp_sib: Vec<Hash> = expected["siblings"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| hex_hash(s.as_str().unwrap()))
                .collect();
            assert_eq!(
                proof.siblings, exp_sib,
                "width {} leaf {}: siblings field-for-field",
                width, n
            );
            // the independent re-verifier climbs the same path to the same peak
            let (climbed, pos) =
                climb_up_from_leaf(n, &data[(n - 1) as usize], &proof.siblings);
            assert_eq!(
                climbed, proof.summit_hash,
                "width {} leaf {}: climb == summit",
                width, n
            );
            assert_eq!(
                pos, proof.summit_position,
                "width {} leaf {}: climb position",
                width, n
            );
        }
    }
}

#[test]
fn a_corrupt_schedule_is_refused_not_silently_proven() {
    let v = vectors()
        .into_iter()
        .find(|e| e["width"].as_u64() == Some(3))
        .unwrap();
    let peaks: Vec<Hash> = v["peaks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| hex_hash(p.as_str().unwrap()))
        .collect();
    let good: Vec<Hash> = (0..3).map(data_hash_of).collect();
    assert!(partial_mountain(Leaves::Schedule(&good), 1, Some(&peaks)).is_ok());
    let mut bad = good.clone();
    bad[0][31] ^= 1;
    let err = partial_mountain(Leaves::Schedule(&bad), 1, Some(&peaks)).unwrap_err();
    assert!(
        err.contains("recomputed summit"),
        "corruption must refuse: {}",
        err
    );
    // an out-of-schedule ordinal is refused before any work
    assert!(partial_mountain(Leaves::Schedule(&good), 4, Some(&peaks)).is_err());
    // a wrong-length peaks array is refused
    assert!(partial_mountain(Leaves::Schedule(&good), 1, Some(&peaks[..0])).is_err());
}

#[test]
fn the_lazy_leaf_getter_matches_the_materialised_schedule() {
    // Same proof from the lazy form (derived on demand) as from the array.
    let width = 7u64;
    let data: Vec<Hash> = (1..=width).map(data_hash_of).collect();
    let peaks = {
        let c = build_chunk(&data, 0).unwrap();
        c.peaks
    };
    let lazy = |i: u64| data_hash_of(i);
    let a = partial_mountain(Leaves::Schedule(&data), 5, Some(&peaks)).unwrap();
    let b = partial_mountain(
        Leaves::Lazy {
            width,
            leaf: &lazy,
        },
        5,
        Some(&peaks),
    )
    .unwrap();
    assert_eq!(a, b);
}
