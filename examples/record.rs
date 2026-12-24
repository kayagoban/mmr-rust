//! A small record instead of a leaf list: derive leaves on demand.
use mmr::*;

fn main() {
    // The leaf function: leaf i's hash computed on demand. In a wallet this
    // is one child-key derivation plus one keccak per leaf; here a stand-in
    // derivation keyed by a "stem" secret. Nothing is stored per leaf.
    let stem = {
        let mut b = [0u8; 32];
        b[31] = 1;
        keccak256(&b)
    };
    let leaf_at = |i: Width| -> Hash {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&stem);
        buf[32..40].copy_from_slice(&i.to_be_bytes());
        keccak256(&buf)
    };

    const WIDTH: Width = 8;

    // 1. What was committed and kept: build the tree once, keep the record.
    let data: Vec<Hash> = (1..=WIDTH).map(leaf_at).collect();
    let tree = build_chunk(&data, 0).unwrap();
    let record = (tree.peaks.clone(), tree.root);

    // 2. Later: a proof for one leaf, from the record alone (no leaf list).
    let ordinal = 3;
    let proof = partial_mountain(
        Leaves::Lazy { width: WIDTH, leaf: &leaf_at },
        ordinal,
        Some(&record.0),
    )
    .unwrap();
    let (climbed, _) = climb_up_from_leaf(ordinal, &leaf_at(ordinal), &proof.siblings);
    let bagged = peak_bagging(WIDTH, &[climbed]);
    println!("proof climbs to a peak: {}", climbed == proof.summit_hash);
    println!("re-bagged root == record root: {}", bagged == record.1);
}
