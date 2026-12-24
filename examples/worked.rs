//! A worked example: commit, prove, verify.
use mmr::*;

fn data_hash_of(s: &str) -> Hash {
    let mut buf = [0u8; 32];
    buf[..s.len()].copy_from_slice(s.as_bytes());
    keccak256(&buf)
}

fn main() {
    // 1. Four leaves of data, hashed as the dialect expects: the leaf input
    //    is a 32-byte hash (the library adds the last keccak round itself).
    let data: Vec<Hash> = ["alice", "bob", "carol", "dave"]
        .iter()
        .map(|s| data_hash_of(s))
        .collect();

    // 2. Build the tree (width 4 is one mountain).
    let tree = build_chunk(&data, 0).unwrap();

    // 3. Committing = keeping the root. Signing the root is the
    //    application's business; the library's job ends at the root.
    let root = tree.root;

    // 4. Later, one leaf is proven without the other leaves.
    let ordinal = 2; // "bob": 1-based
    let proof = partial_mountain(Leaves::Schedule(&data), ordinal, Some(&tree.peaks)).unwrap();

    // 5. Verify the part: climb the proof back to the summit it claims,
    //    re-bag the summit into a root, and compare.
    let (climbed, _) =
        climb_up_from_leaf(ordinal, &data[(ordinal - 1) as usize], &proof.siblings);
    let bagged = peak_bagging(tree.width, &[climbed]);

    println!("summit == the claimed peak: {}", climbed == proof.summit_hash);
    println!("re-bagged root == committed root: {}", bagged == root);
}
