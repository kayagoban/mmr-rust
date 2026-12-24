//! A parallel example: fold slices in threads, merge summits.
use mmr::*;
use std::thread;

fn data_hash_of(i: usize) -> Hash {
    let mut buf = [0u8; 32];
    buf[16..24].copy_from_slice(&(i as u64).to_be_bytes());
    keccak256(&buf)
}

fn main() {
    // 1. 256 leaves, split into 8 equal parts of 32. The part size must be
    //    a power of two that divides the width, so every part starts on a
    //    boundary of the total width's binary decomposition.
    let data: Vec<Hash> = (0..256).map(data_hash_of).collect();
    const PART: usize = 32;
    let part_count = data.len() / PART;

    // 2. Each part is folded in its own thread, with the shift of the
    //    prefix before it: shift = get_size(leaf_offset).
    let handles: Vec<_> = (0..part_count)
        .map(|i| {
            let slice = data[i * PART..(i + 1) * PART].to_vec();
            let shift = get_size((i * PART) as Width);
            thread::spawn(move || build_chunk(&slice, shift).unwrap().peaks)
        })
        .collect();
    let folded: Vec<Vec<Hash>> = handles.into_iter().map(|h| h.join().unwrap()).collect();

    // 3. Merge the part summits in order. No leaf is touched again.
    let mut w: Width = PART as Width;
    let mut peaks = folded[0].clone();
    for part in &folded[1..] {
        let m = merge_state(w, &peaks, part[0], PART as Width, 0).unwrap();
        w = m.new_width;
        peaks = m.new_peaks;
    }
    let root = peak_bagging(w, &peaks);

    // 4. The result is identical to the sequential fold.
    let sequential = pyramid_fold(&data).unwrap();
    println!("parallel root == sequential root: {}", root == sequential.root);
    println!("width: {} peaks: {}", w, peaks.len());

    // 5. Proofs are produced against the merged peaks as usual.
    let proof = partial_mountain(Leaves::Schedule(&data), 5, Some(&peaks)).unwrap();
    let (climbed, _) = climb_up_from_leaf(5, &data[4], &proof.siblings);
    println!("proof climbs to a peak: {}", climbed == proof.summit_hash);
}
