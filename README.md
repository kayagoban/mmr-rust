# mmr-rust

A Rust Merkle Mountain Range in the dialect of
[wanseob/solidity-mmr](https://github.com/wanseob/solidity-mmr), bit-for-bit
compatible with the Solidity library and with
[mmr-js](https://github.com/—/mmr-js), with partial inclusion proofs built
in. Any application that commits to an append-only list of leaves and
verifies inclusion later can use it — including constrained targets: the
crate has no allocation in its hashing and structure functions, and its
types are fixed-width (`[u8; 32]` hashes, `u64` widths and positions).

The library is pinned against the Solidity library by forge-exported test
vectors (`vectors/forge-vectors.json`, 11 widths including the non-powers of
two 5, 6 and 7) and against mmr-js by a tiered differential suite
(`tests/tiers.rs` — hashing, structure, 2,080 JS-produced proofs, bulk
builds, merge chains). `cargo test` fails on a single flipped bit.

## Credits and provenance

This library is substantially Wanseob Lim's work. The construction — the
structure of the tree, the hashing rules, the append and bagging algebra —
is a Rust port of his
[solidity-mmr](https://github.com/wanseob/solidity-mmr) (MIT, © 2019
Wanseob Lim) via its JavaScript port mmr-js, and remains his construction
in a third language. The MIT licence governs the port (`LICENSE-MMR`); the
full MIT text is included in this repository.

The provenance of the ported code: mmr-js was ported from
wanseob/solidity-mmr (the keccak256 variant, upstream on Solidity ^0.8),
pinned against that library by forge vectors, and established as a
standalone repository in December 2026. This crate was ported from mmr-js
in December 2026 and pinned against both mmr-js and the Solidity library.

What the port preserves from mmr-js, on top of the ported construction:

- `partial_mountain` — the partial inclusion proof (rebuild only the
  mountain containing a given leaf; refuse if the recomputed summit
  disagrees with a stored summit value).
- `climb_up_from_leaf` — the independent re-verifier (the inverse of
  `partial_mountain`).
- the lazy leaf getter (O(1)-memory proving for wallets that derive leaves
  from a single extended key).
- the bulk-build functions `build_chunk`, `merge_state`, `decompose`,
  `pyramid_fold` — proven by tests against the sequential construction
  (`tests/lemma.rs`, a port of mmr-js's `lemma.test.js`).
- the forge-vector fixture set, the tiered differential suite, and this
  documentation.

Licences: the ported construction is MIT (© 2019 Wanseob Lim,
`LICENSE-MMR`); the additions are dedicated to the public domain (CC0,
`LICENSE`).

## Build and test

```bash
cargo test     # 25 tests: forge vectors (4), tiered JS differential (4),
               # lemma suite (12), property suite (5 over random widths
               # 1..=4096)
cargo run --example worked     # commit, prove, verify
cargo run --example parallel   # fold slices in threads, merge summits
cargo run --example record     # derive leaves on demand from one key
```

## Arithmetic policy

Read this before porting onward or embedding in a constrained target.
Every point below is normative: a different choice yields proofs the
contract rejects, or silently wrong ones.

1. **Fixed-width types.** `Hash` is `[u8; 32]`, widths and leaf ordinals
   are `u64` (`Width`), node positions are `u64` at the API and `u128`
   internally where intermediate sums need the headroom. mmr-js uses
   JavaScript BigInt, which is signed and unbounded; the Rust port chose
   the unsigned fixed-width domain the contract actually needs.
2. **Overflow is loud.** `overflow-checks = true` is set in both
   `[profile.release]` and `[profile.test]`. In a release build without
   this flag a wrapping subtraction would produce a wrong proof silently;
   the panic is the correct failure. Callers passing attacker-controlled
   sizes should prefer the library's checked paths and treat any panic as
   input rejection.
3. **`get_children(0)` is an error.** The JS returns `[0n, -1n]` for the
   degenerate root position (a signed-BigInt artefact) and its callers
   skip the pair via a map-membership check. The Rust port refuses it
   with `Err` — "position 0 is not a parent" — and the fold loops skip it
   explicitly. Same effective behaviour, visible failure.
4. **`get_peak_indexes` loops 1..=64**, not 255: shifting `u128` by more
   than 127 panics, and a width a `u64` serves has at most 64 peaks.

## The dialect — what a generic MMR implementation gets wrong

Identical to mmr-js's statement (both port solidity-mmr); repeated here so
this document stands alone. Every point is normative.

1. **Index-mixed node hashing.** The node's position is an input to its own
   hash: `hash_leaf(index, dataHash) = keccak256(index ++ dataHash)`,
   `hash_branch(index, l, r) = keccak256(index ++ l ++ r)`. This is what
   makes proofs verifiable from positions alone — the path is
   self-describing, so no side flags are needed.
2. **The leaf function takes the data hash, not the preimage.** The
   contract's `append(data)` hashes the data once itself; this library's
   layer starts one hash round higher. Feeding a hash where the library
   expects a preimage wraps it a second time and shifts every vector by one
   keccak round.
3. **`peak_bagging` is size-prefixed and hashed twice:**
   `keccak256(size ++ keccak256(size ++ peaks))`. No generic library shares
   this. It is also what makes the `width` field of a blob self-checking:
   a forged width derives the wrong `size`, and the root comparison fails.
4. **Node positions are 1-based** in the conceptual array; leaf *n* lives at
   `get_leaf_index(n)`. Window *i* of a schedule (0-based) names ordinal
   *i+1*.
5. **Sibling order is the contract's order:** `siblings[i]` is the sibling
   at height *i+1* going up — the same direction and fill order as the
   contract's `getMerkleProof`.
6. **Positions come from `get_peak_indexes`, never from the fold walk.** The
   walker's cursor is a logical pen, not a node position; for width 1 it
   "walks" to 2 while the true peak position is 1.

## API (17 functions + `Proof`)

Each entry gives the function's role, its practical use, and the test that
covers it. Source links point into `src/lib.rs`.

### Structure

#### `mountain_height(size: u128) -> u32`
- **Role:** the height of the tallest perfect mountain that fits in `size`
- **Source:** [lib.rs:109](https://github.com/kayagoban/mmr-rust/blob/master/src/lib.rs#L109)
  nodes.
- **Practical use:** internal helper behind `height_at`; useful when
  reasoning about the size of a node's enclosing mountain.
- **Tests:** covered via `height_at` (see `tests/vectors.rs`).

#### `height_at(index: u128) -> u32`
- **Role:** the height of the node at position `index` — leaves are 1, a
- **Source:** [lib.rs:120](https://github.com/kayagoban/mmr-rust/blob/master/src/lib.rs#L120)
  parent is one more than its children.
- **Practical use:** the basic structural query; used by every other
  function and by any code that needs to know whether a position is a leaf
  or an internal node.
- **Tests:** `tests/vectors.rs`, `tests/tiers.rs` tier 2 (indices 0..64
  against the JS), `tests/properties.rs` structure laws.

#### `get_children(index: u128) -> Result<(u128, u128), String>`
- **Role:** the two child positions `(left, right)` of the parent at
- **Source:** [lib.rs:144](https://github.com/kayagoban/mmr-rust/blob/master/src/lib.rs#L144)
  `index`. `left = index − 2^(h−1)`, `right = index − 1`, where `h` is the
  parent's height. Errors on position 0 (see Arithmetic policy 3).
- **Practical use:** walking a proof path; deciding which child is the
  sibling at each level.
- **Tests:** `tests/tiers.rs` tier 2 (through the fold walk), lemma T5.

#### `is_leaf(index: u128) -> bool`
- **Role:** true when `index` is a leaf position (height 1).
- **Source:** [lib.rs:161](https://github.com/kayagoban/mmr-rust/blob/master/src/lib.rs#L161)
- **Practical use:** a convenience predicate; rarely needed directly.
- **Tests:** covered through `partial_mountain`.

#### `get_size(width: Width) -> u128`
- **Role:** the total number of node positions in a tree holding `width`
- **Source:** [lib.rs:167](https://github.com/kayagoban/mmr-rust/blob/master/src/lib.rs#L167)
  leaves: `2·width − popcount(width)` (each peak's shared ancestry saves
  one slot).
- **Practical use:** the size of the concept array; the prefix width from
  which a chunk's position shift is computed (`get_size(prefixWidth)`).
- **Tests:** `tests/vectors.rs`, `tests/tiers.rs` tier 2 (widths 1..64),
  `tests/properties.rs` (ruler-sequence law at random widths).

#### `get_leaf_index(width: Width) -> u128`
- **Role:** the node position of the leaf with 1-based ordinal `width`.
- **Source:** [lib.rs:173](https://github.com/kayagoban/mmr-rust/blob/master/src/lib.rs#L173)
- **Practical use:** the position a proof starts from; `leafNode` in a
  serial blob is `get_leaf_index(window + 1)`.
- **Tests:** `tests/vectors.rs`, `tests/tiers.rs` tier 2.

#### `num_of_peaks(width: Width) -> u32`
- **Role:** the number of peaks of a tree of `width` leaves — the
- **Source:** [lib.rs:183](https://github.com/kayagoban/mmr-rust/blob/master/src/lib.rs#L183)
  popcount of `width` (each set bit is one mountain).
- **Practical use:** structural; the peak count is also the expected
  length of a `peaks` vector.
- **Tests:** `tests/vectors.rs`, `tests/properties.rs`.

#### `get_peak_indexes(width: Width) -> Vec<u128>`
- **Role:** the node positions of all peaks, leftmost first (the contract's
- **Source:** [lib.rs:194](https://github.com/kayagoban/mmr-rust/blob/master/src/lib.rs#L194)
  own order).
- **Practical use:** the safe way to obtain peak positions (never from the
  fold walk); the positions against which a proof is assembled.
- **Tests:** `tests/vectors.rs`, `tests/tiers.rs` tier 2, property suite.

### Hashing

#### `hash_leaf(index: Pos, data_hash: &Hash) -> Hash`
- **Role:** the leaf hash `keccak256(abi.encode(index, dataHash))`.
- **Source:** [lib.rs:60](https://github.com/kayagoban/mmr-rust/blob/master/src/lib.rs#L60)
- **Practical use:** the first step of every proof; the position is mixed
  in so that a leaf hash cannot be moved to another position.
- **Tests:** `tests/tiers.rs` tier 1 (positions 1..32 against the JS),
  forge vectors.

#### `hash_branch(index: Pos, left: &Hash, right: &Hash) -> Hash`
- **Role:** the internal-node hash `keccak256(abi.encode(index, left,
- **Source:** [lib.rs:69](https://github.com/kayagoban/mmr-rust/blob/master/src/lib.rs#L69)
  right))`.
- **Practical use:** folding a mountain; the position is mixed in so that a
  subtree cannot be moved to another position.
- **Tests:** `tests/tiers.rs` tier 1, forge vectors.

#### `peak_bagging(width: Width, peaks: &[Hash]) -> Hash`
- **Role:** the root: `keccak256(abi.encode(size, keccak256(abi.encode(size,
- **Source:** [lib.rs:80](https://github.com/kayagoban/mmr-rust/blob/master/src/lib.rs#L80)
  peaks...))))` where `size = get_size(width)`.
- **Practical use:** computing the tree's single root value from the peak
  list; a stored root can be checked against any reassembled peak list.
- **Tests:** `tests/vectors.rs`, `tests/tiers.rs` tier 1, lemma T4–T6.

### Sign-time proofs

#### `partial_mountain(leaves: Leaves, ordinal: Width, peaks: Option<&[Hash]>) -> Result<Proof, String>`
- **Role:** the proof producer. Rebuilds only the mountain containing
- **Source:** [lib.rs:264](https://github.com/kayagoban/mmr-rust/blob/master/src/lib.rs#L264)
  `ordinal` from the leaves and returns a `Proof { leaf_position,
  summit_position, summit_hash, siblings }`. Errors if the recomputed
  summit differs from the stored peak, rather than emitting a proof that
  would fail later.
- **Practical use:** producing an inclusion proof for one leaf. The leaves
  come either as `Leaves::Schedule(&[Hash])` (a materialised schedule) or
  `Leaves::Lazy { width, leaf: &dyn Fn(Width) -> Hash }` — the lazy form
  calls the getter once per leaf of the target mountain only, so memory
  stays O(1) in the tree's width.
- **Tests:** `tests/vectors.rs` (every leaf of every vector width,
  field-for-field against the Solidity exporter's proofs);
  `tests/tiers.rs` tier 3 (2,080 JS proofs, field-for-field); the lemma
  and property suites.

#### `climb_up_from_leaf(leaf_ordinal: Width, leaf_data_hash: &Hash, siblings: &[Hash]) -> (Hash, u128)`
- **Role:** the independent re-verifier. Climbs from a leaf up a sibling
- **Source:** [lib.rs:388](https://github.com/kayagoban/mmr-rust/blob/master/src/lib.rs#L388)
  path (Solidity order) and returns the node it lands on and the position
  it lands at. It is the inverse of `partial_mountain`; verification is
  comparing that node with the claimed summit, then re-bagging.
- **Practical use:** checking a proof before shipping it; the contract's
  `MMR.inclusionProof` performs the same arithmetic on-chain.
- **Tests:** `tests/vectors.rs`, `tests/tiers.rs` tier 3 (re-verifies all
  2,080 JS proofs), `tests/properties.rs` round-trip.

### Bulk build

#### `build_chunk(leaf_data: &[Hash], shift: u128) -> Result<Chunk, String>`
- **Role:** fold a slice of leaf data as a standalone tree, with every
- **Source:** [lib.rs:439](https://github.com/kayagoban/mmr-rust/blob/master/src/lib.rs#L439)
  position argument shifted by `shift`. Returns a `Chunk { hashes, width,
  peaks, root }` where `hashes` maps local positions to hashes.
- **Practical use:** the unit of parallel construction: a slice folded with
  `shift = get_size(prefixWidth)` reproduces, node for node, the nodes the
  monolithic tree assigns those positions (the key lemma, `tests/lemma.rs`
  T2–T3a). With `shift = 0` it is the ordinary sequential fold of the
  slice.
- **Tests:** lemma T1, T2, T3a, T3b (the negative alignment case: a chunk
  straddling a mountain boundary does not reproduce nodes), T7.

#### `merge_state(width: Width, peaks: &[Hash], summit: Hash, chunk_leaves: Width, base_shift: u128) -> Result<Merge, String>`
- **Role:** graft one chunk's summit onto a running `(width, peaks)` state,
- **Source:** [lib.rs:516](https://github.com/kayagoban/mmr-rust/blob/master/src/lib.rs#L516)
  using the contract's own peak-update algebra (the summit plays the part
  of one oversized leaf). Returns a `Merge { new_root, new_width,
  new_peaks }`.
- **Practical use:** composing chunk states in a merge chain; `base_shift`
  lifts the merge cursor into the global position frame when the chain is
  rooted at a leaf offset greater than zero (`get_size(offset)`); the
  default `0` is the origin case.
- **Tests:** lemma T4, T4b, T4c, T7, T6b; `tests/properties.rs` aligned
  merge chain at random widths.

#### `decompose(width: Width) -> Vec<Width>`
- **Role:** the power-of-two parts of `width`, largest first (its binary
- **Source:** [lib.rs:586](https://github.com/kayagoban/mmr-rust/blob/master/src/lib.rs#L586)
  expansion).
- **Practical use:** the default part list of a parallel build; parts of
  this list automatically satisfy the alignment requirement.
- **Tests:** lemma T3a, T6a; property suite.

#### `pyramid_fold(leaf_data: &[Hash]) -> Result<Chunk, String>`
- **Role:** the full bulk build in one call: decompose the width, fold each
- **Source:** [lib.rs:603](https://github.com/kayagoban/mmr-rust/blob/master/src/lib.rs#L603)
  part with the appropriate shift, merge the parts in order. Returns a
  `Chunk`.
- **Practical use:** the sequential reference for a parallel build;
  bit-for-bit equal to the incremental append fold over the same leaf
  order (pinned at width 12,600 and at 1,024-merge composition depth, and
  at 256 random widths).
- **Tests:** lemma T6a, T6b; `tests/properties.rs`.

## A worked example: commit, prove, verify

This is the library's practical purpose: commit to a single root value,
later prove one leaf against it without touching the rest of the tree.

```rust
use mmr::*;

// 1. Four leaves of data, hashed as the dialect expects: the leaf input
//    is a 32-byte hash (the library adds the last keccak round itself).
fn data_hash_of(s: &str) -> Hash {
    let mut buf = [0u8; 32];
    buf[..s.len()].copy_from_slice(s.as_bytes());
    keccak256(&buf)
}

let data: Vec<Hash> = ["alice", "bob", "carol", "dave"]
    .iter().map(|s| data_hash_of(s)).collect();

// 2. Build the tree (width 4 is one mountain).
let tree = build_chunk(&data, 0).unwrap();

// 3. Committing = keeping the root. Signing the root is the application's
//    business; the library's job ends at the root.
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
```

Output (`cargo run --example worked`):

```
summit == the claimed peak: true
re-bagged root == committed root: true
```

What each step does and why:

- **The leaves are hashes before they reach the library** (`hash_leaf` adds
  the last round; see the dialect note 2 above).
- **`build_chunk(&data, 0)` folds the whole leaf list as one tree in the
  origin frame** (its peaks and root match `pyramid_fold(&data)`).
  `pyramid_fold` is the general path — it decomposes any width and merges
  the parts.
- **The root is the value that is committed.** `tree.root` is
  `peak_bagging(width, peaks)`; any number of leaves can be proven against
  that single 32-byte value.
- **The proof carries `{ leaf_position, summit_position, summit_hash,
  siblings }`** and is verifiable with `data[ordinal - 1]` and the ordinal
  alone.
- **`climb_up_from_leaf` returns `(node, position)`** — the node the climb
  lands on and its position. Verification is two checks: the node equals
  the claimed summit, and re-bagging the summit with the same width
  reproduces the committed root.

## A parallel example: folding slices in threads, merging summits

The bulk build splits the leaf list into aligned parts, folds each part in
its own thread (with the position shift of the prefix before it), and
merges the part summits in order. The result is the same root as the
sequential fold.

```rust
use mmr::*;
use std::thread;

// 1. 256 leaves, split into 8 equal parts of 32. The part size must be a
//    power of two that divides the width, so every part starts on a
//    boundary of the total width's binary decomposition.
const PART: usize = 32;

// 2. Each part is folded in its own thread, with the shift of the prefix
//    before it: shift = get_size(leaf_offset).
let handles: Vec<_> = (0..8)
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
assert_eq!(root, pyramid_fold(&data).unwrap().root);

// 5. Proofs are produced against the merged peaks as usual.
let proof = partial_mountain(Leaves::Schedule(&data), 5, Some(&peaks)).unwrap();
let (climbed, _) = climb_up_from_leaf(5, &data[4], &proof.siblings);
assert_eq!(climbed, proof.summit_hash);
```

Output (`cargo run --example parallel`):

```
parallel root == sequential root: true
width: 256 peaks: 1
proof climbs to a peak: true
```

Points a reader should take away:

- **The shift is the whole trick.** A thread folds its slice as a
  standalone tree, but every hash it makes takes a position argument; the
  shift `get_size(leaf_offset)` moves those arguments into the global
  coordinate frame, so the thread's nodes are the same nodes the
  sequential fold would have made at those positions.
- **The merge touches no leaves.** `merge_state` grafts each part's summit
  onto the running `(width, peaks)` state; at the end `peak_bagging`
  produces the root. This is a handful of hash calls per part — it runs
  on one thread after the folds join.
- **Alignment is required, not optional.** With a width like 45, take the
  parts from `decompose(45)` (32+8+4+1) rather than an arbitrary split:
  a part that straddles a mountain boundary builds a different structure
  and the root will not match (see the two requirements below).
- **The proof step is unchanged.** `partial_mountain` and
  `climb_up_from_leaf` work the same against the merged peaks; the
  parallel path only changes how the root and peaks are built.

## A small record instead of a leaf list: derive leaves on demand

A tree of many leaves does not have to be kept as a list of leaves. The
leaf hashes can be recomputed on demand from one extended key, so what you
store is a small record, and a proof touches only the leaves of the
mountain that contains the target.

```rust
use mmr::*;

// The leaf function: leaf i's hash computed on demand. In a wallet this is
// one child-key derivation plus one keccak per leaf; here a stand-in
// derivation keyed by a "stem" secret. Nothing is stored per leaf.
let leaf_at = |i: Width| -> Hash {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(&stem);           // the 32-byte key material
    buf[32..40].copy_from_slice(&i.to_be_bytes());
    keccak256(&buf)
};

const WIDTH: Width = 8;

// 1. What was committed and kept: build the tree once, keep the record —
//    the peaks and the root, roughly 300 bytes whatever the width.
let data: Vec<Hash> = (1..=WIDTH).map(leaf_at).collect();
let tree = build_chunk(&data, 0).unwrap();
let record = (tree.peaks.clone(), tree.root);

// 2. Later: a proof for one leaf, from the record alone (no leaf list).
let ordinal = 3;
let proof = partial_mountain(
    Leaves::Lazy { width: WIDTH, leaf: &leaf_at },
    ordinal,
    Some(&record.0),
).unwrap();
let (climbed, _) = climb_up_from_leaf(ordinal, &leaf_at(ordinal), &proof.siblings);
let bagged = peak_bagging(WIDTH, &[climbed]);
assert_eq!(climbed, proof.summit_hash);
assert_eq!(bagged, record.1);
```

Output (`cargo run --example record`):

```
proof climbs to a peak: true
re-bagged root == record root: true
```

What is going on:

- **The leaf function is the whole schedule.** `partial_mountain` accepts
  leaves either as `Leaves::Schedule(&[Hash])` or as
  `Leaves::Lazy { width, leaf }`. With the lazy form, the mountain
  covering `ordinal` is rebuilt by calling `leaf_at` once per leaf of that
  mountain only — memory stays O(1) in the tree's width, and no vector of
  leaves is ever materialised.
- **The record is small and does not grow with the leaf list.** It holds
  the peak hashes and the root (in a wallet, plus the extended public key
  that regenerates the leaves). Leaves are derived, not stored.
- **The peaks are the only hash values the record needs.** The proof is
  computed at global positions against those peaks, so the record's peaks
  and width must be the ones the root was bagged from — check
  `peak_bagging(width, peaks)` against a root you trust (for example one
  held on-chain) before proving.
- **Cost, measured on mmr-js and mirrored here:** a proof touches one
  mountain, not the schedule — at width 63,000 (8 mountains), proving
  ordinal 63,000 folds 8 leaves (0.01% of the schedule) while proving
  ordinal 1 folds 32,768 (52%). The worst case equals the array path: if
  the width is a single mountain (a power of two), any proof folds the
  whole thing. Derivation is the lazy path's price: each touched leaf
  costs a child-key step plus a hash, roughly twenty times hashing a leaf
  already in memory. The saving is memory — hundreds of bytes instead of
  32 bytes per leaf — and the currency is derivation time.

## Two requirements for parallel use

1. **The alignment requirement (lemma T3b, a negative test):** chunk
   boundaries must coincide with the binary decomposition of the total
   width. A chunk that straddles a mountain boundary builds a different
   structure than the monolithic tree assigns those positions, and the
   composed root will not equal the sequential root. `pyramid_fold`
   satisfies this by construction; callers supplying their own chunk lists
   must satisfy it themselves. One refinement the differential testing
   established: the equality a chunk fold reproduces is its *own* mountain
   range's nodes — a single merge of two aligned chunks reproduces the
   monolithic node above the part's first leaf only when the part's start
   lies on a boundary of the *total* width's decomposition. mmr-js shows
   the same behaviour (its T7 offset is 32 in a width-64 tree precisely
   because 32 is such a boundary); `tests/tiers.rs` records the case.
2. **The proof continuity rule (lemma T5):** proofs are produced by
   `partial_mountain` at global positions against the merged width's
   peaks. Sibling paths local to a chunk are intermediate values only. A
   merge contributes exactly one sibling to a path — the neighbouring
   chunk's summit — so proofs remain reconstructable from per-worker data
   in a parallel build.

## The base-shift correction

`merge_state` takes a fifth parameter, `base_shift`, which shifts the
position at which the merge cursor places its hashes:

- **What it is.** Every position that `merge_state` derives internally is
  local arithmetic — positions in a tree that begins at position 1. When
  the tree a chain describes actually begins at global leaf offset `off`
  (its first leaf at global position `get_size(off) + 1`), each derived
  position must be lifted by `get_size(off)`; otherwise each branch hash
  receives a position from the wrong coordinate frame.
- **When it matters.** Only when a merge chain is rooted at a leaf offset
  greater than zero — for example, the sub-mountains of a part of a
  parallel fold. Chains that start at the origin may omit it (`0` is the
  default and reproduces every origin-based test result).
- **What was observed:** on chains rooted at the origin, merges are
  correct without the parameter. A chain rooted at a nonzero offset
  produces correct lower nodes and then, from the first merge onward,
  nodes that differ from the global tree's. Adding the single term
  `get_size(offset)` to the cursor reproduces the global tree's nodes
  exactly. This is pinned in `tests/lemma.rs` T7: a 16-leaf part at offset
  32, folded in 8-leaf sub-chunks and merged with
  `base_shift = get_size(32)`, equals the monolithic origin build's node
  at position 94 — and the default `0` does not.
- **The statement the tests pin:** when `(width, peaks)` is the true tree
  state at global leaf offset `off`, and `summit` was folded with
  `build_chunk(_, get_size(off + width))`, then
  `merge_state(width, peaks, summit, k, get_size(off))` produces the
  global tree's nodes. Whether this is new, and how it relates to other
  constructions, has not been investigated here.

## Port notes (JS → Rust)

Decisions the port had to make, recorded for whoever reads both codebases:

- **Types.** `Hash = [u8; 32]` (Copy), `Width = u64` for leaf counts and
  ordinals, node positions `u128` internally. The JS lets Number and
  BigInt interleave; the port's conversions happen at the API boundary and
  nowhere else.
- **Errors instead of throws.** Fallible functions return `Result` with a
  plain message; the JS throws. `get_children(0)`, the refused schedule,
  and the summit-mismatch are the three error paths the tests cover.
- **Polymorphism to enum.** The JS schedule (array with optional `width` +
  callable) becomes `Leaves::Schedule` / `Leaves::Lazy { width, leaf }` —
  the same two shapes, expressible statically.
- **Map to slice.** `partial_mountain`'s JS `Map` of node positions becomes
  a dense `Vec<Option<Hash>>` indexed by `position − first_position`, the
  mountain's positions being contiguous. One behavioural nuance had to be
  reproduced explicitly: the JS visits positions whose children lie below
  the mountain's first position (the previous mountain's summit) and skips
  them via a failed map lookup; the dense window skips them with a range
  check. Same fold, visible cause. This is the one place the port adds a
  check the JS expresses implicitly.
- **Verification.** Beyond the forge vectors: a tiered differential suite
  against mmr-js (`tests/tiers.rs`) — hashing and structure at indices
  0..64 and widths 1..64; 2,080 proofs field-for-field; bulk builds and
  merge chains — and a port of the whole lemma suite
  (`tests/lemma.rs`, twelve lemmas, with the incremental-append oracle
  `append_build` ported verbatim so claims are checked against an
  independent implementation).
