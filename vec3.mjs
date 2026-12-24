import("./src/mmr.js").then(m => {
  const { keccak256, AbiCoder } = require("/home/cthomas/src/mmr-js/node_modules/ethers");
  const dh = (i) => keccak256(AbiCoder.defaultAbiCoder().encode(["uint256"], [i]));
  // w=3, n=3: what is siblings[height-1]?
  const data = [dh(0), dh(1), dh(2)];
  const chunk = m.buildChunk(data, 0n);
  const proof = m.partialMountain(data, 3, chunk.peaks);
  console.log("proof:", JSON.stringify(proof, (k,v) => typeof v === 'bigint' ? String(v) : v, 1));
});
