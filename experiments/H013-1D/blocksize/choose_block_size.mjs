// H013.2 E-D.1, task 3: PROPOSAL for E-E (laboratory, not wired anywhere; the production default stays 128 KiB).
// The smallest standard BEP block size of {128 KiB, 256 KiB, 512 KiB, 1 MiB} under which the generation fits the 8192-block limit,
// counted per file:  N(B) = sum over files of ceil(size / B)   (a zero-length file has no block).
// Dividing the total by B is NOT enough: every file has its own last block. The chosen size is fixed for the whole generation.
// usage: node experiments/H013-1D/blocksize/choose_block_size.mjs        (runs the self-test and prints the workload table)

export const CANDIDATES = [131072, 262144, 524288, 1048576];
export const MAX_BLOCKS = 8192;
export const MAX_FILE_BYTES = 4294967296;

export function blockCount(sizes, b) {
  let n = 0;
  for (const s of sizes) {
    if (!Number.isSafeInteger(s) || s < 0 || s > MAX_FILE_BYTES) throw new Error('invalid file size');
    n += s === 0 ? 0 : Math.ceil(s / b);
  }
  return n;
}

/** { blockSize, blocks } or { refused: 'block count limit', blocks: N(1 MiB) } when even 1 MiB exceeds 8192 blocks. */
export function chooseBlockSize(sizes) {
  if (!Array.isArray(sizes)) throw new Error('invalid input');
  for (const b of CANDIDATES) {
    const n = blockCount(sizes, b);
    if (n <= MAX_BLOCKS) return { blockSize: b, blocks: n };
  }
  return { refused: 'block count limit', blocks: blockCount(sizes, CANDIDATES[CANDIDATES.length - 1]) };
}

// ---------- self-test ----------
if (import.meta.url === `file://${process.argv[1]}`) {
  let passed = 0; const fails = [];
  const ok = (c, l) => { if (c) passed++; else fails.push(l); };
  const KiB = 1024, MiB = 1024 * KiB;
  ok(blockCount([0, 0], 131072) === 0, 'empty files have no block');
  ok(blockCount([1], 131072) === 1 && blockCount([131072], 131072) === 1 && blockCount([131073], 131072) === 2, 'ceil per file');
  // the naive total/B count underestimates: 1000 files of 128 KiB + 1 B
  const tail = Array(1000).fill(128 * KiB + 1);
  ok(blockCount(tail, 131072) === 2000 && Math.ceil(tail.reduce((a, s) => a + s, 0) / 131072) === 1001, 'per-file count, not total / B');
  // a set that the naive count would put at 128 KiB but needs 256 KiB: 1000 files of 1 MiB + 1 B
  const near = Array(1000).fill(1 * MiB + 1);
  ok(Math.ceil(near.reduce((a, s) => a + s, 0) / 131072) <= 8192 && blockCount(near, 131072) === 9000, 'the naive count would admit 128 KiB');
  ok(chooseBlockSize(near).blockSize === 262144 && chooseBlockSize(near).blocks === 5000, 'the per-file count chooses 256 KiB');
  ok(chooseBlockSize(Array(1000).fill(100 * KiB)).blockSize === 131072, 'small files stay at 128 KiB');
  ok(chooseBlockSize([1024 * MiB]).blockSize === 131072 && chooseBlockSize([1024 * MiB]).blocks === 8192, 'exactly 8192 blocks fit');
  ok(chooseBlockSize([1024 * MiB + 1]).blockSize === 262144, 'one byte more moves to 256 KiB');
  ok(chooseBlockSize([3 * 1024 * MiB]).blockSize === 524288, '3 GiB: 512 KiB');
  ok(chooseBlockSize(Array(1000).fill(3 * MiB)).blockSize === 524288, '1000 photos of 3 MiB: 512 KiB');
  const huge = Array(3).fill(4 * 1024 * MiB);
  ok(chooseBlockSize(huge).refused === 'block count limit' && chooseBlockSize(huge).blocks === 12288, 'over 8192 blocks at 1 MiB: refused');
  let threw = 0;
  for (const bad of [[-1], [1.5], [MAX_FILE_BYTES + 1], [NaN]]) { try { chooseBlockSize(bad); } catch (e) { threw++; } }
  ok(threw === 4, 'invalid sizes are refused');
  for (const f of fails) console.log('FAIL ' + f);
  console.log('choose_block_size (host): ' + passed + '/' + (passed + fails.length) + ' checks passed');
  const W = {
    'W1 1000 x 100 KiB': Array(1000).fill(100 * KiB), 'W2 200 x 3 MiB': Array(200).fill(3 * MiB), 'W3 1000 x 3 MiB': Array(1000).fill(3 * MiB),
    'W4 1 x 64 MiB': [64 * MiB], 'W5 1 x 1 GiB': [1024 * MiB], 'W6 1 x 3 GiB': [3 * 1024 * MiB],
    'W7 300 x 3 MiB + 2 x 200 MiB': [...Array(300).fill(3 * MiB), 200 * MiB, 200 * MiB],
  };
  for (const [k, v] of Object.entries(W)) {
    const c = chooseBlockSize(v);
    console.log(k.padEnd(30) + (c.refused ? 'refused (' + c.blocks + ' blocks at 1 MiB)' : (c.blockSize / KiB) + ' KiB, ' + c.blocks + ' blocks'));
  }
  process.exit(fails.length === 0 ? 0 : 1);
}
