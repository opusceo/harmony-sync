// H013.2 E-D, task 3: block-size comparison on the host (standard BEP block sizes only: 128 KiB, 256 KiB, 512 KiB, 1 MiB).
// Uses the real ArkTS modules (IndexCodec, ManifestBuilder, BlockHasher, BepCodec, BlockCodec) through the host loader. Every metadata
// figure is computed by the production encoders; the hash times are HOST times (node:crypto through the shim), NOT device or emulator
// times. Network interop (Syncthing behaviour with each size) is E-E and is not measured here.
// usage: node experiments/H013-1D/blocksize/bench_block_size.mjs [out.json]
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { loadModules } from '../outbound_host_env.mjs';

const here = fileURLToPath(new URL('.', import.meta.url));
const core = join(resolve(here, '../../..'), 'app/core/src/main/ets');
const temp = mkdtempSync(join(tmpdir(), 'h013-blocksize-'));
const files = {};
for (const n of ['BepCodec', 'IndexCodec', 'FsBoundary', 'CoreLog', 'BlockCodec']) files[n] = join(core, n + '.ets');
for (const n of ['Deadline', 'MonoTime', 'ManifestBuilder', 'BlockHasher', 'ContentReader', 'SourceScanner', 'SandboxAuthorization', 'FrameRules', 'Lz4', 'Wire']) files[n] = join(core, 'outbound', n + '.ets');
const M = await loadModules(temp, files);
const { Manifest } = M.ManifestBuilder;
const { encodeIndex } = M.IndexCodec;
const { BlockHasher, DEFAULT_READ_CHUNK } = M.BlockHasher;
const { frame } = M.BepCodec;
const { encodeResponse } = M.BlockCodec;
const { INDEX_MAX } = M.FrameRules;

const KiB = 1024, MiB = 1024 * KiB;
const SIZES = [128 * KiB, 256 * KiB, 512 * KiB, 1 * MiB];
const MAX_BLOCKS = 8192, MAX_METADATA = 2097152, MAX_OUTSTANDING = 8 * MiB, MAX_CONCURRENT = 16;
// Workloads of a manual phone backup (sizes are representative, not measured user data).
const WORKLOADS = [
  { id: 'W1-small-1000x100KiB', files: Array(1000).fill(100 * KiB) },
  { id: 'W2-photos-200x3MiB', files: Array(200).fill(3 * MiB) },
  { id: 'W3-photos-1000x3MiB', files: Array(1000).fill(3 * MiB) },
  { id: 'W4-video-1x64MiB', files: [64 * MiB] },
  { id: 'W5-video-1x1GiB', files: [1024 * MiB] },
  { id: 'W6-video-1x3GiB', files: [3 * 1024 * MiB] },
  { id: 'W7-mixed-300x3MiB+2x200MiB', files: [...Array(300).fill(3 * MiB), 200 * MiB, 200 * MiB] },
];

function blocksOf(size, bs) {
  const out = []; let off = 0;
  while (off < size) { const n = Math.min(bs, size - off); out.push({ offset: String(off), size: n, hash: randomBytes(32) }); off += n; }
  return out;
}
async function manifestFor(sizes, bs) {
  const blocks = sizes.reduce((a, s) => a + Math.ceil(s / bs), 0);
  const tail = sizes.reduce((a, s) => a + ((s % bs) === 0 ? 0 : 1), 0);
  const row = { blockSize: bs, blocks, shortTailBlocks: tail, withinBlockLimit: blocks <= MAX_BLOCKS };
  if (!row.withinBlockLimit) { row.refused = 'block count limit (8192 per generation)'; return row; }
  const gen = { generationId: 'g-bench', epoch: 1, folderId: 'bench', state: 'closed', serveMode: 'staging', files: [] };
  sizes.forEach((s, i) => gen.files.push({ itemKey: 'item-' + i, name: 'DCIM/IMG_' + String(i).padStart(5, '0') + '.jpg', kind: 'media',
    size: String(s), blockSize: bs, blocks: blocksOf(s, bs), mtimeMs: 1765000000000, versionJson: '[{"id":"1","value":"1"}]',
    sequence: String(i + 1), deleted: false, origin: 'staging', stagedSha256: 'a'.repeat(64), grantId: 'grant-1' }));
  try {
    const m = await Manifest.fromGeneration(gen);
    row.canonicalMetadataBytes = new TextEncoder().encode(m.canonical).length;
    row.indexBodyBytes = encodeIndex(m.toFileIndex()).length;
    row.withinIndexMax = row.indexBodyBytes <= INDEX_MAX;
    row.indexBytesPerBlock = Math.round(row.indexBodyBytes / Math.max(1, blocks) * 10) / 10;
  } catch (e) { row.refused = String(e && e.message); }
  return row;
}
function responseOverhead(bs) {
  const body = encodeResponse({ id: 2147483647, data: new Uint8Array(bs), code: 0 });
  const f = frame(4, body);
  return { responseFrameBytes: f.length, overheadBytes: f.length - bs, overheadPct: Math.round((f.length - bs) / bs * 1e6) / 1e4 };
}
async function hashMs(bs, total) {
  const data = randomBytes(total);
  const src = { sourceName: 'bench', async readAt(off, buf) { const n = Math.min(buf.byteLength, total - off); new Uint8Array(buf).set(data.subarray(off, off + n)); return n; } };
  const h = new BlockHasher(bs);
  const runs = [];
  for (let i = 0; i < 5; i++) { const t0 = performance.now(); const r = await h.hashPass(src, String(total)); runs.push(performance.now() - t0); if (r.blocks.length !== Math.ceil(total / bs)) throw new Error('blocks'); }
  runs.sort((a, b) => a - b);
  return { medianMs: Math.round(runs[2] * 10) / 10, minMs: Math.round(runs[0] * 10) / 10, readChunk: h.readChunkBytes, readCalls: Math.ceil(total / Math.min(bs, DEFAULT_READ_CHUNK)) };
}

const out = { note: 'host only (Node ' + process.version + '); hash times are node:crypto via the shim, not device times', sizes: {} };
for (const bs of SIZES) {
  const key = bs / KiB + 'KiB';
  const r = { blockSize: bs };
  Object.assign(r, responseOverhead(bs));
  r.memory = { responseBufferBytes: bs, hashReadBufferBytes: Math.min(bs, DEFAULT_READ_CHUNK),
    blocksInOutstandingBudget: Math.floor(MAX_OUTSTANDING / bs), concurrentCappedBy: Math.min(MAX_CONCURRENT, Math.floor(MAX_OUTSTANDING / bs)) };
  r.maxGenerationBytesByBlockLimit = MAX_BLOCKS * bs;
  r.hash64MiB = await hashMs(bs, 64 * MiB);
  r.workloads = {};
  for (const w of WORKLOADS) {
    const row = await manifestFor(w.files, bs);
    row.totalBytes = w.files.reduce((a, s) => a + s, 0);
    row.requestRoundTrips = row.blocks;
    row.responseOverheadBytes = row.blocks * r.overheadBytes;
    row.catalogBlockRows = row.blocks;
    r.workloads[w.id] = row;
  }
  out.sizes[key] = r;
}
rmSync(temp, { recursive: true, force: true });
const text = JSON.stringify(out, null, 2);
if (process.argv[2]) writeFileSync(process.argv[2], text + '\n');
for (const [k, r] of Object.entries(out.sizes)) {
  console.log(k + ': response overhead ' + r.overheadBytes + ' B (' + r.overheadPct + ' %), max generation ' + (r.maxGenerationBytesByBlockLimit / MiB) + ' MiB, hash 64 MiB median ' + r.hash64MiB.medianMs + ' ms (host), budget blocks ' + r.memory.blocksInOutstandingBudget);
  for (const [w, row] of Object.entries(r.workloads)) {
    console.log('   ' + w.padEnd(28) + ' blocks ' + String(row.blocks).padStart(6) + (row.refused ? '  REFUSED: ' + row.refused : '  index ' + row.indexBodyBytes + ' B (' + row.indexBytesPerBlock + ' B/block), canonical ' + row.canonicalMetadataBytes + ' B'));
  }
}
