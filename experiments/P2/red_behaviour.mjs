// H013.2 P2: behavioural RED/GREEN of the version rules on a given core tree (H013_CORE_SOURCE_DIR), e.g. 74b7764 (before P2) and HEAD.
// Host adaptation (Node shims for file IO, SQLite, SHA-256), NOT native. usage: H013_CORE_SOURCE_DIR=<ets dir> node experiments/P2/red_behaviour.mjs
import { mkdtempSync, mkdirSync, openSync, closeSync, writeSync, existsSync, readFileSync, writeFileSync, copyFileSync, unlinkSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { loadModules } from '../H013-1D/outbound_host_env.mjs';

const here = fileURLToPath(new URL('.', import.meta.url));
const repo = resolve(here, '../..');
const coreDir = process.env.H013_CORE_SOURCE_DIR ? resolve(process.env.H013_CORE_SOURCE_DIR) : join(repo, 'app/core/src/main/ets');
const THIS_FILE = fileURLToPath(import.meta.url);
let unhandled = 0;
process.on('unhandledRejection', () => { unhandled++; });

const CORE = ['BepCodec', 'IndexCodec', 'FsBoundary', 'CoreLog', 'CatalogDDL', 'CatalogStore', 'TransactionBoundary', 'SessionAdmission',
  'LifecycleLease', 'SafeTree', 'BlockCodec'];
const OUTBOUND = ['ManifestBuilder', 'SourceScanner', 'ContentReader', 'BlockHasher', 'GenerationGuard', 'OutboundGeneration',
  'SandboxAuthorization', 'VerifiedStaging', 'OutboundDDL', 'SendCatalog', 'FrameRules', 'Lz4', 'Wire', 'Deadline', 'MonoTime',
  'PeerLink', 'PinnedTlsTransport', 'Responder', 'ProcessBoot', 'VersionAnchor'];
const files = {};
for (const n of CORE) files[n] = join(coreDir, n + '.ets');
for (const n of OUTBOUND) { const p = join(coreDir, 'outbound', n + '.ets'); if (existsSync(p)) files[n] = p; }   // RED: a new module may be absent
const M = await loadModules(mkdtempSync(join(tmpdir(), 'p2-mods-')), files);
const { SendCatalog, OutboundBlockedError } = M.SendCatalog;
const { VerifiedStaging } = M.VerifiedStaging;
const { SandboxAuthorization } = M.SandboxAuthorization;
const { ContentReader } = M.ContentReader;
const { SourceScanner } = M.SourceScanner;
const { BlockHasher } = M.BlockHasher;
const { ManifestBuilder } = M.ManifestBuilder;
const { LifecycleLease } = M.LifecycleLease;

const FOLDER = 'p2-folder';
const BLOCK = 131072;
const LOCAL = new Uint8Array(32).map((_, i) => (i * 7 + 3) & 0xFF);
const OTHER = new Uint8Array(32).fill(5);
const PEER = new Uint8Array(32).fill(9);
// BEP short ID: the first 64 bits of the device ID, big-endian, as a decimal (computed here independently of the core)
const shortOf = (d) => Buffer.from(d.subarray(0, 8)).readBigUInt64BE(0).toString();
const SHORT = shortOf(LOCAL);
const vj = (value) => '[{"id":"' + SHORT + '","value":"' + value + '"}]';

// ---------- environment ----------
function writeSource(path, size, seed) {
  const fd = openSync(path, 'w');
  try {
    const b = new Uint8Array(size);
    for (let i = 0; i < size; i++) b[i] = (i * 31 + Math.floor(i / 509) * 13 + seed * 101) & 0xFF;
    writeSync(fd, b, 0, size, 0);
  } finally { closeSync(fd); }
}
const targets = { async readTargets() { return [{ deviceId: PEER, shortId: shortOf(PEER), certSha256: PEER, folderId: FOLDER, label: 'p2', localRoot: '.' }]; } };
let envCounter = 0; let genCounter = 0;
async function openEnv(filesDir, name) {
  mkdirSync(join(filesDir, 'sources'), { recursive: true });
  mkdirSync(join(filesDir, 'staging'), { recursive: true });
  const ctx = { filesDir };
  const authorization = new SandboxAuthorization([filesDir]);
  const lease = await LifecycleLease.acquire(filesDir);
  const reader = new ContentReader(authorization);
  const staging = new VerifiedStaging(authorization, join(filesDir, 'staging'), reader);
  const catalog = await SendCatalog.open(ctx, name, lease, targets);
  return { files: filesDir, name, ctx, authorization, lease, reader, staging, catalog, sources: join(filesDir, 'sources') };
}
async function newEnv() { const root = mkdtempSync(join(tmpdir(), 'p2-env-')); return await openEnv(join(root, 'files'), 'p2-' + (++envCounter) + '.db'); }
async function closeEnv(env) { try { await env.catalog.close(); } catch (e) { } try { await env.lease.finish(); } catch (e) { } }
async function reopen(env) { await closeEnv(env); const e2 = await openEnv(env.files, env.name); Object.assign(env, e2); return env; }
const anchorPath = (env) => join(env.files, env.name + '.version-anchor');
const dbPath = (env) => join(env.files, env.name);
function sql(env, text, args = []) { const db = new DatabaseSync(dbPath(env)); try { return db.prepare(text).all(...args); } finally { db.close(); } }
function sqlRun(env, text) { const db = new DatabaseSync(dbPath(env)); try { db.exec(text); } finally { db.close(); } }

/** One generation: sources written with the given seeds, staged, closed, versioned by the CORE, manifest recorded. */
async function generation(env, specs, opt = {}) {
  const gens = await env.catalog.generations();
  const epoch = gens.reduce((m, g) => Math.max(m, g.epoch), 0) + 1;
  const gid = (opt.label ?? 'g') + '-' + epoch + '-' + process.pid + '-' + (++genCounter);   // unique even after a catalog rollback
  const descriptors = []; const blocksOf = [];
  for (const [name, size, seed] of specs) {
    const path = join(env.sources, name);
    if (seed !== null) writeSource(path, size, seed);
    const candidate = { itemKey: 'item-' + name, name, kind: 'file', sourceUri: path, grant: { grantId: 'grant-' + name, kind: 'sandbox' },
      versionJson: '[{"id":"1","value":"1"}]', sequence: '1' };
    const d = (await new SourceScanner(env.authorization).scan([candidate], BLOCK))[0];
    const h = await env.reader.open(d, 'p2-first-pass');
    try { blocksOf.push((await new BlockHasher(BLOCK).hashPass(h, d.size)).blocks); } finally { await h.close(undefined); }
    descriptors.push(d);
  }
  const snap = {}; for (const d of descriptors) snap[d.itemKey] = d.grant.grantId;
  await env.catalog.beginGeneration({ generationId: gid, epoch, folderId: FOLDER, root: env.sources, grantSnapshot: JSON.stringify(snap), itemCount: descriptors.length });
  const records = [];
  for (let i = 0; i < descriptors.length; i++) records.push(await env.catalog.stageItem(gid, descriptors[i], blocksOf[i], env.staging));
  await env.catalog.closeGeneration(gid);
  const mfiles = records.map((r, i) => ({ itemKey: descriptors[i].itemKey, name: descriptors[i].name, kind: 'file', size: r.size, blockSize: r.blockSize,
    blocks: r.blocks, mtimeMs: opt.mtimeMs ?? 1700000000000, versionJson: '', sequence: String(i + 1), deleted: false, origin: 'staging',
    stagedSha256: r.stagedSha256, grantId: r.grantId }));
  if (opt.callerVersion !== undefined) {
    for (const f of mfiles) f.versionJson = opt.callerVersion;
    const manifest = await new ManifestBuilder().build({ generationId: gid, epoch, folderId: FOLDER, state: 'closed', serveMode: 'staging', files: mfiles });
    await env.catalog.recordManifest(manifest);
    return { gid, epoch, mfiles, manifest, published: { generationId: gid, epoch, manifestId: manifest.manifestId, folderId: FOLDER } };
  }
  if (opt.assign === false) return { gid, epoch, mfiles };
  const assignment = await env.catalog.assignVersions(gid, opt.device ?? LOCAL, mfiles);
  const byName = new Map(assignment.map((a) => [a.name, a]));
  for (const f of mfiles) f.versionJson = byName.get(f.name).versionJson;
  if (opt.manifest === false) return { gid, epoch, mfiles, assignment };
  const manifest = await new ManifestBuilder().build({ generationId: gid, epoch, folderId: FOLDER, state: 'closed', serveMode: 'staging', files: mfiles });
  await env.catalog.recordManifest(manifest);
  const published = { generationId: gid, epoch, manifestId: manifest.manifestId, folderId: FOLDER };
  return { gid, epoch, mfiles, assignment, manifest, published };
}

// ---------- behaviour, reported per tree: RED = the behaviour P2 forbids is possible; GREEN = it is refused ----------
const out = [];
const report = (id, red, text) => { out.push(id + ' ' + (red ? 'RED  ' : 'GREEN') + ' ' + text); console.log(out[out.length - 1]); };
async function tryGen(env, specs, opt) { try { return { g: await generation(env, specs, opt) }; } catch (e) { return { e }; } }
async function budget(env, published) {
  try { const b = await env.catalog.requestBudget(published); b.abort(); return 'granted'; } catch (e) { return 'refused:' + ((e && (e.detail || e.reason)) || String(e)); }
}

report('B0', typeof SendCatalog.prototype.assignVersions !== 'function', 'the catalog decides no version itself (assignVersions ' +
  (typeof SendCatalog.prototype.assignVersions === 'function' ? 'present' : 'absent') + ')');

{ // B1: a version vector chosen by the caller (the lab style {id:1,value:1}, not even this device) is recorded and published
  const env = await newEnv();
  const r = await tryGen(env, [['a.bin', 200000, 1]], { callerVersion: '[{"id":"1","value":"1"}]' });
  report('B1', r.g !== undefined, 'a caller-chosen version vector of another device is recorded: ' + (r.g ? 'recorded, budget ' + await budget(env, r.g.published) : 'refused (' + (r.e && r.e.message) + ')'));
  await closeEnv(env);
}

{ // B2: the catalog lost after publishing {short:1} for content X; a new catalog publishes {short:1} again for content Y
  const env = await newEnv();
  const first = await tryGen(env, [['a.bin', 200000, 1]], typeof SendCatalog.prototype.assignVersions === 'function' ? {} : { callerVersion: vj(1) });
  await closeEnv(env);
  rmSync(dbPath(env), { force: true }); rmSync(dbPath(env) + '-wal', { force: true }); rmSync(dbPath(env) + '-shm', { force: true });
  await reopen(env);
  const fresh = typeof SendCatalog.prototype.assignVersions === 'function' ? {} : { callerVersion: vj(1) };
  const second = await tryGen(env, [['a.bin', 200000, 2]], fresh);
  const v1 = first.g ? first.g.mfiles[0].versionJson : '?';
  const v2 = second.g ? second.g.mfiles[0].versionJson : '-';
  const b = second.g ? await budget(env, second.g.published) : 'no manifest';
  report('B2', second.g !== undefined && v1 === v2 && b === 'granted', 'after the catalog was lost, other content of a.bin gets ' + v2 +
    ' (before: ' + v1 + '), budget ' + b + (second.e ? ', refused: ' + ((second.e.reason || '') + ' ' + second.e.message) : ''));
  await closeEnv(env);
}
console.log('P2 behaviour: ' + out.filter((l) => l.includes(' RED ')).length + ' RED of ' + out.length);
