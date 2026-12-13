// H013.2 P2: production version vectors over the real ArkTS sources (SendCatalog, OutboundDDL, VersionAnchor, ManifestBuilder, ...).
// Real: SendCatalog with node:sqlite executing the real DDL and triggers, FsBoundary, VerifiedStaging, the version anchor file.
// Fake: file IO, SQLite, SHA-256 and randomness are Node shims (outbound_host_env.mjs). A restart is a REAL second process: this file
// runs itself as a child (H013_P2_CHILD) with its own module copies over the same files directory. Host adaptation, NOT native.
// usage: node experiments/P2/test_versioning.mjs   (H013_CORE_SOURCE_DIR=<ets dir> for RED and the mutation check; H013_P2_ONLY=<prefix>)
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
const summary = (a) => Object.fromEntries(a.map((x) => [x.name, x.value + (x.reused ? 'r' : 'n')]));

// ---------- child process (a real restart) ----------
function runChild(mode, env, specs, extra = {}) {
  const r = spawnSync(process.execPath, [THIS_FILE], { encoding: 'utf8', timeout: 120000,
    env: { ...process.env, H013_P2_CHILD: mode, H013_P2_FILES: env.files, H013_P2_NAME: env.name, H013_P2_SPECS: JSON.stringify(specs), ...extra } });
  const line = (r.stdout || '').split('\n').find((l) => l.startsWith('P2CHILD '));
  if (r.status !== 0 || line === undefined) throw new Error('child ' + mode + ' failed: ' + (r.stderr || r.stdout || '').slice(-600));
  return JSON.parse(line.slice('P2CHILD '.length));
}
if (process.env.H013_P2_CHILD) {
  const mode = process.env.H013_P2_CHILD;
  const env = await openEnv(process.env.H013_P2_FILES, process.env.H013_P2_NAME);
  const out = { mode, pid: process.pid };
  try {
    const specs = JSON.parse(process.env.H013_P2_SPECS);
    if (mode === 'gen' || mode === 'assign-only') {
      try {
        const g = await generation(env, specs, { label: 'c', manifest: mode === 'gen' });
        out.gid = g.gid; out.assignment = g.assignment.map((a) => ({ name: a.name, value: a.value, reused: a.reused, versionJson: a.versionJson }));
        out.manifest = g.manifest ? g.manifest.manifestId : '';
        if (g.published) { const b = await env.catalog.requestBudget(g.published); b.abort(); out.budget = 'granted'; }
      } catch (e) { out.error = String(e && e.message); out.reason = e && e.reason; out.detail = e && e.detail; }
    }
  } finally { await closeEnv(env); }
  console.log('P2CHILD ' + JSON.stringify(out));
  process.exit(0);
}

// ---------- runner ----------
const results = [];
const ONLY = process.env.H013_P2_ONLY ?? '';
async function check(name, fn) {
  if (ONLY.length > 0 && !name.startsWith(ONLY)) return;
  try { await fn(); results.push({ name, ok: true }); console.log('PASS ' + name); }
  catch (e) { results.push({ name, ok: false }); console.log('FAIL ' + name + ' :: ' + ((e && e.message) || e)); }
}
function ok(c, m) { if (!c) throw new Error(m); }
async function refusal(p) { try { await p; return null; } catch (e) { return e; } }
const isLost = (e) => e instanceof OutboundBlockedError && (e.reason === 'version_state_lost' || e.detail === 'version_state_lost');
async function budgetRefusal(env, published, device) {
  const e = await refusal((async () => { const b = await env.catalog.requestBudget(published, undefined, device); b.abort(); })());
  return e === null ? 'granted' : (e instanceof OutboundBlockedError ? e.detail : 'other:' + String(e && e.message));
}

await check('V1 a fresh catalog: the core assigns {short id of THIS device, epoch 1}; reservation and versions are durable before the manifest', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, [['a.bin', 300000, 1], ['b.bin', 200000, 2]], { manifest: false });
    ok(JSON.stringify(summary(g.assignment)) === JSON.stringify({ 'a.bin': '1n', 'b.bin': '1n' }), 'assignment ' + JSON.stringify(summary(g.assignment)));
    ok(g.assignment.every((a) => a.versionJson === vj(1)), 'versionJson ' + g.assignment.map((a) => a.versionJson).join(' '));
    // durable before any manifest exists: in the database AND in the anchor file
    const st = sql(env, 'SELECT short_id,last_epoch FROM version_state');
    ok(st.length === 1 && st[0].short_id === SHORT && Number(st[0].last_epoch) === 1, 'version_state ' + JSON.stringify(st));
    ok(sql(env, 'SELECT count(*) AS n FROM file_versions')[0].n === 2, 'file_versions not written');
    ok(sql(env, 'SELECT count(*) AS n FROM manifests')[0].n === 0, 'precondition: no manifest yet');
    ok(existsSync(anchorPath(env)) && /committed/.test(readFileSync(anchorPath(env), 'utf8')), 'the anchor does not hold a committed reservation');
  } finally { await closeEnv(env); }
});

await check('V2 restart (real processes) between generations: unchanged keeps its version, changed gets a higher one, a revert never gets an old one', async () => {
  const env = await newEnv(); await closeEnv(env);
  const c1 = runChild('gen', env, [['a.bin', 300000, 1], ['b.bin', 200000, 2]]);
  const c2 = runChild('gen', env, [['a.bin', 300000, null], ['b.bin', 200000, 3]]);       // a untouched on disk, b changed
  const c3 = runChild('gen', env, [['a.bin', 300000, null], ['b.bin', 200000, 2]]);       // b back to the content of c1
  const s = (c) => c.error ? 'ERR ' + c.error : JSON.stringify(Object.fromEntries(c.assignment.map((x) => [x.name, x.value + (x.reused ? 'r' : 'n')])));
  ok(s(c1) === JSON.stringify({ 'a.bin': '1n', 'b.bin': '1n' }), 'c1 ' + s(c1));
  ok(s(c2) === JSON.stringify({ 'a.bin': '1r', 'b.bin': '2n' }), 'c2 ' + s(c2));
  ok(s(c3) === JSON.stringify({ 'a.bin': '1r', 'b.bin': '3n' }), 'c3 (a revert must get a NEW, higher version) ' + s(c3));
  ok([c1, c2, c3].every((c) => c.budget === 'granted'), 'each process publishes its own generation: ' + [c1, c2, c3].map((c) => c.budget).join(','));
  ok(new Set([c1.pid, c2.pid, c3.pid]).size === 3, 'not three processes');
});

await check('V3 a crash after the reservation (before the manifest) burns the epoch: a later different content never gets that version', async () => {
  const env = await newEnv(); await closeEnv(env);
  runChild('gen', env, [['a.bin', 300000, 1]]);
  const crashed = runChild('assign-only', env, [['a.bin', 300000, 7]]);                   // reserved and versioned, never published
  const next = runChild('gen', env, [['a.bin', 300000, 8]]);                              // different content again
  ok(crashed.assignment && crashed.assignment[0].value === '2', 'crashed ' + JSON.stringify(crashed));
  ok(next.assignment && next.assignment[0].value === '3' && !next.assignment[0].reused, 'the version of the crashed reservation was reused: ' + JSON.stringify(next));
});

await check('V4 recordManifest refuses versions the core did not assign (lab style, lower, other device, other content)', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, [['a.bin', 300000, 1]], { manifest: false });
    for (const [label, version] of [['lab', '[{"id":"1","value":"1"}]'], ['other device', '[{"id":"' + shortOf(OTHER) + '","value":"1"}]'], ['higher', vj(2)]]) {
      const files = g.mfiles.map((f) => ({ ...f, versionJson: version }));
      const m = await new ManifestBuilder().build({ generationId: g.gid, epoch: g.epoch, folderId: FOLDER, state: 'closed', serveMode: 'staging', files });
      const e = await refusal(env.catalog.recordManifest(m));
      ok(e !== null && /version/.test(String(e.message)), label + ': recorded (' + (e && e.message) + ')');
    }
    // the assigned versions, but another modification time (a different index entry): not the content the version was assigned for
    const files = g.mfiles.map((f) => ({ ...f, mtimeMs: f.mtimeMs + 1000 }));
    const m = await new ManifestBuilder().build({ generationId: g.gid, epoch: g.epoch, folderId: FOLDER, state: 'closed', serveMode: 'staging', files });
    const e = await refusal(env.catalog.recordManifest(m));
    ok(e !== null && /version/.test(String(e.message)), 'other content recorded under the assigned version (' + (e && e.message) + ')');
    const good = await new ManifestBuilder().build({ generationId: g.gid, epoch: g.epoch, folderId: FOLDER, state: 'closed', serveMode: 'staging', files: g.mfiles });
    await env.catalog.recordManifest(good);
  } finally { await closeEnv(env); }
});

await check('V5 lost anchor: publication refused (version_state_lost) and no new version is assigned', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, [['a.bin', 300000, 1]]);
    ok(await budgetRefusal(env, g.published) === 'granted', 'precondition');
    unlinkSync(anchorPath(env));
    ok(await budgetRefusal(env, g.published) === 'version_state_lost', 'publication not refused: ' + await budgetRefusal(env, g.published));
    const e = await refusal(generation(env, [['a.bin', 300000, 2]]));
    ok(isLost(e), 'a new version was assigned without the anchor: ' + (e && e.message));
  } finally { await closeEnv(env); }
});

await check('V6 corrupt anchor and an anchor of another catalog: version_state_lost', async () => {
  const env = await newEnv(); const env2 = await newEnv();
  try {
    const g = await generation(env, [['a.bin', 300000, 1]]);
    await generation(env2, [['a.bin', 300000, 1]]);
    const good = readFileSync(anchorPath(env), 'utf8');
    writeFileSync(anchorPath(env), good.slice(0, good.length - 7));
    ok(await budgetRefusal(env, g.published) === 'version_state_lost', 'a truncated anchor was accepted');
    copyFileSync(anchorPath(env2), anchorPath(env));                       // a valid anchor, but of another catalog instance
    ok(await budgetRefusal(env, g.published) === 'version_state_lost', 'the anchor of another catalog was accepted');
    ok(isLost(await refusal(generation(env, [['a.bin', 300000, 2]]))), 'a new version was assigned');
  } finally { await closeEnv(env); await closeEnv(env2); }
});

await check('V7 the catalog replaced by an OLDER valid copy (anchor kept): version_state_lost', async () => {
  const env = await newEnv();
  try {
    await generation(env, [['a.bin', 300000, 1]]);
    await closeEnv(env); const copy = dbPath(env) + '.copy'; copyFileSync(dbPath(env), copy); await reopen(env);
    await generation(env, [['a.bin', 300000, 2]]);                         // epoch 2 committed in database and anchor
    await closeEnv(env); copyFileSync(copy, dbPath(env)); await reopen(env);
    const e = await refusal(generation(env, [['a.bin', 300000, 3]]));
    ok(isLost(e), 'a rolled back catalog assigned versions again: ' + (e && e.message));
    const g1 = (await env.catalog.generations())[0];
    ok(g1 !== undefined, 'precondition');
  } finally { await closeEnv(env); }
});

await check('V8 the catalog lost (a new empty catalog, the anchor kept): version_state_lost', async () => {
  const env = await newEnv();
  try {
    await generation(env, [['a.bin', 300000, 1]]);
    await closeEnv(env); unlinkSync(dbPath(env)); await reopen(env);
    ok(isLost(await refusal(generation(env, [['a.bin', 300000, 1]]))), 'versions restarted in a new catalog');
  } finally { await closeEnv(env); }
});

await check('V9 a reservation that failed after the anchor was written: the epoch is burned, nothing is published until a new reservation commits', async () => {
  const env = await newEnv();
  try {
    const g1 = await generation(env, [['a.bin', 300000, 1]]);
    sqlRun(env, "CREATE TRIGGER p2_inject BEFORE INSERT ON generation_versions BEGIN SELECT RAISE(ABORT,'injected failure'); END");
    const e = await refusal(generation(env, [['a.bin', 300000, 2]]));
    sqlRun(env, 'DROP TRIGGER p2_inject');
    ok(e !== null && /CONSTRAINT|injected/.test(String(e.message)), 'precondition: the reservation failed (' + (e && e.message) + ')');
    ok(sql(env, 'SELECT last_epoch FROM version_state')[0].last_epoch === 1, 'the failed reservation reached the database');
    ok(await budgetRefusal(env, g1.published) !== 'granted', 'published while a reservation is open');
    const g3 = await generation(env, [['a.bin', 300000, 3]]);
    ok(g3.assignment[0].value === '3' && !g3.assignment[0].reused, 'the burned epoch was used: ' + JSON.stringify(g3.assignment));
    ok(await budgetRefusal(env, g3.published) === 'granted', 'the new generation is not publishable');
  } finally { await closeEnv(env); }
});

await check('V10 an older generation of this process is superseded once a newer version of one of its files was assigned', async () => {
  const env = await newEnv();
  try {
    const g1 = await generation(env, [['a.bin', 300000, 1], ['b.bin', 200000, 2]]);
    const g2 = await generation(env, [['a.bin', 300000, null], ['b.bin', 200000, 3]]);
    ok(await budgetRefusal(env, g2.published) === 'granted', 'the newest generation is not publishable');
    ok(await budgetRefusal(env, g1.published) === 'version_superseded', 'the superseded generation: ' + await budgetRefusal(env, g1.published));
  } finally { await closeEnv(env); }
});

await check('V11 device binding: the versions belong to the device they were assigned for', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, [['a.bin', 300000, 1]]);
    ok(await budgetRefusal(env, g.published, LOCAL) === 'granted', 'own device refused');
    ok(await budgetRefusal(env, g.published, OTHER) === 'version_invalid', 'another device accepted: ' + await budgetRefusal(env, g.published, OTHER));
    // another device identity on a catalog with history of this folder is not a silent fresh start
    ok(isLost(await refusal(generation(env, [['a.bin', 300000, 2]], { device: OTHER }))), 'another device started fresh counters silently');
  } finally { await closeEnv(env); }
});

await check('V12 assignment is idempotent for a generation and never maps one version to two contents', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, [['a.bin', 300000, 1]], { manifest: false });
    const again = await env.catalog.assignVersions(g.gid, LOCAL, g.mfiles.map((f) => ({ ...f, versionJson: '' })));
    ok(again[0].value === g.assignment[0].value, 'not idempotent');
    const other = g.mfiles.map((f) => ({ ...f, versionJson: '', mtimeMs: f.mtimeMs + 5000 }));
    ok((await refusal(env.catalog.assignVersions(g.gid, LOCAL, other))) !== null, 'a second content was assigned in the same generation');
  } finally { await closeEnv(env); }
});

await check('V13 the version tables are append-only and monotonic (database triggers)', async () => {
  const env = await newEnv();
  try {
    await generation(env, [['a.bin', 300000, 1]]);
    await generation(env, [['a.bin', 300000, 2]]);
    const bad = ['UPDATE version_state SET last_epoch=1', 'DELETE FROM version_state', "UPDATE version_state SET instance_id='" + '0'.repeat(32) + "'",
      'UPDATE file_versions SET value=9', 'DELETE FROM file_versions', 'DELETE FROM generation_versions', 'UPDATE generation_versions SET epoch=7',
      "INSERT INTO file_versions(local_device,folder_id,name,value,content_key,generation_id) SELECT local_device,folder_id,name,1,'" + 'a'.repeat(64) + "',generation_id FROM file_versions LIMIT 1"];
    for (const s of bad) {
      let threw = false; try { sqlRun(env, s); } catch (e) { threw = true; }
      ok(threw, 'accepted: ' + s);
    }
  } finally { await closeEnv(env); }
});

await check('V14 migration: a version-2 catalog with recorded manifests and no version state is migrated, then refuses (version_state_lost); an empty one starts', async () => {
  // a version-2 catalog = this schema minus the version objects, version '2' (P1 shape), built from a real catalog
  async function asV2(env) {
    await closeEnv(env);
    const db = new DatabaseSync(dbPath(env));
    try {
      db.exec('PRAGMA foreign_keys=ON');db.exec('BEGIN IMMEDIATE');
      const schema=db.prepare("SELECT type,name,sql FROM sqlite_master WHERE type IN ('table','trigger') AND name NOT LIKE 'sqlite_%'").all();
      const triggers=schema.filter(x=>x.type==='trigger'),children=['manifest_files','manifest_blocks','staging_records','generation_items'],all=['source_items',...children];
      const table=Object.fromEntries(schema.filter(x=>x.type==='table').map(x=>[x.name,x.sql]));
      for(const n of all)db.exec('CREATE TEMP TABLE hs_fixture_'+n+' AS SELECT * FROM '+n);
      for(const t of triggers)db.exec('DROP TRIGGER '+t.name);
      for(const n of [...children].reverse())db.exec('DROP TABLE '+n);db.exec('DROP TABLE source_items');
      db.exec(table.source_items.replace('UNIQUE (folder_id, kind, source_uri, name)','UNIQUE (folder_id, name)'));db.exec('INSERT INTO source_items SELECT * FROM hs_fixture_source_items');
      for(const n of children){db.exec(table[n]);db.exec('INSERT INTO '+n+' SELECT * FROM hs_fixture_'+n)}
      for(const t of triggers)db.exec(t.sql);for(const n of all)db.exec('DROP TABLE hs_fixture_'+n);
      for(const t of M.OutboundDDL.OUTBOUND_V3_TRIGGERS)db.exec('DROP TRIGGER '+t);
      for(const n of ['file_versions','generation_versions','version_state'])db.exec('DROP TABLE '+n);
      db.exec("UPDATE schema_meta SET value='2' WHERE key='outbound_schema_version'");db.exec('COMMIT');
    } finally { db.close(); }
    if (existsSync(anchorPath(env))) unlinkSync(anchorPath(env));
    await reopen(env);
  }
  const withHistory = await newEnv();
  try {
    await generation(withHistory, [['a.bin', 300000, 1]]);
    await asV2(withHistory);
    ok(sql(withHistory, "SELECT value FROM schema_meta WHERE key='outbound_schema_version'")[0].value === '4', 'not migrated to 4');
    ok(isLost(await refusal(generation(withHistory, [['a.bin', 300000, 2]]))), 'a catalog with published history started new counters');
  } finally { await closeEnv(withHistory); }
  const empty = await newEnv();
  try {
    await asV2(empty);
    const g = await generation(empty, [['a.bin', 300000, 1]]);
    ok(g.assignment[0].value === '1', 'an empty migrated catalog did not start');
  } finally { await closeEnv(empty); }
});

await check('V15 OBSERVATION (limit, documented): the catalog AND its anchor restored together from an older consistent copy are not detectable locally', async () => {
  const env = await newEnv();
  try {
    await generation(env, [['a.bin', 300000, 1]]);
    await closeEnv(env);
    copyFileSync(dbPath(env), dbPath(env) + '.old'); copyFileSync(anchorPath(env), anchorPath(env) + '.old'); await reopen(env);
    const g2 = await generation(env, [['a.bin', 300000, 2]]);
    await closeEnv(env); copyFileSync(dbPath(env) + '.old', dbPath(env)); copyFileSync(anchorPath(env) + '.old', anchorPath(env)); await reopen(env);
    const g3 = await generation(env, [['a.bin', 300000, 3]]);
    // NOT a pass condition of safety: the check passes when the limit is exactly as documented (value 2 handed out a second time)
    ok(g2.assignment[0].value === '2' && g3.assignment[0].value === '2', 'the limit is not as documented: ' + g2.assignment[0].value + '/' + g3.assignment[0].value);
    console.log('OBSERVATION V15: a full rollback (catalog + anchor) hands out version ' + g3.assignment[0].value + ' again for other content; not detectable locally');
  } finally { await closeEnv(env); }
});

// V16 kills M10. V7 only refuses a new assignment; the publication gate has its own epoch comparison.
await check('V16 the publication gate refuses a committed epoch the catalog does not hold', async () => {
  const rolled = await newEnv();
  try {
    const g1 = await generation(rolled, [['a.bin', 300000, 1]]);
    const before = await budgetRefusal(rolled, g1.published);
    ok(before === 'granted', 'precondition: ' + before);
    await closeEnv(rolled);
    const copy = dbPath(rolled) + '.copy';
    copyFileSync(dbPath(rolled), copy);
    await reopen(rolled);
    await generation(rolled, [['a.bin', 300000, 2]]);
    await closeEnv(rolled);
    copyFileSync(copy, dbPath(rolled));
    await reopen(rolled);
    ok(Number(sql(rolled, 'SELECT last_epoch FROM version_state')[0].last_epoch) === 1, 'precondition: restored catalog epoch');
    ok(/ 2 committed/.test(readFileSync(anchorPath(rolled), 'utf8')), 'precondition: anchor stayed at the newer committed epoch');
    const older = await budgetRefusal(rolled, g1.published);
    ok(older === 'version_state_lost', 'an older catalog under a newer committed anchor was published: ' + older);
  } finally { await closeEnv(rolled); }
  const ahead = await newEnv();
  try {
    const g = await generation(ahead, [['a.bin', 300000, 1]]);
    sqlRun(ahead, 'UPDATE version_state SET last_epoch=2');
    const got = await budgetRefusal(ahead, g.published);
    ok(got === 'version_state_lost', 'a catalog ahead of its committed anchor was published: ' + got);
  } finally { await closeEnv(ahead); }
});

// V17 kills M11. The next-epoch reservation is also refused by the epoch comparison (as version_state_lost);
// a reservation of the epoch the catalog already holds is refused only by the phase check.
await check('V17 the publication gate refuses an open reservation of this epoch and of the next one', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, [['a.bin', 300000, 1]]);
    const before = await budgetRefusal(env, g.published);
    ok(before === 'granted', 'precondition: ' + before);
    const text = readFileSync(anchorPath(env), 'utf8');
    ok(text.split(' committed\n').length === 2, 'precondition: one committed entry');
    writeFileSync(anchorPath(env), text.replace(' committed\n', ' reserved\n'));
    const same = await budgetRefusal(env, g.published);
    ok(same === 'version_reservation_open', 'a reservation of the catalog epoch was published: ' + same);
    const lines = readFileSync(anchorPath(env), 'utf8').split('\n');
    const bumped = lines.map((l) => l.startsWith('e ') ? l.replace(/ 1 reserved$/, ' 2 reserved') : l).join('\n');
    ok(bumped !== lines.join('\n'), 'precondition: the entry epoch was rewritten');
    writeFileSync(anchorPath(env), bumped);
    const next = await budgetRefusal(env, g.published);
    ok(next === 'version_reservation_open', 'a reservation of the next epoch was not version_reservation_open: ' + next);
  } finally { await closeEnv(env); }
});

// V18 kills M18. With version state present, a corrupt anchor and a missing one both refuse; an empty catalog would start.
await check('V18 a corrupt anchor on a catalog with no version state is version_state_lost, not a fresh start', async () => {
  const env = await newEnv();
  try {
    ok(!existsSync(anchorPath(env)), 'precondition: no anchor yet');
    const corrupt = 'not-an-anchor\n';
    writeFileSync(anchorPath(env), corrupt);
    const e = await refusal(generation(env, [['a.bin', 300000, 1]]));
    ok(isLost(e), 'a corrupt anchor was treated as absent and versions started: ' + (e && e.message));
    ok(sql(env, 'SELECT count(*) AS n FROM version_state')[0].n === 0, 'version_state was created from a corrupt anchor');
    ok(readFileSync(anchorPath(env), 'utf8') === corrupt, 'the corrupt anchor was replaced');
  } finally { await closeEnv(env); }
});

// V19 kills M19. Dropping the end line leaves a well-formed entry in front of a trailer the parser skips;
// a wrong count keeps the entry too. The shape check still requires the trailing newline, so it does not cover these.
await check('V19 the anchor parser rejects a missing end line and a wrong end count', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, [['a.bin', 300000, 1]]);
    const before = await budgetRefusal(env, g.published);
    ok(before === 'granted', 'precondition: ' + before);
    const lines = readFileSync(anchorPath(env), 'utf8').split('\n');
    ok(lines.length === 4 && lines[1].startsWith('e ') && lines[2].startsWith('end ') && lines[3] === '', 'precondition shape');
    writeFileSync(anchorPath(env), [lines[0], lines[1], 'trailer-not-end', ''].join('\n'));
    const missing = await budgetRefusal(env, g.published);
    ok(missing === 'version_state_lost', 'a missing end line was published: ' + missing);
    ok(isLost(await refusal(generation(env, [['a.bin', 300000, 2]]))), 'a missing end line assigned a new version');
    writeFileSync(anchorPath(env), [lines[0], lines[1], 'end 9', ''].join('\n'));
    const wrong = await budgetRefusal(env, g.published);
    ok(wrong === 'version_state_lost', 'a wrong end count was published: ' + wrong);
  } finally { await closeEnv(env); }
});

// V20 states the trigger directly. It does not kill M22: while NEW.value must equal last_epoch, a lower value cannot get that far,
// and an equal value hits the primary key. C01 removes both clauses; V20 kills C01.
await check('V20 a version lower than the newest of a name cannot be appended into a gap', async () => {
  const env = await newEnv();
  try {
    await generation(env, [['a.bin', 300000, 1]]);
    await generation(env, [['a.bin', 300000, null]]);
    await generation(env, [['a.bin', 300000, 3]]);
    const values = sql(env, 'SELECT value FROM file_versions ORDER BY value').map((r) => Number(r.value));
    ok(JSON.stringify(values) === '[1,3]', 'precondition values ' + JSON.stringify(values));
    const mid = sql(env, 'SELECT generation_id FROM generation_versions WHERE epoch=2');
    ok(mid.length === 1, 'precondition: the reused generation reserved epoch 2');
    const row = sql(env, 'SELECT hex(local_device) AS d, folder_id FROM version_state')[0];
    const insert = "INSERT INTO file_versions(local_device,folder_id,name,value,content_key,generation_id) VALUES(x'" +
      row.d + "','" + row.folder_id + "','a.bin',2,'" + 'b'.repeat(64) + "','" + mid[0].generation_id + "')";
    let err = null;
    try { sqlRun(env, insert); } catch (e) { err = e; }
    ok(err !== null && /file_versions/.test(String(err.message)), 'a lower gap version was appended (' + (err && err.message) + ')');
    const after = sql(env, 'SELECT value FROM file_versions ORDER BY value').map((r) => Number(r.value));
    ok(JSON.stringify(after) === '[1,3]', 'the gap row stayed ' + JSON.stringify(after));
  } finally { await closeEnv(env); }
});

// P2-M01 (mentor 10. 12.): the FIRST reservation of a catalog is interrupted after the anchor holds 'reserved 1' and before any
// version_state row exists. Expected: refused, also after reopening; nothing is reset or re-created, the anchor stays as it is.
await check('V21 a first reservation interrupted before version_state exists is refused (version_state_lost), never repaired', async () => {
  const env = await newEnv();
  try {
    sqlRun(env, "CREATE TRIGGER p2_inject BEFORE INSERT ON generation_versions BEGIN SELECT RAISE(ABORT,'injected failure'); END");
    const e = await refusal(generation(env, [['a.bin', 300000, 1]]));
    sqlRun(env, 'DROP TRIGGER p2_inject');
    ok(e !== null && /CONSTRAINT|injected/.test(String(e.message)), 'precondition: the first reservation failed (' + (e && e.message) + ')');
    ok(sql(env, 'SELECT count(*) AS n FROM version_state')[0].n === 0, 'precondition: no version_state row');
    const anchor = readFileSync(anchorPath(env), 'utf8');
    ok(/ 1 reserved\n/.test(anchor), 'precondition: the anchor holds reserved 1: ' + JSON.stringify(anchor));
    for (const round of ['same process', 'after reopen']) {
      if (round === 'after reopen') await reopen(env);
      const e2 = await refusal(generation(env, [['a.bin', 300000, 2]]));
      ok(isLost(e2), round + ': not version_state_lost: ' + (e2 && (e2.reason + ' ' + e2.message)));
      ok(sql(env, 'SELECT count(*) AS n FROM version_state')[0].n === 0, round + ': a version state was created');
      ok(sql(env, 'SELECT count(*) AS n FROM generation_versions')[0].n === 0 && sql(env, 'SELECT count(*) AS n FROM file_versions')[0].n === 0,
        round + ': versions were written');
      ok(readFileSync(anchorPath(env), 'utf8') === anchor, round + ': the anchor was changed (reset or repaired)');
    }
  } finally { await closeEnv(env); }
});

// P2-M02 (mentor 10. 12.): one maximum epoch for the anchor parser, the assignment and the database contract (2^53-1, exact in a
// Number, in SQLite INTEGER and in a BEP uint64). The last epoch is assigned and published; the next one is refused before the anchor
// is touched; the database and the parser refuse anything above it.
const MAX_EPOCH = 9007199254740991;
await check('V22 the maximum epoch is the same for the parser, the assignment and the database; the next one is refused', async () => {
  const env = await newEnv();
  try {
    await generation(env, [['a.bin', 300000, 1]]);
    const inst = sql(env, 'SELECT instance_id FROM version_state')[0].instance_id;
    sqlRun(env, 'UPDATE version_state SET last_epoch=' + (MAX_EPOCH - 1));
    writeFileSync(anchorPath(env), readFileSync(anchorPath(env), 'utf8').replace(' 1 committed\n', ' ' + (MAX_EPOCH - 1) + ' committed\n'));
    const last = await generation(env, [['a.bin', 300000, 2]]);
    ok(last.assignment[0].value === String(MAX_EPOCH), 'the maximum epoch was not assigned: ' + JSON.stringify(last.assignment));
    ok(new RegExp(' ' + MAX_EPOCH + ' committed\n').test(readFileSync(anchorPath(env), 'utf8')), 'the anchor does not hold the maximum epoch');
    ok(await budgetRefusal(env, last.published) === 'granted', 'the maximum epoch is not publishable');
    const anchor = readFileSync(anchorPath(env), 'utf8');
    const e = await refusal(generation(env, [['a.bin', 300000, 3]]));
    ok(e instanceof OutboundBlockedError && e.reason === 'version_epoch_exhausted', 'the next epoch was not refused as exhausted: ' + (e && (e.reason + ' ' + e.message)));
    ok(readFileSync(anchorPath(env), 'utf8') === anchor, 'the anchor was written for an exhausted epoch');
    ok(String(sql(env, 'SELECT last_epoch FROM version_state')[0].last_epoch) === String(MAX_EPOCH), 'the state moved past the maximum');
    let dbRefused = false;
    try { sqlRun(env, 'UPDATE version_state SET last_epoch=' + (MAX_EPOCH + 1)); } catch (x) { dbRefused = true; }
    ok(dbRefused, 'the database accepted an epoch above the maximum');
    writeFileSync(anchorPath(env), anchor.replace(' ' + MAX_EPOCH + ' committed\n', ' 9007199254740992 committed\n'));
    ok(await budgetRefusal(env, last.published) === 'version_state_lost', 'the parser accepted an epoch above the maximum');
    // a reservation one above the maximum would otherwise read as an open reservation of the next epoch
    writeFileSync(anchorPath(env), anchor.replace(' ' + MAX_EPOCH + ' committed\n', ' 9007199254740992 reserved\n'));
    ok(await budgetRefusal(env, last.published) === 'version_state_lost', 'a reservation above the maximum was read as an open reservation');
    const VA = M.VersionAnchor;
    ok(VA.MAX_EPOCH === MAX_EPOCH && VA.isEpoch(String(MAX_EPOCH)) && !VA.isEpoch('9007199254740992') && !VA.isEpoch('0') &&
      !VA.isEpoch('99999999999999999'), 'isEpoch does not hold the one maximum');
    let parsed = false;
    try { VA.parseAnchor(anchor.replace(' ' + MAX_EPOCH + ' committed\n', ' 9007199254740992 committed\n')); parsed = true; } catch (x) { }
    ok(!parsed && VA.parseAnchor(anchor)[0].epoch === MAX_EPOCH, 'the parser does not hold the one maximum');
    ok(inst.length === 32, 'precondition: instance id');
  } finally { await closeEnv(env); }
});

const failed = results.filter((r) => !r.ok).length;
console.log('\nP2 versioning (host): passed=' + (results.length - failed) + ' failed=' + failed + ' unhandled=' + unhandled);
if (failed > 0) process.exitCode = 1;
