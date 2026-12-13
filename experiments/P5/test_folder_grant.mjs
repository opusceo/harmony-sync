// H013.2 P5: the user-selected backup folder (design §4) over the real ArkTS sources (Node strips the types).
// Real: FolderGrant (keeper, record), FolderGeneration (prepare with SandboxAuthorization 'uri', SourceScanner, ContentReader,
//       BlockHasher, SendCatalog.stageItem/VerifiedStaging, ManifestBuilder, assignVersions), BackupCoordinator, BackupRecordFile,
//       Responder, LifecycleLease, the version anchor.
// Fake: the system picker and the platform grant store (the fileShare shim; a held folder URI holds the URIs below it, as upstream
//       PolicyTrie::CheckPath does), file IO and SQLite (Node shims), the TLS socket (scripted peer). NativeFolderGrant.ets is NOT run here.
// Host adaptation, NOT native behaviour: the picker, persistPermission and a revocation on the platform are claimed only from the
// emulator (RESULT-P5). Production sending stays off: the lab ports set labRun.
// usage: node experiments/P5/test_folder_grant.mjs   (H013_CORE_SOURCE_DIR=<ets dir> for RED and mutants; H013_P5_ONLY=<prefix>)
import { mkdtempSync, mkdirSync, openSync, closeSync, writeSync, existsSync, readFileSync, writeFileSync, readdirSync, lstatSync, statSync, utimesSync, renameSync, symlinkSync, ftruncateSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash, randomBytes } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { loadModules } from '../H013-1D/outbound_host_env.mjs';

const here = fileURLToPath(new URL('.', import.meta.url));
const repo = resolve(here, '../..');
const coreDir = process.env.H013_CORE_SOURCE_DIR ? resolve(process.env.H013_CORE_SOURCE_DIR) : join(repo, 'app/core/src/main/ets');
const THIS_FILE = fileURLToPath(import.meta.url);
const temp = mkdtempSync(join(tmpdir(), 'p5-'));
let unhandled = 0;
process.on('unhandledRejection', () => { unhandled++; });

// ---------- modules: the real core, plus stubs for the inbound side the adapter imports ----------
const stubDir = join(temp, 'stubs'); mkdirSync(stubDir);
const stub = (name, text) => { const p = join(stubDir, name + '.ets'); writeFileSync(p, text); return p; };
const CORE = ['BepCodec', 'IndexCodec', 'FsBoundary', 'CoreLog', 'CatalogDDL', 'CatalogStore', 'TransactionBoundary', 'SessionAdmission',
  'LifecycleLease', 'ProcessOwner', 'OperationEnvelope', 'SafeTree', 'BlockCodec', 'SyncDiagnostics'];
const OUTBOUND = ['ManifestBuilder', 'SourceScanner', 'ContentReader', 'BlockHasher', 'GenerationGuard', 'OutboundGeneration',
  'SandboxAuthorization', 'VerifiedStaging', 'OutboundDDL', 'SendCatalog', 'FrameRules', 'Lz4', 'Wire', 'Deadline', 'MonoTime',
  'PeerLink', 'PinnedTlsTransport', 'Responder', 'ProcessBoot', 'VersionAnchor', 'BackupStatus', 'BackupCoordinator', 'BackupRecordFile', 'FolderGrant', 'FolderGeneration', 'ProductionBackup'];
const files = {};
for (const n of CORE) files[n] = join(coreDir, n + '.ets');
for (const n of OUTBOUND) { const p = join(coreDir, 'outbound', n + '.ets'); if (existsSync(p)) files[n] = p; }
const P5_PRESENT = existsSync(join(coreDir, 'outbound', 'FolderGrant.ets')) && existsSync(join(coreDir, 'outbound', 'FolderGeneration.ets'));
files.SyncSession = stub('SyncSession', "export interface SyncConfig { address: string; }\n" +
  "export const FetchOutcome = { Committed: 'committed', Rejected: 'rejected', Failed: 'failed', Cancelled: 'cancelled' };\n" +
  "export class SyncSession { static isQuarantined(): boolean { return false; } }\n");
files.LiveCatalog = stub('LiveCatalog', "export class LiveCatalog { static async open(): Promise<LiveCatalog> { throw new Error('stub'); } }\n");
files.ConfigProvider = stub('ConfigProvider', "export interface ConfigResult { config?: unknown; code: string; }\n" +
  "export async function composeConfigBorrowed(a: any, b: any, n: string, e: any, t: any): Promise<any> { return await globalThis.__b4Compose(a,b,n,e,t); }\n");
files.IdentityStore = stub('IdentityStore', "export class IdentityStore {}\n");
files.PeerStore = stub('PeerStore', "export class PeerStore {}\n");
files.HilogShim = stub('HilogShim', "export const hilog = { info(): void {}, warn(): void {}, error(): void {} };\n");
// the adapter source unchanged except the hilog kit, which the shared host environment does not shim
files.TrustedSyncAdapter = stub('TrustedSyncAdapter', readFileSync(join(coreDir, 'TrustedSyncAdapter.ets'), 'utf8')
  .replace("from '@kit.PerformanceAnalysisKit'", "from './HilogShim'"));
// Exercise the real factory without opening a socket or invoking a system picker.
files.NativeTlsPort = stub('NativeTlsPort', "export class NativeTlsPort { constructor() { throw Error('unexpected TLS'); } }");
files.NativeFolderGrant = stub('NativeFolderGrant', "export class NativeFolderGrantPlatform { constructor() { throw Error('unexpected picker'); } }");
files.NativeBackupPorts = join(coreDir, 'outbound', 'NativeBackupPorts.ets');
const M = await loadModules(mkdtempSync(join(tmpdir(), 'p5-mods-')), files);
const { Stream, frame, helloFrame, closeBody, clusterBody } = M.BepCodec;
const { decodeIndex } = M.IndexCodec;
const { encodeRequest, decodeResponse } = M.BlockCodec;
const { SendCatalog, OutboundBlockedError } = M.SendCatalog;
const { VerifiedStaging, GRANTED_BLOCK_MAX } = M.VerifiedStaging;
const { SandboxAuthorization } = M.SandboxAuthorization;
const { ContentReader } = M.ContentReader;
const { SourceScanner } = M.SourceScanner;
const { BlockHasher } = M.BlockHasher;
const { ManifestBuilder } = M.ManifestBuilder;
const { GenerationGuard } = M.GenerationGuard;
const { FsBoundary, FsUncertainError, FsLimits } = M.FsBoundary;
const { LifecycleLease } = M.LifecycleLease;
const { PinnedTlsTransport } = M.PinnedTlsTransport;
const { Responder, RESPONDER_MAX_INVALID } = M.Responder;
const { TrustedSyncAdapter } = M.TrustedSyncAdapter;
const { PeerTlsRejectedError } = M.SyncDiagnostics;
const BC = M.BackupCoordinator ?? {};
const BR = M.BackupRecordFile ?? {};
const BS = M.BackupStatus;
const { fileIo, io, share, grantUri, revokeUri } = M.__corefile;
const FG = M.FolderGrant ?? {};
const FGEN = M.FolderGeneration ?? {};
const PB = M.ProductionBackup ?? {};

// ---------- runner ----------
const results = [];
const ONLY = process.env.H013_P5_ONLY ?? '';
const ISOLATED = process.env.H013_P5_ISOLATED ?? '';
async function check(name, fn) {
  if (ISOLATED !== '') return;
  if (ONLY.length > 0 && !name.startsWith(ONLY)) return;
  try { await fn(); results.push({ name, ok: true }); console.log('PASS ' + name); }
  catch (e) { results.push({ name, ok: false }); console.log('FAIL ' + name + ' :: ' + ((e && e.message) || e)); }
  share.prefix = true;
}
/** A scenario that retains a lease on purpose (an uncertain end): alone in a child process, the quarantine is process-wide. */
async function isolated(name, fn) {
  if (ISOLATED !== '') {
    if (ISOLATED !== name) return;
    try { await fn(); console.log('PASS ' + name); process.exit(0); }
    catch (e) { console.log('FAIL ' + name + ' :: ' + ((e && e.message) || e)); process.exit(1); }
  }
  if (ONLY.length > 0 && !name.startsWith(ONLY)) return;
  const c = spawnSync(process.execPath, [THIS_FILE], { env: { ...process.env, H013_P5_ISOLATED: name, H013_CORE_SOURCE_DIR: coreDir },
    encoding: 'utf8', timeout: 120000 });
  for (const trace of (c.stdout || "").split("\n").filter(s=>s.startsWith("TRACE "))) console.log(trace);
  const line = (c.stdout || '').split('\n').find((l) => l.startsWith('PASS ' + name) || l.startsWith('FAIL ' + name));
  const good = c.status === 0 && line !== undefined && line.startsWith('PASS ');
  results.push({ name, ok: good });
  console.log(good ? 'PASS ' + name : 'FAIL ' + name + ' :: ' + (line ? line.slice(name.length + 8) : 'child ' + c.status + ' ' + (c.stderr || '').slice(-200)));
}
function ok(c, m) { if (!c) throw new Error(m); }
share.prefix = true;
// P5.1-M05: the shim decodes a file:// URI path like a URI (host adaptation; the platform's own rule is checked natively, RESULT-P5.1)
io.decodeUri = true;

const sha = (b) => new Uint8Array(createHash('sha256').update(b).digest());
const hexOf = (b) => Buffer.from(b).toString('hex');
const flush = async () => { for (let i = 0; i < 6; i++) await new Promise((r) => setImmediate(r)); };
const gate = () => { let open; const p = new Promise((r) => { open = r; }); return { p, open }; };
const claims = (o) => [o.published, o.handed, o.peerConfirmed, o.independentlyVerified].join(',');

const FOLDER = 'lab-folder';
const BLOCK = 131072;
const DER = new Uint8Array(Buffer.from('fake-der-of-the-pinned-syncthing-peer'));
const PIN = sha(DER);
const LOCAL = new Uint8Array(32).fill(11);
const OUR_HELLO = { deviceName: 'phone', clientName: 'harmony-sync', clientVersion: '0.0.1' };
const PEER_HELLO = helloFrame({ deviceName: 'peer', clientName: 'syncthing', clientVersion: 'v2.1.2' });
const PEER_CLUSTER = clusterBody(PIN, LOCAL, FOLDER, 'Peer', 'Phone', 'Lab');
const TWO = [['item-a', 'a.bin', 300000], ['item-b', 'b.bin', 200000]];
const MAX_EPOCH = 9007199254740991;
const CONFIG = { address: '10.0.2.2' };   // the adapter's SyncConfig: the lab ports own the Responder configuration

// ---------- the scripted peer at the TlsPort seam (as test_responder.mjs) ----------
function peerPort(o = {}) {
  const p = { sends: [], frames: [], responses: [], indexes: [], connects: 0, closes: 0, handlers: null, stream: new Stream(),
    helloSeen: false, waiters: [], reqId: 0 };
  p.setHandlers = (m, e, c) => { p.handlers = { m, e, c }; };
  p.clearHandlers = () => { };
  p.connect = async () => { p.connects++; if (o.connectError) throw o.connectError; };
  p.protocol = async () => 'TLSv1.3';
  p.remoteCertificateDer = async () => (o.der ?? DER);
  p.deliver = (bytes) => { setImmediate(() => { if (p.handlers) p.handlers.m(bytes); }); };
  p.send = (bytes) => {
    const copy = new Uint8Array(bytes);
    p.sends.push(copy);
    if (o.sendHook) { const r = o.sendHook(p, copy); if (r) return r; }
    p.feed(copy);
    return Promise.resolve();
  };
  p.close = () => { p.closes++; if (o.closeMode === 'reject') return Promise.reject(new Error('close refused')); return Promise.resolve(); };
  p.feed = (bytes) => {
    p.stream.push(bytes);
    if (!p.helloSeen) {
      if (p.stream.nextHello() === null) return;
      p.helloSeen = true; p.stream.authorize(); p.stream.expectResponse(GRANTED_BLOCK_MAX + 64);
      p.deliver(PEER_HELLO); p.deliver(frame(0, PEER_CLUSTER));
    }
    let f;
    while ((f = p.stream.nextFrame()) !== null) {
      p.frames.push(f);
      if (f.messageType === 1) { p.indexes.push(f.body); p.index = decodeIndex(f.body, FOLDER); if (o.onIndex) setImmediate(() => { o.onIndex(p).catch((e) => { p.scriptError = e; }); }); }
      if (f.messageType === 4) { const r = decodeResponse(f.body); p.responses.push(r); const w = p.waiters.shift(); if (w) w(r); }
    }
  };
  p.nextResponse = () => new Promise((r) => { p.waiters.push(r); });
  p.ask = async (file, i) => {
    const b = file.blocks[i];
    const q = { id: ++p.reqId, folder: FOLDER, name: file.name, offset: b.offset, size: b.size, hash: new Uint8Array(b.hash), fromTemporary: false, blockNo: i };
    p.deliver(frame(3, encodeRequest(q)));
    return { q, r: await p.nextResponse() };
  };
  p.peerClose = () => p.deliver(frame(7, closeBody('done')));
  return p;
}
async function downloadAll(p) {
  p.verified = 0;
  for (const file of p.index.files) for (let i = 0; i < file.blocks.length; i++) {
    const { r } = await p.ask(file, i);
    if (r.code === 0 && hexOf(sha(r.data)) === hexOf(file.blocks[i].hash)) p.verified++;
  }
  p.peerClose();
}
function responderConfig(o = {}) {
  return { labRun: true, address: '10.0.2.2', port: 22000, connectMs: 2000, localDevice: LOCAL, remoteDevice: PIN,
    folderLabel: 'Lab', localName: 'Phone', peerName: 'Peer', hello: OUR_HELLO, idleMs: 3000, helloMs: 3000, sendMs: 3000,
    closeMs: 2000, blockMs: 5000, maxInvalid: RESPONDER_MAX_INVALID, ...o };
}


// ---------- environment: the app sandbox, and a user folder OUTSIDE it reached only through its URI grant ----------
let envCounter = 0;
const TARGETS = { async readTargets() { return [{ deviceId: PIN, shortId: 'ABCDEFG', certSha256: PIN, folderId: FOLDER, label: 'lab', localRoot: '.' }]; } };
function writeSource(path, size, salt) {
  const fd = openSync(path, 'w');
  try {
    const bytes = new Uint8Array(size);
    for (let i = 0; i < size; i++) bytes[i] = (i * 31 + Math.floor(i / 509) * 13 + salt) & 0xFF;
    writeSync(fd, bytes, 0, size, 0);
  } finally { closeSync(fd); }
}
function newEnv(specs = TWO) {
  const n = ++envCounter;
  const root = join(temp, 'env' + n);
  const filesDir = join(root, 'files');
  mkdirSync(join(filesDir, 'staging'), { recursive: true });
  const user = join(root, 'user-folder');
  mkdirSync(user);
  for (const [, name, size] of specs) writeSource(join(user, name), size, n);
  const authorization = new SandboxAuthorization([filesDir]);
  const reader = new ContentReader(authorization);
  const staging = new VerifiedStaging(authorization, join(filesDir, 'staging'), reader);
  return { root, dbName: 'outbound-' + n + '.db', ctx: { filesDir }, files: filesDir, authorization, reader, staging, user,
    uri: 'file://' + user, grantRecord: join(filesDir, 'backup-folder.grant') };
}
/**
 * The fake system: the picker answers what the test scripts; persist/check/activate/revoke go through the core's BoundedGrantCalls
 * (each fileShare call inside its FsBoundary budget, P51-M04) to the fileShare shim; list is the core's listFolderEntries.
 */
function platformOf(env, o = {}) {
  const calls = FG.BoundedGrantCalls ? new FG.BoundedGrantCalls() : null;
  const pf = { picks: 0, persists: 0, checks: 0, activates: 0, lists: 0, revokes: 0,
    async pickFolder() { pf.picks++; if (o.pickError) throw o.pickError; return o.pick !== undefined ? o.pick : env.uri; },
    async persist(uri) { pf.persists++; if (o.persistError) throw o.persistError; if (o.persistNoop) return;
      if (calls) return await calls.persist(uri); await fileShare.persistPermission([{ uri, operationMode: 1 }]); },
    async check(uri) { pf.checks++; if (o.checkAnswer) return o.checkAnswer(uri);
      if (calls) return await calls.check(uri); return await fileShare.checkPersistentPermission([{ uri, operationMode: 1 }]); },
    async activate(uri) { pf.activates++; if (calls) return await calls.activate(uri); await fileShare.activatePermission([{ uri, operationMode: 1 }]); },
    async revoke(uri) { pf.revokes++; if (o.revokeError) throw o.revokeError; if (calls) return await calls.revoke(uri); await fileShare.revokePermission([{ uri, operationMode: 1 }]); },
    // the core's listing (listFolderEntries over FsBoundary) on the folder's path, as NativeFolderGrant does after FileUri(uri).path
    async list(uri, limit) {
      pf.lists++; pf.limit = limit;
      if (o.list) return o.list(uri, limit);
      return await FG.listFolderEntries(new FsBoundary(), decodeURIComponent(uri.slice('file://'.length)), limit);
    },
  };
  return pf;
}
const { fileShare } = M.__corefile;
function keeperOf(env, pf, records, ownership) {
  return new FG.FolderGrantKeeper(pf, records ?? new BR.BackupRecordFile(env.files, FG.FOLDER_GRANT_RECORD_NAME), async () => randomBytes(16).toString('hex'),
    ownership ?? (async () => await LifecycleLease.acquire(env.files)), undefined, env.files);
}
/** The ports of one backup: the core lifecycle, the folder preparation of the core, the real Responder over what it prepared. */
function folderPorts(env, pf, keeper, o = {}) {
  const s = { acquires: 0, prepares: 0, opens: 0, runs: 0, peer: null, g: null, lc: null, prepareError: null };
  s.ports = {
    records: new BR.BackupRecordFile(env.files),
    acquire: async () => { s.acquires++; const lc = await BC.acquireBackupLifecycle(env.ctx, env.dbName, TARGETS); s.lc = lc;
      if (o.afterAcquire) o.afterAcquire(lc, s); return lc; },
    prepare: async (lc, config, cancelled) => {
      s.prepares++;
      try {
        s.g = await FGEN.prepareFolderGeneration({ keeper, lease: lc.lease, leaseRoot: env.files, platform: pf, catalog: lc.catalog, authorization: env.authorization,
          reader: env.reader, staging: env.staging, folderId: FOLDER, localDevice: LOCAL, cancelled,
          newGenerationId: async () => 'generation-' + randomBytes(8).toString('hex') });
      } catch (e) { s.prepareError = e; throw e; }
      return s.g.generationId;
    },
    open: async (lc, token, gid, config) => {
      s.opens++;
      const peer = peerPort(o.peer ?? { onIndex: downloadAll }); s.peer = peer;
      const t = new PinnedTlsTransport(peer, PIN, async (d) => sha(d));
      const input = { lease: lc.lease, leaseRoot: env.files, catalog: lc.catalog, staging: env.staging, guard: s.g.guard,
        authorization: env.authorization, manifest: s.g.manifest, published: s.g.published, sources: s.g.sources, catalogToken: token };
      const r = new Responder(responderConfig(o.cfg ?? {}), input, t);
      return { run: async () => { s.runs++; return await r.run(); }, abort: (why) => r.abort(why), release: async () => await r.release() };
    },
    newSessionId: async () => randomBytes(16).toString('hex'),
  };
  return s;
}
async function generationsOf(env) {
  const lc = await BC.acquireBackupLifecycle(env.ctx, env.dbName, TARGETS);
  try { return await lc.catalog.generations(); } finally { await lc.catalog.close(); await lc.lease.finish(false); }
}
/** Every mutation of the user folder (unlink, rmdir, rename, truncating open) the core attempts. */
function watchSourceMutations(env) {
  const seen = [];
  const under = (p) => typeof p === 'string' && (p === env.user || p.startsWith(env.user + '/') || p.startsWith(env.uri));
  for (const m of ['unlink', 'rmdir', 'rename']) {
    const real = fileIo[m];
    fileIo[m] = async (...a) => { if (under(a[0]) || under(a[1])) seen.push(m); return real(...a); };
  }
  const realOpen = fileIo.open;
  fileIo.open = async (p, mode = 0) => { if (under(p) && (mode & 0o3) !== 0) seen.push('open-for-write'); return realOpen(p, mode); };
  return seen;
}
const bytesOf = (env) => Object.fromEntries(readdirSync(env.user).map((n) => [n, sha(readFileSync(join(env.user, n))).join()]));

if (!P5_PRESENT) {
  console.log('FAIL P5 :: modules outbound/FolderGrant.ets and outbound/FolderGeneration.ets absent');
  console.log('\nP5 folder grant (host): passed=0 failed=1');
  process.exit(1);
}

// ---------- P5-01 the choice ----------
await check('P5-01 choose: picker, persist, platform confirms exactly [true], then a durable record; FOLDER_SELECTED', async () => {
  const env = newEnv(); const pf = platformOf(env); const k = keeperOf(env, pf);
  const c = await k.choose();
  ok(c.code === 'FOLDER_SELECTED' && /^[0-9a-f]{32}$/.test(c.grantId), 'choice ' + JSON.stringify(c));
  ok(pf.picks === 1 && pf.persists === 1 && pf.checks === 1, 'platform calls ' + JSON.stringify(pf));
  const text = readFileSync(env.grantRecord, 'utf8');
  ok(text === 'harmony-sync-folder-grant 2\ngrant ' + c.grantId + '\nuri ' + env.uri + '\n', 'record ' + JSON.stringify(text));
  const f = await k.verify();
  ok(f.uri === env.uri && f.grantId === c.grantId, 'verify after choose');
  ok(!existsSync(env.grantRecord + '.tmp'), 'a temporary record stayed');
});

await check('P5-02 a choice that is not confirmed is never recorded and never replaces the previous one', async () => {
  const env = newEnv(); const pf0 = platformOf(env); const first = await keeperOf(env, pf0).choose();
  const before = readFileSync(env.grantRecord, 'utf8');
  const other = 'file://' + join(env.root, 'other-folder'); mkdirSync(other.slice(7));
  const cases = [
    ['PICK_CANCELLED', { pick: null }], ['PICK_CANCELLED', { pick: '' }], ['PICK_CANCELLED', { pickError: new Error('picker') }],
    ['FOLDER_INVALID', { pick: other.slice(7) }],   // a path is not a URI
    ['GRANT_NOT_PERSISTED', { pick: other, persistError: new Error('13900001') }],
    // H004.3: persistPermission resolves but nothing was persisted (no DEC): the check answers [false]
    ['GRANT_NOT_PERSISTED', { pick: other, persistNoop: true }],
    ['GRANT_NOT_PERSISTED', { pick: other, checkAnswer: () => [true, true] }], ['GRANT_NOT_PERSISTED', { pick: other, checkAnswer: () => [] }],
    ['GRANT_NOT_PERSISTED', { pick: other, checkAnswer: () => ['true'] }],
    ['GRANT_NOT_PERSISTED', { pick: other, checkAnswer: () => { throw new Error('check'); } }],
  ];
  // P5.1-M01: an unconfirmed URI may be remembered as known (it was handed to persistPermission); the CURRENT folder never changes
  const currentOf = (text) => text.split('\n').filter((l) => !l.startsWith('known ')).join('\n');
  for (const [code, o] of cases) {
    let got = 'none';
    try { await keeperOf(env, platformOf(env, o)).choose(); } catch (e) { got = e instanceof FG.FolderRefusedError ? e.code : 'untyped:' + e.message; }
    ok(got === code, JSON.stringify(Object.keys(o)) + ' -> ' + got + ' (expected ' + code + ')');
    ok(currentOf(readFileSync(env.grantRecord, 'utf8')) === currentOf(before), code + ': the current folder changed');
  }
  ok((await keeperOf(env, pf0).verify()).grantId === first.grantId, 'the previous choice no longer verifies');
  revokeUri(other);
});

await check('P5-03 a record that cannot be written before its rename keeps the previous choice (GRANT_RECORD_FAILED); an uncertain one is uncertain', async () => {
  const env = newEnv(); await keeperOf(env, platformOf(env)).choose();
  const before = readFileSync(env.grantRecord, 'utf8');
  const failing = { read: async () => before, write: async () => { throw new BC.BackupRecordWriteError('temporary'); } };
  let got = null; try { await keeperOf(env, platformOf(env), failing).choose(); } catch (e) { got = e; }
  ok(got && got.code === 'GRANT_RECORD_FAILED' && !got.uncertain && readFileSync(env.grantRecord, 'utf8') === before, 'certain ' + (got && got.code));
  ok(!LifecycleLease.hasRetained(), 'a certain failure retained the ownership lease');
});

// P5.1-M03: an uncertain choice retains the session lease (process quarantine), so it runs alone
await isolated('P5-03b an uncertain record write: GRANT_RECORD_UNCERTAIN, the ownership lease retained, no backup can start', async () => {
  const env = newEnv(); const pf = platformOf(env); const keeper = keeperOf(env, pf); await keeper.choose();
  const before = readFileSync(env.grantRecord, 'utf8');
  const unsure = { read: async () => before, write: async () => { throw new Error('rename failed'); } };
  let got = null; try { await keeperOf(env, platformOf(env), unsure).choose(); } catch (e) { got = e; }
  ok(got && got.code === 'GRANT_RECORD_UNCERTAIN' && got.uncertain, 'uncertain ' + (got && got.code));
  ok(LifecycleLease.hasRetained(), 'an uncertain choice released its lease');
  const pf2 = platformOf(env);
  ok(await (async () => { try { await keeperOf(env, pf2).choose(); return 'none'; } catch (e) { return e.code + '/' + e.uncertain; } })() === 'GRANT_OWNERSHIP_UNCERTAIN/true' && pf2.picks === 0,
    'a second choice in the quarantined process was not uncertain');
  const lab = folderPorts(env, pf, keeper);
  const r = await new BC.BackupCoordinator(lab.ports).start(CONFIG);
  ok(!r.started && lab.prepares === 0 && r.code === 'CATALOG_UNCERTAIN' && r.errorClass === 'uncertain' && r.restartRequired && !r.manualRetry,
    'a backup after an uncertain choice ' + r.code + '/' + r.errorClass);
});

await check('P5-04 the record: missing, corrupt, foreign, oversized; nothing is guessed', async () => {
  const env = newEnv(); const pf = platformOf(env);
  const code = async () => { try { await keeperOf(env, pf).verify(); return 'verified'; } catch (e) { return e.code; } };
  ok(await code() === 'FOLDER_NOT_SELECTED', 'missing');
  const c = await keeperOf(env, pf).choose();
  const M2 = 'harmony-sync-folder-grant 2\n', G = 'grant ' + c.grantId + '\n', U = 'uri ' + env.uri + '\n';
  for (const bad of ['', M2 + G + 'uri ' + env.uri, 'harmony-sync-folder-grant 1\n' + G + U, M2 + 'grant XYZ\n' + U, M2 + G + 'uri ' + env.user + '\n',
    M2 + G + U + 'extra 1\n', M2 + G + U + 'known ' + env.uri + '\n', M2 + G + U + 'known file://x/a\nknown file://x/a\n', M2 + U + G,
    M2 + G, M2 + G + U + 'known file://x/a/\n', M2 + G + U + 'known file://x/a', M2 + G + 'uri ' + env.uri + '?q\n',
    M2 + G + U + Array.from({ length: 17 }, (_, i) => 'known file://x/k' + i + '\n').join(''), 'x'.repeat(70000)]) {
    writeFileSync(env.grantRecord, bad);
    ok(await code() === 'GRANT_RECORD_CORRUPT', 'corrupt record accepted: ' + JSON.stringify(bad.slice(0, 60)));
  }
  ok(pf.checks === 1, 'the platform was asked about a corrupt record');
});

// ---------- P5-05 every start: the grant, then the generation, then the session ----------
await check('P5-05 two manual backups of the folder: grant checked at each start, generation from the core, blocks served, nothing deleted', async () => {
  const env = newEnv(); const pf = platformOf(env); const keeper = keeperOf(env, pf);
  await keeper.choose();
  const original = bytesOf(env); const mutations = watchSourceMutations(env);
  const lab = folderPorts(env, pf, keeper);
  const co = new BC.BackupCoordinator(lab.ports);
  const checks0 = pf.checks;
  const r1 = await co.start(CONFIG);
  ok(r1.started && r1.errorClass === 'none' && r1.ownershipReleased, 'first backup ' + r1.code + ' ' + (lab.prepareError && lab.prepareError.code));
  ok(r1.outcome.verdict === 'offered_parts_handed_over' && lab.peer.verified === 5, 'served ' + r1.outcome.verdict + ' ' + lab.peer.verified);
  ok(pf.checks === checks0 + 2 && pf.activates === 1, 'the grant was not checked, activated and rechecked at the start: ' + JSON.stringify(pf));
  ok(lab.g.sources.every((d) => d.grant.kind === 'uri' && d.location.startsWith(env.uri + '/')), 'a source was not read through its URI grant');
  ok(lab.peer.index.files.map((f) => f.name).sort().join() === 'a.bin,b.bin', 'index ' + lab.peer.index.files.map((f) => f.name));
  const r2 = await co.start(CONFIG);
  ok(r2.started && r2.errorClass === 'none' && pf.checks === checks0 + 4 && pf.activates === 2, 'second backup ' + r2.code);
  ok(r2.outcome.generationId !== r1.outcome.generationId, 'the second start reused the first generation');
  const gens = await generationsOf(env);
  ok(gens.length === 2 && gens[1].epoch > gens[0].epoch, 'generations ' + JSON.stringify(gens));
  ok(JSON.stringify(bytesOf(env)) === JSON.stringify(original) && mutations.length === 0, 'the source changed or was written: ' + mutations);
});

await check('P5-06 a revoked or lost grant refuses the next start: GRANT_REVOKED, no generation, no session, nothing deleted', async () => {
  const env = newEnv(); const pf = platformOf(env); const keeper = keeperOf(env, pf);
  await keeper.choose();
  const lab = folderPorts(env, pf, keeper); const co = new BC.BackupCoordinator(lab.ports);
  revokeUri(env.uri);
  const r = await co.start(CONFIG);
  ok(r.code === 'GRANT_REVOKED' && r.errorClass === 'permanent' && !r.manualRetry && !r.started && lab.opens === 0, 'revoked ' + r.code + '/' + r.errorClass);
  ok(r.ownershipReleased && !r.restartRequired && !LifecycleLease.hasRetained(), 'a certain refusal kept ownership');
  ok((await generationsOf(env)).length === 0 && !existsSync(join(env.files, 'backup-status.record')), 'a generation or a record after GRANT_REVOKED');
  ok(existsSync(env.grantRecord) && readdirSync(env.user).length === 2, 'the record or the source was removed');
  // a check that answers [true] but an activation that fails, and a check that turns false after activation: both refused
  grantUri(env.uri);
  const flip = platformOf(env, { checkAnswer: (() => { let n = 0; return () => [++n === 1]; })() });
  const r2 = await new BC.BackupCoordinator(folderPorts(env, flip, keeperOf(env, flip)).ports).start(CONFIG);
  ok(r2.code === 'GRANT_REVOKED', 'a grant lost after activation ' + r2.code);
  const throwing = platformOf(env, { checkAnswer: () => { throw new Error('13900042'); } });
  const r3 = await new BC.BackupCoordinator(folderPorts(env, throwing, keeperOf(env, throwing)).ports).start(CONFIG);
  ok(r3.code === 'GRANT_REVOKED', 'an unverifiable grant ' + r3.code);
});

await check('P5-07 a grant lost during the generation: GENERATION_INVALID, the generation discarded, nothing published or deleted', async () => {
  const env = newEnv(); const pf = platformOf(env); const keeper = keeperOf(env, pf);
  await keeper.choose();
  const original = bytesOf(env); const mutations = watchSourceMutations(env);
  const lab = folderPorts(env, pf, keeper, { afterAcquire: (lc) => {
    const real = lc.catalog.stageItem.bind(lc.catalog); let n = 0;
    lc.catalog.stageItem = async (...a) => { if (++n === 2) revokeUri(env.uri); return real(...a); };
  } });
  const r = await new BC.BackupCoordinator(lab.ports).start(CONFIG);
  ok(r.code === 'GENERATION_INVALID' && !r.started && lab.opens === 0 && r.errorClass === 'permanent', 'revoked mid-generation ' + r.code);
  const gens = await generationsOf(env);
  ok(gens.length === 1 && gens[0].state !== 'closed' && gens[0].state !== 'open', 'the generation was not discarded: ' + JSON.stringify(gens));
  ok(r.ownershipReleased && !LifecycleLease.hasRetained(), 'ownership after a discarded generation');
  ok(JSON.stringify(bytesOf(env)) === JSON.stringify(original) && mutations.length === 0, 'the source was touched: ' + mutations);
});

await check('P5-08 a source that changes during the work is never published (SOURCE_CHANGED or GENERATION_INVALID)', async () => {
  for (const how of ['content', 'size', 'replaced']) {
    const env = newEnv(); const pf = platformOf(env); const keeper = keeperOf(env, pf);
    await keeper.choose();
    const lab = folderPorts(env, pf, keeper, { afterAcquire: (lc) => {
      const real = lc.catalog.beginGeneration.bind(lc.catalog);
      lc.catalog.beginGeneration = async (...a) => {
        const p = join(env.user, 'b.bin');
        if (how === 'content') writeSource(p, 200000, 99);
        if (how === 'size') writeSource(p, 200001, 1);
        if (how === 'replaced') { renameSync(p, p + '.old'); writeSource(p, 200000, 1); }
        return real(...a);
      };
    } });
    const r = await new BC.BackupCoordinator(lab.ports).start(CONFIG);
    ok((r.code === 'SOURCE_CHANGED' || r.code === 'GENERATION_INVALID') && !r.started && lab.opens === 0, how + ': ' + r.code);
    const gens = await generationsOf(env);
    ok(gens.every((g) => g.state !== 'closed'), how + ': a changed generation stayed publishable ' + JSON.stringify(gens));
  }
});

await check('P5-09 limits refuse before anything is published: LIMIT_FILES, LIMIT_BLOCKS, LIMIT_SIZE', async () => {
  const run = async (prepare) => {
    const env = newEnv([]); prepare(env.user);
    const pf = platformOf(env); const keeper = keeperOf(env, pf); await keeper.choose();
    const lab = folderPorts(env, pf, keeper);
    const r = await new BC.BackupCoordinator(lab.ports).start(CONFIG);
    ok(!r.started && lab.opens === 0 && (await generationsOf(env)).length === 0 && r.errorClass === 'permanent' && !r.manualRetry, 'a refusal published ' + r.code);
    return r.code;
  };
  const files = await run((d) => { for (let i = 0; i < 1001; i++) writeFileSync(join(d, 'f' + String(i).padStart(4, '0')), 'x'); });
  ok(files === 'LIMIT_FILES', '1001 files -> ' + files);
  const sparse = (d, name, size) => { const fd = openSync(join(d, name), 'w'); try { ftruncateSync(fd, size); } finally { closeSync(fd); } };
  const blocks = await run((d) => { sparse(d, 'a.bin', 4096 * BLOCK); sparse(d, 'b.bin', 4096 * BLOCK + 1); });
  ok(blocks === 'LIMIT_BLOCKS', '8193 blocks -> ' + blocks);
  const size = await run((d) => { sparse(d, 'huge.bin', 4294967297); });
  ok(size === 'LIMIT_SIZE', 'a 4 GiB + 1 file -> ' + size);
  const atLimit = await (async () => {
    const env = newEnv([]); for (let i = 0; i < 1000; i++) writeFileSync(join(env.user, 'f' + String(i).padStart(4, '0')), 'y' + i);
    const pf = platformOf(env); const keeper = keeperOf(env, pf); await keeper.choose();
    const lab = folderPorts(env, pf, keeper, { peer: { onIndex: async (p) => p.peerClose() } });
    return await new BC.BackupCoordinator(lab.ports).start(CONFIG);
  })();
  ok(atLimit.started && atLimit.errorClass !== 'permanent' && atLimit.outcome.published === 'yes', 'exactly 1000 files refused: ' + atLimit.code);
});

await check('P5-10 the folder scope: a subfolder, a symbolic link or an empty folder refuse with their own code; nothing is skipped', async () => {
  const run = async (prepare, specs = TWO) => {
    const env = newEnv(specs); prepare(env);
    const pf = platformOf(env); const keeper = keeperOf(env, pf); await keeper.choose();
    const lab = folderPorts(env, pf, keeper);
    const r = await new BC.BackupCoordinator(lab.ports).start(CONFIG);
    ok(!r.started && (await generationsOf(env)).length === 0, 'published ' + r.code);
    return r.code;
  };
  ok(await run((e) => mkdirSync(join(e.user, 'nested'))) === 'FOLDER_HAS_SUBFOLDERS', 'subfolder');
  ok(await run((e) => symlinkSync(join(e.user, 'a.bin'), join(e.user, 'link'))) === 'FOLDER_UNSUPPORTED_ENTRY', 'symlink');
  ok(await run(() => { }, []) === 'FOLDER_EMPTY', 'empty');
});

await check('P5-11 no folder chosen: FOLDER_NOT_SELECTED before any generation; the closed beta factory supplies guarded ports', async () => {
  const env = newEnv(); const pf = platformOf(env);
  const lab = folderPorts(env, pf, keeperOf(env, pf));
  const r = await new BC.BackupCoordinator(lab.ports).start(CONFIG);
  ok(r.code === 'FOLDER_NOT_SELECTED' && !r.started && pf.checks === 0 && (await generationsOf(env)).length === 0, 'no folder ' + r.code);
  const src = readFileSync(join(coreDir, 'TrustedSyncAdapter.ets'), 'utf8');
  // P6: the factory passes the ports through; the production ports exist only while the switch is on, as approved for the closed beta
  ok(src.includes('new TrustedSyncAdapter(new NativeAdapterPlatform(ctx), dbName, config, configSource, backup, ownership, history)'), 'the production factory changed');
  ok(PB.PRODUCTION_BACKUP_ENABLED === true, 'closed beta switch disabled');
});

await check('Beta-001 real factory requires a chosen folder', async () => {
  const env = newEnv(); const pf = platformOf(env);
  const native = M.NativeBackupPorts.productionBackupPorts(env.ctx, async () => ({code: 'OK', config: CONFIG}),
    keeperOf(env, pf), pf, '0.0.1');
  ok(native instanceof PB.ProductionBackupPorts && native.deps.enabled === true, 'factory did not enable the guarded responder');
  const refused = await new BC.BackupCoordinator(native).start({ ...CONFIG, folder: FOLDER, peerDigest: new Uint8Array(32), localDigest: new Uint8Array(32) });
  ok(!refused.started && refused.code === 'FOLDER_NOT_SELECTED', 'unexpected factory result ' + refused.code);
});

await check('P5-13 a grant lost between the scan and the first read: GRANT_REVOKED before any generation exists', async () => {
  const env = newEnv(); const pf = platformOf(env); const keeper = keeperOf(env, pf);
  await keeper.choose();
  const realOpen = env.reader.open.bind(env.reader); let n = 0;
  env.reader.open = async (...a) => { if (++n === 1) revokeUri(env.uri); return realOpen(...a); };
  const lab = folderPorts(env, pf, keeper);
  const r = await new BC.BackupCoordinator(lab.ports).start(CONFIG);
  ok(n >= 1 && r.code === 'GRANT_REVOKED' && !r.started && r.errorClass === 'permanent', 'lost before the first read ' + r.code);
  ok((await generationsOf(env)).length === 0 && r.ownershipReleased, 'a generation or ownership after the refusal');
});

await isolated('P5-12 a failed generation whose discard is not confirmed: GENERATION_DISCARD_UNCERTAIN, quarantine, nothing released', async () => {
  const env = newEnv(); const pf = platformOf(env); const keeper = keeperOf(env, pf);
  await keeper.choose();
  const lab = folderPorts(env, pf, keeper, { afterAcquire: (lc) => {
    const real = lc.catalog.stageItem.bind(lc.catalog); let n = 0;
    lc.catalog.stageItem = async (...a) => { if (++n === 2) revokeUri(env.uri); return real(...a); };
    lc.catalog.discardGeneration = async () => false;
  } });
  const co = new BC.BackupCoordinator(lab.ports);
  const r = await co.start(CONFIG);
  ok(r.code === 'GENERATION_DISCARD_UNCERTAIN' && r.errorClass === 'uncertain' && r.restartRequired && !r.manualRetry, 'discard ' + r.code + '/' + r.errorClass);
  ok(!r.started && lab.opens === 0 && !r.ownershipReleased && LifecycleLease.hasRetained() && co.requiresRestart(), 'released after an unconfirmed discard');
  const again = await co.start(CONFIG);
  ok(again.code === 'RESTART_REQUIRED' && lab.acquires === 1, 'started again in the quarantined process ' + again.code);
});

// =====================================================================================================================================
// P5.1 (P5-M01..M05). Host adaptation: the grant store, the picker and the URI decoding are shims; native claims only in RESULT-P5.1.
// =====================================================================================================================================
const recordOf = (env) => readFileSync(env.grantRecord, 'utf8');
const knownOf = (env) => recordOf(env).split('\n').filter((l) => l.startsWith('known ')).map((l) => l.slice(6));
const currentUriOf = (env) => (recordOf(env).split('\n').find((l) => l.startsWith('uri ')) ?? '').slice(4);
const refusal = async (fn) => { try { await fn(); return 'none'; } catch (e) { return e instanceof FG.FolderRefusedError ? e.code + (e.uncertain ? '/uncertain' : '') : 'untyped:' + e.message; } };
function secondFolder(env, name = 'second-folder') { const d = join(env.root, name); mkdirSync(d); writeSource(join(d, 'c.bin'), 1000, 3); return 'file://' + d; }

await check('P5.1-01 M01 changing the folder: the previous grant stays known, never revoked; the new URI is known BEFORE persistPermission', async () => {
  const env = newEnv(); const first = await keeperOf(env, platformOf(env)).choose();
  const other = secondFolder(env);
  const revokesBefore = share.calls.filter((x) => x === 'revoke').length;
  let atPersist = null;
  const pf = platformOf(env, { pick: other });
  const realPersist = pf.persist; pf.persist = async (uri) => { atPersist = recordOf(env); return realPersist(uri); };
  const c = await keeperOf(env, pf).choose();
  ok(atPersist !== null && atPersist.includes('known ' + other + '\n') && atPersist.includes('uri ' + env.uri + '\n'),
    'the new URI was not recorded before persist: ' + JSON.stringify(atPersist));
  ok(currentUriOf(env) === other && c.grantId !== first.grantId && JSON.stringify(knownOf(env)) === JSON.stringify([env.uri]), 'after the change ' + recordOf(env));
  ok((await fileShare.checkPersistentPermission([{ uri: env.uri, operationMode: 1 }]))[0] === true, 'the previous grant was revoked');
  ok(share.calls.filter((x) => x === 'revoke').length === revokesBefore, 'a revocation call was made');
  // back to the first folder: it leaves the known list, the second one joins it; no duplicate ever
  const back = await keeperOf(env, platformOf(env, { pick: env.uri })).choose();
  ok(currentUriOf(env) === env.uri && JSON.stringify(knownOf(env)) === JSON.stringify([other]) && back.grantId !== c.grantId, 'back ' + recordOf(env));
  // the same folder again keeps its grant id and adds nothing
  const same = await keeperOf(env, platformOf(env, { pick: env.uri })).choose();
  ok(same.grantId === back.grantId && JSON.stringify(knownOf(env)) === JSON.stringify([other]), 'same folder ' + recordOf(env));
  // a crash between persist and the final record: the URI is still known, the current folder is unchanged
  const third = secondFolder(env, 'third-folder');
  const crash = { read: async () => recordOf(env), write: (() => { let n = 0; const real = new BR.BackupRecordFile(env.files, FG.FOLDER_GRANT_RECORD_NAME);
    return async (t) => { if (++n === 2) throw new BC.BackupRecordWriteError('temporary'); return real.write(t); }; })() };
  ok(await refusal(() => keeperOf(env, platformOf(env, { pick: third }), crash).choose()) === 'GRANT_RECORD_FAILED', 'final write failure');
  ok(currentUriOf(env) === env.uri && knownOf(env).includes(third), 'a persisted grant was lost from the record: ' + recordOf(env));
  revokeUri(other); revokeUri(third);
});

await check('P5.1-02 M01 the known list is bounded: full -> GRANT_HISTORY_FULL before the picker; a known URI the platform answers [false] for is dropped', async () => {
  const env = newEnv(); await keeperOf(env, platformOf(env)).choose();
  const extra = Array.from({ length: FG.KNOWN_MAX }, (_, i) => 'file://' + join(env.root, 'gone-' + i));
  for (const u of extra.slice(0, 3)) grantUri(u);    // three are still held, the rest are not
  writeFileSync(env.grantRecord, recordOf(env) + extra.map((u) => 'known ' + u + '\n').join(''));
  const pfFull = platformOf(env, { pick: secondFolder(env) });
  // held ones stay known: with all 16 held the list is full and the picker never opens
  for (const u of extra) grantUri(u);
  ok(await refusal(() => keeperOf(env, pfFull).choose()) === 'GRANT_HISTORY_FULL' && pfFull.picks === 0 && pfFull.persists === 0, 'full list ' + pfFull.picks);
  for (const u of extra.slice(3)) revokeUri(u);
  const pf = platformOf(env, { pick: 'file://' + join(env.root, 'second-folder') });
  const c = await keeperOf(env, pf).choose();
  ok(c.code === 'FOLDER_SELECTED' && knownOf(env).length === 4 && extra.slice(0, 3).every((u) => knownOf(env).includes(u)), 'pruned ' + knownOf(env).length);
  // an unverifiable answer never drops a URI
  writeFileSync(env.grantRecord, recordOf(env) + 'known ' + extra[10] + '\n');
  const unsure = platformOf(env, { pick: env.uri, checkAnswer: (u) => { if (u === extra[10]) throw new Error('13900042'); return [true]; } });
  await keeperOf(env, unsure).choose();
  ok(knownOf(env).includes(extra[10]), 'an unverifiable known grant was dropped');
  for (const u of extra.slice(0, 3)) revokeUri(u);
});

await check('P5.1-03 M02 the listing is bounded: listNum = limit + 1, over the limit no lstat at all; the walk stops at the first non-file', async () => {
  let env2 = null; const env2Dir = () => (env2 ? env2.user : '\u0000');
  const env = newEnv([]); for (let i = 0; i < 1500; i++) writeFileSync(join(env.user, 'f' + String(i).padStart(4, '0')), 'x');
  const pf = platformOf(env); const keeper = keeperOf(env, pf); await keeper.choose();
  let lstats = 0; let listOptions = null;
  const realL = fileIo.lstat; fileIo.lstat = async (...a) => { if (String(a[0]).startsWith(env.user + '/') || String(a[0]).startsWith(env2Dir() + '/')) lstats++; return realL(...a); };
  const realList = fileIo.listFile; fileIo.listFile = async (p, o) => { listOptions = o; return realList(p, o); };
  try {
    const r = await new BC.BackupCoordinator(folderPorts(env, pf, keeper).ports).start(CONFIG);
    ok(r.code === 'LIMIT_FILES' && lstats === 0 && listOptions && listOptions.listNum === 1001 && pf.limit === 1000, 'limit ' + r.code + ' lstat=' + lstats + ' ' + JSON.stringify(listOptions));
    env2 = newEnv([]); mkdirSync(join(env2.user, 'a-dir')); for (let i = 0; i < 50; i++) writeFileSync(join(env2.user, 'z' + i), 'x');
    const pf2 = platformOf(env2); const k2 = keeperOf(env2, pf2); await k2.choose();
    lstats = 0;
    const entries = await pf2.list(env2.uri, 1000);
    ok(entries.length === 1 && entries[0].kind === 'directory' && lstats === 1, 'the walk went on after a subfolder: ' + entries.length + ' lstat=' + lstats);
    // a platform listing that ignores listNum and answers more than the limit is still LIMIT_FILES
    const many = Array.from({ length: 1001 }, (_, i) => ({ name: 'm' + i, kind: 'file' }));
    const pf3 = platformOf(env2, { list: async () => many }); const k3 = keeperOf(env2, pf3);
    const r3 = await new BC.BackupCoordinator(folderPorts(env2, pf3, k3).ports).start(CONFIG);
    ok(r3.code === 'LIMIT_FILES' && !r3.started, 'an over-long platform listing ' + r3.code);
  } finally { fileIo.lstat = realL; fileIo.listFile = realList; }
});

await isolated('P5.1-04 M02 a native listing that exceeds its D9a budget: FOLDER_UNREADABLE uncertain, quarantine, ownership retained', async () => {
  const env = newEnv(); const pf = platformOf(env); const keeper = keeperOf(env, pf); await keeper.choose();
  FsBoundary.configure(new FsLimits(60, 60, 60));
  const realList = fileIo.listFile; let hung = 0;
  fileIo.listFile = async (p, o) => { if (p === env.user) { hung++; return await new Promise(() => { }); } return realList(p, o); };
  const lab = folderPorts(env, pf, keeper); const co = new BC.BackupCoordinator(lab.ports);
  const r = await co.start(CONFIG);
  ok(hung === 1 && r.code === 'FOLDER_UNREADABLE' && r.errorClass === 'uncertain' && r.restartRequired && !r.manualRetry, 'hung listing ' + r.code + '/' + r.errorClass);
  ok(!r.started && lab.opens === 0 && !r.ownershipReleased && FsBoundary.hasOverdue() && co.requiresRestart(), 'a hung listing looked finished');
  // the preparation itself reports the expired listing as uncertain (not only the coordinator's lease end)
  let direct = null;
  // (the record itself is unreadable now: any FS read in this process is uncertain; the folder is handed over as verified)
  const verified = { verify: async () => new FG.VerifiedFolder(env.uri, 'a'.repeat(32)) };
  try { await FGEN.prepareFolderGeneration({ keeper: verified, platform: pf, catalog: null, authorization: env.authorization, reader: env.reader,
    staging: env.staging, folderId: FOLDER, localDevice: LOCAL, newGenerationId: async () => 'g' }); } catch (e) { direct = e; }
  ok(direct instanceof FG.FolderRefusedError && direct.code === 'FOLDER_UNREADABLE' && direct.uncertain === true,
    'prepare reported an expired listing as ' + (direct && direct.code + '/' + direct.uncertain));
});

await isolated('P5.1-05 M02 a native lstat that exceeds its D9a budget: uncertain, never a refusal the user may retry', async () => {
  const env = newEnv(); const pf = platformOf(env); const keeper = keeperOf(env, pf); await keeper.choose();
  FsBoundary.configure(new FsLimits(60, 60, 60));
  const realL = fileIo.lstat;
  fileIo.lstat = async (p) => { if (String(p).startsWith(env.user + '/')) return await new Promise(() => { }); return realL(p); };
  const r = await new BC.BackupCoordinator(folderPorts(env, pf, keeper).ports).start(CONFIG);
  ok(r.code === 'FOLDER_UNREADABLE' && r.errorClass === 'uncertain' && r.restartRequired && !r.manualRetry, 'hung lstat ' + r.code + '/' + r.errorClass);
});

await check('P5.1-06 M03 a folder choice and a backup never overlap: either one refuses the other as busy, before any effect', async () => {
  const env = newEnv(); const pf0 = platformOf(env); const keeper = keeperOf(env, pf0); await keeper.choose();
  // a backup holds the lease: the choice is GRANT_BUSY before the picker opens
  const g = gate(); let inPrepare = null;
  const lab = folderPorts(env, pf0, keeper, { afterAcquire: () => { } });
  const realPrepare = lab.ports.prepare;
  lab.ports.prepare = async (...a) => { inPrepare = true; await g.p; return realPrepare(...a); };
  const co = new BC.BackupCoordinator(lab.ports);
  const running = co.start(CONFIG);
  await flush(); await flush();
  ok(inPrepare === true, 'the backup did not reach prepare');
  const pfB = platformOf(env, { pick: secondFolder(env) });
  ok(await refusal(() => keeperOf(env, pfB).choose()) === 'GRANT_BUSY' && pfB.picks === 0 && pfB.persists === 0, 'a choice during a backup ' + pfB.picks);
  g.open();
  const r = await running;
  ok(r.started && r.errorClass === 'none' && r.ownershipReleased, 'the backup after the refused choice ' + r.code);
  // a choice holds the lease while the picker is open: a backup start is busy and touches nothing
  const g2 = gate(); const third = secondFolder(env, 'third-folder');
  const pfC = platformOf(env, { pick: third }); const realPick = pfC.pickFolder; pfC.pickFolder = async () => { await g2.p; return realPick(); };
  const choosing = keeperOf(env, pfC).choose();
  await flush();
  const lab2 = folderPorts(env, pf0, keeper); const before = (await generationsOf(env).catch(() => null));
  const r2 = await new BC.BackupCoordinator(lab2.ports).start(CONFIG);
  ok(r2.errorClass === 'busy' && r2.manualRetry && !r2.started && lab2.prepares === 0 && !LifecycleLease.hasRetained(), 'a backup during a choice ' + r2.code + '/' + r2.errorClass);
  ok(before === null, 'the lease was not held during the choice');
  // the same keeper twice at once: the second is busy, the first completes
  const again = refusal(() => keeperOf(env, pfC).choose());
  g2.open();
  const c = await choosing;
  ok(c.code === 'FOLDER_SELECTED' && currentUriOf(env) === third && !LifecycleLease.hasRetained(), 'the choice after the refused backup');
  ok((await again) === 'GRANT_BUSY', 'a parallel choice ' + (await again));
  const r3 = await new BC.BackupCoordinator(folderPorts(env, platformOf(env), keeperOf(env, platformOf(env))).ports).start(CONFIG);
  ok(r3.started && r3.errorClass === 'none', 'a backup after the choice ' + r3.code);
  revokeUri(third);
});

async function cancelledAt(hook, specs) {
  const env = newEnv(specs); const pf = platformOf(env); const keeper = keeperOf(env, pf); await keeper.choose();
  const original = bytesOf(env); const mutations = watchSourceMutations(env);
  let co = null;
  const lab = folderPorts(env, pf, keeper, { afterAcquire: (lc, s) => hook(lc, s, env, () => co.cancel('user')) });
  co = new BC.BackupCoordinator(lab.ports);
  const r = await co.start(CONFIG);
  return { env, r, lab, co, untouched: JSON.stringify(bytesOf(env)) === JSON.stringify(original) && mutations.length === 0 };
}

await check('P5.1-07 M04 a cancellation during the first pass stops after the running block: CANCELLED, no generation, manual retry allowed', async () => {
  let blocksAtCancel = -1; let blocksAfter = 0;
  const big = [['item-a', 'a.bin', 20 * BLOCK], ['item-b', 'b.bin', 20 * BLOCK]];
  const { env, r, lab, untouched } = await cancelledAt((lc, s, e, cancel) => {
    const realOpen = e.reader.open.bind(e.reader);
    e.reader.open = async (...a) => {
      const h = await realOpen(...a); const realRead = h.readAt.bind(h);
      h.readAt = async (...b) => { blocksAfter += blocksAtCancel >= 0 ? 1 : 0; if (++s.reads === 3) { cancel(); blocksAtCancel = 3; } return realRead(...b); };
      return h;
    };
    s.reads = 0;
  }, big);
  ok(r.code === 'CANCELLED' && r.errorClass === 'cancelled' && r.manualRetry && !r.restartRequired && !r.started && lab.opens === 0, 'cancel ' + r.code + '/' + r.errorClass);
  ok(blocksAtCancel === 3 && blocksAfter <= 1, 'the first pass went on after the cancellation: ' + blocksAfter + ' more reads');
  ok((await generationsOf(env)).length === 0 && r.ownershipReleased && !LifecycleLease.hasRetained() && untouched, 'state after the cancellation');
});

await check('P5.1-08 M04 a cancellation during staging: the begun generation is discarded with confirmation, then CANCELLED', async () => {
  const { env, r, lab, untouched } = await cancelledAt((lc, s, e, cancel) => {
    const real = lc.catalog.stageItem.bind(lc.catalog); let n = 0;
    lc.catalog.stageItem = async (...a) => { const x = await real(...a); if (++n === 1) cancel(); s.staged = n; return x; };
  });
  ok(r.code === 'CANCELLED' && r.errorClass === 'cancelled' && r.manualRetry && !r.started && lab.opens === 0, 'cancel ' + r.code);
  ok(lab.staged === 1, 'staging went on after the cancellation: ' + lab.staged + ' files');
  const gens = await generationsOf(env);
  ok(gens.length === 1 && gens[0].state !== 'closed' && gens[0].state !== 'open', 'the cancelled generation stayed: ' + JSON.stringify(gens));
  ok(r.ownershipReleased && untouched, 'ownership or source after the cancellation');
  // after versions were assigned the generation is complete: a later cancellation is the coordinator's (before the session)
  const late = await cancelledAt((lc, s, e, cancel) => {
    const real = lc.catalog.recordManifest.bind(lc.catalog);
    lc.catalog.recordManifest = async (...a) => { cancel(); return real(...a); };
  });
  ok(late.r.code === 'CANCELLED' && late.r.errorClass === 'cancelled' && !late.r.started && late.lab.opens === 0, 'late cancel ' + late.r.code);
});

await isolated('P5.1-09 M04 a cancellation whose discard is not confirmed is not "cancelled": uncertain, quarantine', async () => {
  const { r, co } = await cancelledAt((lc, s, e, cancel) => {
    const real = lc.catalog.stageItem.bind(lc.catalog);
    lc.catalog.stageItem = async (...a) => { const x = await real(...a); cancel(); return x; };
    lc.catalog.discardGeneration = async () => false;
  });
  ok(r.code === 'GENERATION_DISCARD_UNCERTAIN' && r.errorClass === 'uncertain' && r.restartRequired && !r.manualRetry && co.requiresRestart(), 'discard ' + r.code);
});

await isolated('P5.1-10 M04 a cancellation while a native call of the process is still running: CANCEL_UNCERTAIN, never CANCELLED', async () => {
  FsBoundary.configure(new FsLimits(60, 60, 60));
  const { r, co } = await cancelledAt((lc, s, e, cancel) => {
    const real = lc.catalog.stageItem.bind(lc.catalog); let n = 0;
    lc.catalog.stageItem = async (...a) => {
      const x = await real(...a);
      if (++n === 1) {
        // a native call of this process that outlives its budget (it never settles) and the user cancels meanwhile
        const realStat = fileIo.stat; fileIo.stat = async () => await new Promise(() => { });
        try { await new FsBoundary().statPath(e.user); } catch (t) { } finally { fileIo.stat = realStat; }
        cancel();
      }
      return x;
    };
  });
  ok(r.code === 'CANCEL_UNCERTAIN' && r.errorClass === 'uncertain' && r.restartRequired && !r.manualRetry && co.requiresRestart(), 'cancel with a running native call ' + r.code + '/' + r.errorClass);
});

await check('P5.1-11 M05 names with a space, diacritics, a percent sign, # ? + and an apostrophe: each file read through its encoded URI and served', async () => {
  const names = ["a b.bin", 'žluťoučký kůň.bin', '100%.bin', '%41.bin', 'x#y?.bin', 'plus+sign.bin', "it's.bin"];
  const env = newEnv(names.map((n, i) => ['item-' + i, n, 1000 + i * 7]));
  const pf = platformOf(env); const keeper = keeperOf(env, pf); await keeper.choose();
  const lab = folderPorts(env, pf, keeper);
  const r = await new BC.BackupCoordinator(lab.ports).start(CONFIG);
  ok(r.started && r.errorClass === 'none' && lab.peer.verified === names.length, 'names ' + r.code + ' verified=' + (lab.peer && lab.peer.verified));
  ok(lab.peer.index.files.map((f) => f.name).sort().join('|') === names.slice().sort().join('|'), 'index names ' + lab.peer.index.files.map((f) => f.name));
  for (const d of lab.g.sources) {
    ok(d.location === env.uri + '/' + encodeURIComponent(d.name), 'location of ' + d.name + ': ' + d.location);
    ok(!/[ #?%]/.test(d.location.slice(env.uri.length + 1).replace(/%[0-9A-F]{2}/g, '')), 'an unencoded character in ' + d.location);
  }
  // '%41.bin' and 'A.bin' are different files: the encoded form never collides with a decoded one
  ok(lab.g.sources.find((d) => d.name === '%41.bin').location.endsWith('/%2541.bin'), 'percent was not encoded');
});

await check('P5.1-12 M05 the folder boundary: a link out of the folder, a link to a directory, ../ and / in a listed name, a malformed folder URI', async () => {
  const run = async (prepare, o = {}) => {
    const env = newEnv(); prepare(env);
    const pf = platformOf(env, o.platform ? o.platform(env) : {}); const keeper = keeperOf(env, pf); await keeper.choose();
    const lab = folderPorts(env, pf, keeper);
    const r = await new BC.BackupCoordinator(lab.ports).start(CONFIG);
    ok(!r.started && lab.opens === 0 && (await generationsOf(env)).length === 0, 'published ' + r.code);
    return r.code;
  };
  ok(await run((e) => { writeSource(join(e.root, 'outside.bin'), 100, 1); symlinkSync(join(e.root, 'outside.bin'), join(e.user, 'link.bin')); }) === 'FOLDER_UNSUPPORTED_ENTRY', 'link out');
  ok(await run((e) => symlinkSync(e.root, join(e.user, 'up'))) === 'FOLDER_UNSUPPORTED_ENTRY', 'link to a directory');
  for (const bad of ['../outside.bin', 'sub/x.bin', '..', '.', '', 'a\u0000b', 'tab\tname']) {
    const code = await run(() => { }, { platform: () => ({ list: async () => [{ name: 'a.bin', kind: 'file' }, { name: bad, kind: 'file' }] }) });
    ok(code === 'FOLDER_UNSUPPORTED_ENTRY', JSON.stringify(bad) + ' -> ' + code);
  }
  const env = newEnv();
  for (const u of [env.uri + '/', env.uri + '?x=1', env.uri + '#f', 'file://', env.user, 'file://' + env.user + '\n']) {
    ok(await refusal(() => keeperOf(env, platformOf(env, { pick: u })).choose()) === 'FOLDER_INVALID', 'folder URI accepted: ' + JSON.stringify(u));
  }
  ok(!existsSync(env.grantRecord), 'a malformed folder URI was recorded');
});

// =====================================================================================================================================
// P6 (P51-M01..M04, G1-G3, production ports). Host adaptation: fileShare, picker and TLS are shims; native claims only in RESULT-P6.
// =====================================================================================================================================
const utf8 = (t) => Buffer.byteLength(t, 'utf8');
const encOf = (cur, known) => FG.encodeFolderGrant(new FG.FolderGrantState(cur, known));
/** 15 known URIs of 2000 two-byte characters, and a 16th padded so that the whole record has exactly `target` UTF-8 bytes. */
function knownFilling(cur, target) {
  const known = [];
  for (let i = 0; i < 15; i++) known.push('file:///k' + i + '/' + 'ž'.repeat(2000));
  const base = utf8(encOf(cur, [...known, 'file:///last/x']));
  const rem = target - base;
  if (rem < 0) throw new Error('fixture too large');
  const q = Math.min(2000, Math.floor(rem / 2));
  known.push('file:///last/x' + 'ž'.repeat(q) + 'a'.repeat(rem - 2 * q));
  return known;
}

await check('P6-01 P51-M01 the writer never produces a record its own reader refuses: UTF-8 size, multibyte, boundary, encoding', async () => {
  const env = newEnv();
  const max = BR.BACKUP_RECORD_MAX_BYTES;
  ok(max === 65536, 'record limit ' + max);
  const cur = new FG.VerifiedFolder(env.uri, 'a'.repeat(32));
  // exactly at the limit: encoded, written, read back and parsed unchanged
  const at = knownFilling(cur, max);
  const text = encOf(cur, at);
  ok(utf8(text) === max && text.length < max, 'fixture ' + utf8(text) + ' bytes, ' + text.length + ' chars');
  const store = new BR.BackupRecordFile(env.files, FG.FOLDER_GRANT_RECORD_NAME);
  await store.write(text);
  const back = await store.read();
  ok(back === text, 'the record at the limit did not round-trip');
  const parsed = FG.parseFolderGrant(back);
  ok(parsed && parsed.current.uri === env.uri && parsed.known.length === 16 && parsed.known[15] === at[15], 'parse at the limit');
  // one byte more: refused by the encoder, by the writer and by the reader; nothing stored changes
  const over = at.slice(); over[15] = over[15] + 'a';
  let code = 'none'; try { encOf(cur, over); } catch (e) { code = e.code; }
  ok(code === 'GRANT_RECORD_TOO_LARGE', 'encoder over the limit ' + code);
  const overText = text.replace(at[15] + '\n', over[15] + '\n');
  ok(utf8(overText) === max + 1 && overText.length < max, 'over fixture');
  ok(FG.parseFolderGrant(overText) === null, 'the parser accepted a record of ' + (max + 1) + ' bytes in ' + overText.length + ' characters');
  let w = null; try { await store.write(overText); } catch (e) { w = e; }
  ok(w instanceof BC.BackupRecordWriteError && w.stage === 'size' && (await store.read()) === text, 'writer over the limit ' + (w && w.stage));
  w = null; try { await store.write(''); } catch (e) { w = e; }
  ok(w instanceof BC.BackupRecordWriteError && (await store.read()) === text, 'an empty record was written');
  w = null; try { await store.write('harmony-sync-folder-grant 2\nknown file:///x/\ud800\n'); } catch (e) { w = e; }
  ok(w instanceof BC.BackupRecordWriteError && w.stage === 'encoding' && (await store.read()) === text, 'a lone surrogate was written');
  writeFileSync(env.grantRecord, overText);
  const k = keeperOf(env, platformOf(env));
  ok(await refusal(() => k.verify()) === 'GRANT_RECORD_CORRUPT', 'the reader accepted an oversized record');
  ok(!FG.isFolderUri('file:///x/\udc00'), 'a folder URI with a lone surrogate');
  ok(BR.utf8Length('ž😀a') === 7 && BR.utf8Length('a\ud800') === -1, 'utf8Length');
});

await check('P6-02 P51-M01 a choice whose final record would not fit is refused before persistPermission; the record stays', async () => {
  const env = newEnv(); await keeperOf(env, platformOf(env)).choose();
  const cur = new FG.VerifiedFolder(env.uri, (await keeperOf(env, platformOf(env)).recorded()).grantId);
  const known = knownFilling(cur, 61000).slice(0, 15);
  for (const u of known) grantUri(u);
  writeFileSync(env.grantRecord, encOf(cur, known));
  const before = recordOf(env);
  const pf = platformOf(env, { pick: 'file:///new/' + 'ž'.repeat(2600) });
  ok(await refusal(() => keeperOf(env, pf).choose()) === 'GRANT_RECORD_TOO_LARGE' && pf.persists === 0, 'oversized choice ' + pf.persists);
  ok(recordOf(env) === before && !LifecycleLease.hasRetained(), 'the record changed or the lease stayed');
  for (const u of known) revokeUri(u);
});

await check('P6-03 P51-M02 every listed name is validated before lstat and before it becomes part of a path', async () => {
  const run = async (names, real) => {
    const env = newEnv(); const pf = platformOf(env); const keeper = keeperOf(env, pf); await keeper.choose();
    if (real) writeFileSync(join(env.user, real), 'x');
    const seen = [];
    const realL = fileIo.lstat; const realList = fileIo.listFile;
    fileIo.lstat = async (p) => { if (String(p).startsWith(env.user + '/')) seen.push(String(p).slice(env.user.length + 1)); return realL(p); };
    if (names) fileIo.listFile = async (p, o) => (p === env.user ? names : realList(p, o));
    try {
      const r = await new BC.BackupCoordinator(folderPorts(env, pf, keeper).ports).start(CONFIG);
      return { code: r.code, seen, started: r.started };
    } finally { fileIo.lstat = realL; fileIo.listFile = realList; }
  };
  for (const bad of ['../../outside', 'x/../../etc/passwd', '..', 'a\\b', 'tab\tname', 'nul\u0000', 'é'.repeat(256), 'lone\ud800']) {
    const r = await run([bad, 'a.bin']);
    ok(r.code === 'FOLDER_UNSUPPORTED_ENTRY' && r.seen.length === 0 && !r.started, JSON.stringify(bad) + ' -> ' + r.code + ' lstat ' + JSON.stringify(r.seen));
  }
  const after = await run(['a.bin', '../x']);
  ok(after.code === 'FOLDER_UNSUPPORTED_ENTRY' && JSON.stringify(after.seen) === '["a.bin"]', 'a bad second name reached lstat ' + JSON.stringify(after.seen));
  const nl = await run(null, 'bad\nname.bin');
  ok(nl.code === 'FOLDER_UNSUPPORTED_ENTRY' && !nl.seen.includes('bad\nname.bin'), 'a real file with a newline ' + nl.code + ' ' + JSON.stringify(nl.seen));
});

await check('P6-04 P51-M03 the selected folder itself must be a directory and never a symbolic link', async () => {
  const run = async (prepare) => {
    const env = newEnv(); const pf = platformOf(env); const keeper = keeperOf(env, pf); await keeper.choose();
    prepare(env);
    const lab = folderPorts(env, pf, keeper);
    const r = await new BC.BackupCoordinator(lab.ports).start(CONFIG);
    ok(!r.started && lab.opens === 0 && (await generationsOf(env)).length === 0 && r.errorClass === 'permanent', 'published ' + r.code);
    return r.code;
  };
  ok(await run((e) => { renameSync(e.user, e.user + '-real'); symlinkSync(e.user + '-real', e.user); }) === 'FOLDER_IS_LINK', 'folder link');
  ok(await run((e) => { renameSync(e.user, e.user + '-real'); writeFileSync(e.user, 'not a folder'); }) === 'FOLDER_UNREADABLE', 'folder is a file');
});

await check('P6-05 G1 forgetting earlier folders: only with confirmation, under the lease, kept unless the platform confirms [false]', async () => {
  const env = newEnv(); const k0 = keeperOf(env, platformOf(env)); await k0.choose();
  const b = secondFolder(env, 'b-folder'); const c = secondFolder(env, 'c-folder');
  await keeperOf(env, platformOf(env, { pick: b })).choose();
  await keeperOf(env, platformOf(env, { pick: c })).choose();
  ok(JSON.stringify(knownOf(env)) === JSON.stringify([env.uri, b]) && currentUriOf(env) === c, 'fixture ' + recordOf(env));
  const pf = platformOf(env);
  ok(await refusal(() => keeperOf(env, pf).forgetKnown(false)) === 'USER_CONFIRMATION_REQUIRED' && pf.revokes === 0, 'without confirmation');
  ok(await refusal(() => keeperOf(env, pf).forgetKnown(undefined)) === 'USER_CONFIRMATION_REQUIRED' && pf.revokes === 0, 'undefined confirmation');
  // one revocation the platform refuses stays recorded
  const stubborn = platformOf(env); const realRevoke = stubborn.revoke;
  stubborn.revoke = async (u) => { stubborn.revokes++; if (u === b) throw new Error('13900001'); return realRevoke(u); };
  const r1 = await keeperOf(env, stubborn).forgetKnown(true);
  ok(r1.code === 'GRANT_FORGET_INCOMPLETE' && r1.remaining === 1 && JSON.stringify(knownOf(env)) === JSON.stringify([b]), 'incomplete ' + JSON.stringify(r1));
  ok((await fileShare.checkPersistentPermission([{ uri: env.uri, operationMode: 1 }]))[0] === false, 'the first grant was not revoked');
  // a revocation the platform does not confirm ([true] afterwards) stays recorded too
  const unconfirmed = platformOf(env, { checkAnswer: () => [true] });
  const r2 = await keeperOf(env, unconfirmed).forgetKnown(true);
  ok(r2.code === 'GRANT_FORGET_INCOMPLETE' && JSON.stringify(knownOf(env)) === JSON.stringify([b]), 'unconfirmed ' + JSON.stringify(r2));
  grantUri(b);
  const r3 = await keeperOf(env, platformOf(env)).forgetKnown(true);
  ok(r3.code === 'GRANTS_FORGOTTEN' && r3.remaining === 0 && knownOf(env).length === 0 && currentUriOf(env) === c, 'all ' + JSON.stringify(r3));
  ok((await keeperOf(env, platformOf(env)).verify()).uri === c, 'the current folder was affected');
  // under the session lease: refused while a backup holds it
  const lease = await LifecycleLease.acquire(env.files);
  try { ok(await refusal(() => keeperOf(env, platformOf(env)).forgetKnown(true)) === 'GRANT_BUSY', 'forget during a backup'); }
  finally { await lease.finish(false); }
  ok(readdirSync(c.slice(7)).length === 1 && readdirSync(env.user).length === 2, 'a file was deleted');
  revokeUri(c);
});

await check('P6-06 G3 forgetting the current folder: confirmed revocation, then no folder; unconfirmed: the record stays', async () => {
  const env = newEnv(); await keeperOf(env, platformOf(env)).choose();
  const original = bytesOf(env); const mutations = watchSourceMutations(env);
  ok(await refusal(() => keeperOf(env, platformOf(env)).forgetCurrent(false)) === 'USER_CONFIRMATION_REQUIRED', 'without confirmation');
  const before = recordOf(env);
  const r0 = await keeperOf(env, platformOf(env, { checkAnswer: () => [true] })).forgetCurrent(true);
  ok(r0.code === 'GRANT_FORGET_INCOMPLETE' && recordOf(env) === before, 'unconfirmed revocation changed the record ' + r0.code);
  grantUri(env.uri);
  const r = await keeperOf(env, platformOf(env)).forgetCurrent(true);
  ok(r.code === 'FOLDER_FORGOTTEN' && currentUriOf(env) === '', 'forget current ' + r.code + ' ' + recordOf(env));
  const st = await keeperOf(env, platformOf(env)).status();
  ok(st.code === 'FOLDER_NOT_SELECTED', 'status ' + st.code);
  const lab = folderPorts(env, platformOf(env), keeperOf(env, platformOf(env)));
  const s = await new BC.BackupCoordinator(lab.ports).start(CONFIG);
  ok(s.code === 'FOLDER_NOT_SELECTED' && !s.started, 'a start after forgetting ' + s.code);
  ok(await refusal(() => keeperOf(env, platformOf(env)).forgetCurrent(true)) === 'FOLDER_NOT_SELECTED', 'forget with no folder');
  ok(JSON.stringify(bytesOf(env)) === JSON.stringify(original) && mutations.length === 0, 'the source was touched ' + mutations);
});

await check('P6-07 G1-G3 nothing is revoked automatically: choices, changes, backups and status never call revokePermission', async () => {
  const env = newEnv(); const revokes0 = share.calls.filter((x) => x === 'revoke').length;
  const pf = platformOf(env); const keeper = keeperOf(env, pf);
  await keeper.choose();
  const b = secondFolder(env, 'b-folder');
  await keeperOf(env, platformOf(env, { pick: b })).choose();
  await keeperOf(env, platformOf(env, { pick: env.uri })).choose();
  const r = await new BC.BackupCoordinator(folderPorts(env, pf, keeper).ports).start(CONFIG);
  ok(r.started && r.errorClass === 'none', 'backup ' + r.code);
  const st = await keeper.status();
  ok(st.code === 'FOLDER_SELECTED' && st.knownCount === 1 && !st.historyFull, 'status ' + JSON.stringify(st));
  ok(pf.revokes === 0 && share.calls.filter((x) => x === 'revoke').length === revokes0, 'a revocation happened without a request');
  revokeUri(b);
});

const PROD_CONFIG = { address: '10.0.2.2', port: 22000, folder: FOLDER, localName: 'Phone', peerName: 'Peer', ca: '', clientCert: '',
  clientKey: '', localDigest: LOCAL, peerDigest: PIN };
function productionPorts(env, pf, keeper, o = {}) {
  const peers = [];
  const ports = new PB.ProductionBackupPorts({ ctx: env.ctx, catalogName: env.dbName, keeper, platform: pf,
    configSource: o.configSource ?? (async () => ({ code: 'OK', config: PROD_CONFIG })),
    port: () => { const p = peerPort(o.peer ?? { onIndex: downloadAll }); peers.push(p); return p; },
    sha256: async (d) => sha(d), newId: async () => randomBytes(16).toString('hex'), clientVersion: '0.0.0-host', enabled: o.enabled ?? PB.PRODUCTION_BACKUP_ENABLED });
  return { ports, peers };
}

await check('P6-08 the production ports (switch on in the lab): folder generation, pinned TLS, Responder, four claims; nothing deleted', async () => {
  const env = newEnv(); const pf = platformOf(env); const keeper = keeperOf(env, pf); await keeper.choose();
  const original = bytesOf(env); const mutations = watchSourceMutations(env);
  const { ports, peers } = productionPorts(env, pf, keeper);
  const co = new BC.BackupCoordinator(ports);
  const r = await co.start(PROD_CONFIG);
  ok(r.started && r.errorClass === 'none' && r.ownershipReleased && peers.length === 1 && peers[0].verified === 5, 'production ports ' + r.code + ' ' + (peers[0] && peers[0].verified));
  ok(peers[0].index.files.map((f) => f.name).sort().join() === 'a.bin,b.bin', 'index');
  ok(r.outcome.peerConfirmed === 'not_claimed' && r.outcome.independentlyVerified === 'not_claimed', 'claims 3/4 ' + claims(r.outcome));
  for (const lang of ['en', 'cs']) {
    const t = BS.outcomeText(r.outcome, lang, 'Peer');
    ok(!/backed up|zálohováno|hotovo|\bcompleted?\b|úspěšně|successful/i.test([t.headline, ...t.lines].join(' ')), lang + ': ' + [t.headline, ...t.lines].join(' | '));
  }
  const again = await co.start(PROD_CONFIG);
  ok(again.started && again.errorClass === 'none' && peers.length === 2, 'a second production backup ' + again.code);
  ok(JSON.stringify(bytesOf(env)) === JSON.stringify(original) && mutations.length === 0, 'the source was touched');
});

await check('B4 snapshot target source uses only session configuration', async () => {
  const env = newEnv(); const pf = platformOf(env); const keeper = keeperOf(env, pf); await keeper.choose();
  let reloads = 0;
  const lab = productionPorts(env, pf, keeper, { configSource: async () => { reloads++; throw new Error('inconsistent reload'); } });
  const r = await new BC.BackupCoordinator(lab.ports).start(PROD_CONFIG);
  ok(r.started && r.errorClass === 'none' && r.ownershipReleased && reloads === 0, 'configuration reloaded: ' + reloads + ' ' + r.code);
});

await check('P6-09 the production ports pin the paired certificate and refuse without the run permission (switch off: no I/O at all)', async () => {
  const env = newEnv(); const pf = platformOf(env); const keeper = keeperOf(env, pf); await keeper.choose();
  const wrong = productionPorts(env, pf, keeper, { peer: { der: new Uint8Array(Buffer.from('another-certificate')), onIndex: downloadAll } });
  const r = await new BC.BackupCoordinator(wrong.ports).start(PROD_CONFIG);
  ok(r.errorClass === 'permanent' && !r.manualRetry && wrong.peers[0].indexes.length === 0 && wrong.peers[0].helloSeen === false,
    'a different certificate ' + r.code + '/' + r.errorClass);
  const off = productionPorts(env, pf, keeper, { enabled: false });
  const r2 = await new BC.BackupCoordinator(off.ports).start(PROD_CONFIG);
  ok(off.peers.length === 0 || off.peers.every((p) => p.connects === 0 && p.sends.length === 0), 'a disabled run touched the network');
  ok(r2.errorClass !== 'none' && r2.outcome !== null && r2.outcome.published !== 'yes', 'a disabled run ' + r2.code + ' ' + claims(r2.outcome || {}));
});

await isolated('P6-10 P51-M04 a fileShare check that exceeds its budget: GRANT_UNCERTAIN, quarantine; its late answer enables nothing', async () => {
  const env = newEnv(); const pf = platformOf(env); const keeper = keeperOf(env, pf); await keeper.choose();
  FsBoundary.configure(new FsLimits(60, 60, 60));
  const realCheck = fileShare.checkPersistentPermission; let late = null; let calls = 0;
  fileShare.checkPersistentPermission = async (p) => { calls++; return await new Promise((res) => { late = () => res([true]); }); };
  const lab = folderPorts(env, pf, keeper); const co = new BC.BackupCoordinator(lab.ports);
  const r = await co.start(CONFIG);
  ok(r.code === 'GRANT_UNCERTAIN' && r.errorClass === 'uncertain' && r.restartRequired && !r.manualRetry && !r.started && lab.opens === 0,
    'hung check ' + r.code + '/' + r.errorClass);
  ok(calls === 1 && late !== null, 'calls ' + calls);
  fileShare.checkPersistentPermission = realCheck;
  late(); await flush();
  const shareCalls = share.calls.length;
  const st = await keeper.status();
  const again = await refusal(() => keeperOf(env, platformOf(env)).choose());
  const forget = await refusal(() => keeperOf(env, platformOf(env)).forgetCurrent(true));
  const next = await co.start(CONFIG);
  ok(st.code === 'GRANT_UNCERTAIN' && again === 'GRANT_OWNERSHIP_UNCERTAIN/uncertain' && forget === 'GRANT_OWNERSHIP_UNCERTAIN/uncertain' && !next.started && next.restartRequired,
    'after the late answer: ' + st.code + ' ' + again + ' ' + forget + ' ' + next.code);
  ok(share.calls.length === shareCalls, 'a fileShare call ran after the uncertain result');
});

await isolated('P6-11 P51-M04 a persistPermission that exceeds its budget: GRANT_UNCERTAIN, the URI only known, the lease retained', async () => {
  const env = newEnv(); FsBoundary.configure(new FsLimits(60, 60, 60));
  const realPersist = fileShare.persistPermission;
  fileShare.persistPermission = async () => await new Promise(() => { });
  const pf = platformOf(env); let got = null;
  try { await keeperOf(env, pf).choose(); } catch (e) { got = e; }
  fileShare.persistPermission = realPersist;
  ok(got && got.code === 'GRANT_UNCERTAIN' && got.uncertain, 'hung persist ' + (got && got.code));
  ok(currentUriOf(env) === '' && JSON.stringify(knownOf(env)) === JSON.stringify([env.uri]) && LifecycleLease.hasRetained(), 'record or lease ' + recordOf(env));
});

for (const [id, at, what] of [['P6-12', 3, 'first check'], ['P6-12b', 4, 'check after the activation']]) {
  await isolated(id + ' P51-M04 the per-file grant ' + what + ' of the read path exceeds its budget: uncertain, restart, nothing offered', async () => {
    const env = newEnv(); const pf = platformOf(env); const keeper = keeperOf(env, pf); await keeper.choose();
    FsBoundary.configure(new FsLimits(60, 60, 60));
    const realCheck = fileShare.checkPersistentPermission; let n = 0;
    // verify() makes checks 1 and 2; SandboxAuthorization checks the first file (3), activates, and checks again (4)
    fileShare.checkPersistentPermission = async (p) => (++n >= at ? await new Promise(() => { }) : realCheck(p));
    const lab = folderPorts(env, pf, keeper);
    const r = await new BC.BackupCoordinator(lab.ports).start(CONFIG);
    ok(n === at && r.errorClass === 'uncertain' && r.restartRequired && !r.manualRetry && !r.started && lab.opens === 0,
      'hung check ' + at + ': ' + r.code + '/' + r.errorClass + ' n=' + n);
  });
}

await check('B3-F55 final record boundary before any persistence', async () => {
  for (const finalSize of [65536, 65537]) {
    const env = newEnv(); const chosen = 'file:///chosen';
    const known = Array.from({length: 14}, (_, i) => 'file:///existing' + i + '/' + 'ž'.repeat(2200));
    const target = finalSize - 37;
    const base = encOf(null, [...known, 'file:///last/x', chosen]);
    const padding = target - utf8(base);
    known.push('file:///last/x' + 'ž'.repeat(Math.floor(padding / 2)) + 'x'.repeat(padding % 2));
    const initial = encOf(null, known), middle = encOf(null, [...known, chosen]);
    ok(utf8(middle) === target && FG.parseFolderGrant(initial) !== null && FG.parseFolderGrant(middle) !== null, 'invalid fixture');
    const final = 'harmony-sync-folder-grant 2\ngrant ' + '0'.repeat(32) + '\nuri ' + chosen + '\n' + known.map(u => 'known ' + u + '\n').join('');
    ok(utf8(final) === finalSize, 'invalid final size');
    writeFileSync(env.grantRecord, initial);
    const raw = new BR.BackupRecordFile(env.files, FG.FOLDER_GRANT_RECORD_NAME); let writes = 0;
    const store = {read: () => raw.read(), async write(t) { writes++; return raw.write(t); }};
    const pf = platformOf(env, {pick: chosen, checkAnswer: () => [true]});
    const outcome = await refusal(() => keeperOf(env, pf, store).choose());
    if (finalSize === 65537) { ok(outcome === 'GRANT_RECORD_TOO_LARGE' && writes === 0 && pf.persists === 0 && recordOf(env) === initial, 'overflow caused effect'); }
    else { ok(outcome === 'none' && writes === 2 && pf.persists === 1 && utf8(recordOf(env)) === 65536, 'boundary rejected ' + outcome); }
    ok(!LifecycleLease.hasRetained(), 'lease retained');
  }
});

await check('B3-F63 non-directory never reaches list', async () => {
  let lists=0; const io = {async lstat(){return {isSymbolicLink:()=>false,isDirectory:()=>false}},async list(){lists++;return ['file']}};
  ok(await refusal(() => FG.listFolderEntries(io, '/file', 4)) === 'FOLDER_UNREADABLE' && lists === 0, 'non-directory listed');
});

await check('B3-F72 rejected revoke does not consult false answer or remove record', async () => {
  for (const current of [false,true]) {
    const env=newEnv(), uri='file:///kept', old=encOf(current ? new FG.VerifiedFolder(uri,'a'.repeat(32)) : null,current ? [] : [uri]);
    writeFileSync(env.grantRecord,old); const pf=platformOf(env,{revokeError:new Error('refused'),checkAnswer:()=>[false]});
    const result=current ? await keeperOf(env,pf).forgetCurrent(true) : await keeperOf(env,pf).forgetKnown(true);
    ok(result.code === 'GRANT_FORGET_INCOMPLETE' && pf.checks === 0 && recordOf(env) === old, 'revocation failure was treated as confirmed');
  }
});

async function guardedKeeper(env, pf) {
  const owner=M.ProcessOwner.getOrCreateProcessOwner(), ability=owner.attachAbility();
  ok(owner.checked(owner.beginVerification(ability)), 'owner init');
  const envelope=new M.OperationEnvelope.OperationEnvelope(owner,ability,()=>{});
  const keeper=new FG.FolderGrantKeeper(pf,new BR.BackupRecordFile(env.files,FG.FOLDER_GRANT_RECORD_NAME),async()=>randomBytes(16).toString('hex'),async()=>await LifecycleLease.acquire(env.files),envelope,env.files);
  return {owner,ability,envelope,keeper};
}
if (ONLY.startsWith('B1-LEASE-RED')) {
  await isolated('B1-LEASE-RED direct verify requires lifecycle lease', async () => {
    const env=newEnv(),pf=platformOf(env);await keeperOf(env,pf).choose();const x=await guardedKeeper(env,pf),lease=await LifecycleLease.acquire(env.files);
    let activated=0;const activate=pf.activate;pf.activate=async(...args)=>{activated++;return await activate(...args)};
    try {const code=await refusal(()=>x.keeper.verify());ok(code==='GRANT_BUSY' && activated===0,'verify activated without lease: '+code+' '+activated);}
    finally {await lease.finish(false);}
  });
}
if (ONLY.startsWith('B1-KNOWN-RED')) {
  await isolated('B1-KNOWN-RED corrupt record remains certain refusal', async () => {
    const env=newEnv(),pf=platformOf(env);writeFileSync(env.grantRecord,Buffer.alloc(65537,65));const x=await guardedKeeper(env,pf);
    const code=await refusal(()=>x.keeper.state());ok(code==='GRANT_RECORD_CORRUPT' && x.owner.snapshot().state==='READY','known corrupt record quarantined: '+code+' '+x.owner.snapshot().state);
  });
}
for (const why of ['UNKNOWN','PICKER']) {
  await isolated('B3-owner picker ' + why, async () => {
    const env=newEnv(), g=gate(), pf=platformOf(env); const pick=pf.pickFolder; pf.pickFolder=async()=>{await g.p;return pick()};
    const x=await guardedKeeper(env,pf), pending=x.keeper.choose(); await flush();
    ok(await refusal(()=>x.keeper.status()) === 'GRANT_BUSY', 'concurrent status admitted');
    ok(x.owner.onBackground(x.ability,why), 'background'); if (why === 'UNKNOWN') { ok(!x.owner.snapshot().cancellationRequested, 'ambiguous background marked cancelled'); }
    ok(x.owner.onForeground(x.ability), 'foreground'); g.open();
    if (why === 'UNKNOWN') { while(!x.keeper.pendingChoice())await flush();ok(pf.persists===0 && !existsSync(env.grantRecord),'ambiguous picker persisted');ok(x.keeper.confirmChoice(x.keeper.pendingChoice(),false),'refusal');await refusal(()=>pending); }
    else { while(!x.keeper.pendingChoice())await flush();ok(x.keeper.confirmChoice(x.keeper.pendingChoice(),true),'confirmation');ok((await pending).code === 'FOLDER_SELECTED' && pf.persists===1, 'classified picker failed'); ok(x.owner.checked(x.owner.beginVerification(x.ability)), 'fresh verification'); ok((await x.keeper.state()).current.uri === env.uri && (await x.keeper.recorded()).uri === env.uri, 'state or recorded'); ok((await x.keeper.verify()).uri === env.uri, 'verify'); }
    ok(!LifecycleLease.hasRetained(), 'lease retained');
  });
}
for (const ending of ['accept','reject','destroy','late-native','cancel-dialog','reject-background']) {
  await isolated('B15 explicit foreground picker '+ending, async () => {
    const env=newEnv(),pf=platformOf(env),g=gate();let returned=false;
    const pick=pf.pickFolder;pf.pickFolder=async()=>{await g.p;returned=true;return await pick()};
    const x=await guardedKeeper(env,pf),pending=x.keeper.chooseConfirmed();await flush();
    x.owner.onBackground(x.ability,'UNKNOWN');
    let closing;if(ending==='late-native')closing=x.owner.detachAbility(x.ability);
    g.open();while(!returned)await flush();await flush();
    ok(pf.persists===0 && x.keeper.pendingChoice()===undefined,'persist or prompt in background');
    if(ending==='late-native'){ok(await refusal(()=>pending)!=='none' && pf.persists===0 && !LifecycleLease.hasRetained(),'late native persisted');return;}
    x.owner.onForeground(x.ability);const choice=x.keeper.pendingChoice();ok(choice,'missing confirmation');let leaseDenied=false;try{await LifecycleLease.acquire(env.files)}catch(_e){leaseDenied=true}ok(leaseDenied,'picker confirmation lost lease');
    ok(await refusal(()=>x.keeper.status())==='GRANT_BUSY','choice released owner');
    if(ending==='cancel-dialog'){ok(x.envelope.requestCancel(x.envelope.ticket),'cancel refused');ok(!x.keeper.confirmChoice(choice,true),'cancelled dialog accepted');}
    else if(ending==='reject-background'){x.owner.onBackground(x.ability,'UNKNOWN');ok(x.keeper.confirmChoice(choice,false),'background refusal refused');}
    else if(ending==='destroy'){closing=x.owner.detachAbility(x.ability);ok(!x.keeper.confirmChoice(choice,true),'destroyed choice accepted');}
    else ok(x.keeper.confirmChoice(choice,ending==='accept'),'confirmation refused');
    const result=await refusal(()=>pending);
    ok(pf.persists===(ending==='accept'?1:0) && !LifecycleLease.hasRetained(),'wrong persistence '+result);
    ok(!x.keeper.confirmChoice(choice,true),'old confirmation reused');
  });
}
await isolated('C3 empty picker has no confirmation and no persist', async () => {
  const env=newEnv(),pf=platformOf(env);pf.pickFolder=async()=>null;const x=await guardedKeeper(env,pf);
  ok(await refusal(()=>x.keeper.chooseConfirmed())==='PICK_CANCELLED','empty choice not cancelled');
  ok(x.keeper.pendingChoice()===undefined && pf.persists===0 && !LifecycleLease.hasRetained(),'empty picker retained choice or lease');
});
await isolated('B3-owner status serialized and borrowed verify', async () => {
  const env=newEnv(), pf0=platformOf(env); await keeperOf(env,pf0).choose();
  const pf=platformOf(env), g=gate(), check0=pf.check; let entered=false;
  pf.check=async u=>{entered=true;await g.p;return check0(u)};
  const x=await guardedKeeper(env,pf), pending=x.keeper.status(); while(!entered) await flush();
  ok(await refusal(()=>x.keeper.forgetCurrent(true)) === 'GRANT_BUSY', 'status overlapped mutation');
  g.open();ok((await pending).code === 'FOLDER_SELECTED','status failed');
  const ticket=x.envelope.begin('BACKUP',()=>{},[x.keeper]).ticket;ok(ticket,'backup admission');
  ok(await refusal(()=>x.keeper.verifyBorrowed(ticket,undefined,env.files)) === 'GRANT_BUSY','missing lease allowed');
  const other=newEnv(),wrongLease=await LifecycleLease.acquire(other.files);
  ok(await refusal(()=>x.keeper.verifyBorrowed(ticket,wrongLease,other.files)) === 'GRANT_BUSY','foreign lease allowed');await wrongLease.finish(false);
  const lease=await LifecycleLease.acquire(env.files);
  ok((await x.keeper.verifyBorrowed(ticket,lease,env.files)).uri === env.uri,'borrowed verify');
  ok(await refusal(()=>x.keeper.choose()) === 'GRANT_BUSY','borrowed ownership lost');
  await lease.finish(false);ok(x.envelope.finish(ticket,'CERTAIN'),'backup finish');
});
await isolated('B3-owner late persist never authorizes subsequent effects', async () => {
  const env=newEnv(), g=gate(), pf=platformOf(env); let started=false;
  pf.persist=async()=>{started=true;await g.p}; const x=await guardedKeeper(env,pf), pending=x.keeper.choose();
  while(!x.keeper.pendingChoice())await flush();ok(x.keeper.confirmChoice(x.keeper.pendingChoice(),true),'confirmation');
  while(!started)await flush(); ok(x.owner.onBackground(x.ability,'UNKNOWN') && x.owner.onForeground(x.ability),'lifecycle');
  g.open(); ok(await refusal(()=>pending)==='GRANT_BUSY' && pf.checks===0,'late persist authorized check');
  ok(currentUriOf(env)==='' && JSON.stringify(knownOf(env))===JSON.stringify([env.uri]) && !LifecycleLease.hasRetained(),'URI tracking or lease');
});
await isolated('B3-owner uncertain persistence retains lease and owner', async () => {
  const env=newEnv(); FsBoundary.configure(new FsLimits(60,60,60)); const real=fileShare.persistPermission;
  fileShare.persistPermission=async()=>await new Promise(()=>{}); const pf=platformOf(env),x=await guardedKeeper(env,pf);
  const pending=x.keeper.choose();while(!x.keeper.pendingChoice())await flush();ok(x.keeper.confirmChoice(x.keeper.pendingChoice(),true),'confirmation');const result=await refusal(()=>pending);fileShare.persistPermission=real;
  ok(result==='GRANT_UNCERTAIN/uncertain' && x.owner.snapshot().state==='QUARANTINED' && LifecycleLease.hasRetained() && x.envelope.retainedCount()>=2, 'uncertainty lost: '+result);
});

for (const current of [false,true]) {
  await isolated('B3-owner failed revoke is retained ' + current, async () => {
    const env=newEnv(), uri='file:///kept', old=encOf(current ? new FG.VerifiedFolder(uri,'a'.repeat(32)) : null,current ? [] : [uri]);
    writeFileSync(env.grantRecord,old);const pf=platformOf(env,{revokeError:new Error('platform'),checkAnswer:()=>[false]});
    const x=await guardedKeeper(env,pf);const result=await refusal(()=>current ? x.keeper.forgetCurrent(true) : x.keeper.forgetKnown(true));
    ok(result==='GRANT_UNCERTAIN/uncertain' && pf.checks===0 && recordOf(env)===old && x.owner.snapshot().state==='QUARANTINED' && LifecycleLease.hasRetained(),'failed revoke lost evidence');
  });
}

async function b42Adapter(env,pf,options={}) {
  await keeperOf(env,pf).choose();const x=await guardedKeeper(env,pf);let verifies=0;
  const original=x.keeper.verifyBorrowed.bind(x.keeper);x.keeper.verifyBorrowed=async (t,lease,root)=>{verifies++;ok(x.envelope.authorized(t,'ACTIVATE') && lease.validFor(root) && root===env.files,'wrong owner token or lease');return await original(t,lease,root)};
  const prod=productionPorts(env,pf,x.keeper,options);let compositions=0;
  globalThis.__b4Compose=async (i,p,n,e,t)=>{compositions++;ok(e===x.envelope && e.authorized(t,'READ_CONFIG'),'invalid config ticket');return {code:'',config:PROD_CONFIG}};
  const platform={async openCatalog(){return {isUncertain:()=>false,schemaVersion:async()=>'2',close:async()=>{}}},createScanSession(){throw Error('no scan')},hasOverdueFs:()=>FsBoundary.hasOverdue(),retainedLeaseCount:()=>LifecycleLease.retainedCount(),hasRetainedLeases:()=>LifecycleLease.hasRetained(),isSessionQuarantined:()=>false};
  const a=new TrustedSyncAdapter(platform,'inbound',undefined,undefined,prod.ports,{envelope:x.envelope,identities:{},peers:{},localName:'phone'});const init=x.envelope.begin('INITIALIZE',()=>{},[]).ticket;await a.initializeBorrowed(init);x.envelope.finish(init,'CERTAIN');x.owner.checked(x.owner.beginVerification(x.ability));
  return {...x,...prod,a,verifies:()=>verifies,compositions:()=>compositions};
}
await isolated('B42 protected production backup borrows owner and lease', async () => {
  const env=newEnv(),pf=platformOf(env),x=await b42Adapter(env,pf);const r=await x.a.startBackup();
  ok(r.started && r.errorClass==='none' && r.ownershipReleased && x.verifies()===1 && x.compositions()===1 && !LifecycleLease.hasRetained(),'guarded production backup '+r.code);
});
await isolated('B43 owner cancellation before connect prevents publication', async () => {
  const env=newEnv(),pf=platformOf(env),x=await b42Adapter(env,pf),g=gate();let checking=false;
  const original=pf.check;pf.check=async u=>{checking=true;await g.p;return await original(u)};
  const pending=x.a.startBackup();while(!checking)await flush();
  ok(x.owner.tryBegin(x.ability,'IDENTITY_WRITE').token===undefined,'identity changed');
  ok((await x.a.startScan()).issueCode==='ALREADY_RUNNING','scan overlapped backup');
  ok(x.owner.tryBegin(x.ability,'PAIR').token===undefined,'peer mutation admitted');
  ok(await refusal(()=>x.keeper.forgetCurrent(true))==='GRANT_BUSY','grant mutation admitted');
  ok(x.owner.onBackground(x.ability,'UNKNOWN'),'background failed');g.open();const r=await pending;
  ok(!r.started && x.peers.length===0 && !LifecycleLease.hasRetained(),'network or retained lease after cancellation '+r.code);
});
await isolated('B43 uncertain release quarantines shared owner', async () => {
  const env=newEnv(),pf=platformOf(env),x=await b42Adapter(env,pf,{peer:{closeMode:'reject',onIndex:downloadAll}});
  const r=await x.a.startBackup();ok(r.restartRequired && x.owner.snapshot().state==='QUARANTINED' && x.envelope.retainedCount()>=4 && x.a.backup.retainedLifecycle && x.a.backup.retainedSession,'uncertain teardown released owner/resources '+r.code);
});

await isolated('B43 active responder cancellation blocks late requests', async () => {
  const env=newEnv(),pf=platformOf(env),g=gate();let arrived=false;
  const x=await b42Adapter(env,pf,{peer:{onIndex:async p=>{arrived=true;await g.p;try{await downloadAll(p)}catch(_e){}}}});
  const pending=x.a.startBackup();let early=false;pending.then(()=>{early=true});while(!arrived && !early)await flush();if(!arrived){throw Error('session ended before index: '+(await pending).code)}const p=x.peers[0], before=p.indexes.length;
  ok(x.a.cancel('user'),'cancel refused');ok(x.owner.snapshot().operationActive && x.owner.tryBegin(x.ability,'IDENTITY_WRITE').token===undefined,'cancel released owner early');p.deliver(frame(7,closeBody('cancel wake')));const r=await pending;const responses=p.responses.length;g.open();await flush();
  ok(p.indexes.length===before && p.responses.length===responses && !r.restartRequired && !LifecycleLease.hasRetained(),'late publication or uncertain teardown');
});
await isolated('B43 cancellation after version assignment prevents manifest publication', async () => {
  const env=newEnv(),pf=platformOf(env),x=await b42Adapter(env,pf),g=gate();let assigned=false,published=0;
  const proto=SendCatalog.prototype,assign=proto.assignVersions,record=proto.recordManifest;
  proto.assignVersions=async function(...args){const result=await assign.apply(this,args);assigned=true;await g.p;return result};
  proto.recordManifest=async function(...args){published++;return await record.apply(this,args)};
  try {const pending=x.a.startBackup();let early=false;pending.then(()=>{early=true});while(!assigned&&!early)await flush();ok(assigned,'assignment not reached');
    ok(x.a.cancel('user'),'cancel refused');g.open();const r=await pending;
    ok(published===0 && x.peers.length===0 && !r.started,'manifest or network after cancellation');
  } finally {proto.assignVersions=assign;proto.recordManifest=record;}
});
if (ONLY.startsWith('B43-RED')) {
  await isolated('B43-RED cancellation during staging blocks next write', async () => {
    const env=newEnv(),pf=platformOf(env),x=await b42Adapter(env,pf);let cancelled=false,writesAfter=0;
    const cp=ContentReader.prototype,open=cp.open, fp=FsBoundary.prototype,write=fp.write;
    cp.open=async function(source,stage){const h=await open.call(this,source,stage);if(stage==='staging-open'){const read=h.readAt.bind(h);h.readAt=async(...args)=>{const n=await read(...args);if(!cancelled){cancelled=true;ok(x.a.cancel('user'),'cancel refused')}return n}}return h};
    fp.write=async function(...args){if(cancelled)writesAfter++;return await write.apply(this,args)};
    try {const r=await x.a.startBackup();ok(cancelled && writesAfter===0,'staging writes after cancel: '+writesAfter+' '+r.code);}
    finally {cp.open=open;fp.write=write;}
  });
}

await isolated('B43 cancellation during source grant check blocks activation', async () => {
  const env=newEnv(),pf=platformOf(env),x=await b42Adapter(env,pf),g=gate();let checks=0,waiting=false,cancelled=false,activations=0;
  const check0=fileShare.checkPersistentPermission,activate0=fileShare.activatePermission;
  fileShare.checkPersistentPermission=async policies=>{checks++;if(checks===3){waiting=true;await g.p}return await check0(policies)};
  fileShare.activatePermission=async policies=>{if(cancelled)activations++;return await activate0(policies)};
  try {const pending=x.a.startBackup();let early=false;pending.then(()=>{early=true});while(!waiting&&!early)await flush();ok(waiting,'source check not reached');
    cancelled=true;ok(x.a.cancel('user'),'cancel refused');g.open();const r=await pending;
    ok(activations===0 && x.peers.length===0 && !r.started,'activation or network after cancellation');
  } finally {fileShare.checkPersistentPermission=check0;fileShare.activatePermission=activate0;}
});
await isolated('B43 staging cancellation with uncertain source close quarantines', async () => {
  const env=newEnv(),pf=platformOf(env),x=await b42Adapter(env,pf);let cancelled=false;
  const cp=ContentReader.prototype,open=cp.open;
  cp.open=async function(source,stage){const h=await open.call(this,source,stage);if(stage==='staging-open'){const read=h.readAt.bind(h),close=h.close.bind(h);h.readAt=async(...args)=>{const n=await read(...args);if(!cancelled){cancelled=true;ok(x.a.cancel('user'),'cancel refused')}return n};h.close=async primary=>{await close(primary);Object.defineProperty(h,'isClosedConfirmed',{get:()=>false})}}return h};
  try {const r=await x.a.startBackup();ok(cancelled && r.restartRequired && x.owner.snapshot().state==='QUARANTINED' && LifecycleLease.hasRetained() && x.peers.length===0,'uncertain descriptor was released '+r.code);}
  finally {cp.open=open;}
});
if (ONLY.startsWith('B43-ACQUIRE-RED')) {
  await isolated('B43-ACQUIRE-RED cancellation during catalog open prevents new SQL', async () => {
    const env=newEnv(),pf=platformOf(env),x=await b42Adapter(env,pf),g=gate(),store=M.CatalogStore.NativeCatalogStore.prototype;let waiting=false,cancelled=false,sqlAfter=0;
    const original=store.callOp;
    store.callOp=async function(op,...args) {
      if(cancelled && op!=='close')sqlAfter++;
      const result=await original.call(this,op,...args);
      if(op==='open'){waiting=true;await g.p}
      return result;
    };
    try {const pending=x.a.startBackup();let early=false;pending.then(()=>{early=true});while(!waiting&&!early)await flush();ok(waiting,'database open not reached');
      cancelled=true;ok(x.a.cancel('user'),'cancel refused');g.open();const r=await pending;
      ok(sqlAfter===0 && x.peers.length===0 && !r.started,'new SQL after cancellation: '+sqlAfter+' '+r.code);
    } finally {store.callOp=original;}
  });
}

if (ONLY.startsWith('B43-DB-RED')) {
  await isolated('B43-DB-RED cancellation inside source transaction prevents writes', async () => {
    const env=newEnv(),pf=platformOf(env),x=await b42Adapter(env,pf),g=gate(),store=M.CatalogStore.NativeCatalogStore.prototype;let waiting=false,cancelled=false,writesAfter=0;
    const original=store.callOp;
    store.callOp=async function(op,token,sql,...args) {
      if(cancelled && op==='exec' && /^(INSERT|UPDATE|DELETE)/i.test(sql.trim()) && /source_items/i.test(sql))writesAfter++;
      const result=await original.call(this,op,token,sql,...args);
      if(op==='query' && sql.includes("SELECT folder_id,name,kind,source_uri FROM source_items")){waiting=true;await g.p}
      return result;
    };
    try {const pending=x.a.startBackup();let early=false;pending.then(()=>{early=true});while(!waiting&&!early)await flush();ok(waiting,'source transaction not reached');
      cancelled=true;ok(x.a.cancel('user'),'cancel refused');g.open();const r=await pending;
      ok(writesAfter===0 && x.peers.length===0 && !r.started,'transaction writes after cancellation: '+writesAfter+' '+r.code);
    } finally {store.callOp=original;}
  });
}

if (ONLY.startsWith('B43-MANIFEST-RED')) {
  await isolated('B43-MANIFEST-RED cancellation inside manifest transaction prevents publication', async () => {
    const env=newEnv(),pf=platformOf(env),x=await b42Adapter(env,pf),g=gate(),store=M.CatalogStore.NativeCatalogStore.prototype;let waiting=false,cancelled=false,published=0;
    const original=store.callOp;
    store.callOp=async function(op,token,sql,...args) {
      if(cancelled && op==='exec' && /^INSERT INTO manifests\(/i.test(sql.trim()))published++;
      const result=await original.call(this,op,token,sql,...args);
      if(op==='query' && sql.includes("SELECT state,epoch,folder_id,item_count FROM source_generations")){waiting=true;await g.p}
      return result;
    };
    try {const pending=x.a.startBackup();let early=false;pending.then(()=>{early=true});while(!waiting&&!early)await flush();ok(waiting,'manifest transaction not reached');
      cancelled=true;ok(x.a.cancel('user'),'cancel refused');g.open();const r=await pending;
      ok(published===0 && x.peers.length===0 && !r.started,'manifest writes after cancellation: '+published+' '+r.code);
    } finally {store.callOp=original;}
  });
}

if (ONLY.startsWith('B43-VERIFY-RED')) {
  await isolated('B43-VERIFY-RED cancellation during verified record cleans staged copy', async () => {
    const env=newEnv(),pf=platformOf(env),x=await b42Adapter(env,pf),g=gate(),store=M.CatalogStore.NativeCatalogStore.prototype;let waiting=false,path='';
    const sp=VerifiedStaging.prototype,stage=sp.stage;sp.stage=async function(...a){const record=await stage.apply(this,a);path=record.stagedPath;return record};
    const original=store.callOp;
    store.callOp=async function(op,token,sql,...args) {
      // Suspend only after the staging update has completed.
      const result=await original.call(this,op,token,sql,...args);
      if(op==='exec' && sql.includes("UPDATE staging_records SET state='verified'")){waiting=true;await g.p}
      return result;
    };
    try {const pending=x.a.startBackup();let early=false;pending.then(()=>{early=true});while(!waiting&&!early)await flush();ok(waiting && path,'verified write not reached');
      ok(x.a.cancel('user'),'cancel refused');g.open();const r=await pending;
      ok(!existsSync(path) && x.peers.length===0 && !r.started,'staged file left after cancellation '+r.code);
    } finally {store.callOp=original;sp.stage=stage;}
  });
}

if (ONLY.startsWith('B43-ANCHOR-RED')) {
  await isolated('B43-ANCHOR-RED cancellation before reservation prevents anchor write', async () => {
    const env=newEnv(),pf=platformOf(env),x=await b42Adapter(env,pf),g=gate(),proto=M.VersionAnchor.VersionAnchorFile.prototype,read=proto.read,write=proto.write;let waiting=false,cancelled=false,writes=0;
    proto.read=async function(...a){const value=await read.apply(this,a);waiting=true;await g.p;return value};
    proto.write=async function(...a){if(cancelled)writes++;return await write.apply(this,a)};
    try {const pending=x.a.startBackup();let early=false;pending.then(()=>{early=true});while(!waiting&&!early)await flush();ok(waiting,'anchor read not reached');
      cancelled=true;ok(x.a.cancel('user'),'cancel refused');g.open();const r=await pending;
      ok(writes===0 && x.peers.length===0 && !r.started,'anchor writes after cancellation: '+writes+' '+r.code);
    } finally {proto.read=read;proto.write=write;}
  });
}

await isolated('B43 cancellation after reservation finishes safe version teardown', async () => {
  const env=newEnv(),pf=platformOf(env),x=await b42Adapter(env,pf),proto=M.VersionAnchor.VersionAnchorFile.prototype,write=proto.write;let calls=0,cancelled=false;
  proto.write=async function(...a){const result=await write.apply(this,a);calls++;if(calls===1){cancelled=true;ok(x.a.cancel('user'),'cancel refused')}return result};
  try {const r=await x.a.startBackup();ok(cancelled && calls===2 && !r.started && x.peers.length===0 && !r.restartRequired && !LifecycleLease.hasRetained(),'reservation teardown failed '+r.code+' calls='+calls);}
  finally {proto.write=write;}
});
await isolated('B43 failed owner finish retains reported backup facts', async () => {
  const env=newEnv(),pf=platformOf(env),x=await b42Adapter(env,pf);x.envelope.finish=()=>false;
  const r=await x.a.startBackup();ok(r.started && r.outcome!==null && r.restartRequired && !r.manualRetry && r.errorClass==='uncertain' && x.owner.snapshot().state==='QUARANTINED' && x.envelope.retainedCount()>=4,'lost backup facts on uncertain owner end');
});
if (ONLY.startsWith('B43-READ-RED')) {
  await isolated('B43-READ-RED cancellation during block read blocks further reads', async () => {
    const env=newEnv(),pf=platformOf(env),x=await b42Adapter(env,pf,{peer:{onIndex:downloadAll}});let cancelled=false,later=0;
    const proto=FsBoundary.prototype,read=proto.read;
    proto.read=async function(fd,buffer,offset){if(String(io.paths.get(fd)).endsWith('.stage')){if(cancelled)later++;else {const half=new ArrayBuffer(Math.max(1,Math.floor(buffer.byteLength/2)));const n=await read.call(this,fd,half,offset);new Uint8Array(buffer).set(new Uint8Array(half,0,n));cancelled=true;ok(x.a.cancel('user'),'cancel refused');return n}}return await read.call(this,fd,buffer,offset)};
    try {const result=await x.a.startBackup();ok(cancelled && later===0,'block reads after cancel: '+later+' '+result.code);}
    finally {proto.read=read;}
  });
}
if (ONLY.startsWith('B43-GUARD-RED')) {
  await isolated('B43-GUARD-RED cancellation during publish grant check blocks lstat', async () => {
    const env=newEnv(),pf=platformOf(env),x=await b42Adapter(env,pf),g=gate();let waiting=false,cancelled=false,lstats=0;
    const cp=ContentReader.prototype,assertGrant=cp.assertGrant,fp=FsBoundary.prototype,lstat=fp.lstat;
    cp.assertGrant=async function(source,stage,...args){const result=await assertGrant.call(this,source,stage,...args);if(stage==='publish'&&!waiting){waiting=true;await g.p}return result};
    fp.lstat=async function(path){if(cancelled && (String(path).startsWith(env.user+'/') || String(path).startsWith(env.uri+'/')))lstats++;return await lstat.call(this,path)};
    try {const pending=x.a.startBackup();let early=false;pending.then(()=>{early=true});while(!waiting&&!early)await flush();ok(waiting,'publish check not reached');
      cancelled=true;ok(x.a.cancel('user'),'cancel refused');g.open();const r=await pending;
      ok(lstats===0 && x.peers.every(p=>p.connects===0 && p.sends.length===0),'source checks after cancel: '+lstats+' '+r.code);
    } finally {cp.assertGrant=assertGrant;fp.lstat=lstat;}
  });
}

if (ONLY.startsWith('B43-BUDGET-RED')) {
  await isolated('B43-BUDGET-RED cancellation during budget query blocks next query', async () => {
    const env=newEnv(),pf=platformOf(env),x=await b42Adapter(env,pf),g=gate(),store=M.CatalogStore.NativeCatalogStore.prototype;let waiting=false,cancelled=false,later=0;
    const original=store.callOp;
    store.callOp=async function(op,token,sql,...args) {
      if(waiting && cancelled && op==='query')later++;
      const result=await original.call(this,op,token,sql,...args);
      if(op==='query' && sql.includes("SELECT DISTINCT m.generation_id,g.state")){waiting=true;await g.p}
      return result;
    };
    try {const pending=x.a.startBackup();let early=false;pending.then(()=>{early=true});while(!waiting&&!early)await flush();ok(waiting,'budget query not reached');
      cancelled=true;ok(x.a.cancel('user'),'cancel refused');g.open();const r=await pending;
      ok(later===0 && x.peers.every(p=>p.connects===0 && p.indexes.length===0),'budget queries after cancel: '+later+' '+r.code);
    } finally {store.callOp=original;}
  });
}

// P6.1-D2-A: each uncertain native close has its own process.
for (const mode of ['write-ok','write-fail','read-ok','read-fail','stat-fail','cancel','close-timeout','write-certain','read-certain','write-fail-certain','read-fail-certain','stat-fail-certain','cancel-certain']) {
  await isolated('D2-A ' + mode, async () => {
    const env=newEnv(), pf=platformOf(env); let x;
    if (mode.startsWith('write') || mode==='close-timeout') x=await guardedKeeper(env,pf);
    else x=await b42Adapter(env,pf);
    const originalClose=fileIo.close, originalWrite=fileIo.write, originalRead=fileIo.read, originalStat=fileIo.stat, originalRename=fileIo.rename;
    let closes=0, renames=0, fired=false, injected=0, late, catalogPublicationAfter=0;
    const dbStore=M.CatalogStore.NativeCatalogStore.prototype, getDb=dbStore.callOp;
    dbStore.callOp=async function(op,token,sql,...args) {
      if(fired && op==='exec' && (/^INSERT INTO manifests\(/i.test(sql.trim()) || /UPDATE source_generations.*published/i.test(sql)))catalogPublicationAfter++;
      return await getDb.call(this,op,token,sql,...args);
    };
    const target=(fd)=>String(io.paths.get(typeof fd==='number'?fd:fd.fd)||'');
    const writeMode=mode.startsWith('write')||mode==='close-timeout';
    const matches=(p)=>writeMode?p.endsWith('backup-folder.grant.tmp'):p.endsWith('/a.bin');
    fileIo.rename=async (...a)=>{renames++;return await originalRename(...a)};
    fileIo.close=async f=>{if(matches(target(f))){closes++;if(!mode.endsWith('certain')){fired=true;if(mode==='close-timeout')return await new Promise(r=>{late=r});throw Error('close rejected')}}return await originalClose(f)};
    fileIo.write=async (fd,...a)=>{if(mode.startsWith('write-fail')&&matches(target(fd))){injected++;throw Error('write rejected')}return await originalWrite(fd,...a)};
    fileIo.read=async (fd,...a)=>{if(mode.startsWith('read-fail')&&matches(target(fd))){injected++;throw Error('read rejected')}return await originalRead(fd,...a)};
    fileIo.stat=async (fd,...a)=>{if(mode.startsWith('stat-fail')&&matches(target(fd))){injected++;throw Error('stat rejected')}return await originalStat(fd,...a)};
    if(mode==='close-timeout') FsBoundary.configure(new FsLimits(40,1000,1000));
    if(mode.startsWith('cancel')) {fileIo.read=async (fd,...a)=>{if(matches(target(fd))){injected++;x.a.cancel('user');throw Error('read cancelled')}return await originalRead(fd,...a)}}
    try {
      let result;
      if(writeMode){let done=false;const pending=x.keeper.choose().then(v=>{done=true;return v},e=>{done=true;return e});while(!done&&!x.keeper.pendingChoice())await flush();const choice=x.keeper.pendingChoice();if(choice)ok(x.keeper.confirmChoice(choice,true),'confirmation');result=await pending}
      else result=await x.a.startBackup();
      if(mode.endsWith('certain')) {ok(closes>=1,'confirmed close not reached');if(mode.includes('fail')||mode.startsWith('cancel')){ok(injected===1,'expected failure not injected');ok(writeMode?result instanceof Error:!result.started,'expected failure result missing')}ok(x.owner.snapshot().state!=='QUARANTINED' && !LifecycleLease.hasRetained(),'confirmed close falsely quarantined');return;}
      ok(fired&&closes===1,'target close not reached exactly once');
      if(late){late();await flush()}
      ok(FsBoundary.retainedCount()>0,'descriptor not retained');
      ok(x.owner.snapshot().state==='QUARANTINED','owner not quarantined');
      ok(LifecycleLease.hasRetained(),'lease not retained');
      ok(x.owner.tryBegin(x.ability,'PAIR').token===undefined,'later operation admitted');
      if(writeMode)ok(renames===0&&pf.persists===0,'rename or persist after failed close');
      else ok(x.peers.length===0 && catalogPublicationAfter===0,'peer or catalog publication after uncertain close');
    } finally {fileIo.close=originalClose;fileIo.write=originalWrite;fileIo.read=originalRead;fileIo.stat=originalStat;fileIo.rename=originalRename;dbStore.callOp=getDb;}
  });
}

await isolated('D2-A primary source read error and secondary close stay distinct', async () => {
  const env=newEnv(), boundary=new FsBoundary(), path=join(env.user,'a.bin');
  const fd=await boundary.open(path,fileIo.OpenMode.READ_ONLY), handle=new M.ContentReader.SourceHandle(boundary,{name:'a.bin'},fd);
  const read=fileIo.read, close=fileIo.close; let count=0;
  fileIo.read=async()=>{throw Error('primary-read')}; fileIo.close=async()=>{count++;throw Error('secondary-close')};
  try { let primary; try { await handle.readAt(0,new ArrayBuffer(16)); } catch(e) { primary=e; }
    ok(primary instanceof M.ContentReader.SourceReadError && primary.message.includes('primary-read'),'primary read error lost');
    await handle.close(primary); await handle.close(primary);
    ok(handle.state===M.ContentReader.HANDLE_UNCERTAIN && count===1,'close uncertainty or no-retry violated');
    ok(FsBoundary.secondaryErrors().some(e=>e.message.includes('secondary-close')),'secondary close evidence lost');
  } finally {fileIo.read=read;fileIo.close=close;}
});
await isolated('D2-A primary write error and secondary close stay distinct', async () => {
  const env=newEnv(), write=fileIo.write, close=fileIo.close;
  fileIo.write=async()=>{throw Error('primary-write')}; fileIo.close=async()=>{throw Error('secondary-close')};
  try { let failure;try {await new BR.BackupRecordFile(env.files).write('record')}catch(e){failure=e}
    ok(failure instanceof FsUncertainError && failure.message.includes('primary-write'),'primary write error lost');
    ok(FsBoundary.secondaryErrors().some(e=>e.message.includes('secondary-close')),'secondary close evidence lost');
  } finally {fileIo.write=write;fileIo.close=close;}
});

for (const kind of ['record','anchor']) {
  await isolated('D2-A ' + kind + ' read primary and close secondary', async () => {
    const env=newEnv(), path=kind==='record'?join(env.files,'backup-status.record'):join(env.files,'db'+M.VersionAnchor.VERSION_ANCHOR_SUFFIX);
    writeFileSync(path,'nonempty');const read=fileIo.read,close=fileIo.close;let closes=0;
    fileIo.read=async()=>{throw Error('primary-read')};fileIo.close=async()=>{closes++;throw Error('secondary-close')};
    try {let failure;try{if(kind==='record')await new BR.BackupRecordFile(env.files).read();else await new M.VersionAnchor.VersionAnchorFile(env.files,'db').read()}catch(e){failure=e}
      ok(failure instanceof FsUncertainError && failure.message.includes('primary-read'),'primary read replaced');
      ok(closes===1 && FsBoundary.secondaryErrors().some(e=>e.message.includes('secondary-close')) && FsBoundary.hasUncertain(),'secondary close lost');
    }finally{fileIo.read=read;fileIo.close=close;}
  });
}

await isolated('D2-A concurrent lease open retains descriptor after quarantine', async () => {
 const env=newEnv(), originalOpen=fileIo.open, originalClose=fileIo.close, originalStat=fileIo.stat, g=gate();let opened=false,closeCalls=0,stats=0;
 const boundary=new FsBoundary(), victim=await boundary.open(join(env.user,'a.bin'),fileIo.OpenMode.READ_ONLY);
 fileIo.open=async (...a)=>{const f=await originalOpen(...a);if(String(a[0]).endsWith('.hs-lifecycle.lock')){opened=true;await g.p}return f};
 fileIo.close=async f=>{closeCalls++;if(f===victim)throw Error('close failed');return await originalClose(f)};
 fileIo.stat=async (...a)=>{stats++;return await originalStat(...a)};
 try {const pending=LifecycleLease.acquire(env.files);while(!opened)await flush();try{await boundary.close(victim)}catch(e){}g.open();let failure;try{await pending}catch(e){failure=e}
   ok(failure && LifecycleLease.retainedCount()===1 && closeCalls===1 && stats===0,'lease proceeded or closed after quarantine');
 } finally {fileIo.open=originalOpen;fileIo.close=originalClose;fileIo.stat=originalStat;}
});

for (const active of [false,true]) {
 await isolated('D2-A global owner quarantine active=' + active, async () => {
  const env=newEnv(), x=await guardedKeeper(env,platformOf(env)), boundary=new FsBoundary();
  const ticket=active?x.envelope.begin('PAIR',()=>{},[x]).ticket:undefined;
  if(active)ok(ticket && x.envelope.authorized(ticket,'CONNECT'),'initial authorization failed');
  const fd=await boundary.open(join(env.user,'a.bin'),fileIo.OpenMode.READ_ONLY), close=fileIo.close;
  fileIo.close=async()=>{throw Error('refused')};try{await boundary.close(fd)}catch(e){}finally{fileIo.close=close}
  ok(x.owner.snapshot().state==='QUARANTINED','owner not quarantined directly');
  ok(active?!x.envelope.authorized(ticket,'CONNECT'):x.owner.tryBegin(x.ability,'PAIR').token===undefined,'effect admitted');
  const opens=io.opens;let refused=false;try{await boundary.open(join(env.user,'b.bin'),fileIo.OpenMode.READ_ONLY)}catch(e){refused=true}
  ok(refused && io.opens===opens,'new file opened after quarantine');
 });
}

await isolated('D2-A quarantine during already running lease close', async () => {
 const env=newEnv(),x=await guardedKeeper(env,platformOf(env)),boundary=new FsBoundary();
 const lease=await LifecycleLease.acquire(env.files), victim=await boundary.open(join(env.user,'a.bin'),fileIo.OpenMode.READ_ONLY);
 const close=fileIo.close,g=gate();let closing=false;
 fileIo.close=async f=>{if(f===victim)throw Error('refused');if(String(io.paths.get(f.fd)).endsWith('.hs-lifecycle.lock')){closing=true;await g.p}return await close(f)};
 try {const finishing=lease.finish(false);while(!closing)await flush();try{await boundary.close(victim)}catch(e){}g.open();await finishing;
   ok(LifecycleLease.retainedCount()===1 && x.owner.snapshot().state==='QUARANTINED' && x.owner.tryBegin(x.ability,'PAIR').token===undefined,'quarantine or ownership lost');
 } finally {fileIo.close=close;}
});

for(const method of ['choose','chooseConfirmed']) await isolated('D2-C D1-05 '+method,async()=>{
 const env=newEnv(),pf=platformOf(env),x=await guardedKeeper(env,pf);let ended=false;
 const p=x.keeper[method]().then(v=>{ended=true;return v},e=>{ended=true;return e});await flush();
 ok(!ended && x.keeper.pendingChoice()!==undefined && pf.persists===0 && !existsSync(env.grantRecord),'picker bypassed confirmation');
 const c=x.keeper.pendingChoice();ok(x.keeper.confirmChoice(c,false),'reject failed');await p;ok(pf.persists===0&&!existsSync(env.grantRecord),'rejected selection persisted');
});

await isolated('D2-C D1-11 cancel before picker returns',async()=>{
 const env=newEnv(),pf=platformOf(env),g=gate(),x=await guardedKeeper(env,pf),pick=pf.pickFolder;let entered=false;
 pf.pickFolder=async()=>{entered=true;await g.p;return await pick()};const p=x.keeper.chooseConfirmed();while(!entered)await flush();
 ok(x.keeper.cancelChoice(),'pending picker cancel refused');g.open();await refusal(()=>p);ok(pf.persists===0&&!existsSync(env.grantRecord)&&x.keeper.pendingChoice()===undefined,'cancelled picker persisted or waited');
});

if (ONLY.startsWith('D2-D D1-12')) await isolated('D2-D D1-12 same name in different grants',async()=>{
 const env=newEnv([['a','same.bin',1024]]),second=join(env.root,'other');mkdirSync(second);writeSource(join(second,'same.bin'),2048,9);
 const first=platformOf(env),keeper=keeperOf(env,first);await keeper.choose();const a=folderPorts(env,first,keeper),r1=await new BC.BackupCoordinator(a.ports).start(CONFIG);
 ok(r1.started&&r1.errorClass==='none','first backup failed '+r1.code);const firstKey=a.g.sources[0].itemKey,firstGrant=a.g.sources[0].grant.grantId;
 const other=platformOf(env,{pick:'file://'+second});await keeperOf(env,other).choose();const b=folderPorts(env,other,keeperOf(env,other)),r2=await new BC.BackupCoordinator(b.ports).start(CONFIG);
 ok(r2.started&&r2.errorClass==='none','second folder with same name refused '+r2.code+' '+(b.prepareError&&b.prepareError.message));
 ok(b.g.sources[0].itemKey!==firstKey && b.g.sources[0].grant.grantId!==firstGrant,'source identities conflated');
 const again=platformOf(env,{pick:env.uri});await keeperOf(env,again).choose();const c=folderPorts(env,again,keeperOf(env,again)),r3=await new BC.BackupCoordinator(c.ports).start(CONFIG);ok(r3.started&&r3.errorClass==='none','return to original refused '+r3.code);
 ok(c.g.sources[0].itemKey===firstKey && c.g.sources[0].grant.grantId!==firstGrant,'same source identity not reused across grant change');
 const db=new DatabaseSync(join(env.files,env.dbName));const versions=db.prepare("SELECT value,content_key FROM file_versions WHERE folder_id=? AND name=? ORDER BY value").all(FOLDER,'same.bin');db.close();
 ok(versions.length===3&&Number(versions[0].value)<Number(versions[1].value)&&Number(versions[1].value)<Number(versions[2].value)&&versions[0].content_key===versions[2].content_key&&versions[0].content_key!==versions[1].content_key,'remote A-B-A version history invalid');
 const lc=await BC.acquireBackupLifecycle(env.ctx,env.dbName,TARGETS);let refused=false;try{await lc.catalog.assertServable(a.g.manifest.manifestId,'same.bin',env.authorization)}catch(e){refused=true}ok(refused,'old generation authorized under new grant');await lc.catalog.close();await lc.lease.finish(false);
 const child=spawnSync(process.execPath,[THIS_FILE],{env:{...process.env,H013_P5_ONLY:'D2-D D1-12',H013_P5_ISOLATED:'D2-D D1-12 restart',D2D_SOURCE_ROOT:env.root,D2D_SOURCE_DB:env.dbName,D2D_EXPECTED_KEY:firstKey},encoding:'utf8',timeout:120000});ok(child.status===0,'restart failed '+child.stdout+child.stderr);
});

await isolated('D2-D D1-14 metadata preserving live mutation serves snapshot',async()=>{
 const env=newEnv([['a','same.bin',4096]]),pf=platformOf(env),keeper=keeperOf(env,pf);await keeper.choose();const path=join(env.user,'same.bin'),original=readFileSync(path),st=statSync(path);let served;
 const lab=folderPorts(env,pf,keeper,{peer:{onIndex:async p=>{writeFileSync(path,Buffer.alloc(original.length,91));utimesSync(path,st.atime,st.mtime);const changed=statSync(path);ok(changed.ino===st.ino && changed.size===st.size && Math.floor(changed.mtimeMs/1000)===Math.floor(st.mtimeMs/1000),'observed metadata changed');const out=await p.ask(p.index.files[0],0);served=Buffer.from(out.r.data);p.peerClose()}}});
 const r=await new BC.BackupCoordinator(lab.ports).start(CONFIG);ok(r.started&&served && served.equals(original),'snapshot not served as originally verified');
 ok(!served.equals(readFileSync(path)),'live content substituted for snapshot');
});

await isolated('D2-D T6 background wakes silent backup',async()=>{
 const env=newEnv(),pf=platformOf(env),x=await b42Adapter(env,pf,{peer:{}}),pending=x.a.startBackup();
 while(x.peers.length===0||x.peers[0].indexes.length===0)await flush();ok(x.owner.onBackground(x.ability,'UNKNOWN'),'background refused');
 const result=await Promise.race([pending,new Promise(r=>setTimeout(()=>r(null),300))]);
 if(result===null){x.peers[0].peerClose();await pending;}ok(result!==null&&!result.restartRequired,'silent background did not stop safely');
});

if (ONLY.startsWith('D2-D D1-13')) await isolated('D2-D D1-13 repeated staging growth',async()=>{
 const env=newEnv([['a','same.bin',4096]]),pf=platformOf(env),keeper=keeperOf(env,pf);await keeper.choose();const lab=folderPorts(env,pf,keeper);lab.ports.open=async()=>{throw Error('injected open failure')};const co=new BC.BackupCoordinator(lab.ports),points=[];
 const scan=dir=>{let files=0,bytes=0;for(const e of readdirSync(dir)){const p=join(dir,e),st=lstatSync(p);if(st.isDirectory()){const n=scan(p);files+=n.files;bytes+=n.bytes}else{files++;bytes+=st.size}}return {files,bytes}};
 for(let i=0;i<4;i++){const r=await co.start(CONFIG);ok(!r.started&&r.errorClass!=='none','failure not injected '+i+' '+r.code);points.push(scan(join(env.files,'staging')))}
 console.log('D2-D staging actual '+JSON.stringify(points));ok(points[3].bytes<=2*4096,'staging exceeds proposed two-copy test ceiling: '+JSON.stringify(points));
});

if (ONLY.startsWith('D2-D-FINAL migration')) await isolated('D2-D-FINAL migration v3 foreign keys',async()=>{
 const env=newEnv([['a','same.bin',4096]]),pf=platformOf(env),keeper=keeperOf(env,pf);await keeper.choose();const lab=folderPorts(env,pf,keeper),result=await new BC.BackupCoordinator(lab.ports).start(CONFIG);
 ok(result.started&&result.errorClass==='none','populated fixture failed');const db=new DatabaseSync(join(env.files,env.dbName));db.exec('PRAGMA foreign_keys=ON');
 const tables=['source_items','source_generations','manifests','manifest_files','manifest_blocks','staging_records','generation_items','version_state','generation_versions','file_versions'];
 const dump=()=>JSON.stringify(tables.map(t=>[t,db.prepare('SELECT * FROM '+t).all()]),(_k,v)=>typeof v==='bigint'?v.toString():v instanceof Uint8Array?Buffer.from(v).toString('hex'):v);
 const before=dump(),anchor=readFileSync(join(env.files,env.dbName+M.VersionAnchor.VERSION_ANCHOR_SUFFIX));
 for(const legacy of [0,1]){
  let failure='';db.exec('BEGIN IMMEDIATE');try{
   db.exec('PRAGMA defer_foreign_keys=ON');db.exec('PRAGMA legacy_alter_table='+legacy);
   const original=db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='source_items'").get().sql;
   const candidate=original.replace('CREATE TABLE source_items','CREATE TABLE source_items_v4').replace('UNIQUE (folder_id, name)','UNIQUE (folder_id, kind, source_uri, name)');
   ok(candidate!==original && candidate.includes('source_items_v4'),'invalid migration SQL');db.exec(candidate);db.exec('INSERT INTO source_items_v4 SELECT * FROM source_items');db.exec('DROP TABLE source_items');db.exec('ALTER TABLE source_items_v4 RENAME TO source_items');
   ok(db.prepare('PRAGMA foreign_key_check').all().length===0,'foreign key check failed');db.exec('COMMIT');
  }catch(e){failure=String(e.message);try{db.exec('ROLLBACK')}catch(_e){}}
  ok(failure.length>0,'unsafe experiment unexpectedly committed');ok(db.prepare('PRAGMA foreign_keys').get().foreign_keys===1,'foreign keys disabled');
  ok(dump()===before && anchor.equals(readFileSync(join(env.files,env.dbName+M.VersionAnchor.VERSION_ANCHOR_SUFFIX))),'rollback did not restore data');
  console.log('D2-D-FINAL migration legacy='+legacy+' rejected='+failure);
 }
 const schema=()=>db.prepare("SELECT type,name,sql FROM sqlite_master WHERE type IN ('table','trigger') AND name NOT LIKE 'sqlite_%' ORDER BY type,name").all();
 const beforeSchema=schema(),triggers=beforeSchema.filter(x=>x.type==='trigger'),children=['manifest_files','manifest_blocks','staging_records','generation_items'];
 const original=beforeSchema.find(x=>x.name==='source_items').sql, candidate=original.replace('CREATE TABLE source_items','CREATE TABLE source_items_v4').replace('UNIQUE (folder_id, name)','UNIQUE (folder_id, kind, source_uri, name)');
 const childSql=children.map(n=>beforeSchema.find(x=>x.name===n).sql);
 for(const commit of [false,true]){
  db.exec('PRAGMA legacy_alter_table=OFF');db.exec('BEGIN IMMEDIATE');
  for(const name of ['source_items',...children])db.exec('CREATE TEMP TABLE backup_'+name+' AS SELECT * FROM '+name);
  for(const tr of triggers){ok(/^[a-z0-9_]+$/.test(tr.name),'invalid trigger');db.exec('DROP TRIGGER '+tr.name)}
  for(const name of [...children].reverse())db.exec('DROP TABLE '+name);
  db.exec('DROP TABLE source_items');db.exec(original.replace('UNIQUE (folder_id, name)','UNIQUE (folder_id, kind, source_uri, name)'));db.exec('INSERT INTO source_items SELECT * FROM backup_source_items');
  for(let i=0;i<children.length;i++){db.exec(childSql[i]);db.exec('INSERT INTO '+children[i]+' SELECT * FROM backup_'+children[i]);}
  for(const tr of triggers)db.exec(tr.sql);
  ok(db.prepare('PRAGMA foreign_key_check').all().length===0,'new foreign keys invalid');ok(db.prepare('PRAGMA integrity_check').get().integrity_check==='ok','integrity invalid');
  ok(dump()===before && anchor.equals(readFileSync(join(env.files,env.dbName+M.VersionAnchor.VERSION_ANCHOR_SUFFIX))),'data changed during rebuild');
  for(const name of ['source_items',...children])db.exec('DROP TABLE backup_'+name);
  db.exec(commit?'COMMIT':'ROLLBACK');ok(dump()===before,'data changed after completion');
  if(!commit)ok(JSON.stringify(schema())===JSON.stringify(beforeSchema),'rollback changed schema');
  console.log('D2-D-FINAL dependency rebuild '+(commit?'commit':'rollback')+' preserved data and foreign keys');
 }
 db.close();
});

if (ONLY.startsWith('D2-D-FINAL production migration')) await isolated('D2-D-FINAL production migration rollback reopen',async()=>{
 const env=newEnv([['a','same.bin',4096]]),pf=platformOf(env),keeper=keeperOf(env,pf);await keeper.choose();const lab=folderPorts(env,pf,keeper),result=await new BC.BackupCoordinator(lab.ports).start(CONFIG);ok(result.started&&result.errorClass==='none','fixture failed');
 const file=join(env.files,env.dbName),db=new DatabaseSync(file);db.exec('PRAGMA foreign_keys=ON');const tables=['source_items','source_generations','manifests','manifest_files','manifest_blocks','staging_records','generation_items','version_state','generation_versions','file_versions'];
 const dump=()=>JSON.stringify(tables.map(t=>[t,db.prepare('SELECT * FROM '+t).all()]),(_k,v)=>typeof v==='bigint'?v.toString():v instanceof Uint8Array?Buffer.from(v).toString('hex'):v);
 const schema=db.prepare("SELECT type,name,sql FROM sqlite_master WHERE type IN ('table','trigger') AND name NOT LIKE 'sqlite_%'").all(),triggers=schema.filter(x=>x.type==='trigger'),children=['manifest_files','manifest_blocks','staging_records','generation_items'],all=['source_items',...children];
 const sql=Object.fromEntries(schema.filter(x=>x.type==='table').map(x=>[x.name,x.sql]));db.exec('BEGIN IMMEDIATE');for(const n of all)db.exec('CREATE TEMP TABLE hs_backup_'+n+' AS SELECT * FROM '+n);
 for(const tr of triggers)db.exec('DROP TRIGGER '+tr.name);for(const n of [...children].reverse())db.exec('DROP TABLE '+n);db.exec('DROP TABLE source_items');
 db.exec(sql.source_items.replace('UNIQUE (folder_id, kind, source_uri, name)','UNIQUE (folder_id, name)'));db.exec('INSERT INTO source_items SELECT * FROM hs_backup_source_items');
 for(const n of children){db.exec(sql[n]);db.exec('INSERT INTO '+n+' SELECT * FROM hs_backup_'+n)}for(const tr of triggers)db.exec(tr.sql);
 db.exec("UPDATE schema_meta SET value='3' WHERE key='outbound_schema_version'");for(const n of all)db.exec('DROP TABLE hs_backup_'+n);db.exec('COMMIT');
 db.prepare('INSERT INTO source_items(item_key,folder_id,name,kind,source_uri,grant_id,last_seen_ms) VALUES(?,?,?,?,?,?,?)').run('file:legacy.bin',FOLDER,'legacy.bin','file',env.uri+'/legacy.bin','a'.repeat(32),1);
 const before=dump(),anchorPath=join(env.files,env.dbName+M.VersionAnchor.VERSION_ANCHOR_SUFFIX),anchor=readFileSync(anchorPath);ok(db.prepare('PRAGMA foreign_key_check').all().length===0,'fixture fk');db.close();
 const store=M.CatalogStore.NativeCatalogStore.prototype,original=store.callOp;let injected=false;
 store.callOp=async function(op,token,sql,...args) {
   const result=await original.call(this,op,token,sql,...args);
   if(op==='exec' && sql==='DROP TABLE source_items'&&!injected){injected=true;throw Error('injected migration failure')}
   return result;
 };
 try{let failed=false;try{await BC.acquireBackupLifecycle(env.ctx,env.dbName,TARGETS)}catch(e){failed=true}ok(failed&&injected,'rollback injection not reached')}finally{store.callOp=original}
 const read=new DatabaseSync(file);read.exec('PRAGMA foreign_keys=ON');ok(read.prepare("SELECT value FROM schema_meta WHERE key='outbound_schema_version'").get().value==='3','failed migration changed version');
 const afterFail=JSON.stringify(tables.map(t=>[t,read.prepare('SELECT * FROM '+t).all()]),(_k,v)=>typeof v==='bigint'?v.toString():v instanceof Uint8Array?Buffer.from(v).toString('hex'):v);ok(afterFail===before&&anchor.equals(readFileSync(anchorPath)),'rollback changed catalog or anchor');read.close();
 const lc=await BC.acquireBackupLifecycle(env.ctx,env.dbName,TARGETS);ok(await lc.catalog.sourceItemKey(FOLDER,'file',env.uri+'/legacy.bin','legacy.bin')==='file:legacy.bin','legacy key replaced');await lc.catalog.close();await lc.lease.finish(false);
 const done=new DatabaseSync(file);done.exec('PRAGMA foreign_keys=ON');const after=JSON.stringify(tables.map(t=>[t,done.prepare('SELECT * FROM '+t).all()]),(_k,v)=>typeof v==='bigint'?v.toString():v instanceof Uint8Array?Buffer.from(v).toString('hex'):v);
 ok(done.prepare("SELECT value FROM schema_meta WHERE key='outbound_schema_version'").get().value==='4'&&done.prepare('PRAGMA foreign_key_check').all().length===0&&after===before&&anchor.equals(readFileSync(anchorPath)),'migration changed data, anchor or relationships');done.close();
 const reopened=await BC.acquireBackupLifecycle(env.ctx,env.dbName,TARGETS);await reopened.catalog.close();await reopened.lease.finish(false);
});

if (ONLY.startsWith('D2-D-FINAL retention')) await isolated('D2-D-FINAL retention repeated failed backups',async()=>{
 const env=newEnv([['a','same.bin',4096]]),pf=platformOf(env),keeper=keeperOf(env,pf);await keeper.choose();const prod=productionPorts(env,pf,keeper);prod.ports.open=async()=>{throw Error('injected open failure')};const co=new BC.BackupCoordinator(prod.ports),root=join(env.files,'backup-staging'),original=readFileSync(join(env.user,'same.bin'));let maxFiles=0,maxBytes=0,maxDirs=0,maxAllocated=0;
 const scan=dir=>{const self=lstatSync(dir);let files=0,bytes=0,dirs=1,allocated=self.blocks*512;for(const e of readdirSync(dir)){const p=join(dir,e),st=lstatSync(p);if(st.isDirectory()){const n=scan(p);files+=n.files;bytes+=n.bytes;dirs+=n.dirs;allocated+=n.allocated}else{files++;bytes+=st.size;allocated+=st.blocks*512}}return {files,bytes,dirs,allocated}};
 const measure=()=>{if(!existsSync(root))return;const n=scan(root);maxFiles=Math.max(maxFiles,n.files);maxBytes=Math.max(maxBytes,n.bytes);maxDirs=Math.max(maxDirs,n.dirs);maxAllocated=Math.max(maxAllocated,n.allocated)};
 const write=fileIo.write,mkdir=fileIo.mkdir;fileIo.write=async(...a)=>{const r=await write(...a);measure();return r};fileIo.mkdir=async(...a)=>{const r=await mkdir(...a);measure();return r};
 try{for(let i=0;i<20;i++){const r=await co.start(PROD_CONFIG);ok(!r.started&&r.errorClass!=='none','failure not injected '+i+' '+r.code);measure()}}finally{fileIo.write=write;fileIo.mkdir=mkdir}
 console.log('D2-D-FINAL actual peak files='+maxFiles+' bytes='+maxBytes+' dirs='+maxDirs+' allocated='+maxAllocated);
 ok(maxFiles<=1&&maxBytes<=4096&&maxDirs<=3,'unbounded files='+maxFiles+' bytes='+maxBytes+' dirs='+maxDirs);
 ok(readFileSync(join(env.user,'same.bin')).equals(original),'source changed');const db=new DatabaseSync(join(env.files,env.dbName));const v=db.prepare('SELECT count(*) AS n FROM file_versions').get();db.close();ok(Number(v.n)>0,'version history missing');
});

if (ONLY.startsWith('D2-D-FINAL retention')) for(const mode of ['success','unknown','symlink','unlink','uncertain','active','diskfull','verify','restart']) await isolated('D2-D-FINAL retention '+mode,async()=>{
 const env=newEnv([['a','same.bin',4096]]),pf=platformOf(env),keeper=keeperOf(env,pf);await keeper.choose();const prod=productionPorts(env,pf,keeper),co=new BC.BackupCoordinator(prod.ports),root=join(env.files,'backup-staging'),source=join(env.user,'same.bin'),original=readFileSync(source);
 const first=await co.start(PROD_CONFIG);ok(first.started&&first.errorClass==='none','first backup '+first.code);
 const db=new DatabaseSync(join(env.files,env.dbName));const before=Number(db.prepare('SELECT count(*) AS n FROM file_versions').get().n);db.close();
 if(mode==='success'){for(let i=0;i<3;i++){const r=await co.start(PROD_CONFIG);ok(r.started&&r.errorClass==='none','repeat failed '+r.code)}ok(readdirSync(root).length===1,'old dirs retained');}
 else if(mode==='restart'){
  const child=spawnSync(process.execPath,[THIS_FILE],{env:{...process.env,H013_P5_ONLY:'D2-D-FINAL retention',H013_P5_ISOLATED:'D2-D-FINAL interrupted generation',D2D_SOURCE_ROOT:env.root,D2D_SOURCE_DB:env.dbName},encoding:'utf8',timeout:120000});ok(child.status===0,'interrupted child '+child.stdout+child.stderr);
  const r=await co.start(PROD_CONFIG);ok(r.started&&r.errorClass==='none','restart cleanup failed '+r.code);ok(readdirSync(root).length===1,'old dirs remained after restart');
 }else if(mode==='active'){
  const lc=await prod.ports.acquire(PROD_CONFIG);await lc.catalog.beginGeneration({generationId:'active-generation',epoch:999,folderId:FOLDER,root:env.uri,grantSnapshot:'{}',itemCount:0});let denied=false;
  try{await prod.ports.prepare(lc,PROD_CONFIG,()=>false)}catch(e){denied=true}ok(denied&&(await lc.catalog.generationOf('active-generation')).state==='open','active generation erased');
  await lc.catalog.discardGeneration('active-generation','test cleanup');await lc.catalog.close();await lc.lease.finish(false);
 }else{
  const originalUnlink=fileIo.unlink,originalAccess=fileIo.access,originalWrite=fileIo.write;let erased=false;
  if(mode==='unknown')writeFileSync(join(root,'foreign.txt'),'keep');
  if(mode==='symlink'){const gen=join(root,readdirSync(root)[0]);renameSync(gen,join(env.root,'saved-generation'));symlinkSync(env.user,gen)}
  if(mode==='unlink')fileIo.unlink=async()=>{throw Error('unlink failed')};
  if(mode==='verify'){fileIo.unlink=async p=>{const r=await originalUnlink(p);erased=true;return r};fileIo.access=async p=>erased&&String(p).startsWith(root)?true:await originalAccess(p)}
  if(mode==='diskfull')fileIo.write=async(fd,...a)=>{if(String(io.paths.get(fd)).startsWith(root))throw Error('no space');return await originalWrite(fd,...a)};
  if(mode==='uncertain'){FsBoundary.configure(new FsLimits(50,1000,1000));fileIo.unlink=async()=>await new Promise(()=>{})}
  try{const r=await co.start(PROD_CONFIG);ok(!r.started&&r.errorClass!=='none','unsafe cleanup allowed next backup '+r.code);
   if(mode==='unknown')ok(existsSync(join(root,'foreign.txt'))&&r.code==='STAGING_RETENTION_BLOCKED','unknown object removed or code unstable '+r.code);
   if(mode==='symlink')ok(r.code==='STAGING_RETENTION_BLOCKED'&&readFileSync(source).equals(original),'symlink traversed or source damaged');
   // a confirmed removal failure is never a quarantine: the next backup is refused, no lease is retained
   if(mode==='unlink')ok(r.code==='STAGING_RETENTION_BLOCKED'&&!r.restartRequired&&!LifecycleLease.hasRetained(),'a confirmed removal failure was quarantined '+r.code);
   // a genuinely uncertain removal quarantines the shared owner and retains the lease
   if(mode==='verify')ok(r.restartRequired&&LifecycleLease.hasRetained()&&FsBoundary.hasUncertain(),'an uncertain removal did not quarantine '+r.code);
   if(mode==='uncertain')ok(r.restartRequired&&LifecycleLease.hasRetained()&&FsBoundary.hasUncertain(),'uncertain unlink did not retain');
  }finally{fileIo.unlink=originalUnlink;fileIo.access=originalAccess;fileIo.write=originalWrite}
 }
 ok(readFileSync(source).equals(original),'source changed');const after=new DatabaseSync(join(env.files,env.dbName));const n=Number(after.prepare('SELECT count(*) AS n FROM file_versions').get().n);after.close();ok(n>=before,'version history lost');
});

// RED (mentor finding, D2-D): a genuinely uncertain removal (the native unlink reports success, but the
// subsequent verification cannot confirm the object is gone) must quarantine the shared owner at the moment
// it is detected, BEFORE any further file or catalog effect. Before the fix, the cleanup loop keeps running
// (the partial/claim objects are inspected) and the catalog is written (staging record -> 'uncertain').
if (ONLY.startsWith('D2-D-FINAL retention')) await isolated('D2-D-FINAL retention uncertain removal quarantines before any further effect',async()=>{
 const env=newEnv([['a','same.bin',4096]]),pf=platformOf(env),keeper=keeperOf(env,pf);await keeper.choose();const prod=productionPorts(env,pf,keeper),co=new BC.BackupCoordinator(prod.ports),root=join(env.files,'backup-staging'),source=join(env.user,'same.bin'),original=readFileSync(source);
 const first=await co.start(PROD_CONFIG);ok(first.started&&first.errorClass==='none','first backup '+first.code);
 const db0=new DatabaseSync(join(env.files,env.dbName));const row=db0.prepare('SELECT staged_path FROM staging_records').get();db0.close();
 const partialPath=row.staged_path.slice(0,-'.stage'.length)+'.partial',claimPath=row.staged_path.slice(0,-'.stage'.length)+'.claim';
 // instrument: the native unlink "succeeds", but the verification cannot confirm the object is gone (genuine uncertainty)
 const originalUnlink=fileIo.unlink,originalAccess=fileIo.access,originalLstat=fileIo.lstat;let erased=false;const touched=[];
 fileIo.unlink=async(p)=>{const r=await originalUnlink(p);erased=true;return r};
 fileIo.access=async(p)=>erased&&String(p).startsWith(root)?true:await originalAccess(p);
 fileIo.lstat=async(p)=>{touched.push(String(p));return await originalLstat(p)};
 try{
  const r=await co.start(PROD_CONFIG);ok(!r.started&&r.errorClass!=='none','unsafe cleanup allowed next backup '+r.code);
  ok(M.ProcessOwner.getOrCreateProcessOwner().snapshot().state==='QUARANTINED','the shared owner was not quarantined at the moment of the uncertainty');
  ok(FsBoundary.hasUncertain(),'the filesystem boundary did not record the uncertainty');
  ok(r.restartRequired&&LifecycleLease.hasRetained(),'the uncertain cleanup did not retain the lease '+r.code);
  ok(touched.indexOf(partialPath)<0&&touched.indexOf(claimPath)<0,'file effects ran after the first uncertainty: '+JSON.stringify(touched));
  const db=new DatabaseSync(join(env.files,env.dbName));const state=db.prepare('SELECT state FROM staging_records').get().state;db.close();
  ok(state==='verified','the catalog wrote after the uncertainty: staging record is '+state);
  // a further backup is refused until the process restarts (no automatic retry of an uncertain removal)
  const third=await co.start(PROD_CONFIG);
  ok(!third.started&&third.restartRequired&&third.code==='RESTART_REQUIRED'&&!third.manualRetry,'a further backup was not refused: '+third.code+'/'+third.errorClass);
 }finally{fileIo.unlink=originalUnlink;fileIo.access=originalAccess;fileIo.lstat=originalLstat}
 ok(readFileSync(source).equals(original),'source changed');
});

// cancellation during the cleanup loop: the cancellation checkpoint propagates and the start ends CANCELLED,
// not uncertain and not blocked, and no quarantine is triggered by the cancellation itself
if (ONLY.startsWith('D2-D-FINAL retention')) await isolated('D2-D-FINAL retention cancel during cleanup ends CANCELLED',async()=>{
 const env=newEnv([['a','same.bin',4096]]),pf=platformOf(env),keeper=keeperOf(env,pf);await keeper.choose();const prod=productionPorts(env,pf,keeper),co=new BC.BackupCoordinator(prod.ports),source=join(env.user,'same.bin'),original=readFileSync(source);
 const first=await co.start(PROD_CONFIG);ok(first.started&&first.errorClass==='none','first backup '+first.code);
 const originalUnlink=fileIo.unlink;
 fileIo.unlink=async(p)=>{co.cancel('user');return await originalUnlink(p)};
 try{
  const r=await co.start(PROD_CONFIG);ok(!r.started,'a cancelled cleanup started the backup '+r.code);
  ok(r.code==='CANCELLED'&&!r.restartRequired&&r.manualRetry,'cancel during cleanup was not CANCELLED: '+r.code+'/'+r.errorClass+'/'+r.restartRequired);
 }finally{fileIo.unlink=originalUnlink}
 // Retention resumes from the unfinished record, including already absent objects.
 const again=await co.start(PROD_CONFIG);
 ok(again.started&&again.errorClass==='none','a cancelled cleanup left the catalog unusable: '+again.code);
 ok(readFileSync(source).equals(original),'source changed');
});

// late completion: the native unlink resolves after its deadline; the result is still uncertain (quarantined),
// never lifted by the late completion
if (ONLY.startsWith('D2-D-FINAL retention')) await isolated('D2-D-FINAL retention late completion stays uncertain',async()=>{
 const env=newEnv([['a','same.bin',4096]]),pf=platformOf(env),keeper=keeperOf(env,pf);await keeper.choose();const prod=productionPorts(env,pf,keeper),co=new BC.BackupCoordinator(prod.ports),source=join(env.user,'same.bin'),original=readFileSync(source);
 const first=await co.start(PROD_CONFIG);ok(first.started&&first.errorClass==='none','first backup '+first.code);
 FsBoundary.configure(new FsLimits(30,1000,1000));const originalUnlink=fileIo.unlink;
 fileIo.unlink=async(p)=>{await new Promise(r=>setTimeout(r,120));return await originalUnlink(p)};
 try{
  const r=await co.start(PROD_CONFIG);ok(!r.started&&r.errorClass!=='none','unsafe cleanup allowed next backup '+r.code);
  ok(r.restartRequired&&LifecycleLease.hasRetained()&&FsBoundary.hasUncertain()&&M.ProcessOwner.getOrCreateProcessOwner().snapshot().state==='QUARANTINED','late completion was not uncertain: '+r.code+'/'+r.restartRequired);
 }finally{fileIo.unlink=originalUnlink}
 ok(readFileSync(source).equals(original),'source changed');
});

// a genuinely uncertain removal of the first of several recorded objects stops the loop: the other objects are
// never touched and the shared owner is quarantined at once
if (ONLY.startsWith('D2-D-FINAL retention')) await isolated('D2-D-FINAL retention uncertain removal mid-multiple-items stops the loop',async()=>{
 const env=newEnv([['a','same.bin',4096],['b','other.bin',4096]]),pf=platformOf(env),keeper=keeperOf(env,pf);await keeper.choose();const prod=productionPorts(env,pf,keeper),co=new BC.BackupCoordinator(prod.ports),root=join(env.files,'backup-staging'),sourceA=join(env.user,'same.bin'),sourceB=join(env.user,'other.bin'),originalA=readFileSync(sourceA),originalB=readFileSync(sourceB);
 const first=await co.start(PROD_CONFIG);ok(first.started&&first.errorClass==='none','first backup '+first.code);
 const db0=new DatabaseSync(join(env.files,env.dbName));const rows=db0.prepare('SELECT staged_path FROM staging_records ORDER BY record_id').all();db0.close();ok(rows.length===2,'expected two records, got '+rows.length);
 const firstFinal=rows[0].staged_path,secondFinal=rows[1].staged_path;
 const originalUnlink=fileIo.unlink,originalAccess=fileIo.access;let erased=false;
 fileIo.unlink=async(p)=>{const r=await originalUnlink(p);erased=true;return r};
 fileIo.access=async(p)=>erased&&String(p).startsWith(root)?true:await originalAccess(p);
 try{
  const r=await co.start(PROD_CONFIG);ok(!r.started&&r.errorClass!=='none','unsafe cleanup allowed next backup '+r.code);
  ok(r.restartRequired&&FsBoundary.hasUncertain()&&M.ProcessOwner.getOrCreateProcessOwner().snapshot().state==='QUARANTINED','uncertain removal mid-items did not quarantine '+r.code);
  // the first object was "removed" (but reported present), the second was never inspected and stays on disk
  ok(!existsSync(firstFinal),'the first object was not removed');
  ok(existsSync(secondFinal),'the second object was touched after the uncertainty');
 }finally{fileIo.unlink=originalUnlink;fileIo.access=originalAccess}
 ok(readFileSync(sourceA).equals(originalA)&&readFileSync(sourceB).equals(originalB),'source changed');
});

// RED (mentor, D2-D FINAL): the combination of a removal error (unlink/rmdir throws) and a follow-up access()
// exception is an UNKNOWN object state, never a confirmed presence, so it must be UNCERTAIN (quarantine), never a
// plain CLEANUP_REFUSED (STAGING_RETENTION_BLOCKED). Before the fix, access() throwing is read as "still present".
if (ONLY.startsWith('D2-D-FINAL retention')) await isolated('D2-D-FINAL retention removal error with unknown state stays uncertain',async()=>{
 const env=newEnv([['a','same.bin',4096]]),pf=platformOf(env),keeper=keeperOf(env,pf);await keeper.choose();const prod=productionPorts(env,pf,keeper),co=new BC.BackupCoordinator(prod.ports),source=join(env.user,'same.bin'),original=readFileSync(source);
 const first=await co.start(PROD_CONFIG);ok(first.started&&first.errorClass==='none','first backup '+first.code);
 const db0=new DatabaseSync(join(env.files,env.dbName));const finalPath=db0.prepare('SELECT staged_path FROM staging_records').get().staged_path;db0.close();
 const originalUnlink=fileIo.unlink,originalAccess=fileIo.access;
 fileIo.unlink=async()=>{throw Error('unlink failed')};
 fileIo.access=async(p)=>String(p)===finalPath?Promise.reject(Error('access failed')):originalAccess(p);
 try{
  const r=await co.start(PROD_CONFIG);ok(!r.started&&r.errorClass!=='none','unsafe cleanup allowed next backup '+r.code);
  ok(r.code==='STAGING_RETENTION_UNCERTAIN'&&r.restartRequired&&FsBoundary.hasUncertain()&&LifecycleLease.hasRetained(),'removal error with unknown state was not uncertain: '+r.code+'/'+r.restartRequired);
 }finally{fileIo.unlink=originalUnlink;fileIo.access=originalAccess}
 ok(readFileSync(source).equals(original),'source changed');
});

// D2-D (section 10, mentor finding): catalog metadata of historical generations grows without a bound even when
// the physical staging is cleaned. Measure the per-table row counts, the database file size and the version anchor
// across repeated successful backups (one 4096-byte item each), so the limit proposal can name real numbers.
if (ONLY.startsWith('D2-D-FINAL growth')) await isolated('D2-D-FINAL growth measure catalog metadata',async()=>{
 const env=newEnv([['a','same.bin',4096]]),pf=platformOf(env),keeper=keeperOf(env,pf);await keeper.choose();const prod=productionPorts(env,pf,keeper),co=new BC.BackupCoordinator(prod.ports);
 const dbFile=join(env.files,env.dbName),anchorPath=dbFile+M.VersionAnchor.VERSION_ANCHOR_SUFFIX;
 const tables=['source_items','source_generations','manifests','manifest_files','manifest_blocks','staging_records','generation_items','generation_versions','file_versions','generation_boot','backup_targets','version_state'];
 const dbBytes=()=>{let s=0;for(const f of [dbFile,dbFile+'-wal',dbFile+'-shm']){try{s+=statSync(f).size}catch(_e){}}return s};
 const anchorBytes=()=>{try{return statSync(anchorPath).size}catch(_e){return 0}};
 const points=[];
 for(let i=0;i<M.SendCatalog.MAX_RETAINED_GENERATIONS;i++){
  const r=await co.start(PROD_CONFIG);ok(r.started&&r.errorClass==='none','backup '+(i+1)+' '+r.code);
  const db=new DatabaseSync(dbFile);const c={};for(const t of tables){c[t]=Number(db.prepare('SELECT count(*) AS n FROM '+t).get().n)}db.close();
  points.push({backups:i+1,dbBytes:dbBytes(),anchorBytes:anchorBytes(),rows:c});
 }
 console.log('GROWTH '+JSON.stringify(points));
 const last=points[points.length-1],first=points[0];
 ok(last.rows.source_items===first.rows.source_items,'source_items grew');
 ok(last.rows.backup_targets===first.rows.backup_targets&&last.rows.version_state===first.rows.version_state,'bounded tables grew');
});

// the bounded history limit is enforced: the (MAX+1)-th backup is refused with a stable code, the source and the
// version history are preserved, and nothing is reset or compacted
if (ONLY.startsWith('D2-D-FINAL growth')) await isolated('D2-D-FINAL growth history limit refuses a further backup',async()=>{
 const env=newEnv([['a','same.bin',4096]]),pf=platformOf(env),keeper=keeperOf(env,pf);await keeper.choose();const prod=productionPorts(env,pf,keeper),co=new BC.BackupCoordinator(prod.ports),source=join(env.user,'same.bin'),original=readFileSync(source);
 const max=M.SendCatalog.MAX_RETAINED_GENERATIONS;ok(max===16,'production limit changed');
 for(let i=0;i<max;i++){const r=await co.start(PROD_CONFIG);ok(r.started&&r.errorClass==='none','backup '+(i+1)+' '+r.code)}
 const db=new DatabaseSync(join(env.files,env.dbName));const versionsBefore=Number(db.prepare('SELECT count(*) AS n FROM file_versions').get().n);const gensBefore=Number(db.prepare('SELECT count(*) AS n FROM source_generations').get().n);db.close();
 const refused=await co.start(PROD_CONFIG);
 ok(!refused.started&&refused.code==='GENERATION_HISTORY_FULL'&&refused.errorClass==='permanent'&&!refused.manualRetry&&!refused.restartRequired,'history limit not enforced: '+refused.code+'/'+refused.errorClass);
 const after=new DatabaseSync(join(env.files,env.dbName));const gensAfter=Number(after.prepare('SELECT count(*) AS n FROM source_generations').get().n);const versionsAfter=Number(after.prepare('SELECT count(*) AS n FROM file_versions').get().n);after.close();
 ok(gensBefore===16&&gensAfter===gensBefore&&versionsAfter===versionsBefore,'the refusal changed history or versioning');
 console.log('TRACE limit '+JSON.stringify({gensBefore,gensAfter,versionsBefore,versionsAfter,code:refused.code,errorClass:refused.errorClass,manualRetry:refused.manualRetry}));
 ok(readFileSync(source).equals(original),'source changed');
});

// the lab path (folderPorts, no retention, no production limit) proves that the core can create at least twenty
// generations; the production limit is a separate policy, so this test does NOT weaken it (D2-D FINAL mentor correction)
if (ONLY.startsWith('D2-D-FINAL growth')) await isolated('D2-D-FINAL growth lab creates twenty generations',async()=>{
 const env=newEnv([['a','same.bin',4096]]),pf=platformOf(env),keeper=keeperOf(env,pf);await keeper.choose();const lab=folderPorts(env,pf,keeper),co=new BC.BackupCoordinator(lab.ports);
 for(let i=0;i<20;i++){const r=await co.start(CONFIG);ok(r.started&&r.errorClass==='none','lab backup '+(i+1)+' '+r.code)}
 const db=new DatabaseSync(join(env.files,env.dbName));const gens=Number(db.prepare('SELECT count(*) AS n FROM source_generations').get().n);db.close();
 ok(gens>=20,'the lab path created fewer than twenty generations: '+gens);
});

// D3 (section 4): cancellation during cleanup must not start the removal of a NEW object after the cancel. The necessary
// teardown of the already-started record completes (atomic cleanRecord), but the next record is never touched.
// Vary file count and block count independently. Change only f0 in generation three.
if (ONLY.startsWith('D41 growth')) for(const [n,size] of [[2,131072],[2,1048576],[8,131072]]) await isolated('D41 growth '+n+'x'+size,async()=>{
 const env=newEnv(Array.from({length:n},(_,i)=>['id'+i,'f'+i+'.bin',size]));
 const pf=platformOf(env),keeper=keeperOf(env,pf);await keeper.choose();
 const co=new BC.BackupCoordinator(productionPorts(env,pf,keeper).ports);
 const block=M.SourceScanner.DEFAULT_BLOCK_SIZE,m=n*Math.ceil(size/block);
 ok(size!==1048576||m>n,'fixture must span blocks');
 for(let g=1;g<=4;g++){
  if(g===3){
   const path=join(env.user,'f0.bin'),data=readFileSync(path);
   data[0]^=1;writeFileSync(path,data);
  }
  const r=await co.start(PROD_CONFIG);ok(r.errorClass==='none','backup '+g+' '+r.code);
  const db=new DatabaseSync(join(env.files,env.dbName));
  try{
   const expected={source_generations:g,manifests:g,manifest_files:g*n,manifest_blocks:g*m,
    staging_records:g*n,generation_items:g*n,generation_versions:g,generation_boot:g,
    source_items:n,version_state:1,file_versions:n+Number(g>=3),backup_targets:1};
   for(const [table,count] of Object.entries(expected)){
    const actual=db.prepare('SELECT count(*) AS n FROM '+table).get().n;
    ok(actual===count,table+' generation '+g+' expected '+count+' got '+actual);
   }
   ok(db.prepare('SELECT last_epoch FROM version_state').get().last_epoch===g,'epoch');
   ok(db.prepare('SELECT count(*) AS n FROM file_versions WHERE name=?').get('f0.bin').n===1+Number(g>=3),'version ownership');
   const files=db.prepare('SELECT f.size,f.block_size,count(b.name) AS blocks FROM manifest_files f LEFT JOIN manifest_blocks b USING(manifest_id,name) GROUP BY f.manifest_id,f.name').all();
   ok(files.length===g*n&&files.every(f=>Number(f.size)===size&&f.block_size===block&&f.blocks===Math.ceil(size/f.block_size)),'per-file blocks');
   console.log('TRACE growth '+JSON.stringify({size,block,...expected}));
  }finally{db.close()}
 }
});

if (ONLY.startsWith('D41 cancel')) for(const mode of ['final','partial','claim','unknown','directory','generationSQL','recordSQL']) await isolated('D41 cancel '+mode,async()=>{
 const env=newEnv([['a','same.bin',4096]]),pf=platformOf(env),keeper=keeperOf(env,pf);
 await keeper.choose();
 const co=new BC.BackupCoordinator(productionPorts(env,pf,keeper).ports);
 const source=join(env.user,'same.bin'),original=readFileSync(source);
 ok((await co.start(PROD_CONFIG)).errorClass==='none','fixture');
 const snapshot=()=>{
  const db=new DatabaseSync(join(env.files,env.dbName));
  try{return db.prepare('SELECT staged_path,state FROM staging_records ORDER BY record_id').get()}finally{db.close()}
 };
 const final=snapshot().staged_path,base=final.slice(0,-6),paths=[final,base+'.partial',base+'.claim'];
 writeFileSync(paths[1],'partial');mkdirSync(paths[2]);
 const sqlMode=mode.endsWith('SQL');
 const target=mode==='directory'?-1:mode==='claim'?2:mode==='partial'?1:0,events=[],root=join(env.files,'backup-staging');
 const store=M.CatalogStore.NativeCatalogStore.prototype,originalCall=store.callOp;
 let cancelled=false;
 store.callOp=async function(op,token,sql,...args) {
   events.push(op);
   const result=await originalCall.call(this,op,token,sql,...args);
   if(!cancelled && op==='exec' && ((mode==='generationSQL' && sql.startsWith('UPDATE source_generations SET state=')) ||
      (mode==='recordSQL' && sql.startsWith('UPDATE staging_records SET state=')))) {
     cancelled=true;events.push('cancel');co.cancel('user');
   }
   return result;
 };
 for(const op of ['unlink','rmdir','access','lstat','listFile']){
  const fn=fileIo[op];
  fileIo[op]=async(path,...args)=>{
   const i=paths.indexOf(path);
   if(String(path).startsWith(root))events.push(op+':'+i);
   if(!sqlMode&&(op==='unlink'||op==='rmdir')&&i===target&&!cancelled){cancelled=true;events.push('cancel');co.cancel('user')}
   if(mode==='unknown'&&cancelled&&op==='access'&&i===target)throw Error('unknown');
   return await fn(path,...args);
  };
 }
 const result=await co.start(PROD_CONFIG),after=events.slice(events.indexOf('cancel')+1);
 console.log('TRACE '+mode+' '+events.slice(-45).join(' ')+' state='+snapshot().state+' result='+result.code);
 // The native store also reports close. Quarantine retains the connection until restart.
 const expected=(sqlMode?'rollback':'access:'+target)+(mode==='unknown'?'':',close');
 ok(cancelled&&after.join(',')===expected,'unexpected effects '+after);
 ok(snapshot().state===(mode==='directory'?'removed':'verified')&&paths.every((path,i)=>existsSync(path)===(mode==='generationSQL'||(!sqlMode&&target>=0&&i>target))),'incomplete cleanup marked removed');
 if(mode==='unknown')ok(result.restartRequired&&result.errorClass==='uncertain','missing quarantine');
 else{
  ok(result.code==='CANCELLED'&&!result.restartRequired,'incorrect cancellation');
  const next=await co.start(PROD_CONFIG);
  ok(next.errorClass==='none'&&snapshot().state==='removed'&&paths.every(path=>!existsSync(path)),'resume '+next.code);
  ok(events.includes('rmdir:-1'),'old directory retained');
 }
 ok(readFileSync(source).equals(original),'source changed');
});

if (ONLY.startsWith('D3 cancel')) await isolated('D3 cancel mid-multiple-items starts no new effect',async()=>{
 const env=newEnv([['a','same.bin',4096],['b','other.bin',4096]]),pf=platformOf(env),keeper=keeperOf(env,pf);await keeper.choose();const prod=productionPorts(env,pf,keeper),co=new BC.BackupCoordinator(prod.ports),sourceA=join(env.user,'same.bin'),sourceB=join(env.user,'other.bin'),originalA=readFileSync(sourceA),originalB=readFileSync(sourceB);
 const first=await co.start(PROD_CONFIG);ok(first.started&&first.errorClass==='none','first backup '+first.code);
 const db0=new DatabaseSync(join(env.files,env.dbName));const rows=db0.prepare('SELECT staged_path FROM staging_records ORDER BY record_id').all();db0.close();ok(rows.length===2,'expected two records '+rows.length);
 const firstFinal=rows[0].staged_path,secondFinal=rows[1].staged_path;
 const originalUnlink=fileIo.unlink;let cancelled=false,secondUnlink=0;
 fileIo.unlink=async(p)=>{if(String(p)===secondFinal)secondUnlink++;if(!cancelled){cancelled=true;co.cancel('user');}return await originalUnlink(p)};
 try{
  const r=await co.start(PROD_CONFIG);ok(!r.started&&r.code==='CANCELLED','cancel during cleanup '+r.code);
  // the already-started record was settled, the next record was never touched: zero new unauthorized effect
  ok(!existsSync(firstFinal),'the started record was not settled');
  ok(existsSync(secondFinal)&&secondUnlink===0,'a new removal started after cancellation: secondUnlink='+secondUnlink);
 }finally{fileIo.unlink=originalUnlink}
 ok(readFileSync(sourceA).equals(originalA)&&readFileSync(sourceB).equals(originalB),'source changed');
});

// D3 (section 4): physical retention over >=20 actually-created generations through the SAME retention implementation the
// production path uses (retirePriorStaging). Run with H013_CORE_SOURCE_DIR pointing at a transformed core where
// MAX_RETAINED_GENERATIONS is raised to 20 for the measurement only; the production constant stays 16.
if (ONLY.startsWith('D3 retention-20')) await isolated('D3 retention-20 physical staging stays bounded over 20 generations',async()=>{
 const env=newEnv([['a','same.bin',4096]]),pf=platformOf(env),keeper=keeperOf(env,pf);await keeper.choose();const prod=productionPorts(env,pf,keeper),co=new BC.BackupCoordinator(prod.ports),root=join(env.files,'backup-staging');
 const dbFile=join(env.files,env.dbName);
 const scan=dir=>{const self=lstatSync(dir);let files=0,bytes=0,dirs=1,allocated=self.blocks*512;for(const e of readdirSync(dir)){const p=join(dir,e),st=lstatSync(p);if(st.isDirectory()){const n=scan(p);files+=n.files;bytes+=n.bytes;dirs+=n.dirs;allocated+=n.allocated}else{files++;bytes+=st.size;allocated+=st.blocks*512}}return {files,bytes,dirs,allocated}};
 const dbBytes=()=>{let s=0;for(const f of [dbFile,dbFile+'-wal',dbFile+'-shm']){try{s+=statSync(f).size}catch(_e){}}return s};
 const points=[],seen=new Set();
 // Independent control tree on the same filesystem with the same path lengths and data.
 const control=join(env.files,'control-staging');
 let allocation;
 for(let i=0;i<20;i++){
  const r=await co.start(PROD_CONFIG);ok(r.started&&r.errorClass==='none','backup '+(i+1)+' '+r.code);
  const db=new DatabaseSync(dbFile);
  const current=db.prepare('SELECT staged_path FROM staging_records ORDER BY record_id DESC LIMIT 1').get().staged_path;
  ok(!seen.has(current)&&[...seen].every(path=>!existsSync(path)&&!existsSync(join(path,'..'))),'old generation remains');
  seen.add(current);
  ok(lstatSync(current).isFile()&&readFileSync(current).equals(readFileSync(join(env.user,'same.bin'))),'wrong staged content');
  const gens=Number(db.prepare('SELECT count(*) AS n FROM source_generations').get().n);db.close();
  const stg=existsSync(root)?scan(root):{files:0,bytes:0,dirs:0,allocated:0};
  if(i===0){
   const replica=control+current.slice(root.length);
   mkdirSync(join(replica,'..'),{recursive:true});
   writeFileSync(replica,readFileSync(join(env.user,'same.bin')));
   allocation=scan(control).allocated;
   console.log('TRACE control allocated='+allocation);
  }
  ok(gens===i+1&&stg.files===1&&stg.bytes===4096&&stg.dirs===2&&stg.allocated<=allocation,'retention '+JSON.stringify(stg));
  points.push({backups:i+1,staging:stg,generations:gens,dbBytes:dbBytes()});
 }
 console.log('TRACE D3 retention-20 '+JSON.stringify(points));
 // bounded physical staging: at most the one current generation (1 file, <=4096 logical B, 3 dirs); the database history grows
 const peak=points.reduce((m,p)=>Math.max(m,p.staging.files),0);
 ok(peak<=1&&points.every(p=>p.staging.files<=1)&&points.every(p=>p.staging.bytes<=4096),'staging grew unbounded: peak files='+peak);
 ok(points[points.length-1].generations===20,'database history did not reach 20 generations');
 ok(points[points.length-1].dbBytes>=points[0].dbBytes,'database did not grow');
});

// D3 (section 4, catalog history): per-generation growth at a representative larger file/block count (8 files x 128 KiB,
// 1 block each). Run with H013_CORE_SOURCE_DIR (raised limit) so the measurement is not capped at 16.
if (ONLY.startsWith('D3 growth-larger')) await isolated('D3 growth-larger per-generation catalog growth',async()=>{
 const specs=[['a','f0.bin',131072],['b','f1.bin',131072],['c','f2.bin',131072],['d','f3.bin',131072],['e','f4.bin',131072],['f','f5.bin',131072],['g','f6.bin',131072],['h','f7.bin',131072]];
 const env=newEnv(specs),pf=platformOf(env),keeper=keeperOf(env,pf);await keeper.choose();const prod=productionPorts(env,pf,keeper),co=new BC.BackupCoordinator(prod.ports);
 const dbFile=join(env.files,env.dbName);
 const tables=['source_generations','manifests','manifest_files','manifest_blocks','staging_records','generation_items','generation_versions','generation_boot'];
 const dbBytes=()=>{let s=0;for(const f of [dbFile,dbFile+'-wal',dbFile+'-shm']){try{s+=statSync(f).size}catch(_e){}}return s};
 const points=[];
 for(let i=0;i<5;i++){
  const r=await co.start(PROD_CONFIG);ok(r.started&&r.errorClass==='none','backup '+(i+1)+' '+r.code);
  const db=new DatabaseSync(dbFile);const c={};for(const t of tables){c[t]=Number(db.prepare('SELECT count(*) AS n FROM '+t).get().n)}db.close();
  points.push({backups:i+1,rows:c,dbBytes:dbBytes()});
 }
 console.log('D3 growth-larger '+JSON.stringify(points));
 const last=points[points.length-1],first=points[0];
 // linear growth: per generation +1 generation/manifest/version/boot, +8 files/blocks/staging/items
 ok(last.rows.manifest_files===8*5&&last.rows.manifest_blocks===8*5,'per-file/block growth wrong: '+JSON.stringify(last.rows));
 ok(last.rows.source_generations===5,'generation count wrong');
});

if (ISOLATED==='D2-D D1-12 restart') await isolated('D2-D D1-12 restart',async()=>{
 const root=process.env.D2D_SOURCE_ROOT,files=join(root,'files'),user=join(root,'user-folder'),dbName=process.env.D2D_SOURCE_DB,uri='file://'+user;grantUri(uri);
 const lc=await BC.acquireBackupLifecycle({filesDir:files},dbName,TARGETS);const key=await lc.catalog.sourceItemKey(FOLDER,'file',uri+'/same.bin','same.bin');ok(key===process.env.D2D_EXPECTED_KEY,'source identity changed after restart');
 const available=await lc.catalog.available(FOLDER);ok(available.length===0,'previous-process generation remained available');await lc.catalog.close();await lc.lease.finish(false);
});

if (ISOLATED==='D2-D-FINAL interrupted generation') await isolated('D2-D-FINAL interrupted generation',async()=>{
 const files=join(process.env.D2D_SOURCE_ROOT,'files'),lease=await LifecycleLease.acquire(files),catalog=await SendCatalog.open({filesDir:files},process.env.D2D_SOURCE_DB,lease);
 await catalog.beginGeneration({generationId:'interrupted-previous-process',epoch:999,folderId:FOLDER,root:'file:///old',grantSnapshot:'{}',itemCount:0});
 // Deliberately exit this process without ending the lifecycle, simulating a crash.
});

const failed = results.filter((r) => !r.ok).length;
console.log('\nP5 folder grant (host): passed=' + (results.length - failed) + ' failed=' + failed + (unhandled ? ' unhandled=' + unhandled : ''));
process.exit(failed === 0 ? 0 : 1);
