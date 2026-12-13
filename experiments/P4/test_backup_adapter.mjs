// H013.2 P4: TrustedSyncAdapter.startBackup() over the real ArkTS sources (Node strips the types), in the isolated laboratory path.
// Real: TrustedSyncAdapter, SyncDiagnostics, BackupCoordinator, BackupRecordFile, BackupStatus, Responder, PinnedTlsTransport, PeerLink,
//       SendCatalog (node:sqlite runs the real DDL), VerifiedStaging, FsBoundary, LifecycleLease, the version anchor.
// Fake: the TLS socket (a scripted Syncthing-like peer at the TlsPort seam), file IO and SQLite (Node shims), hilog, the inbound
//       LiveCatalog/SyncSession (stubs: the inbound scan is a scripted handle). A restart is a REAL second process killed with SIGKILL.
// P4.1: the lease and the catalog of every session are acquired and ended by the core (acquireBackupLifecycle, endSessionOperation,
// SendCatalog.close, Responder.release, LifecycleLease.finish); the test supplies no release of its own. Faults are injected at the
// file IO seam. An uncertain end retains the lease (a process-wide quarantine): each such scenario runs in its own child process.
// Host adaptation, NOT native behaviour and NOT interoperability with Syncthing. Production sending stays off: the lab ports set labRun.
// usage: node experiments/P4/test_backup_adapter.mjs   (H013_CORE_SOURCE_DIR=<ets dir> for RED and mutants; H013_P4_ONLY=<prefix>)
import { mkdtempSync, mkdirSync, openSync, closeSync, writeSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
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
const temp = mkdtempSync(join(tmpdir(), 'p4-'));
let unhandled = 0;
process.on('unhandledRejection', () => { unhandled++; });

// ---------- modules: the real core, plus stubs for the inbound side the adapter imports ----------
const stubDir = join(temp, 'stubs'); mkdirSync(stubDir);
const stub = (name, text) => { const p = join(stubDir, name + '.ets'); writeFileSync(p, text); return p; };
const CORE = ['BepCodec', 'IndexCodec', 'FsBoundary', 'CoreLog', 'CatalogDDL', 'CatalogStore', 'TransactionBoundary', 'SessionAdmission',
  'LifecycleLease', 'ProcessOwner', 'OperationEnvelope', 'SafeTree', 'BlockCodec', 'SyncDiagnostics'];
const OUTBOUND = ['ManifestBuilder', 'SourceScanner', 'ContentReader', 'BlockHasher', 'GenerationGuard', 'OutboundGeneration',
  'SandboxAuthorization', 'VerifiedStaging', 'OutboundDDL', 'SendCatalog', 'FrameRules', 'Lz4', 'Wire', 'Deadline', 'MonoTime',
  'PeerLink', 'PinnedTlsTransport', 'Responder', 'ProcessBoot', 'VersionAnchor', 'BackupStatus', 'BackupCoordinator', 'BackupRecordFile'];
const files = {};
for (const n of CORE) files[n] = join(coreDir, n + '.ets');
for (const n of OUTBOUND) { const p = join(coreDir, 'outbound', n + '.ets'); if (existsSync(p)) files[n] = p; }
const P4_PRESENT = existsSync(join(coreDir, 'outbound', 'BackupCoordinator.ets'));
files.SyncSession = stub('SyncSession', "export interface SyncConfig { address: string; }\n" +
  "export const FetchOutcome = { Committed: 'committed', Rejected: 'rejected', Failed: 'failed', Cancelled: 'cancelled' };\n" +
  "export class SyncSession { static isQuarantined(): boolean { return false; } }\n");
files.LiveCatalog = stub('LiveCatalog', "export class LiveCatalog { static async open(): Promise<LiveCatalog> { throw new Error('stub'); } }\n");
if (process.env.H013_P4_REAL_CATALOG === '1') {
  for (const n of ['LiveCatalog','LiveCatalogDDL']) files[n]=join(coreDir,n+'.ets');
  files.SandboxAssembly=stub('SandboxAssembly',"export const ASSEMBLY_MAX: number = 33554432;\n");
  files.LocalReuse=stub('LocalReuse',"export interface ReuseSource { transferId: number; }\n");
}
files.ConfigProvider = stub('ConfigProvider', "export interface ConfigResult { config?: unknown; code: string; }\n" +
  "export async function composeConfigBorrowed(a: any, b: any, n: string, e: any, t: any): Promise<any> { return await globalThis.__b4Compose(a,b,n,e,t); }\n");
files.IdentityStore = stub('IdentityStore', "export class IdentityStore {}\n");
files.PeerStore = stub('PeerStore', "export class PeerStore {}\n");
if (process.env.H013_P4_REAL_CONFIG === '1') {
  for (const n of ['ConfigProvider','IdentityStore','PeerStore','DeviceId','SerialQueue']) files[n]=join(coreDir,n+'.ets');
  files.NativeEnroll = stub('NativeEnroll', "export async function fetchPeerCertificateBorrowed(): Promise<string> { throw new Error('not used'); }\n");
}
files.HilogShim = stub('HilogShim', "export const hilog = { info(): void {}, warn(): void {}, error(): void {} };\n");
// the adapter source unchanged except the hilog kit, which the shared host environment does not shim
files.TrustedSyncAdapter = stub('TrustedSyncAdapter', readFileSync(join(coreDir, 'TrustedSyncAdapter.ets'), 'utf8')
  .replace("from '@kit.PerformanceAnalysisKit'", "from './HilogShim'"));
const M = await loadModules(mkdtempSync(join(tmpdir(), 'p4-mods-')), files);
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
const { FsBoundary, FsUncertainError } = M.FsBoundary;
const { LifecycleLease } = M.LifecycleLease;
const { PinnedTlsTransport } = M.PinnedTlsTransport;
const { Responder, RESPONDER_MAX_INVALID } = M.Responder;
const { TrustedSyncAdapter } = M.TrustedSyncAdapter;
const { PeerTlsRejectedError } = M.SyncDiagnostics;
const BC = M.BackupCoordinator ?? {};
const BR = M.BackupRecordFile ?? {};
const BS = M.BackupStatus;
const { fileIo, io } = M.__corefile;

// ---------- runner ----------
const results = [];
const ONLY = process.env.H013_P4_ONLY ?? '';
const ISOLATED = process.env.H013_P4_ISOLATED ?? '';
async function check(name, fn) {
  if (ISOLATED !== '') return;
  if (ONLY.length > 0 && !name.startsWith(ONLY)) return;
  try { await fn(); results.push({ name, ok: true }); console.log('PASS ' + name); }
  catch (e) { results.push({ name, ok: false }); console.log('FAIL ' + name + ' :: ' + ((e && e.message) || e)); }
}
/** A scenario that retains a lease on purpose: it runs alone in a child process (the quarantine is process-wide). */
async function isolated(name, fn) {
  if (ISOLATED !== '') {
    if (ISOLATED !== name) return;
    try { await fn(); console.log('PASS ' + name); process.exit(0); }
    catch (e) { console.log('FAIL ' + name + ' :: ' + ((e && e.message) || e)); process.exit(1); }
  }
  if (ONLY.length > 0 && !name.startsWith(ONLY)) return;
  const c = spawnSync(process.execPath, [THIS_FILE], { env: { ...process.env, H013_P4_ISOLATED: name, H013_CORE_SOURCE_DIR: coreDir },
    encoding: 'utf8', timeout: 120000 });
  const line = (c.stdout || '').split('\n').find((l) => l.startsWith('PASS ' + name) || l.startsWith('FAIL ' + name));
  const good = c.status === 0 && line !== undefined && line.startsWith('PASS ');
  results.push({ name, ok: good });
  console.log(good ? 'PASS ' + name : 'FAIL ' + name + ' :: ' + (line ? line.slice(name.length + 8) : 'child ' + c.status + ' ' + (c.stderr || '').slice(-200)));
}
function ok(c, m) { if (!c) throw new Error(m); }
/** P4-M05: a result that demands a restart never suggests a manual retry. */
function m05(r, where) { ok(!(r.restartRequired && r.manualRetry), where + ': restartRequired with manualRetry'); }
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

// ---------- environment and generations ----------
let envCounter = 0; let genCounter = 0;
const TARGETS = { async readTargets() { return [{ deviceId: PIN, shortId: 'ABCDEFG', certSha256: PIN, folderId: FOLDER, label: 'lab', localRoot: '.' }]; } };
async function newEnv(root, name) {
  const n = ++envCounter;
  root = root ?? join(temp, 'env' + n);
  const filesDir = join(root, 'files');
  mkdirSync(join(filesDir, 'sources'), { recursive: true });
  mkdirSync(join(filesDir, 'staging'), { recursive: true });
  const authorization = new SandboxAuthorization([filesDir]);
  const reader = new ContentReader(authorization);
  const staging = new VerifiedStaging(authorization, join(filesDir, 'staging'), reader);
  return { root, dbName: name ?? ('outbound-' + n + '.db'), ctx: { filesDir }, files: filesDir, authorization, reader, staging,
    sources: join(filesDir, 'sources') };
}
/** The core lifecycle outside a session (test setup only): acquired, used, closed and handed back for real. */
async function withCatalog(env, fn) {
  const lc = await BC.acquireBackupLifecycle(env.ctx, env.dbName, TARGETS);
  try { return await fn(lc.catalog); } finally { await lc.catalog.close(); await lc.lease.finish(false); }
}
function writeSource(path, size, salt) {
  const fd = openSync(path, 'w');
  try {
    const bytes = new Uint8Array(size);
    for (let i = 0; i < size; i++) bytes[i] = (i * 31 + Math.floor(i / 509) * 13 + salt) & 0xFF;
    writeSync(fd, bytes, 0, size, 0);
  } finally { closeSync(fd); }
}
async function generation(env, catalog, specs = TWO) {
  const gid = 'generation-' + (++genCounter);
  const items = [];
  for (const [itemKey, name, size] of specs) {
    const path = join(env.sources, name);
    writeSource(path, size, genCounter);
    const candidate = { itemKey, name, kind: 'file', sourceUri: path, grant: { grantId: 'grant-' + itemKey, kind: 'sandbox' },
      versionJson: '[{"id":"1","value":"1"}]', sequence: '1' };
    const descriptor = (await new SourceScanner(env.authorization).scan([candidate], BLOCK))[0];
    const handle = await env.reader.open(descriptor, 'host-first-pass');
    let blocks;
    try { blocks = (await new BlockHasher(BLOCK).hashPass(handle, descriptor.size)).blocks; } finally { await handle.close(undefined); }
    items.push({ itemKey, name, candidate, descriptor, blocks });
  }
  const snapshot = {};
  for (const it of items) snapshot[it.itemKey] = it.candidate.grant.grantId;
  const epoch = genCounter;
  await catalog.beginGeneration({ generationId: gid, epoch, folderId: FOLDER, root: env.sources,
    grantSnapshot: JSON.stringify(snapshot), itemCount: items.length });
  for (const it of items) it.record = await catalog.stageItem(gid, it.descriptor, it.blocks, env.staging);
  await catalog.closeGeneration(gid);
  const mfiles = items.map((it, i) => ({ itemKey: it.itemKey, name: it.name, kind: 'file', size: it.record.size,
    blockSize: it.record.blockSize, blocks: it.record.blocks, mtimeMs: 1700000000000, versionJson: '[{"id":"1","value":"1"}]',
    sequence: String(i + 1), deleted: false, origin: 'staging', stagedSha256: it.record.stagedSha256, grantId: it.record.grantId }));
  const assigned = await catalog.assignVersions(gid, LOCAL, mfiles);   // P2: the catalog assigns the versions
  for (const f of mfiles) f.versionJson = assigned.find((a) => a.name === f.name).versionJson;
  const manifest = await new ManifestBuilder().build({ generationId: gid, epoch, folderId: FOLDER, state: 'closed', serveMode: 'staging', files: mfiles });
  await catalog.recordManifest(manifest);
  const published = { generationId: gid, epoch, manifestId: manifest.manifestId, folderId: FOLDER };
  const guard = new GenerationGuard(gid, new FsBoundary(), env.reader);
  return { gid, items, manifest, mfiles, published, guard, descriptors: items.map((it) => it.descriptor) };
}
const anchorPath = (env) => join(env.files, env.dbName + '.version-anchor');
const recordPath = (env) => join(env.files, BR.BACKUP_RECORD_NAME ?? 'backup-status.record');
const lockKept = () => LifecycleLease.hasRetained();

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

// ---------- the laboratory ports: the core lifecycle and the real Responder; no release of their own ----------
function labPorts(env, o = {}) {
  const s = { acquires: 0, prepares: 0, opens: 0, runs: 0, releases: 0, released: [], tokens: [], peer: null, responder: null,
    result: null, g: null, lc: null };
  const records = o.records ?? new BR.BackupRecordFile(env.files);
  s.ports = {
    records,
    acquire: async () => {
      s.acquires++;
      const lc = await BC.acquireBackupLifecycle(env.ctx, env.dbName, TARGETS);
      s.lc = lc;
      if (o.afterAcquire) o.afterAcquire(lc, s);
      if (o.acquireGate) await o.acquireGate.p;
      return lc;
    },
    prepare: async (lc, config) => {
      s.prepares++;
      if (o.prepareGate) await o.prepareGate.p;
      s.g = await generation(env, lc.catalog, o.specs ?? TWO);
      if (o.afterPrepare) await o.afterPrepare(env, s.g);
      return s.g.gid;
    },
    open: async (lc, token, gid, config) => {
      s.opens++; s.tokens.push(token);
      const peer = peerPort(o.peer ?? { onIndex: downloadAll }); s.peer = peer;
      const t = new PinnedTlsTransport(peer, PIN, async (d) => sha(d));
      const input = { lease: lc.lease, leaseRoot: env.files, catalog: lc.catalog, staging: env.staging, guard: s.g.guard,
        authorization: env.authorization, manifest: s.g.manifest, published: s.g.published, sources: s.g.descriptors, catalogToken: token };
      const r = new Responder(responderConfig(o.cfg ?? {}), input, t); s.responder = r;
      return {
        run: async () => { s.runs++; const res = await r.run(); s.result = res; return res; },
        abort: (why) => r.abort(why),
        // P4-M01: the real Responder.release(): LifecycleLease.finish, confirmed by the retained count
        release: async () => { s.releases++; const v = await r.release(); s.released.push(v); return v; },
      };
    },
    newSessionId: async () => randomBytes(16).toString('hex'),
  };
  return s;
}
function platformOf(o = {}) {
  return {
    async openCatalog() { return { isUncertain: () => false, schemaVersion: async () => '2', close: async () => { } }; },
    createScanSession(_catalog, config) {
      if (o.onScanConfig) o.onScanConfig(config);
      const h = { cancelled: false,
        async scan() { if (o.scanGate) await o.scanGate.p; if (o.scanError) throw o.scanError; },
        cancel() { h.cancelled = true; return true; }, diagnosticsRestartRequired: () => { if(o.scanDiagnosticsThrow)throw Error('diagnostics'); return !!o.scanUncertain; } };
      if (o.onScanHandle) o.onScanHandle(h);
      return h;
    },
    hasOverdueFs: () => FsBoundary.hasOverdue(), retainedLeaseCount: () => LifecycleLease.retainedCount(),
    hasRetainedLeases: () => LifecycleLease.hasRetained(), isSessionQuarantined: () => !!o.quarantined,
  };
}
async function adapterOf(env, o = {}) {
  const lab = labPorts(env, o);
  const a = new TrustedSyncAdapter(platformOf(o.platform ?? {}), 'inbound.db', o.noConfig ? undefined : CONFIG, o.configSource,
    o.noPorts ? undefined : lab.ports, o.ownership);
  if (!o.noInit) {
    if (o.ownership) {const t=o.ownership.envelope.begin('INITIALIZE',()=>{},[]).ticket;await a.initializeBorrowed(t);ok(o.ownership.envelope.finish(t,'CERTAIN'),'init finish');const e=o.ownership.envelope;e.owner.checked(e.owner.beginVerification(e.ability));}
    else await a.initialize();
  }
  return { a, lab };
}
/** Fault injection at the file IO seam: fails the next matching call once. */
function failOnce(method, match, code = 13900005) {
  const real = fileIo[method];
  let armed = true;
  fileIo[method] = async (...args) => {
    const path = typeof args[0] === 'number' ? io.paths.get(args[0]) : (args[0] && args[0].fd !== undefined ? io.paths.get(args[0].fd) : args[0]);
    if (armed && typeof path === 'string' && match(path)) {
      armed = false; fileIo[method] = real;
      const e = new Error('injected ' + method + ' failure'); e.code = code; throw e;
    }
    return real(...args);
  };
}

// ---------- child mode: a backup that reaches the network and is killed there (P4 restart) ----------
if (process.env.H013_P4_CHILD) {
  const env = await newEnv(process.env.H013_P4_CHILD, 'outbound-restart.db');
  const { a } = await adapterOf(env, { peer: {}, cfg: { idleMs: 60000 } });
  await a.startBackup();
  process.exit(3);
}

if (!P4_PRESENT) {
  console.log('FAIL P4 :: module outbound/BackupCoordinator.ets absent');
  console.log('\nP4 backup adapter (host): passed=0 failed=1');
  process.exit(1);
}

// ---------- P4-01 / P4-M01 the real lifecycle over two consecutive sessions ----------
await check('P4-01 two consecutive sessions with the real lifecycle: initial record before the network, facts, every release confirmed', async () => {
  const env = await newEnv();
  let recordAtConnect = null;
  const { a, lab } = await adapterOf(env, { peer: { onIndex: downloadAll } });
  const realOpen = lab.ports.open;
  lab.ports.open = async (...args) => {
    const s = await realOpen(...args);
    const c = lab.peer.connect; lab.peer.connect = async () => { recordAtConnect = existsSync(recordPath(env)) ? readFileSync(recordPath(env), 'utf8') : null; return c(); };
    return s;
  };
  ok(a.snapshot().state === 'READY' && a.lastBackup() === null, 'precondition: initialized without a previous record');
  const p = a.startBackup();
  await flush();
  ok(a.snapshot().state === 'TRANSFERRING' && a.snapshot().busy, 'the adapter is not TRANSFERRING/busy during the backup');
  const r = await p;
  ok(r instanceof BC.BackupStartResult, 'the result is not a typed BackupStartResult');
  ok(r.started && r.code === 'PEER_CLOSED' && r.errorClass === 'none' && !r.restartRequired, 'result ' + JSON.stringify({ ...r, outcome: undefined }));
  ok(r.outcome.verdict === 'offered_parts_handed_over' && claims(r.outcome) === 'yes,yes,not_claimed,not_claimed', 'outcome ' + r.outcome.verdict + ' ' + claims(r.outcome));
  ok(r.outcome.handedBlocks === lab.result.requestsServed && r.outcome.handedBytes === lab.result.bytesServed && r.outcome.handedExact,
    'the claims are not the Responder facts');
  ok(lab.peer.verified === 5, 'the peer did not verify all blocks (' + lab.peer.verified + ')');
  ok(recordAtConnect !== null && /\nphase open\n/.test(recordAtConnect) && recordAtConnect.includes('\nsession ' + r.outcome.sessionId + '\n'),
    'no durable open record before the connection: ' + JSON.stringify(recordAtConnect));
  const disk = readFileSync(recordPath(env), 'utf8');
  ok(r.recordPersisted && /\nphase terminal\n/.test(disk) && BS.restoreAfterRestart(disk).verdict === 'offered_parts_handed_over', 'terminal record');
  const lc1 = lab.lc;
  ok(r.ownershipReleased && lab.released.join() === 'true' && !lc1.lease.validFor(env.files) && !lockKept(), 'session 1: the real release did not confirm');
  let closed = false; try { lc1.catalog.beginSessionOperation(); } catch (e) { closed = true; }
  ok(closed, 'session 1: the catalog stayed open');
  ok(lab.tokens.length === 1 && lab.tokens[0] > 0, 'the session did not run under a held catalog operation');
  ok(a.snapshot().state === 'READY' && a.snapshot().issueCode === 'NONE' && a.lastBackup() === r.outcome, 'adapter after the backup ' + a.snapshot().state);
  ok(r.outcome.sessionId !== r.outcome.generationId && r.outcome.generationId === lab.g.gid, 'identities');
  // the second session acquires a new lease and reopens the catalog: only possible because the first really released both
  const r2 = await a.startBackup();
  ok(r2.started && r2.errorClass === 'none' && r2.outcome.sessionId !== r.outcome.sessionId && lab.runs === 2 && lab.acquires === 2,
    'a second session ' + r2.code + ' acquires=' + lab.acquires);
  ok(lab.lc !== lc1 && r2.ownershipReleased && lab.released.join() === 'true,true' && !lockKept(), 'session 2: release');
  // and the sandbox lock is free again for anybody
  const free = await LifecycleLease.acquire(env.files); await free.finish(false);
  m05(r, 'P4-01'); m05(r2, 'P4-01b');
});

// ---------- P4-02 refusals without I/O ----------
await check('P4-02 refused without I/O: closed, not initialized, no ports (production), no configuration, quarantine', async () => {
  const env = await newEnv();
  const cases = [];
  { const { a, lab } = await adapterOf(env, { noInit: true }); cases.push(['NOT_INITIALIZED', await a.startBackup(), lab]); }
  { const { a, lab } = await adapterOf(env, { noPorts: true }); cases.push(['BACKUP_DISABLED', await a.startBackup(), lab]); }
  { const { a, lab } = await adapterOf(env, { noConfig: true }); cases.push(['CONFIG_MISSING', await a.startBackup(), lab]); }
  { const { a, lab } = await adapterOf(env, { noConfig: true, configSource: async () => ({ code: 'PEER_CORRUPT' }) }); cases.push(['CONFIG_INVALID', await a.startBackup(), lab]); }
  { const { a, lab } = await adapterOf(env, { noConfig: true, configSource: async () => { throw new Error('store'); } }); cases.push(['CONFIG_INVALID', await a.startBackup(), lab]); }
  { const { a, lab } = await adapterOf(env, { platform: { quarantined: true }, noInit: true }); cases.push(['RESTART_REQUIRED', await a.startBackup(), lab]); }
  { const { a, lab } = await adapterOf(env); await a.shutdown(); cases.push(['ADAPTER_CLOSED', await a.startBackup(), lab]); }
  for (const [code, r, lab] of cases) {
    ok(r.code === code && !r.started && r.outcome === null, code + ' -> ' + r.code);
    ok(lab.acquires === 0 && lab.prepares === 0 && lab.opens === 0, code + ': I/O happened');
    ok(code === 'RESTART_REQUIRED' ? r.errorClass === 'uncertain' : r.errorClass === 'permanent', code + ' class ' + r.errorClass);
    ok(!r.manualRetry, code + ' suggests a retry');
  }
  ok(!existsSync(recordPath(env)), 'a refusal wrote a record');
});

// ---------- P4-03 one owner ----------
await check('P4-03 one owner: a second backup and a scan are refused; versions, generations and close are refused during the session', async () => {
  const env = await newEnv();
  const seen = {};
  const attempt = async (name, fn) => { try { await fn(); seen[name] = 'allowed'; } catch (e) { seen[name] = e instanceof M.SessionAdmission.SessionRejectedError ? 'busy' : 'other:' + e.message; } };
  let second = null; let scan = null; let held = null; let foreignEnd = null;
  const onIndex = async (p) => {
    const cat = lab.lc.catalog;
    held = cat.sessionOperationHeld();
    foreignEnd = [cat.endSessionOperation(lab.tokens[0] + 1), cat.endSessionOperation(0), cat.sessionOperationHeld()];
    second = await a.startBackup();
    scan = await a.startScan();
    await attempt('assignVersions', () => cat.assignVersions(lab.g.gid, LOCAL, lab.g.mfiles));
    await attempt('beginGeneration', () => cat.beginGeneration({ generationId: 'intruder', epoch: 999, folderId: FOLDER, root: env.sources, grantSnapshot: '{}', itemCount: 1 }));
    await attempt('discardGeneration', () => cat.discardGeneration(lab.g.gid, 'intruder'));
    await attempt('requestBudget', () => cat.requestBudget(lab.g.published, undefined, LOCAL));
    await attempt('close', () => cat.close());
    await downloadAll(p);
  };
  const { a, lab } = await adapterOf(env, { peer: { onIndex } });
  const r = await a.startBackup();
  ok(held === true, 'the catalog was not held by the session when the Index left');
  ok(JSON.stringify(foreignEnd) === '[false,false,true]', 'a foreign token ended the session operation: ' + JSON.stringify(foreignEnd));
  ok(second && second.code === 'ALREADY_RUNNING' && second.errorClass === 'busy' && !second.started, 'second backup ' + (second && second.code));
  ok(scan && scan.issueCode === 'ALREADY_RUNNING', 'a scan ran during the backup: ' + (scan && scan.issueCode));
  for (const k of ['assignVersions', 'beginGeneration', 'discardGeneration', 'requestBudget', 'close']) ok(seen[k] === 'busy', k + ' during the session: ' + seen[k]);
  ok(lab.acquires === 1 && lab.prepares === 1 && lab.opens === 1 && lab.runs === 1, 'more than one session ran');
  ok(r.started && r.errorClass === 'none' && r.ownershipReleased && !lockKept(), 'the session itself ' + r.code);
  await withCatalog(env, (c) => generation(env, c, [['item-c', 'c.bin', 1000]]));   // after the session the catalog works again
  const g = gate();
  const { a: b, lab: lab2 } = await adapterOf(env, { platform: { scanGate: g } });
  const sp = b.startScan(); await flush();
  const during = await b.startBackup();
  g.open(); await sp;
  ok(during.code === 'ALREADY_RUNNING' && lab2.acquires === 0, 'a backup started during a scan: ' + during.code);
});

await check('B4 cancellation during acquire prevents preparation', async () => {
  const env = await newEnv(), g = gate(); const { a, lab } = await adapterOf(env, { acquireGate: g });
  const pending = a.startBackup(); while (lab.lc === null) await flush();
  ok(a.cancel('cancel-acquire'), 'cancellation refused'); g.open(); const r = await pending;
  ok(r.code === 'CANCELLED' && lab.prepares === 0 && lab.opens === 0 && r.ownershipReleased && !lockKept(), 'work continued after cancellation ' + r.code);
});

if (ONLY.startsWith('B4-RED')) {
  await isolated('B4-RED active scan must exclude identity mutation', async () => {
    const env=await newEnv(), gateScan=gate(), {a}=await adapterOf(env,{platform:{scanGate:gateScan}});
    const owner=M.ProcessOwner.getOrCreateProcessOwner(), ability=owner.attachAbility();
    ok(owner.checked(owner.beginVerification(ability)),'owner init');
    const pending=a.startScan(); await flush();
    const mutation=owner.tryBegin(ability,'IDENTITY_WRITE');
    gateScan.open(); await pending;
    if (mutation.token !== undefined) owner.end(mutation.token,'CERTAIN');
    ok(mutation.token === undefined,'identity mutation admitted during scan');
  });
}

await isolated('B13 borrowed initialization cancellation and reuse', async () => {
  const owner=M.ProcessOwner.getOrCreateProcessOwner(),ability=owner.attachAbility(),envelope=new M.OperationEnvelope.OperationEnvelope(owner,ability,()=>{});
  const g=gate();let opens=0,schemas=0,closes=0;
  const platform={...platformOf(),async openCatalog(){opens++;await g.p;return {isUncertain:()=>false,async schemaVersion(){schemas++;return '2'},async close(){closes++}}}};
  const a=new TrustedSyncAdapter(platform,'inbound',undefined,undefined,undefined,{envelope,identities:{},peers:{},localName:'phone'});
  ok(!(await a.initialize()).ok && opens===0,'unguarded init admitted');
  const t=envelope.begin('INITIALIZE',()=>{},[a]).ticket,p=a.initializeBorrowed(t);await flush();envelope.requestCancel(t);g.open();ok(!(await p).ok && schemas===0,'cancelled init read schema');ok(envelope.finish(t,'CERTAIN'),'init did not finish');
  const t2=envelope.begin('INITIALIZE',()=>{},[a]).ticket;ok((await a.initializeBorrowed(t2)).ok && opens===1 && schemas===1,'recheck reopened catalog');ok(envelope.finish(t2,'CERTAIN'),'recheck finish');await a.shutdown();ok(closes===1,'catalog not closed');
});
for (const kind of ['none','corrupt','interrupted','unreadable','uncertain','restored']) {
  await isolated('C1 history without backup ports '+kind, async () => {
    let reads=0;const run=BS.BackupRun.begin('generation-old','c'.repeat(32));if(kind==='restored')run.finish({outcome:'uncertain',code:'LINK_UNCERTAIN',indexSent:true,indexAttempted:true,requestsServed:1,bytesServed:7,responsesAttempted:2,restartRequired:true});const record=run.encode();
    const history={async read(){reads++;if(kind==='unreadable')throw Error('denied');if(kind==='uncertain')throw new FsUncertainError('read','unknown');return kind==='none'?null:kind==='corrupt'?'bad':record},async write(){throw Error('unexpected history write')}};
    const a=new TrustedSyncAdapter(platformOf(),'history',undefined,undefined,undefined,undefined,history);
    const terminal=await a.initialize();ok(a.backupHistoryState()===kind,'wrong history class '+a.backupHistoryState());
    ok(terminal.restartRequired===(kind==='uncertain'),'history caused wrong current quarantine');
    ok((await a.startBackup()).code===(kind==='uncertain'?'RESTART_REQUIRED':'BACKUP_DISABLED'),'history authorized sending');
    if(kind!=='uncertain'){await a.initialize();ok(reads===1,'history reread');await a.shutdown();}
  });
}
await isolated('C1 late historical read cannot replace current outcome', async () => {
  const g=gate(),old=BS.BackupRun.begin('generation-old','c'.repeat(32));
  const fresh=BS.BackupRun.begin('generation-new','d'.repeat(32));fresh.finish({outcome:'refused',code:'TEST',indexSent:false,indexAttempted:false,requestsServed:0,bytesServed:0,responsesAttempted:0,restartRequired:false});
  const history={async read(){await g.p;return old.encode()},async write(){throw Error('unexpected write')}};
  const a=new TrustedSyncAdapter(platformOf(),'history',undefined,undefined,undefined,undefined,history),p=a.initialize();await flush();
  // An independently completed real coordinator owns the newer outcome.
  const co=new BC.BackupCoordinator({records:{async read(){return fresh.encode()},async write(){} }});await co.restore();a.backup=co;
  g.open();await p;ok(a.lastBackup()===co.lastOutcome() && a.lastBackup().code==='TEST','late history replaced current result');await a.shutdown();
});
await isolated('B41 protected scan cancels and drains', async () => {
  const env=await newEnv(), owner=M.ProcessOwner.getOrCreateProcessOwner(), ability=owner.attachAbility(); ok(owner.checked(owner.beginVerification(ability)),'owner ready');
  const envelope=new M.OperationEnvelope.OperationEnvelope(owner,ability,()=>{}), scanGate=gate(); let handle;
  const identities={},peers={};globalThis.__b4Compose=async (i,p,n,e,t)=>{ok(i===identities && p===peers && e===envelope && e.authorized(t,'READ_CONFIG'),'borrowed config');return {code:'',config:CONFIG};};
  const {a}=await adapterOf(env,{ownership:{envelope,identities,peers,localName:'phone'},platform:{scanGate,onScanHandle:h=>handle=h}});
  const pending=a.startScan();while(!handle)await flush();
  ok(owner.tryBegin(ability,'IDENTITY_WRITE').token===undefined,'concurrent identity mutation');
  ok((await a.startBackup()).code==='ALREADY_RUNNING','backup overlapped scan');
  const closing=owner.detachAbility(ability);ok(closing && handle.cancelled,'native scan cancellation not delivered');
  const next=owner.attachAbility();let ended=false;const drain=envelope.drain().then(v=>{ended=true;return v});await flush();ok(!ended && owner.beginVerification(next)===undefined,'owner released early');
  scanGate.open();const r=await pending;ok(!r.ok,'cancelled scan succeeded');ok(await drain,'certain scan did not drain');ok(owner.finishClosing(closing),'teardown');
});
await isolated('B41 shutdown waits for borrowed config', async () => {
  const env=await newEnv(), owner=M.ProcessOwner.getOrCreateProcessOwner(), ability=owner.attachAbility();ok(owner.checked(owner.beginVerification(ability)),'owner ready');
  const envelope=new M.OperationEnvelope.OperationEnvelope(owner,ability,()=>{}), g=gate();let started=false, sessions=0;
  globalThis.__b4Compose=async()=>{started=true;await g.p;return {code:'',config:CONFIG}};
  const {a}=await adapterOf(env,{ownership:{envelope,identities:{},peers:{},localName:'phone'},platform:{onScanHandle:()=>sessions++}});
  const pending=a.startScan();while(!started)await flush();let done=false;const shutdown=a.shutdown().then(()=>done=true);await flush();ok(!done && owner.snapshot().operationActive,'shutdown closed early');
  g.open();const r=await pending;await shutdown;ok(!r.ok && sessions===0 && a.snapshot().state==='CLOSED' && !owner.snapshot().operationActive,'shutdown failed');
});
for (const backup of [false,true]) {
  await isolated('B4 immediate owner cancellation prevents config ' + backup, async () => {
    const env=await newEnv(),owner=M.ProcessOwner.getOrCreateProcessOwner(),ability=owner.attachAbility();ok(owner.checked(owner.beginVerification(ability)),'owner ready');
    const envelope=new M.OperationEnvelope.OperationEnvelope(owner,ability,()=>{});let calls=0;globalThis.__b4Compose=async()=>{calls++;return {code:'',config:CONFIG}};
    const {a,lab}=await adapterOf(env,{ownership:{envelope,identities:{},peers:{},localName:'phone'}});
    const pending=backup?a.startBackup():a.startScan();ok(a.cancel('user'),'cancel refused');const r=await pending;
    ok(calls===0 && lab.acquires===0 && !owner.snapshot().operationActive && (backup?!r.started:!r.ok),'immediate cancel allowed effect');
  });
}
await isolated('B41 synchronous shutdown in config waits for scan', async () => {
  const env=await newEnv(), owner=M.ProcessOwner.getOrCreateProcessOwner(), ability=owner.attachAbility();ok(owner.checked(owner.beginVerification(ability)),'owner ready');
  const envelope=new M.OperationEnvelope.OperationEnvelope(owner,ability,()=>{}),g=gate();let shutdown,started=false,finished=false;
  const {a}=await adapterOf(env,{ownership:{envelope,identities:{},peers:{},localName:'phone'}});
  globalThis.__b4Compose=async()=>{shutdown=a.shutdown().then(()=>finished=true);started=true;await g.p;return {code:'',config:CONFIG}};
  const pending=a.startScan();while(!started)await flush();await flush();ok(!finished && owner.snapshot().operationActive,'shutdown closed while config running');
  g.open();await pending;await shutdown;ok(a.snapshot().state==='CLOSED' && !owner.snapshot().operationActive,'shutdown did not finish');
});
await isolated('B42 shutdown waits for borrowed backup config', async () => {
  const env=await newEnv(), owner=M.ProcessOwner.getOrCreateProcessOwner(), ability=owner.attachAbility();ok(owner.checked(owner.beginVerification(ability)),'owner ready');
  const envelope=new M.OperationEnvelope.OperationEnvelope(owner,ability,()=>{}), g=gate();let started=false,done=false;
  globalThis.__b4Compose=async()=>{started=true;await g.p;return {code:'',config:CONFIG}};
  const {a,lab}=await adapterOf(env,{ownership:{envelope,identities:{},peers:{},localName:'phone'}});
  const pending=a.startBackup();while(!started)await flush();const closing=a.shutdown().then(()=>{done=true});await flush();
  ok(!done && owner.snapshot().operationActive,'shutdown released backup config');g.open();const r=await pending;await closing;
  ok(!r.started && lab.acquires===0 && a.snapshot().state==='CLOSED' && !owner.snapshot().operationActive,'late backup started after shutdown');
});
await isolated('B41 failed scan diagnostics retain handle', async () => {
  const env=await newEnv(),owner=M.ProcessOwner.getOrCreateProcessOwner(),ability=owner.attachAbility();ok(owner.checked(owner.beginVerification(ability)),'owner ready');
  const envelope=new M.OperationEnvelope.OperationEnvelope(owner,ability,()=>{});let handle;globalThis.__b4Compose=async()=>({code:'',config:CONFIG});
  const {a}=await adapterOf(env,{ownership:{envelope,identities:{},peers:{},localName:'phone'},platform:{scanDiagnosticsThrow:true,onScanHandle:h=>handle=h}});
  const r=await a.startScan();ok(!r.ok && r.restartRequired && a.retainedScan===handle && owner.snapshot().state==='QUARANTINED','failed diagnostics dropped handle');
});
await isolated('B41 uncertain scan retains owner', async () => {
  const env=await newEnv(), owner=M.ProcessOwner.getOrCreateProcessOwner(), ability=owner.attachAbility();ok(owner.checked(owner.beginVerification(ability)),'owner ready');
  const envelope=new M.OperationEnvelope.OperationEnvelope(owner,ability,()=>{});globalThis.__b4Compose=async()=>({code:'',config:CONFIG});
  const {a}=await adapterOf(env,{ownership:{envelope,identities:{},peers:{},localName:'phone'},platform:{scanUncertain:true}});
  let closes=0;a.catalog.close=async()=>{closes++};const r=await a.startScan();ok(!r.ok && owner.snapshot().state==='QUARANTINED' && envelope.retainedCount()>=3 && a.retainedScan,'uncertain scan released owner');
  await a.shutdown();ok(closes===0 && a.catalog && a.retainedScan && a.snapshot().state==='DEGRADED_QUARANTINE','uncertain shutdown released references');
});

if (process.env.H013_P4_REAL_CONFIG === '1') {
  await isolated('B41-real protected adapter uses actual borrowed stores and config', async () => {
    const env=await newEnv(), owner=M.ProcessOwner.getOrCreateProcessOwner(), ability=owner.attachAbility();ok(owner.checked(owner.beginVerification(ability)),'owner ready');
    const envelope=new M.OperationEnvelope.OperationEnvelope(owner,ability,()=>{}), scanGate=gate();let config;
    const cert='-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----';
    const idFile={async read(){return JSON.stringify({v:1,certPem:cert,keyPem:'key'})},async write(){throw Error('write')},async remove(){throw Error('remove')}};
    const runner={async run(_effect,work){try{return {certain:true,ok:true,value:await work()}}catch(error){return {certain:true,ok:false,error}}}};
    const ids=new M.IdentityStore.IdentityStore(idFile,async()=>LOCAL,async()=>'',async()=>({certPem:cert,keyPem:'key'}),{envelope,runner});
    const peerText=JSON.stringify({v:1,deviceId:M.DeviceId.formatDeviceId(PIN),address:'peer.test',port:22000,folder:FOLDER,name:'Peer',certPem:cert});
    const fake={async read(){return peerText},async write(){throw Error('write')},async remove(){throw Error('remove')}};
    const peerPort={owns:e=>e===envelope,async readPeer(t){const c=envelope.beginNative(t,'READ_CONFIG');if(!c)throw Error('no permission');envelope.nativeFinished(t,c,'CERTAIN');return {certain:true,ok:true,value:peerText}},async digestPeer(t){const c=envelope.beginNative(t,'DIGEST_IDENTITY');if(!c)throw Error('no permission');envelope.nativeFinished(t,c,'CERTAIN');return {certain:true,ok:true,value:PIN}},async writePeer(){throw Error('unexpected')},async removePeer(){throw Error('unexpected')}};
    const peers=new M.PeerStore.PeerStore(fake,async()=>PIN,{envelope,port:peerPort});
    const {a}=await adapterOf(env,{ownership:{envelope,identities:ids,peers,localName:'Phone'},platform:{scanGate,onScanConfig:c=>config=c}});
    const pending=a.startScan();while(!config)await flush();
    ok(config.address==='peer.test' && config.folder===FOLDER && Buffer.from(config.peerDigest).equals(Buffer.from(PIN)),'inconsistent config');
    ok(owner.tryBegin(ability,'IDENTITY_WRITE').token===undefined,'concurrent mutation');
    scanGate.open();ok((await pending).ok && !owner.snapshot().operationActive,'scan not ended');
  });
  await isolated('B41-real owner cancellation during identity read prevents scan', async () => {
    const env=await newEnv(), owner=M.ProcessOwner.getOrCreateProcessOwner(), ability=owner.attachAbility();ok(owner.checked(owner.beginVerification(ability)),'owner ready');
    const envelope=new M.OperationEnvelope.OperationEnvelope(owner,ability,()=>{}), g=gate();let reading=false,sessions=0;
    const file={async read(){reading=true;await g.p;return undefined},async write(){throw Error('write')},async remove(){throw Error('remove')}};
    const runner={async run(_effect,work){try{return {certain:true,ok:true,value:await work()}}catch(error){return {certain:true,ok:false,error}}}};
    const ids=new M.IdentityStore.IdentityStore(file,async()=>LOCAL,async()=>'',async()=>({certPem:'',keyPem:''}),{envelope,runner});
    const peers=new M.PeerStore.PeerStore(file,async()=>PIN,{envelope,port:{owns:e=>e===envelope}});
    const {a}=await adapterOf(env,{ownership:{envelope,identities:ids,peers,localName:'Phone'},platform:{onScanHandle:()=>sessions++}});
    const pending=a.startScan();while(!reading)await flush();ok(owner.onBackground(ability,'UNKNOWN'),'background');g.open();const r=await pending;
    ok(!r.ok && sessions===0 && !owner.snapshot().operationActive && owner.snapshot().state==='CHECKING','late config started scan');
  });

}

await isolated('B43 catalog bootstrap failure with uncertain close retains lease', async () => {
  const env=await newEnv(), proto=M.CatalogStore.NativeCatalogStore.prototype, close=proto.close;
  proto.close=async()=>{throw Error('close failed')};let error;
  try {await BC.acquireBackupLifecycle(env.ctx,env.dbName,{async readTargets(){throw Error('bootstrap failed')}})}catch(e){error=e}finally{proto.close=close}
  ok(error instanceof M.TransactionBoundary.CatalogUncertainError && LifecycleLease.hasRetained(),'uncertain bootstrap released lease');
});
await check('B43 cancellation before transaction commit rolls back', async () => {
  let body=0,commits=0,rollbacks=0,cancelled=false;
  const driver={async open(){return {}},async commit(){commits++},async rollback(){rollbacks++}};
  let error;try{await M.TransactionBoundary.runCatalogTransaction(driver,async()=>{body++;cancelled=true;return 'value'},()=>{throw Error('unexpected quarantine')},()=>{if(cancelled)throw Error('cancelled')})}catch(e){error=e}
  ok(error && error.message==='cancelled' && body===1 && commits===0 && rollbacks===1,'transaction committed after cancellation');
});
await check('B43 cancellation during history restore prevents lease acquisition', async () => {
  const g=gate();let reading=false,acquires=0;
  const ports={records:{async read(){reading=true;await g.p;return null},async write(){throw Error('write')}},async acquire(){acquires++;throw Error('acquire')},async prepare(){throw Error('prepare')},async open(){throw Error('open')},async newSessionId(){return 'x'}};
  const co=new BC.BackupCoordinator(ports),pending=co.start(CONFIG);while(!reading)await flush();ok(co.cancel('user'),'cancel refused');g.open();const r=await pending;
  ok(r.code==='CANCELLED' && acquires===0,'lease acquired after cancellation');
});
await isolated('B43 unexpected coordinator failure retains lifecycle references', async () => {
  const env=await newEnv(),lab=labPorts(env),co=new BC.BackupCoordinator(lab.ports);
  co.runOnce=async()=>{const lc=await lab.ports.acquire(CONFIG);co.activeLifecycle=lc;throw Error('unexpected')};
  const r=await co.start(CONFIG);ok(r.restartRequired && co.retainedLifecycle===lab.lc && LifecycleLease.hasRetained(),'unexpected failure released lifecycle');
});
// ---------- P4-04 cancel ----------
if (ONLY.startsWith('B1-ABORT-RED')) {
  await isolated('B1-ABORT-RED failed abort never starts session', async () => {
    const env=await newEnv(),lab=labPorts(env),g=gate();let opened=false,runs=0;
    const open=lab.ports.open;lab.ports.open=async(...args)=>{const s=await open(...args);opened=true;await g.p;return {run:async()=>{runs++;return await s.run()},abort:()=>{throw Error('abort failed')},release:()=>s.release()}};
    const co=new BC.BackupCoordinator(lab.ports),pending=co.start(CONFIG);let done=false;pending.then(()=>{done=true});while(!opened&&!done)await flush();ok(opened,'open not reached');ok(co.cancel('user'),'cancel refused');g.open();const r=await pending;
    ok(runs===0 && !r.started && r.restartRequired && LifecycleLease.hasRetained(),'failed abort started session or released lease: '+runs);
  });
}
await check('P4-04 cancel: before the network nothing is sent and the lifecycle ends for real; during the session the abort decides', async () => {
  const env = await newEnv();
  const g = gate();
  const { a, lab } = await adapterOf(env, { prepareGate: g });
  const p = a.startBackup(); await flush();
  ok(a.cancel('user') === true && a.snapshot().state === 'CANCELLING', 'cancel during prepare not accepted: ' + a.snapshot().state);
  g.open();
  const r = await p;
  ok(r.code === 'CANCELLED' && r.errorClass === 'cancelled' && r.manualRetry && !r.started && lab.opens === 0, 'cancel before the network ' + r.code + '/' + lab.opens);
  ok(!existsSync(recordPath(env)) && a.lastBackup() === null, 'a cancel before the session operation wrote a record');
  ok(r.ownershipReleased && !lab.lc.lease.validFor(env.files) && !lockKept(), 'the lifecycle of a cancelled start was not ended');
  ok(a.snapshot().state === 'FAILED' && a.snapshot().issueCode === 'CANCELLED', 'adapter ' + a.snapshot().state);
  let cancelled = false;
  const env2 = await newEnv();
  const { a: b, lab: lab2 } = await adapterOf(env2, { peer: { onIndex: async () => { b.onBackground(); cancelled = true; } } });
  const r2 = await b.startBackup();
  ok(cancelled && r2.started && r2.outcome.verdict === 'partial_aborted' && r2.code === 'ABORTED', 'cancel during the session ' + r2.code);
  ok(r2.errorClass === 'cancelled' && r2.outcome.published === 'yes' && lab2.runs === 1 && lab2.opens === 1, 'class or a retry after the cancel');
  ok(/\nphase terminal\n/.test(readFileSync(recordPath(env2), 'utf8')), 'no terminal record after the cancel');
  ok(r2.ownershipReleased && !r2.restartRequired && lab2.released.join() === 'true' && !lockKept(), 'a certain abort did not release for real');
  ok(b.cancel('again') === false, 'a cancel after the end was accepted');
  m05(r, 'P4-04'); m05(r2, 'P4-04b');
});

// ---------- P4-05 late completion ----------
await check('P4-05 a late completion never changes the issued verdict or its record', async () => {
  const env = await newEnv();
  const { a, lab } = await adapterOf(env);
  const r = await a.startBackup();
  const disk = readFileSync(recordPath(env), 'utf8');
  const before = [r.outcome.verdict, r.outcome.code, claims(r.outcome), r.outcome.handedBlocks].join('|');
  lab.result.outcome = 'uncertain'; lab.result.requestsServed = 999; lab.result.indexSent = false;
  lab.responder.abort('late');
  let again = false; try { await lab.responder.release(); } catch (e) { again = true; }
  ok(again, 'the session lease could be handed back twice');
  ok(a.cancel('late') === false, 'a late cancel was accepted');
  await flush();
  ok([r.outcome.verdict, r.outcome.code, claims(r.outcome), r.outcome.handedBlocks].join('|') === before, 'the issued outcome changed');
  ok(a.lastBackup() === r.outcome && readFileSync(recordPath(env), 'utf8') === disk, 'the record or the last outcome changed');
  ok(a.snapshot().state === 'READY', 'the adapter moved after a late event: ' + a.snapshot().state);
  const env2 = await newEnv();
  let down = null;
  const { a: b } = await adapterOf(env2, { peer: { onIndex: async () => { down = b.shutdown(); } } });
  const r2 = await b.startBackup();
  await down;
  ok(r2.outcome !== null && r2.outcome.verdict === 'partial_aborted' && r2.code === 'ABORTED', 'shutdown during the session ' + r2.code);
  ok(b.snapshot().state === 'CLOSED', 'state after shutdown ' + b.snapshot().state);
  ok(/\nphase terminal\n/.test(readFileSync(recordPath(env2), 'utf8')) && !lockKept(), 'shutdown left no terminal record or a lease');
});

// ---------- P4-06 / P4-M03 certain persistence failures (before the rename) ----------
await check('P4-06 a record write failing before the rename is certain: refused before the network, old record intact, lifecycle ended', async () => {
  const env = await newEnv();
  const old = 'old record bytes\n';
  writeFileSync(recordPath(env), old);   // corrupt but present: it is shown as corrupt and may be replaced
  const { a, lab } = await adapterOf(env);
  failOnce('write', (p) => p.endsWith('.record.tmp'));
  const r = await a.startBackup();
  ok(r.code === 'STATUS_PERSIST_FAILED' && !r.started && r.errorClass === 'permanent', 'initial failure ' + r.code);
  ok(lab.opens === 0 && lab.peer === null, 'the network was touched without a record');
  ok(readFileSync(recordPath(env), 'utf8') === old, 'the record changed although the write failed before the rename');
  ok(r.ownershipReleased && !lab.lc.lease.validFor(env.files) && !lockKept() && !r.restartRequired && a.snapshot().state === 'FAILED',
    'a certain failure must end the lifecycle and not quarantine');
  m05(r, 'P4-06');
  // the terminal record fails before its rename: the outcome is issued, the disk keeps the open record
  const env2 = await newEnv();
  const { a: b, lab: lab2 } = await adapterOf(env2, { peer: { onIndex: async (p) => { failOnce('write', (x) => x.endsWith('.record.tmp')); await downloadAll(p); } } });
  const r2 = await b.startBackup();
  ok(r2.started && r2.outcome.verdict === 'offered_parts_handed_over' && !r2.recordPersisted, 'terminal failure ' + r2.code + ' persisted=' + r2.recordPersisted);
  const restored = BS.restoreAfterRestart(readFileSync(recordPath(env2), 'utf8'));
  ok(restored.verdict === 'interrupted' && restored.code === 'PROCESS_ENDED', 'the disk claims more than the open record: ' + restored.verdict);
  ok(r2.ownershipReleased && lab2.released.join() === 'true' && !lockKept(), 'a certain end with a failed record keeps ownership');
});

// ---------- P4-07 restart (a real second process) ----------
await check('P4-07 restart: the record of a killed process is restored as interrupted; nothing starts by itself', async () => {
  const root = join(temp, 'restart-env');
  const child = spawn(process.execPath, [THIS_FILE], { env: { ...process.env, H013_P4_CHILD: root, H013_CORE_SOURCE_DIR: coreDir }, stdio: 'ignore' });
  const exited = new Promise((r) => child.on('exit', (code, s) => r(s ?? ('exit ' + code))));
  const rec = join(root, 'files', BR.BACKUP_RECORD_NAME);
  let seen = false;
  for (let i = 0; i < 300 && !seen; i++) { await new Promise((r) => setTimeout(r, 50)); seen = existsSync(rec) && /\nphase open\n/.test(readFileSync(rec, 'utf8')); }
  await new Promise((r) => setTimeout(r, 300));
  child.kill('SIGKILL');
  const sig = await exited;
  ok(seen && sig === 'SIGKILL', 'precondition: an open record and a killed child (' + seen + '/' + sig + ')');
  const env = await newEnv(root, 'outbound-restart.db');
  const { a, lab } = await adapterOf(env);
  await flush(); await new Promise((r) => setTimeout(r, 100));
  const last = a.lastBackup();
  ok(last !== null && last.verdict === 'interrupted' && last.code === 'PROCESS_ENDED' && last.restored, 'restored ' + (last && last.verdict));
  ok(claims(last) === 'unknown,unknown,not_claimed,not_claimed', 'restored claims ' + claims(last));
  ok(lab.acquires === 0 && a.snapshot().state === 'READY' && !a.snapshot().restartRequired, 'a backup started by itself or a quarantine');
  const r = await a.startBackup();
  ok(r.started && r.errorClass === 'none' && r.ownershipReleased, 'a manual start after the restart ' + r.code);
});

await check('P4-08 restored records: missing, empty, oversized, unreadable, uncertain; an uncertain history never quarantines', async () => {
  const env = await newEnv();
  { const { a } = await adapterOf(env); ok(a.lastBackup() === null, 'a missing record'); }
  writeFileSync(recordPath(env), '');
  { const { a } = await adapterOf(env); ok(a.lastBackup() && a.lastBackup().code === 'RECORD_CORRUPT', 'an empty record (P3-M01)'); }
  writeFileSync(recordPath(env), 'x'.repeat(70000));
  { const { a } = await adapterOf(env); ok(a.lastBackup() && a.lastBackup().code === 'RECORD_CORRUPT', 'an oversized record'); }
  writeFileSync(recordPath(env), Buffer.from([0xff, 0xfe, 0x0a]));
  { const { a } = await adapterOf(env); ok(a.lastBackup() && a.lastBackup().code === 'RECORD_CORRUPT', 'a record that is not UTF-8'); }
  const run = BS.BackupRun.begin('generation-old', 'c'.repeat(32));
  run.finish({ outcome: 'uncertain', code: 'LINK_UNCERTAIN', indexSent: true, indexAttempted: true, requestsServed: 1, bytesServed: 7,
    responsesAttempted: 2, restartRequired: true });
  writeFileSync(recordPath(env), run.encode());
  { const { a, lab } = await adapterOf(env);
    const l = a.lastBackup();
    ok(l.verdict === 'uncertain' && l.restartRequiredAtIssue && !l.restartRequired && !l.handedExact, 'history ' + l.verdict);
    ok(a.snapshot().state === 'READY' && !a.snapshot().restartRequired && lab.acquires === 0, 'the history quarantined the new process'); }
  const unreadable = { read: async () => { throw new Error('EACCES'); }, write: async () => { throw new Error('must not write'); } };
  { const { a, lab } = await adapterOf(env, { records: unreadable });
    const r = await a.startBackup();
    ok(r.code === 'STATUS_UNREADABLE' && !r.started && lab.acquires === 0, 'unreadable record ' + r.code); }
  const uncertain = { read: async () => { throw new FsUncertainError('read', 'uncertain'); }, write: async () => { } };
  { const { a, lab } = await adapterOf(env, { records: uncertain });
    ok(a.snapshot().state === 'DEGRADED_QUARANTINE' && a.snapshot().restartRequired, 'uncertain read ' + a.snapshot().state);
    const r = await a.startBackup();
    ok(r.code === 'RESTART_REQUIRED' && lab.acquires === 0 && !r.manualRetry, 'started after an uncertain read'); }
});

// ---------- P4-09 classes and F3 ----------
await check('P4-09 classes: permanent never retried, network only by hand, uncertain only after a restart; one start, one session', async () => {
  ok(BC.AUTOMATIC_RETRY === false, 'automatic retry');
  const table = [
    ['refused', 'CONFIG_INVALID', 'permanent'], ['refused', 'PEER_ENCRYPTED', 'permanent'], ['refused', 'VERSION_STATE_LOST', 'permanent'],
    ['failed', 'OPEN_PIN_MISMATCH', 'permanent'], ['failed', 'OPEN_CONFIG_INVALID', 'permanent'], ['failed', 'OPEN_TLS_VERSION', 'permanent'],
    ['failed', 'OPEN_CONNECT_FAILED', 'network'], ['failed', 'TIMEOUT', 'network'], ['failed', 'PEER_CLOSED', 'network'],
    ['partial_aborted', 'PEER_GONE', 'network'], ['uncertain', 'LINK_UNCERTAIN', 'uncertain'], ['partial_aborted', 'ABORTED', 'cancelled'],
    ['failed', 'SOMETHING_NEW', 'permanent'], ['offered_nothing_requested', 'IDLE', 'none'],
  ];
  for (const [v, c, k] of table) ok(BC.classOfOutcome(v, c) === k, v + '/' + c + ' -> ' + BC.classOfOutcome(v, c));
  ok(!BC.manualRetryAllowed('permanent') && !BC.manualRetryAllowed('uncertain') && BC.manualRetryAllowed('network'), 'manual retry table');
  const env = await newEnv();
  const { a, lab } = await adapterOf(env, { peer: { der: new Uint8Array(Buffer.from('another-certificate')) } });
  const r = await a.startBackup();
  ok(r.code === 'OPEN_PIN_MISMATCH' && r.errorClass === 'permanent' && !r.manualRetry, 'pin mismatch ' + r.code + '/' + r.errorClass);
  ok(a.snapshot().issueCode === 'TLS_REJECTED' && a.snapshot().state === 'FAILED', 'pin mismatch diagnostic ' + a.snapshot().issueCode);
  ok(lab.peer.connects === 1 && lab.runs === 1 && r.outcome.published === 'no' && r.ownershipReleased && !lockKept(), 'retried, published or kept');
  const { a: b, lab: lab2 } = await adapterOf(env, { peer: { connectError: new Error('refused') } });
  const r2 = await b.startBackup();
  ok(r2.errorClass === 'network' && r2.manualRetry && lab2.peer.connects === 1 && lab2.runs === 1, 'network ' + r2.code + '/' + r2.errorClass);
  ok(b.snapshot().issueCode === 'NETWORK_FAILED', 'network diagnostic ' + b.snapshot().issueCode);
});

await check('P4-10 F3: a rejected TLS pin is only a typed error, never a word in a message', async () => {
  const env = await newEnv();
  const codeOf = async (err) => { const { a } = await adapterOf(env, { platform: { scanError: err }, noPorts: true }); await a.startScan(); return a.snapshot().issueCode; };
  for (const m of ['spinning disk', 'shipping list', 'pin mismatch', 'server certificate rejected', 'TLS version']) {
    const c = await codeOf(new Error(m));
    ok(c !== 'TLS_REJECTED', JSON.stringify(m) + ' was classified as a rejected pin');
  }
  ok(typeof PeerTlsRejectedError === 'function', 'no typed TLS rejection error exists');
  ok(await codeOf(new PeerTlsRejectedError('PIN_MISMATCH')) === 'TLS_REJECTED', 'the typed pin rejection');
  ok(await codeOf(new PeerTlsRejectedError('TLS_VERSION')) === 'TLS_REJECTED', 'the typed TLS version rejection');
  const src = readFileSync(join(coreDir, 'SyncSession.ets'), 'utf8');
  ok(src.includes("throw new PeerTlsRejectedError('PIN_MISMATCH')") && src.includes("throw new PeerTlsRejectedError('TLS_VERSION')"), 'the inbound session does not throw the typed error');
});

await check('P4-11 version_state_lost and version_epoch_exhausted keep their own stable codes, permanent, nothing published', async () => {
  const env = await newEnv();
  const { a, lab } = await adapterOf(env, { afterPrepare: async (e) => {
    writeFileSync(anchorPath(e), readFileSync(anchorPath(e), 'utf8').replace(/ (\d+) committed\n/, (m, n) => ' ' + (Number(n) + 5) + ' committed\n'));
  } });
  const r = await a.startBackup();
  ok(r.started && r.code === 'VERSION_STATE_LOST' && r.outcome.verdict === 'refused' && r.errorClass === 'permanent', 'state lost ' + r.code);
  ok(r.outcome.published === 'no' && lab.peer.indexes.length === 0 && r.ownershipReleased && !lockKept(), 'an Index left or ownership kept');
  const env2 = await newEnv();
  await withCatalog(env2, (c) => generation(env2, c, [['item-a', 'a.bin', 1000]]));
  const db = new DatabaseSync(join(env2.files, env2.dbName)); try { db.exec('UPDATE version_state SET last_epoch=' + MAX_EPOCH); } finally { db.close(); }
  writeFileSync(anchorPath(env2), readFileSync(anchorPath(env2), 'utf8').replace(/ 1 committed\n/, ' ' + MAX_EPOCH + ' committed\n'));
  const { a: b, lab: lab2 } = await adapterOf(env2);
  const r2 = await b.startBackup();
  ok(r2.code === 'VERSION_EPOCH_EXHAUSTED' && !r2.started && r2.errorClass === 'permanent' && !r2.manualRetry, 'epoch exhausted ' + r2.code);
  ok(lab2.opens === 0 && !existsSync(recordPath(env2)) && r2.ownershipReleased && !lockKept(), 'a session, a record or a lease after the refusal');
});

await check('P4-12 the gates stay: without labRun (the production flag) nothing is published or connected', async () => {
  const env = await newEnv();
  const { a, lab } = await adapterOf(env, { cfg: { labRun: false } });
  const r = await a.startBackup();
  ok(r.code === 'PUBLICATION_DISABLED' && r.outcome.verdict === 'refused' && lab.peer.connects === 0, 'the production flag ' + r.code);
  ok(r.ownershipReleased && lab.released.join() === 'true' && !lockKept(), 'a certain refusal kept ownership');
});

// ---------- P4-14 / P4-M04 the configuration window ----------
await check('P4-14 while the configuration is composed: cancel, background, shutdown and a new quarantine end the start before any effect', async () => {
  const env = await newEnv();
  const run = async (act, platform = {}) => {
    const g = gate();
    const plat = { ...platform };
    const { a, lab } = await adapterOf(env, { noConfig: true, platform: plat, configSource: async () => { await g.p; return { code: 'OK', config: CONFIG }; } });
    const p = a.startBackup(); await flush();
    ok(a.snapshot().busy, act + ': not busy while composing');
    const second = await a.startBackup();
    ok(second.code === 'ALREADY_RUNNING', act + ': a second start while composing ' + second.code);
    let down = null;
    if (act === 'cancel') ok(a.cancel('user') === true, 'cancel while composing was refused');
    if (act === 'background') a.onBackground();
    if (act === 'shutdown') down = a.shutdown();
    if (act === 'quarantine') plat.quarantined = true;
    g.open();
    const r = await p; if (down) await down;
    ok(lab.acquires === 0 && lab.prepares === 0 && !existsSync(recordPath(env)), act + ': an effect after the configuration');
    m05(r, act);
    return { r, a };
  };
  { const { r, a } = await run('cancel'); ok(r.code === 'CANCELLED' && r.errorClass === 'cancelled' && a.snapshot().issueCode === 'CANCELLED', 'cancel ' + r.code); }
  { const { r } = await run('background'); ok(r.code === 'CANCELLED', 'background ' + r.code); }
  { const { r, a } = await run('shutdown'); ok(r.code === 'ADAPTER_CLOSED' && a.snapshot().state === 'CLOSED', 'shutdown ' + r.code + ' ' + a.snapshot().state); }
  { const { r, a } = await run('quarantine');
    ok(r.code === 'RESTART_REQUIRED' && r.restartRequired && !r.manualRetry && a.snapshot().state === 'DEGRADED_QUARANTINE', 'quarantine ' + r.code); }
});

// ---------- P4-15 / P51-M05 a cancellation request is never shown as a finished cancellation ----------
await check('P4-15 P51-M05 a cancellation request is CANCELLING until the start has really ended (configuration window and prepare)', async () => {
  const env = await newEnv();
  {
    const g = gate();
    const { a } = await adapterOf(env, { noConfig: true, configSource: async () => { await g.p; return { code: 'OK', config: CONFIG }; } });
    const p = a.startBackup(); await flush();
    ok(a.cancel('user') === true, 'cancel while composing was refused');
    ok(a.snapshot().state === 'CANCELLING', 'state while the configuration is still composed: ' + a.snapshot().state);
    g.open();
    const r = await p;
    ok(r.code === 'CANCELLED' && r.errorClass === 'cancelled' && a.snapshot().state === 'FAILED', 'after the window ' + r.code + ' ' + a.snapshot().state);
  }
  {
    const g = gate();
    const { a, lab } = await adapterOf(env, {});
    const real = lab.ports.prepare; let entered = false;
    lab.ports.prepare = async (...x) => { entered = true; await g.p; return real(...x); };
    const p = a.startBackup(); let settled = false; p.then(() => { settled = true; });
    for (let i = 0; i < 200 && !entered; i++) await flush();
    ok(entered, 'the start did not reach prepare');
    ok(a.cancel('user') === true, 'cancel during prepare was refused');
    await flush();
    ok(!settled && a.snapshot().state === 'CANCELLING' && a.snapshot().busy, 'during prepare: ' + a.snapshot().state + ' settled=' + settled);
    g.open();
    const r = await p;
    ok(r.code === 'CANCELLED' && r.errorClass === 'cancelled' && r.manualRetry && a.snapshot().state === 'FAILED' && !a.snapshot().busy,
      'after prepare ' + r.code + '/' + r.errorClass + ' ' + a.snapshot().state);
  }
});

// ---------- uncertain ends: each alone in a child process (they retain the lease by design) ----------
await isolated('P4-13a an uncertain initial record (FS) keeps everything: lease retained, operation held, quarantine', async () => {
  const env = await newEnv();
  const store = new BR.BackupRecordFile(env.files);
  let n = 0;
  const records = { read: () => store.read(), write: async (t) => { if (++n === 1) throw new FsUncertainError('write', 'uncertain'); return store.write(t); } };
  // P4-M05: a second start that arrives while the lease is being retained finds the coordinator quarantined and still running
  let second = null;
  const { a, lab } = await adapterOf(env, { records, afterAcquire: (lc) => {
    const real = lc.lease.finish.bind(lc.lease);
    lc.lease.finish = async (u) => { if (u && second === null) second = await co.start(CONFIG); return real(u); };
  } });
  const co = a.backup;
  const r = await a.startBackup();
  ok(second !== null && second.code === 'ALREADY_RUNNING' && second.restartRequired, 'precondition: a busy start in the quarantined window ' + (second && second.code));
  m05(second, 'P4-13a second');
  ok(r.code === 'STATUS_UNCERTAIN' && r.errorClass === 'uncertain' && r.restartRequired && !r.manualRetry && !r.started && lab.opens === 0, 'uncertain record ' + r.code);
  ok(lab.lc.catalog.sessionOperationHeld() && lockKept() && !r.ownershipReleased, 'released under uncertainty');
  ok(a.snapshot().state === 'DEGRADED_QUARANTINE', 'adapter ' + a.snapshot().state);
  const again = await a.startBackup(); const scan = await a.startScan();
  ok(again.code === 'RESTART_REQUIRED' && !again.manualRetry && scan.issueCode === 'RESTART_REQUIRED' && lab.acquires === 1, 'something ran after the quarantine');
});

await isolated('P4-13b an unsettled Index write: published unknown, nothing released, the real release is never called', async () => {
  const env = await newEnv();
  const { a, lab } = await adapterOf(env, { cfg: { sendMs: 300, closeMs: 300 },
    peer: { sendHook: (p) => (p.frames.length >= 1 && p.helloSeen ? new Promise(() => { }) : undefined), onIndex: downloadAll } });
  const r = await a.startBackup();
  ok(r.started && r.outcome.published === 'unknown', 'an unsettled Index write: ' + r.outcome.published + ' ' + r.code);
  ok(lab.result.indexAttempted === true && lab.result.indexSent === false, 'precondition');
  ok(r.restartRequired && !r.manualRetry && r.errorClass === 'uncertain' && !r.ownershipReleased, 'released ' + r.code);
  ok(lab.lc.catalog.sessionOperationHeld() && lockKept() && lab.releases === 0, 'the operation or the lease was released');
  ok(a.snapshot().state === 'DEGRADED_QUARANTINE', 'adapter ' + a.snapshot().state);
});

await isolated('P4-13c the real Responder.release() fails (lock close fails): not released, quarantine', async () => {
  const env = await newEnv();
  const { a, lab } = await adapterOf(env, { peer: { onIndex: async (p) => { await downloadAll(p); failOnce('close', (x) => x.endsWith('.hs-lifecycle.lock')); } } });
  const r = await a.startBackup();
  ok(r.started && r.outcome.verdict === 'offered_parts_handed_over' && lab.released.join() === 'false', 'precondition: a served session whose release failed ' + lab.released);
  ok(!r.ownershipReleased && r.restartRequired && !r.manualRetry && r.errorClass === 'uncertain' && lockKept(), 'an unconfirmed release ' + r.code);
  ok(a.snapshot().state === 'DEGRADED_QUARANTINE' && r.outcome.verdict === 'offered_parts_handed_over', 'the verdict or the quarantine');
});

await isolated('P4-13d P4-M03 the rename of the initial record fails: uncertain, no network, no claim about the old record', async () => {
  const env = await newEnv();
  const { a, lab } = await adapterOf(env);
  failOnce('rename', (x) => x.endsWith('.record.tmp'));
  const r = await a.startBackup();
  ok(r.code === 'STATUS_UNCERTAIN' && r.errorClass === 'uncertain' && r.restartRequired && !r.manualRetry && lab.opens === 0, 'rename ' + r.code);
  ok(lockKept() && lab.lc.catalog.sessionOperationHeld(), 'released after an uncertain rename');
});

await isolated('P4-13e P4-M03 the directory fsync after the rename fails: uncertain; the old record did NOT survive', async () => {
  const env = await newEnv();
  const old = 'old record bytes\n';
  writeFileSync(recordPath(env), old);
  const { a, lab } = await adapterOf(env, { afterPrepare: async () => { failOnce('fsync', (x) => x === env.files); } });
  const r = await a.startBackup();
  ok(r.code === 'STATUS_UNCERTAIN' && r.errorClass === 'uncertain' && r.restartRequired && !r.manualRetry && lab.opens === 0, 'dir fsync ' + r.code);
  ok(readFileSync(recordPath(env), 'utf8') !== old, 'precondition: the rename had replaced the old record');
  ok(lockKept() && lab.lc.catalog.sessionOperationHeld(), 'released after an uncertain directory fsync');
});

await isolated('P4-13f P4-M03 the terminal record rename fails: the outcome stands, nothing persisted is claimed, quarantine', async () => {
  const env = await newEnv();
  const { a, lab } = await adapterOf(env, { peer: { onIndex: async (p) => { failOnce('rename', (x) => x.endsWith('.record.tmp')); await downloadAll(p); } } });
  const r = await a.startBackup();
  ok(r.started && r.outcome.verdict === 'offered_parts_handed_over' && !r.recordPersisted, 'terminal rename ' + r.code);
  ok(r.errorClass === 'uncertain' && r.restartRequired && !r.manualRetry && !r.ownershipReleased && lockKept() && lab.releases === 0, 'released ' + r.code);
});

await isolated('P4-13g P4-M02/M05 a cancelled start whose catalog close fails: quarantine, and no manual retry', async () => {
  const env = await newEnv();
  const g = gate();
  const { a, lab } = await adapterOf(env, { prepareGate: g, afterAcquire: (lc) => { lc.catalog.close = async () => { throw new Error('injected catalog close failure'); }; } });
  const p = a.startBackup(); await flush();
  a.cancel('user'); g.open();
  const r = await p;
  ok(r.code === 'CANCELLED' && !r.started && lab.opens === 0, 'precondition: cancelled before the network ' + r.code);
  ok(!r.ownershipReleased && r.restartRequired && !r.manualRetry && r.errorClass === 'uncertain' && lockKept(), 'an unconfirmed close was accepted');
  ok(a.snapshot().state === 'DEGRADED_QUARANTINE', 'adapter ' + a.snapshot().state);
});

await isolated('P4-13h P4-M02 a certain refusal whose session operation does not end: quarantine', async () => {
  const env = await newEnv();
  const store = new BR.BackupRecordFile(env.files);
  const records = { read: () => store.read(), write: async () => { throw new BC.BackupRecordWriteError('temporary'); } };
  // the operation really ends, but the end is not confirmed: only the confirmation may decide (the close alone would pass)
  const { a, lab } = await adapterOf(env, { records, afterAcquire: (lc) => {
    const real = lc.catalog.endSessionOperation.bind(lc.catalog);
    lc.catalog.endSessionOperation = (t) => { real(t); return false; };
  } });
  const r = await a.startBackup();
  ok(r.code === 'STATUS_PERSIST_FAILED' && !r.started && lab.opens === 0, 'precondition ' + r.code);
  ok(!lab.lc.catalog.sessionOperationHeld(), 'precondition: the operation itself ended');
  ok(!r.ownershipReleased && r.restartRequired && !r.manualRetry && r.errorClass === 'uncertain' && lockKept(), 'an unconfirmed end was accepted');
});

await isolated('P4-13i P4-M02 the lease of a refused start is not released for real: quarantine', async () => {
  const env = await newEnv();
  const { a, lab } = await adapterOf(env, { prepareGate: { p: Promise.resolve() } });
  // the version gate refuses in prepare: no session; the lease close then fails
  lab.ports.prepare = async () => { lab.prepares++; failOnce('close', (x) => x.endsWith('.hs-lifecycle.lock'));
    throw new OutboundBlockedError('version_epoch_exhausted', 'injected'); };
  const r = await a.startBackup();
  ok(r.code === 'VERSION_EPOCH_EXHAUSTED' && !r.started, 'precondition ' + r.code);
  ok(!r.ownershipReleased && r.restartRequired && !r.manualRetry && r.errorClass === 'uncertain' && lockKept(), 'an unconfirmed lease end was accepted');
});

for(const kind of ['INITIALIZE','STATUS','VERIFY_GRANT','PEER_READ','IDENTITY_READ','IDENTITY_WRITE','PAIR','ENROLL','REMOVE_PEER','SCAN','BACKUP','CHOOSE','FORGET_KNOWN','FORGET_CURRENT']) {
 await isolated('D2-B D1-08 '+kind,async()=>{
  const owner=M.ProcessOwner.getOrCreateProcessOwner(),ability=owner.attachAbility();ok(owner.checked(owner.beginVerification(ability)),'verification');
  const envelope=new M.OperationEnvelope.OperationEnvelope(owner,ability,()=>{});let opens=0,reads=0;
  const platform={...platformOf(),async openCatalog(){opens++;return {isUncertain:()=>false,async schemaVersion(){return '1'},async close(){}}}};
  const history={async read(){reads++;return null},async write(){}};
  const adapter=new TrustedSyncAdapter(platform,'inbound.db',undefined,undefined,undefined,{envelope,identities:{},peers:{},localName:'phone'},history);
  const ticket=envelope.begin(kind,()=>{},[]).ticket;ok(ticket,'operation denied');const result=await adapter.initializeBorrowed(ticket);
  if(kind==='INITIALIZE')ok(result.ok && opens===1 && reads===1,'initialize rejected');else ok(!result.ok && opens===0 && reads===0,'non-initialize admitted '+kind);
 });
}

if (process.env.H013_P4_REAL_CATALOG === '1') for(const mode of ['lease','get','schema','ddl','version','between']) {
 await isolated('D2-B D1-04 '+mode,async()=>{
  const env=await newEnv(),owner=M.ProcessOwner.getOrCreateProcessOwner(),ability=owner.attachAbility();ok(owner.checked(owner.beginVerification(ability)),'verification');
  const envelope=new M.OperationEnvelope.OperationEnvelope(owner,ability,()=>{}),platform=new M.TrustedSyncAdapter.NativeAdapterPlatform(env.ctx);
  const adapter=new TrustedSyncAdapter(platform,'inbound.db',undefined,undefined,undefined,{envelope,identities:{},peers:{},localName:'phone'});
  const dbStore=M.__arkdata.relationalStore,get=dbStore.getRdbStore,g=gate(),nativeOpen=fileIo.open;let paused=false,cancelled=false,later=0;
  fileIo.open=async(...a)=>{const f=await nativeOpen(...a);if(mode==='lease'&&String(a[0]).endsWith('.hs-lifecycle.lock')){paused=true;await g.p}return f};
  dbStore.getRdbStore=async(...args)=>{const db=await get(...args),create=db.createTransaction.bind(db),exec=db.executeSql.bind(db);
   db.executeSql=async(...a)=>{if(cancelled)later++;const result=await exec(...a);if(mode==='schema'&&!paused){paused=true;await g.p}return result};
   db.createTransaction=async(...a)=>{if(cancelled)later++;const tx=await create(...a),execute=tx.execute.bind(tx),query=tx.querySql.bind(tx),commit=tx.commit.bind(tx);
    tx.commit=async()=>{const result=await commit();if(mode==='between'&&!paused){paused=true;await g.p}return result};
    tx.execute=async(sql,...rest)=>{if(cancelled)later++;const result=await execute(sql,...rest);if(mode==='ddl'&&!paused && /^CREATE/i.test(sql.trim())){paused=true;await g.p}return result};
    tx.querySql=async(sql,...rest)=>{if(cancelled)later++;const result=await query(sql,...rest);if(mode==='version'&&!paused && sql.includes('SELECT value FROM schema_meta')){paused=true;await g.p}return result};return tx};
   if(mode==='get'){paused=true;await g.p}return db};
  try{const t=envelope.begin('INITIALIZE',()=>{},[]).ticket,p=adapter.initializeBorrowed(t);while(!paused)await flush();cancelled=true;ok(envelope.requestCancel(t),'cancel refused');g.open();const r=await p;ok(!r.ok && later===0,'database effects after cancellation '+later);ok(envelope.finish(t,'CERTAIN'),'finish');}finally{dbStore.getRdbStore=get;fileIo.open=nativeOpen}
 });
}

if (process.env.H013_P4_REAL_CATALOG === '1') await isolated('D2-B D1-04 normal initialisation inverse',async()=>{
 const env=await newEnv(),owner=M.ProcessOwner.getOrCreateProcessOwner(),ability=owner.attachAbility();ok(owner.checked(owner.beginVerification(ability)),'verification');
 const envelope=new M.OperationEnvelope.OperationEnvelope(owner,ability,()=>{}),platform=new M.TrustedSyncAdapter.NativeAdapterPlatform(env.ctx);
 const adapter=new TrustedSyncAdapter(platform,'inbound.db',undefined,undefined,undefined,{envelope,identities:{},peers:{},localName:'phone'});
 const ticket=envelope.begin('INITIALIZE',()=>{},[]).ticket,result=await adapter.initializeBorrowed(ticket);ok(result.ok,'normal initialisation refused '+result.code);ok(envelope.finish(ticket,'CERTAIN'),'finish');await adapter.shutdown();ok(!adapter.snapshot().restartRequired,'normal close quarantined');
});

for(const denied of ['READ_HISTORY','OPEN_CATALOG']) await isolated('D2-B D1-08 deny '+denied,async()=>{
 const owner=M.ProcessOwner.getOrCreateProcessOwner(),ability=owner.attachAbility();ok(owner.checked(owner.beginVerification(ability)),'verification');
 const envelope=new M.OperationEnvelope.OperationEnvelope(owner,ability,()=>{});let reads=0,opens=0;
 const platform={...platformOf(),async openCatalog(){opens++;return {isUncertain:()=>false,async schemaVersion(){return '1'},async close(){}}}};
 const history={async read(){reads++;return null},async write(){}};
 const adapter=new TrustedSyncAdapter(platform,'inbound.db',undefined,undefined,undefined,{envelope,identities:{},peers:{},localName:'phone'},history);
 const ticket=envelope.begin('INITIALIZE',()=>{},[]).ticket,authorized=envelope.authorizedFor.bind(envelope);
 envelope.authorizedFor=(t,kind,effect)=>effect===denied?false:authorized(t,kind,effect);
 const result=await adapter.initializeBorrowed(ticket);ok(!result.ok,'denied effect accepted');ok(opens===0&&reads===0,'denied effect executed');
});

await isolated('D2-B D1-08 restore history needs permission',async()=>{
 const env=await newEnv(),owner=M.ProcessOwner.getOrCreateProcessOwner(),ability=owner.attachAbility();ok(owner.checked(owner.beginVerification(ability)),'verification');
 const envelope=new M.OperationEnvelope.OperationEnvelope(owner,ability,()=>{});let reads=0,opened=false;
 const platform={...platformOf(),async openCatalog(){opened=true;return {isUncertain:()=>false,async schemaVersion(){return '1'},async close(){}}}};
 const lab=labPorts(env,{records:{async read(){reads++;return null},async write(){}}});
 const adapter=new TrustedSyncAdapter(platform,'inbound.db',undefined,undefined,lab.ports,{envelope,identities:{},peers:{},localName:'phone'});
 const ticket=envelope.begin('INITIALIZE',()=>{},[]).ticket,authorized=envelope.authorizedFor.bind(envelope);
 envelope.authorizedFor=(t,kind,effect)=>effect==='READ_HISTORY'&&opened?false:authorized(t,kind,effect);
 const result=await adapter.initializeBorrowed(ticket);ok(!result.ok && reads===0,'history read after permission denied');
});

await isolated('D2-B D1-08 cancel during history access',async()=>{
 const env=await newEnv(),owner=M.ProcessOwner.getOrCreateProcessOwner(),ability=owner.attachAbility();ok(owner.checked(owner.beginVerification(ability)),'verification');
 const envelope=new M.OperationEnvelope.OperationEnvelope(owner,ability,()=>{}),g=gate(),access=fileIo.access,stat=fileIo.stat;let paused=false,cancelled=false,later=0;
 const path=join(env.files,'backup-status.record');writeFileSync(path,'x');
 fileIo.access=async p=>{const r=await access(p);if(p===path){paused=true;await g.p}return r};fileIo.stat=async(...a)=>{if(cancelled)later++;return await stat(...a)};
 const platform={...platformOf(),async openCatalog(){throw Error('catalog must not open')}};
 const adapter=new TrustedSyncAdapter(platform,'inbound.db',undefined,undefined,undefined,{envelope,identities:{},peers:{},localName:'phone'},new BR.BackupRecordFile(env.files));
 try {const ticket=envelope.begin('INITIALIZE',()=>{},[]).ticket,p=adapter.initializeBorrowed(ticket);while(!paused)await flush();cancelled=true;ok(envelope.requestCancel(ticket),'cancel');g.open();const r=await p;ok(!r.ok&&later===0,'history I/O after cancellation: '+later);ok(envelope.finish(ticket,'CERTAIN'),'finish');}finally{fileIo.access=access;fileIo.stat=stat}
});

await isolated('D2-B-final checkpoint before transaction open',async()=>{
 let opens=0,rollbacks=0,quarantines=0;const cancelled=Error('cancelled');
 const driver={async open(){opens++;return {}},async commit(){},async rollback(){rollbacks++}};
 let error;try{await M.TransactionBoundary.runCatalogTransaction(driver,async()=>{},()=>{quarantines++},()=>{throw cancelled})}catch(e){error=e}
 ok(error===cancelled&&opens===0&&rollbacks===0&&quarantines===0,'transaction started or refusal quarantined');
});

await isolated('D2-B-final rollback and uncertain commit',async()=>{
 let rollback=0,quarantine=0,commits=0,checks=0;const cancelled=Error('cancelled');
 const d={async open(){return {}},async rollback(){rollback++},async commit(){commits++;throw Error('unknown commit')}};
 let error;try{await M.TransactionBoundary.runCatalogTransaction(d,async()=>{},()=>{quarantine++},()=>{if(++checks===2)throw cancelled})}catch(e){error=e}
 ok(error===cancelled&&rollback===1&&commits===0&&quarantine===0,'cancel did not rollback safely');
 try{await M.TransactionBoundary.runCatalogTransaction(d,async()=>{},()=>{quarantine++})}catch(e){error=e}
 ok(error instanceof M.TransactionBoundary.CatalogUncertainError&&error.stage==='commit'&&quarantine===1&&rollback===1&&commits===1,'commit uncertainty or rollback wrong');
});

await isolated('D2-D D1-07 preserve live result on manual readiness',async()=>{
 const env=await newEnv(),owner=M.ProcessOwner.getOrCreateProcessOwner(),ability=owner.attachAbility();ok(owner.checked(owner.beginVerification(ability)),'verification');
 const envelope=new M.OperationEnvelope.OperationEnvelope(owner,ability,()=>{});let writes=0;const actual=new BR.BackupRecordFile(env.files);
 const records={async read(){return await actual.read()},async write(text){writes++;if(writes===2)throw new BC.BackupRecordWriteError('terminal');await actual.write(text)}};
 globalThis.__b4Compose=async()=>({code:'',config:CONFIG});
 const {a}=await adapterOf(env,{records,ownership:{envelope,identities:{},peers:{},localName:'phone'},peer:{onIndex:downloadAll}});
 const result=await a.startBackup();ok(result.started && !result.recordPersisted && result.outcome!==null && writes===2,'terminal failure precondition');
 const outcome=result.outcome,expected=claims(outcome);const t=envelope.begin('INITIALIZE',()=>{},[]).ticket;ok(t,'manual initialization denied');
 const check=await a.initializeBorrowed(t);ok(envelope.finish(t,'CERTAIN'),'finish');ok(check.ok,'recheck failed');
 ok(a.lastBackup()===outcome&&claims(a.lastBackup())===expected,'live outcome replaced by stored history');
 const child=spawnSync(process.execPath,[THIS_FILE],{env:{...process.env,H013_P4_ISOLATED:'D2-D D1-07 restart',D2D_HISTORY_ROOT:env.root},encoding:'utf8',timeout:120000});ok(child.status===0,'restart did not restore initial record: '+child.stdout+child.stderr);
});

if (ISOLATED === 'D2-D D1-07 restart') await isolated('D2-D D1-07 restart',async()=>{
 const env=await newEnv(process.env.D2D_HISTORY_ROOT);const fresh=new BC.BackupCoordinator({records:new BR.BackupRecordFile(env.files)});await fresh.restore();
 const value=fresh.lastOutcome();ok(value && value.verdict==='interrupted' && claims(value)==='unknown,unknown,not_claimed,not_claimed','unexpected restarted history');
});

const failed = results.filter((r) => !r.ok).length;
console.log('\nP4 backup adapter (host): passed=' + (results.length - failed) + ' failed=' + failed + (unhandled ? ' unhandled=' + unhandled : ''));
process.exit(failed === 0 ? 0 : 1);
