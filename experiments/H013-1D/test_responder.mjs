// Host checks of H013.2 E-D: Responder (D1-D9, R-D1..R-D9, R08, R09, R10, R21, T6) over the real ArkTS sources.
// Real: Responder, PinnedTlsTransport, PeerLink, SendCatalog (node:sqlite runs the real DDL), VerifiedStaging, GenerationGuard, codecs.
// Fake: the TLS socket (a scripted Syncthing-like peer at the TlsPort seam), file IO and SQLite are Node shims.
// NOT a proof of native behaviour and NOT interoperability with Syncthing (that is E-E).
// usage: node experiments/H013-1D/test_responder.mjs   (H013_CORE_SOURCE_DIR=<ets dir> is used by the mutation check)
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, openSync, closeSync, writeSync, utimesSync, statSync, truncateSync, unlinkSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { loadModules } from './outbound_host_env.mjs';

const here = fileURLToPath(new URL('.', import.meta.url));
const repo = resolve(here, '../..');
const coreDir = process.env.H013_CORE_SOURCE_DIR ? resolve(process.env.H013_CORE_SOURCE_DIR) : join(repo, 'app/core/src/main/ets');
const temp = mkdtempSync(join(tmpdir(), 'h013-responder-'));
let unhandled = 0;
process.on('unhandledRejection', () => { unhandled++; });

const CORE = ['BepCodec', 'IndexCodec', 'FsBoundary', 'CoreLog', 'CatalogDDL', 'CatalogStore', 'TransactionBoundary', 'SessionAdmission',
  'LifecycleLease', 'SafeTree', 'BlockCodec'];
const OUTBOUND = ['ManifestBuilder', 'SourceScanner', 'ContentReader', 'BlockHasher', 'GenerationGuard', 'OutboundGeneration',
  'SandboxAuthorization', 'VerifiedStaging', 'OutboundDDL', 'SendCatalog', 'FrameRules', 'Lz4', 'Wire', 'Deadline', 'MonoTime',
  'PeerLink', 'PinnedTlsTransport', 'Responder', 'ProcessBoot', 'VersionAnchor'];
const files = {};
for (const n of CORE) files[n] = join(coreDir, n + '.ets');
for (const n of OUTBOUND) files[n] = join(coreDir, 'outbound', n + '.ets');
const M = await loadModules(temp, files);
const { fileIo, io } = M.__corefile;
const { Stream, frame, helloFrame, closeBody, clusterBody } = M.BepCodec;
const { decodeIndex, encodeIndex, Writer } = M.IndexCodec;
const { encodeRequest, decodeResponse } = M.BlockCodec;
const { SendCatalog, REQUEST_LIMITS, OutboundBlockedError } = M.SendCatalog;
const { VerifiedStaging, BlockReadError, GRANTED_BLOCK_MAX } = M.VerifiedStaging;
const { SandboxAuthorization } = M.SandboxAuthorization;
const { ContentReader } = M.ContentReader;
const { SourceScanner } = M.SourceScanner;
const { BlockHasher } = M.BlockHasher;
const { ManifestBuilder } = M.ManifestBuilder;
const { GenerationGuard } = M.GenerationGuard;
const { FsBoundary } = M.FsBoundary;
const { LifecycleLease } = M.LifecycleLease;
const { PinnedTlsTransport } = M.PinnedTlsTransport;
const { Responder, responderClusterBody, indexIdOf, RESPONDER_IDLE_MS, RESPONDER_MAX_INVALID } = M.Responder;

let passed = 0; const failures = [];
function ok(c, l) { if (c) passed++; else failures.push(l); }
async function check(name, fn) {
  if (process.env.H013_RESPONDER_ONLY && !name.startsWith(process.env.H013_RESPONDER_ONLY)) return;
  if (process.env.H013_RESPONDER_CASE && process.env.H013_RESPONDER_CASE !== name) return;
  if (!process.env.H013_RESPONDER_CASE) {
    const child=spawnSync(process.execPath,[fileURLToPath(import.meta.url)],{env:{...process.env,H013_RESPONDER_CASE:name},encoding:'utf8',timeout:120000});
    const m=child.stdout.match(/responder \(host\): (\d+)\/(\d+) checks passed/);
    if (m) passed+=Math.max(0,Number(m[1])-1);
    if (child.status!==0) failures.push(name+' child failed: '+child.stdout+child.stderr);
    return;
  }
  try { await fn(); } catch (e) { failures.push(name + ' threw: ' + ((e && e.stack) || e)); }
}
const flush = async () => { for (let i = 0; i < 6; i++) await new Promise((r) => setImmediate(r)); };
const sha = (b) => new Uint8Array(createHash('sha256').update(b).digest());
const hexOf = (b) => Buffer.from(b).toString('hex');

const FOLDER = 'lab-folder';
const BLOCK = 131072;
const DER = new Uint8Array(Buffer.from('fake-der-of-the-pinned-syncthing-peer'));
const PIN = sha(DER);
const LOCAL = new Uint8Array(32).fill(11);
const OUR_HELLO = { deviceName: 'phone', clientName: 'harmony-sync', clientVersion: '0.0.1' };
const PEER_HELLO = helloFrame({ deviceName: 'peer', clientName: 'syncthing', clientVersion: 'v2.1.2' });
const PEER_CLUSTER = clusterBody(PIN, LOCAL, FOLDER, 'Peer', 'Phone', 'Lab');

// ---------- environment and generations ----------
let envCounter = 0; let genCounter = 0;
// the module set an environment uses: the default copy, or a second copy standing for a new process (P1.1, P1-M02)
function kitOf(Mx) {
  return { SandboxAuthorization: Mx.SandboxAuthorization.SandboxAuthorization, LifecycleLease: Mx.LifecycleLease.LifecycleLease,
    ContentReader: Mx.ContentReader.ContentReader, VerifiedStaging: Mx.VerifiedStaging.VerifiedStaging, SendCatalog: Mx.SendCatalog.SendCatalog,
    SourceScanner: Mx.SourceScanner.SourceScanner, BlockHasher: Mx.BlockHasher.BlockHasher, ManifestBuilder: Mx.ManifestBuilder.ManifestBuilder,
    GenerationGuard: Mx.GenerationGuard.GenerationGuard, FsBoundary: Mx.FsBoundary.FsBoundary, PinnedTlsTransport: Mx.PinnedTlsTransport.PinnedTlsTransport,
    Responder: Mx.Responder.Responder };
}
const KIT1 = kitOf(M);
async function newEnv(opt = {}) {
  const K = opt.K ?? KIT1;
  const root = opt.root ?? join(temp, 'env' + (++envCounter));
  const filesDir = join(root, 'files');
  mkdirSync(join(filesDir, 'sources'), { recursive: true });
  mkdirSync(join(filesDir, 'staging'), { recursive: true });
  const ctx = { filesDir };
  const authorization = new K.SandboxAuthorization([filesDir]);
  const lease = await K.LifecycleLease.acquire(filesDir);
  const reader = new K.ContentReader(authorization);
  const staging = new K.VerifiedStaging(authorization, join(filesDir, 'staging'), reader);
  const targets = { async readTargets() { return [{ deviceId: PIN, shortId: 'ABCDEFG', certSha256: PIN, folderId: FOLDER, label: 'lab', localRoot: '.' }]; } };
  const dbName = opt.dbName ?? ('outbound-' + envCounter + '.db');
  const catalog = await K.SendCatalog.open(ctx, dbName, lease, targets);
  return { K, dbName, root, files: filesDir, ctx, authorization, lease, reader, staging, catalog, sources: join(filesDir, 'sources') };
}
async function dispose(env) {
  try { await env.catalog.close(); } catch (e) { }
  try { await env.lease.finish(); } catch (e) { }
}
function writeSource(path, size, salt = 7) {
  const fd = openSync(path, 'w');
  try {
    const bytes = new Uint8Array(size);
    for (let i = 0; i < size; i++) bytes[i] = (i * 31 + Math.floor(i / 509) * 13 + salt) & 0xFF;   // no period of a block size
    writeSync(fd, bytes, 0, size, 0);
  } finally { closeSync(fd); }
}
async function generation(env, specs, opt = {}) {
  const bs = opt.blockSize ?? BLOCK;
  const gid = 'generation-' + (++genCounter);
  const items = [];
  for (const [itemKey, name, size] of specs) {
    const path = join(env.sources, name);
    writeSource(path, size);
    const candidate = { itemKey, name, kind: 'file', sourceUri: path, grant: { grantId: 'grant-' + itemKey, kind: 'sandbox' },
      versionJson: '[{"id":"1","value":"1"}]', sequence: '1' };
    const descriptor = (await new env.K.SourceScanner(env.authorization).scan([candidate], bs))[0];
    const handle = await env.reader.open(descriptor, 'host-first-pass');
    let blocks;
    try { blocks = (await new env.K.BlockHasher(bs).hashPass(handle, descriptor.size)).blocks; } finally { await handle.close(undefined); }
    items.push({ itemKey, name, path, candidate, descriptor, blocks });
  }
  const snapshot = {};
  for (const it of items) snapshot[it.itemKey] = it.candidate.grant.grantId;
  const epoch = genCounter;
  await env.catalog.beginGeneration({ generationId: gid, epoch, folderId: FOLDER, root: env.sources,
    grantSnapshot: JSON.stringify(snapshot), itemCount: items.length });
  for (const it of items) it.record = await env.catalog.stageItem(gid, it.descriptor, it.blocks, env.staging);
  await env.catalog.closeGeneration(gid);
  const mfiles = items.map((it, i) => ({ itemKey: it.itemKey, name: it.name, kind: 'file', size: it.record.size,
    blockSize: it.record.blockSize, blocks: it.record.blocks, mtimeMs: 1700000000000, versionJson: '[{"id":"1","value":"1"}]',
    sequence: String(i + 1), deleted: false, origin: 'staging', stagedSha256: it.record.stagedSha256, grantId: it.record.grantId }));
  // H013.2 P2: the versions are assigned by the catalog for the local device of the responder configuration
  const assigned = await env.catalog.assignVersions(gid, opt.device ?? LOCAL, mfiles);
  for (const f of mfiles) f.versionJson = assigned.find((a) => a.name === f.name).versionJson;
  const manifest = await new env.K.ManifestBuilder().build({ generationId: gid, epoch, folderId: FOLDER, state: 'closed', serveMode: 'staging', files: mfiles });
  await env.catalog.recordManifest(manifest);
  const published = { generationId: gid, epoch, manifestId: manifest.manifestId, folderId: FOLDER };
  const guard = new env.K.GenerationGuard(gid, new env.K.FsBoundary(), env.reader);
  return { gid, items, manifest, published, guard, descriptors: items.map((it) => it.descriptor) };
}

// ---------- the scripted peer at the TlsPort seam ----------
function peerPort(o = {}) {
  const p = { sends: [], frames: [], responses: [], indexes: [], clusters: [], closesSeen: 0, connects: 0, closes: 0, handlers: null,
    stream: new Stream(), helloSeen: false, waiters: [], reqId: 0, hangSends: [], sendCount: 0 };
  p.setHandlers = (m, e, c) => { p.handlers = { m, e, c }; };
  p.clearHandlers = () => { };
  p.connect = async () => { p.connects++; };
  p.protocol = async () => 'TLSv1.3';
  p.remoteCertificateDer = async () => (o.der ?? DER);
  p.deliver = (bytes) => { setImmediate(() => { if (p.handlers) p.handlers.m(bytes); }); };
  p.send = (bytes) => {
    p.sendCount++;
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
      p.deliver(PEER_HELLO); p.deliver(frame(0, o.cluster ?? PEER_CLUSTER));
    }
    let f;
    while ((f = p.stream.nextFrame()) !== null) {
      p.frames.push(f);
      if (f.messageType === 0) p.clusters.push(f.body);
      if (f.messageType === 1) { p.indexes.push(f.body); p.index = decodeIndex(f.body, FOLDER); if (o.onIndex) setImmediate(() => { o.onIndex(p).catch((e) => { p.scriptError = e; }); }); }
      if (f.messageType === 4) { const r = decodeResponse(f.body); p.responses.push(r); const w = p.waiters.shift(); if (w) w(r); }
      if (f.messageType === 7) p.closesSeen++;
    }
  };
  p.nextResponse = () => new Promise((r) => { p.waiters.push(r); });
  p.request = (file, i, over = {}) => {
    const b = file.blocks[i];
    const q = { id: ++p.reqId, folder: FOLDER, name: file.name, offset: b.offset, size: b.size, hash: new Uint8Array(b.hash),
      fromTemporary: false, blockNo: i, ...over };
    p.deliver(frame(3, encodeRequest(q)));
    return q;
  };
  p.ask = async (file, i, over = {}) => { const q = p.request(file, i, over); const r = await p.nextResponse(); return { q, r }; };
  p.peerClose = () => p.deliver(frame(7, closeBody('done')));
  return p;
}
// downloads every block of the index, verifies each SHA-256 independently, then closes
async function downloadAll(p) {
  p.verified = 0; p.bad = 0;
  for (const file of p.index.files) {
    for (let i = 0; i < file.blocks.length; i++) {
      const { r } = await p.ask(file, i);
      if (r.code === 0 && hexOf(sha(r.data)) === hexOf(file.blocks[i].hash)) p.verified++; else p.bad++;
    }
  }
  p.peerClose();
}
function config(o = {}) {
  return { labRun: true, address: '10.0.2.2', port: 22000, connectMs: 2000, localDevice: LOCAL, remoteDevice: PIN,
    folderLabel: 'Lab', localName: 'Phone', peerName: 'Peer', hello: OUR_HELLO, idleMs: 5000, helloMs: 3000, sendMs: 3000,
    closeMs: 2000, blockMs: 5000, maxInvalid: RESPONDER_MAX_INVALID, ...o };
}
function inputOf(env, g, over = {}) {
  return { lease: env.lease, leaseRoot: env.files, catalog: env.catalog, staging: env.staging, guard: g.guard,
    authorization: env.authorization, manifest: g.manifest, published: g.published, sources: g.descriptors, ...over };
}
function responderOf(env, g, port, cfgOver = {}, inOver = {}) {
  const K = env.K ?? KIT1;
  const t = new K.PinnedTlsTransport(port, PIN, async (d) => sha(d));
  return { t, r: new K.Responder(config(cfgOver), inputOf(env, g, inOver), t) };
}
// record every path the filesystem boundary opens (C4: the live source is never opened while serving)
const opened = [];
const realOpen = fileIo.open;
fileIo.open = async (path, mode) => { opened.push(String(path)); return realOpen(path, mode); };

const TWO = [['item-a', 'a.bin', 300000], ['item-b', 'b.bin', 200000]];

// ---------- R10 positive / N01 / D2 / D4 / D7: a whole session ----------
await check('happy', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    let budgets = 0; const realBudget = env.catalog.requestBudget.bind(env.catalog);
    env.catalog.requestBudget = async (x) => { budgets++; return realBudget(x); };
    const port = peerPort({ onIndex: downloadAll });
    const { t, r } = responderOf(env, g, port);
    opened.length = 0;
    const res = await r.run();
    ok(res.outcome === 'served' && res.code === 'PEER_CLOSED', 'r10/a full session is served (' + res.outcome + '/' + res.code + ')');
    ok(port.verified === 5 && port.bad === 0, 'r10/the peer verifies all 5 blocks independently (SHA-256 of the received data)');
    ok(res.requestsServed === 5 && res.bytesServed === 500000 && res.errorResponses === 0, 'r10/served counts (' + res.requestsServed + ', ' + res.bytesServed + ')');
    ok(port.indexes.length === 1 && port.frames.filter((f) => f.messageType === 2).length === 0, 'r21/exactly one Index, never IndexUpdate');
    ok(hexOf(port.indexes[0]) === hexOf(encodeIndex(g.manifest.toFileIndex())), 'r10/the Index is exactly the immutable manifest (wireFileOf)');
    ok(port.index.files.length === 2 && port.index.files.map((f) => f.sequence).sort().join(',') === '1,2', 'n01/the whole manifest, sequences 1..N');
    const firstIndex = port.frames.findIndex((f) => f.messageType === 1);
    const firstCluster = port.frames.findIndex((f) => f.messageType === 0);
    ok(firstCluster === 0 && firstIndex === 1, 'n01/ClusterConfig first, then the Index');
    // our ClusterConfig: send_only, our index id and max sequence, exactly two devices
    const expected = responderClusterBody(LOCAL, PIN, FOLDER, 'Lab', 'Phone', 'Peer', indexIdOf(g.manifest.manifestId), '2');
    ok(hexOf(port.clusters[0]) === hexOf(expected), 'f12/our ClusterConfig is the send_only two-device configuration');
    ok(budgets === 1, 'r-d6/exactly one request budget per session (' + budgets + ')');
    ok(res.verifyStateCalls === 2 + 2 + 5, 'r-d4/verifyState before publication (twice per item) and before every block (' + res.verifyStateCalls + ')');
    const sourcesOpened = opened.filter((p) => p.includes('/sources/'));
    ok(sourcesOpened.length === 0, 'c4/the live source is never opened during the session (' + sourcesOpened.length + ')');
    ok(opened.filter((p) => p.endsWith('.stage')).length === 5, 'd1/each block is read from the verified staging copy (one open per block)');
    ok(res.closeOutcome === 'confirmed' && res.ownershipReleasable && !res.restartRequired, 'd7/confirmed close: ownership releasable, no restart');
    ok(port.closes === 1 && res.pendingNativeOps === 0 && res.readsInFlight === 0, 'd7/the owner closed the socket once, nothing in flight');
    ok(env.staging.readsInFlight() === 0, 'd7/no read in flight after the session');
    await env.catalog.close();
    ok((await r.release()) === true && !LifecycleLease.hasRetained(), 'd7/the lease is released only through release() when releasable');
    let again = false; try { await r.run(); } catch (e) { again = true; } ok(again, 'the responder runs once');
  } finally { await dispose(env); }
});

// ---------- the production flag ----------
await check('flag', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const port = peerPort();
    const { r } = responderOf(env, g, port, { labRun: false });
    const res = await r.run();
    ok(res.outcome === 'refused' && res.code === 'PUBLICATION_DISABLED' && port.connects === 0 && port.sends.length === 0,
      'flag/without labRun nothing is published and the network is never touched');
    ok(res.closeOutcome === 'not_opened' && res.ownershipReleasable, 'flag/the untouched transport reports not_opened');
  } finally { await dispose(env); }
});

// a manifest seen through a seam: same identity, a different index (an encrypted or empty entry cannot be built through ManifestBuilder)
function seamManifest(real, fileIndex, mfiles) {
  return { manifestId: real.manifestId, generationId: real.generationId, epoch: real.epoch, folderId: real.folderId,
    serveMode: real.serveMode, toFileIndex: () => fileIndex, get files() { return mfiles ?? real.files; } };
}
// ---------- R08 AC-ENC, R09 empty, R21 too large: refused before any I/O ----------
await check('r08-r09-r21', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    for (const [label, mutate] of [['encrypted marker', (f) => { f.encrypted = new Uint8Array([1]); }],
      ['encryption trailer', (f) => { f.encryptionTrailerSize = 16; }]]) {
      for (const at of [0, 1]) {
        const idx = g.manifest.toFileIndex(); mutate(idx.files[at]);
        const port = peerPort();
        const { r } = responderOf(env, g, port, {}, { manifest: seamManifest(g.manifest, idx) });
        const res = await r.run();
        ok(res.outcome === 'refused' && res.code === 'ENCRYPTED_ITEM' && port.connects === 0 && !res.indexSent,
          'r08/' + label + ' on entry ' + at + ' refuses the publication before any I/O (' + res.code + ')');
      }
    }
    {
      const port = peerPort();
      const { r } = responderOf(env, g, port, {}, { manifest: seamManifest(g.manifest, { folder: FOLDER, files: [] }, []) });
      const res = await r.run();
      ok(res.outcome === 'refused' && res.code === 'EMPTY_INDEX' && port.connects === 0, 'r09/an empty Index is never sent (' + res.code + ')');
    }
    {
      const big = [];
      for (let i = 0; i < 4000; i++) {
        big.push({ name: 'd/' + String(i).padStart(4, '0') + 'x'.repeat(900), type: 0, size: '0', permissions: 438, modifiedS: '1700000000',
          modifiedNs: 0, modifiedBy: '0', deleted: false, invalid: false, noPermissions: true, version: [{ id: '1', value: '1' }],
          sequence: String(i + 1), blockSize: BLOCK, blocks: [], symlinkTarget: '', encrypted: new Uint8Array(0), encryptionTrailerSize: 0 });
      }
      const mf = big.map((f, i) => ({ itemKey: 'k' + i, name: f.name }));
      const port = peerPort();
      const { r } = responderOf(env, g, port, {}, { manifest: seamManifest(g.manifest, { folder: FOLDER, files: big }, mf) });
      const res = await r.run();
      ok(res.outcome === 'refused' && res.code === 'MANIFEST_TOO_LARGE' && port.connects === 0 && port.sends.length === 0,
        'r21/a manifest above INDEX_MAX is refused before sending, no frame leaves (' + res.code + ')');
    }
    {
      const idx = g.manifest.toFileIndex(); idx.files[1].sequence = '1';
      const port = peerPort();
      const { r } = responderOf(env, g, port, {}, { manifest: seamManifest(g.manifest, idx) });
      const res = await r.run();
      ok(res.code === 'SEQUENCE_INVALID' && port.connects === 0, 'n01/duplicate sequences are refused (' + res.code + ')');
    }
    {
      const port = peerPort();
      const { r } = responderOf(env, g, port, {}, { published: { ...g.published, epoch: g.published.epoch + 1 } });
      const res = await r.run();
      ok(res.code === 'GENERATION_MISMATCH' && port.connects === 0, 'd2/a manifest that is not the published generation is refused');
    }
    {
      const port = peerPort();
      const { r } = responderOf(env, g, port, {}, { sources: [g.descriptors[0]] });
      const res = await r.run();
      ok(res.code === 'SOURCES_MISMATCH' && port.connects === 0, 'd4/descriptors must be exactly the items of the generation');
    }
    {
      const port = peerPort();
      const extra = { ...g.descriptors[0], itemKey: 'item-extra' };
      const { r } = responderOf(env, g, port, {}, { sources: [g.descriptors[0], g.descriptors[1], extra] });
      const res = await r.run();
      ok(res.code === 'SOURCES_MISMATCH' && res.verifyStateCalls === 0 && port.connects === 0, 'd4/an extra descriptor (not an item of the generation) is refused, nothing is verified for it');
    }
    {
      const port = peerPort();
      const forged = { ...g.descriptors[0], grant: { grantId: 'grant-other', kind: 'sandbox' } };
      const { r } = responderOf(env, g, port, {}, { sources: [forged, g.descriptors[1]] });
      const res = await r.run();
      ok(res.code === 'GENERATION_INVALID' && port.connects === 0, 'd4/a descriptor with a grant other than the bound one is refused');
    }
  } finally { await dispose(env); }
});

// ---------- R10 / R-D4: a source change after freezing ----------
await check('r10-before', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const st = statSync(g.items[0].path); utimesSync(g.items[0].path, st.atime, new Date(st.mtimeMs + 5000));
    const port = peerPort();
    const { r } = responderOf(env, g, port);
    const res = await r.run();
    ok(res.outcome === 'refused' && res.code === 'GENERATION_INVALID' && res.generationInvalid && port.connects === 0,
      'r10/a source changed after freezing invalidates the generation before publication (' + res.code + ')');
  } finally { await dispose(env); }
});
await check('r-d4-between-blocks', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const port = peerPort({ onIndex: async (p) => {
      const a = p.index.files.find((f) => f.name === 'a.bin');
      const first = await p.ask(a, 0); p.first = first.r;
      const st = statSync(g.items[0].path); utimesSync(g.items[0].path, st.atime, new Date(st.mtimeMs + 5000));
      p.request(a, 1);
    } });
    const { r } = responderOf(env, g, port);
    const res = await r.run();
    ok(port.first && port.first.code === 0 && port.responses.length === 1, 'r-d4/the block before the change is served, the one after gets no Response');
    ok(res.outcome === 'refused' && res.code === 'GENERATION_INVALID' && res.generationInvalid, 'r-d4/a source identity change between blocks -> refused (' + res.code + ')');
    ok(port.closesSeen === 1 && res.closeOutcome === 'confirmed', 'r-d4/the session ends with our Close');
  } finally { await dispose(env); }
});

// ---------- R-D3: SHA-256 mismatch of the staged copy ----------
await check('r-d3', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const staged = g.items[1].record.stagedPath;
    const port = peerPort({ onIndex: async (p) => {
      const fd = openSync(staged, 'r+'); writeSync(fd, new Uint8Array([0xAA, 0xBB, 0xCC]), 0, 3, 10); closeSync(fd);
      p.request(p.index.files.find((f) => f.name === 'b.bin'), 0);
    } });
    const { r } = responderOf(env, g, port);
    const res = await r.run();
    ok(res.outcome === 'refused' && res.code === 'GENERATION_INVALID' && res.generationInvalid, 'r-d3/hash mismatch -> GENERATION_INVALID (' + res.code + ')');
    ok(port.responses.filter((x) => x.code === 0).length === 0 && res.requestsServed === 0, 'r-d3/no Response with data leaves');
  } finally { await dispose(env); }
});

await check('staging-uncertain', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const port = peerPort({ onIndex: async (p) => { io.failClose = true; p.request(p.index.files[0], 0); } });
    const { r } = responderOf(env, g, port);
    const res = await r.run();
    io.failClose = false;
    ok(res.outcome === 'uncertain' && res.code === 'STAGING_UNCERTAIN' && res.restartRequired && port.responses.length === 0,
      'd6/an uncertain staging read ends the session uncertain, nothing sent (' + res.code + ')');
  } finally { io.failClose = false; await dispose(env); }
});

// ---------- R-D5: a block above 1 MiB never reaches the Index ----------
await check('r-d5', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, [['item-big', 'big.bin', 3000000]], { blockSize: 2097152 });
    let refusal = null;
    try { await env.catalog.requestBudget(g.published); } catch (e) { refusal = e; }
    ok(refusal instanceof OutboundBlockedError && refusal.detail === 'block_size', 'r-d5/requestBudget refuses a generation with a 2 MiB block (' + (refusal && refusal.detail) + ')');
    const port = peerPort();
    const { r } = responderOf(env, g, port);
    const res = await r.run();
    ok(res.outcome === 'refused' && res.code === 'BUDGET_BLOCK_SIZE' && port.connects === 0 && !res.indexSent, 'r-d5/the Index is never sent (' + res.code + ')');
    const g2 = await generation(env, [['item-1m', 'onem.bin', 2500000]], { blockSize: 1048576 });
    const b = await env.catalog.requestBudget(g2.published); b.abort();
    ok(b.generationBytes === 2500000, 'r-d5/1 MiB blocks (the maximum) are admitted');
  } finally { await dispose(env); }
});

// ---------- P1.1 (P1-M02): a generation of an earlier process, refused by the core before the transport is touched ----------
// A second copy of the modules stands for a new process: its own ProcessBoot (another boot id), the same filesDir and catalog file.
// The lab caller adds no guard of its own: the Responder is handed the old generation exactly as a caller would.
await check('p1-stale-generation', async () => {
  const env1 = await newEnv();
  const g = await generation(env1, TWO);
  await dispose(env1);
  const M2 = await loadModules(mkdtempSync(join(tmpdir(), 'h013-responder-p2-')), files);
  const K2 = kitOf(M2);
  const env2 = await newEnv({ K: K2, root: env1.root, dbName: env1.dbName });
  try {
    const port = peerPort({ onIndex: downloadAll });
    const g2view = { ...g, guard: new K2.GenerationGuard(g.gid, new K2.FsBoundary(), env2.reader) };
    const { r } = responderOf(env2, g2view, port);
    const res = await r.run();
    ok(res.outcome === 'refused' && res.code === 'BUDGET_GENERATION_STALE', 'p1m02/an old generation is refused by the core (' + res.outcome + '/' + res.code + ')');
    ok(port.connects === 0 && res.closeOutcome === 'not_opened', 'p1m02/refused before the transport is opened (connects=' + port.connects + ', close=' + res.closeOutcome + ')');
    ok(port.sends.length === 0 && port.sendCount === 0 && !port.helloSeen, 'p1m02/no Hello (no byte at all) is sent');
    ok(!res.indexSent && port.indexes.length === 0 && port.frames.length === 0, 'p1m02/no Index');
    ok(res.requestsServed === 0 && res.bytesServed === 0 && port.responses.length === 0, 'p1m02/no data');
    ok(res.ownershipReleasable && !res.restartRequired, 'p1m02/a refusal leaves the ownership releasable');
    // control: a generation begun by this (new) process is served in full over the same catalog
    const gNew = await generation(env2, [['item-c', 'c.bin', 250000]]);
    const port2 = peerPort({ onIndex: downloadAll });
    const { r: r2 } = responderOf(env2, gNew, port2);
    const res2 = await r2.run();
    ok(res2.outcome === 'served' && port2.verified === 2 && port2.bad === 0, 'p1m02/a generation of the new process is served (' + res2.outcome + '/' + res2.code + ', ' + port2.verified + ')');
  } finally { await dispose(env2); }
});

// H013.2 P2: the Responder publishes only versions whose history the core proves (requestBudget, versionGate); a lost anchor and a
// local device other than the one the versions were assigned for are refused with their own codes before the transport is opened.
await check('p2-version-gate', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const port0 = peerPort({ onIndex: downloadAll });
    const { r: r0 } = responderOf(env, g, port0, { localDevice: new Uint8Array(32).fill(12) });
    const res0 = await r0.run();
    ok(res0.outcome === 'refused' && res0.code === 'VERSION_INVALID', 'p2/another local device is refused (' + res0.outcome + '/' + res0.code + ')');
    ok(port0.connects === 0 && port0.sendCount === 0, 'p2/no transport for another device');
    unlinkSync(join(env.files, env.dbName + '.version-anchor'));
    const port = peerPort({ onIndex: downloadAll });
    const { r } = responderOf(env, g, port);
    const res = await r.run();
    ok(res.outcome === 'refused' && res.code === 'VERSION_STATE_LOST', 'p2/a lost version anchor is refused (' + res.outcome + '/' + res.code + ')');
    ok(port.connects === 0 && res.closeOutcome === 'not_opened' && port.sendCount === 0 && !port.helloSeen, 'p2/refused before the transport is opened');
    ok(!res.indexSent && port.indexes.length === 0 && res.requestsServed === 0 && port.responses.length === 0, 'p2/no Index, no data');
    ok(res.ownershipReleasable && !res.restartRequired, 'p2/a version refusal leaves the ownership releasable');
  } finally { await dispose(env); }
});

// ---------- R07 at the responder: limits and invalid requests ----------
await check('limits', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const port = peerPort({ onIndex: async (p) => {
      for (let round = 0; round < 3; round++) for (const f of p.index.files) for (let i = 0; i < f.blocks.length; i++) {
        const { r } = await p.ask(f, i); if (r.code !== 0) return;
        if (p.closesSeen) return;
      }
    } });
    const ended = new Promise((res) => { port.onEnd = res; });
    const { r } = responderOf(env, g, port);
    const res = await r.run();
    ok(res.outcome === 'refused' && res.code === 'LIMIT_SESSION_BYTES' && res.requestsServed === 10, 'r07/the session-bytes limit ends the session (' + res.code + ', ' + res.requestsServed + ')');
    ok(port.closesSeen === 1, 'r07/our Close is written');
  } finally { await dispose(env); }
});
await check('invalid', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const port = peerPort({ onIndex: async (p) => {
      const a = p.index.files.find((f) => f.name === 'a.bin');
      for (let k = 0; k < 6; k++) {
        const bad = new Uint8Array(a.blocks[0].hash); bad[0] ^= 1;
        p.request(a, 0, { hash: bad });
        const resp = await Promise.race([p.nextResponse(), new Promise((x) => setTimeout(() => x(null), 500))]);
        if (resp === null) return;
      }
    } });
    const { r } = responderOf(env, g, port);
    const res = await r.run();
    ok(res.outcome === 'refused' && res.code === 'INVALID_REQUESTS', 'r07/more than ' + RESPONDER_MAX_INVALID + ' invalid requests end the session (' + res.code + ')');
    ok(port.responses.length === RESPONDER_MAX_INVALID + 1 && port.responses.every((x) => x.code === 3 && x.data.length === 0),
      'r07/each invalid request gets an INVALID_FILE Response without data (' + port.responses.map((x) => x.code).join(',') + ')');
  } finally { await dispose(env); }
});
await check('other-name', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const port = peerPort({ onIndex: async (p) => {
      const a = p.index.files.find((f) => f.name === 'a.bin');
      const { r } = await p.ask(a, 0, { name: 'nope.bin' }); p.got = r; p.peerClose();
    } });
    const { r } = responderOf(env, g, port);
    const res = await r.run();
    ok(port.got && port.got.code === 2 && port.got.data.length === 0 && res.outcome === 'served', 'r06/an unknown name gets NO_SUCH_FILE, the session goes on');
  } finally { await dispose(env); }
});

// ---------- T6: idle; a Ping is not activity ----------
await check('idle', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const port = peerPort({ onIndex: async (p) => {
      for (let i = 0; i < 6; i++) { await new Promise((x) => setTimeout(x, 80)); p.deliver(frame(6, new Uint8Array(0))); }
    } });
    const { r } = responderOf(env, g, port, { idleMs: 300 });
    const t0 = performance.now();
    const res = await r.run();
    const ms = performance.now() - t0;
    ok(res.outcome === 'served' && res.code === 'IDLE' && port.closesSeen === 1, 't6/idle ends the session with a clean Close (' + res.code + ')');
    ok(ms < 1500, 't6/Pings do not extend the idle deadline (' + Math.round(ms) + ' ms)');
    ok(RESPONDER_IDLE_MS === 120000, 't6/the default idle deadline is 120 s');
  } finally { await dispose(env); }
});

// ---------- F12 and the pin ----------
await check('f12', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const dev = (id) => { const w = new Writer(); w.bytes(1, id); w.text(2, 'x'); return w.finish(); };
    const folder = new Writer(); folder.text(1, FOLDER); folder.text(2, 'Lab');
    folder.bytes(16, dev(PIN)); folder.bytes(16, dev(LOCAL)); folder.bytes(16, dev(new Uint8Array(32).fill(99)));
    const cl = new Writer(); cl.bytes(1, folder.finish());
    const port = peerPort({ cluster: cl.finish() });
    const { r } = responderOf(env, g, port);
    const res = await r.run();
    ok(res.outcome === 'refused' && res.code === 'PEER_IDENTITY' && port.indexes.length === 0, 'f12/a third device on the folder -> refused, no Index (' + res.code + ')');
  } finally { await dispose(env); }
});
await check('pin', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const port = peerPort({ der: new Uint8Array(Buffer.from('another certificate')) });
    const { r } = responderOf(env, g, port);
    const res = await r.run();
    ok(res.outcome === 'failed' && res.code === 'OPEN_PIN_MISMATCH' && port.sends.length === 0, 'r03/a foreign certificate: no byte written (' + res.code + ')');
    ok(res.closeOutcome === 'confirmed' && res.ownershipReleasable, 'r03/the refused connection is closed by its owner');
  } finally { await dispose(env); }
});

// ---------- R-D1: readGrantedBlock reads exactly the grant ----------
await check('r-d1', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const budget = await env.catalog.requestBudget(g.published);
    const a = g.items[0];
    const req = (i, over = {}) => ({ id: i + 1, folder: FOLDER, name: a.name, offset: a.blocks[i].offset, size: a.blocks[i].size,
      hash: new Uint8Array(a.blocks[i].hash), fromTemporary: false, blockNo: i, ...over });
    const grant = await env.catalog.authorizeBlock(g.published, req(1), env.authorization, budget);
    const bytes = await env.staging.readGrantedBlock(grant);
    ok(bytes.length === a.blocks[1].size && hexOf(sha(bytes)) === hexOf(a.blocks[1].hash), 'r-d1/the granted block is read exactly');
    bytes[0] ^= 1;
    const again = await env.staging.readGrantedBlock(grant);
    ok(hexOf(sha(again)) === hexOf(a.blocks[1].hash), 'r-d1/the returned bytes are a copy owned by the caller');
    const code = async (gr) => { try { await env.staging.readGrantedBlock(gr); return 'returned'; } catch (e) { return e instanceof BlockReadError ? e.code : 'other:' + e.message; } };
    ok(await code({ ...grant, active: grant.active, stagedPath: a.path }) === 'not_owned', 'r-d1/a foreign path (the live source) is refused before opening');
    ok(await code({ ...grant, active: grant.active, stagedPath: grant.stagedPath.replace(/\.stage$/, '.partial') }) === 'not_owned', 'r-d1/a partial staging object is refused');
    ok(await code({ ...grant, active: grant.active, stagedPath: grant.stagedPath + '/../x.stage' }) === 'not_owned', 'r-d1/a path escape is refused');
    ok(await code({ ...grant, active: grant.active, offset: a.blocks[0].offset }) === 'hash_mismatch', 'r-d1/a foreign offset reads other bytes -> hash mismatch, nothing returned');
    ok(await code({ ...grant, active: grant.active, size: GRANTED_BLOCK_MAX + 1, fileSize: '99999999' }) === 'grant_invalid', 'r-d1/a size above 1 MiB is refused before allocation (and before opening)');
    ok(await code({ ...grant, active: grant.active, offset: '299999', size: 131072 }) === 'grant_invalid', 'r-d1/a span beyond the recorded size is refused');
    ok(await code({ ...grant, active: () => false }) === 'grant_inactive', 'r-d1/an inactive grant is refused before opening');
    let calls = 0;
    ok(await code({ ...grant, active: () => (++calls <= 2) }) === 'ended', 'r-d1/d8: a grant that ends during the read (after the root check) drops the bytes');
    ok(await code(null) === 'grant_invalid', 'r-d1/no grant, no read');
    ok(GRANTED_BLOCK_MAX === REQUEST_LIMITS.maxBlockBytes, 'd1/GRANTED_BLOCK_MAX equals REQUEST_LIMITS.maxBlockBytes');
    // the staged copy changes between grant and read
    const staged = grant.stagedPath;
    const fd = openSync(staged, 'r+'); writeSync(fd, new Uint8Array([1, 2, 3]), 0, 3, 131072 + 5); closeSync(fd);
    ok(await code(grant) === 'hash_mismatch', 'r-d1/a copy changed between grant and read -> hash mismatch');
    truncateSync(staged, 1000);
    ok(await code(grant) === 'size_mismatch', 'r-d1/a copy of another size -> refused');
    io.failClose = true;
    ok(await code(grant) === 'uncertain' && env.staging.readsInFlight() === 0, 'r-d1/d6: a descriptor close that fails makes the read uncertain, no bytes');
    io.failClose = false;
    ok(env.staging.readsInFlight() === 0, 'r-d1/no read left in flight');
    grant.release(); budget.abort();
    ok(await code(grant) === 'grant_inactive', 'r-d1/a released grant reads nothing');
  } finally { await dispose(env); }
});

// ---------- R-D2: the session is interrupted while a block is read ----------
let gate = null;
const realRead = fileIo.read;
fileIo.read = async (fd, buffer, options) => {
  if (gate && String(io.paths.get(fd) || '').endsWith('.stage')) { const g = gate; await g.wait; }
  return realRead(fd, buffer, options);
};
function newGate() { let open; const wait = new Promise((r) => { open = r; }); return { wait, open }; }
await check('r-d2', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    let responder = null;
    const port = peerPort({ onIndex: async (p) => {
      gate = newGate();
      p.request(p.index.files[0], 0);
      await new Promise((x) => setTimeout(x, 100));
      responder.abort('user cancelled');
      await new Promise((x) => setTimeout(x, 600));
      p.closeBeforeStepEnd = p.closesSeen;          // the abort ends the block wait at once: our Close is written while the read still hangs
      const g0 = gate; gate = null; g0.open();
    } });
    const made = responderOf(env, g, port); responder = made.r;
    const res = await responder.run();
    ok(res.outcome === 'partial_aborted' && res.code === 'ABORTED', 'r-d2/an interrupted session ends partial_aborted (' + res.outcome + '/' + res.code + ')');
    ok(port.responses.filter((x) => x.code === 0).length === 0 && res.requestsServed === 0, 'r-d2/the bytes read during the interruption are dropped, no Response');
    ok(res.readsInFlight === 0 && res.ownershipReleasable && !res.restartRequired, 'r-d2/the read finished within the drain: ownership releasable');
    ok(port.closeBeforeStepEnd === 1, 'r-d2/the abort ended the block wait at once (Close before the read ended: ' + port.closeBeforeStepEnd + ')');
  } finally { gate = null; await dispose(env); }
});

// ---------- D9a at the responder: a block step judged by the clock (a monotonic clock that the test can move forward) ----------
function movingClock() { const c = { off: 0 }; c.now = () => performance.now() + c.off; return c; }
await check('d9a-late-step', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const clock = movingClock();
    const port = peerPort({ onIndex: async (p) => {
      gate = newGate();
      p.request(p.index.files[0], 0);
      await new Promise((x) => setTimeout(x, 100));
      clock.off += 10000;                         // the step's timer is "lost": no wake, only the clock moved past its deadline
      const g0 = gate; gate = null; g0.open();    // the read completes after its deadline
    } });
    const t = new PinnedTlsTransport(port, PIN, async (d) => sha(d));
    const r = new Responder(config(), inputOf(env, g), t, clock);
    const res = await r.run();
    ok(res.outcome === 'uncertain' && res.code === 'BLOCK_DEADLINE' && res.restartRequired, 'd9a/a block step completed after its deadline is late -> uncertain (' + res.code + ')');
    ok(port.responses.filter((x) => x.code === 0).length === 0, 'd9a/the late bytes are never sent');
  } finally { gate = null; await dispose(env); }
});
await check('d9b-wake-and-read-in-flight', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const clock = movingClock();
    let responder = null; let held = null;
    const port = peerPort({ onIndex: async (p) => {
      gate = newGate(); held = gate;
      p.request(p.index.files[0], 0);
      await new Promise((x) => setTimeout(x, 100));
      clock.off += 10000;
      responder.checkDeadlines();                 // a supplementary wake decides at once; the read itself stays in flight
    } });
    const t = new PinnedTlsTransport(port, PIN, async (d) => sha(d));
    responder = new Responder(config(), inputOf(env, g), t, clock);
    const t0 = performance.now();
    const res = await responder.run();
    const ms = performance.now() - t0;
    ok(res.outcome === 'uncertain' && res.code === 'BLOCK_DEADLINE', 'd9b/checkDeadlines ends an overdue block wait (' + res.code + ')');
    ok(ms < 4500, 'd9b/decided by the wake, not by the 5 s timer (' + Math.round(ms) + ' ms)');
    ok(res.readsInFlight === 1 && !res.ownershipReleasable && res.restartRequired && res.closeOutcome === 'confirmed',
      'd7/a read still in flight keeps ownership even with a confirmed close (' + res.readsInFlight + ')');
    gate = null; held.open(); await flush(); await new Promise((x) => setTimeout(x, 50));
    ok(env.staging.readsInFlight() === 0 && port.responses.filter((x) => x.code === 0).length === 0, 'd8/the read that finishes later sends nothing');
  } finally { gate = null; await dispose(env); }
});

// ---------- E-D.1 ED-M02: a step still in flight before its read (authorize / verifyState / ensureRoot) keeps ownership ----------
function gateOf() { let open; const p = new Promise((r) => { open = r; }); return { p, open }; }
async function inFlightScenario(name, hook) {
  await check(name, async () => {
    const env = await newEnv();
    try {
      const g = await generation(env, TWO);
      const gate = gateOf();
      let responder = null; let entered = false;
      hook(env, g, async () => { entered = true; await gate.p; });
      const port = peerPort({ onIndex: async (p) => {
        p.request(p.index.files[0], 0);
        for (let i = 0; i < 200 && !entered; i++) await new Promise((x) => setTimeout(x, 5));
        responder.abort('test');
      } });
      const t = new PinnedTlsTransport(port, PIN, async (d) => sha(d));
      responder = new Responder(config(), inputOf(env, g), t);
      opened.length = 0;
      const t0 = performance.now();
      const res = await responder.run();
      const ms = performance.now() - t0;
      ok(entered, name + '/the step reached the gated operation');
      ok(res.outcome === 'uncertain' && !res.ownershipReleasable && res.restartRequired,
        name + '/drain expired with the step before its read: ownership kept, uncertain (' + res.outcome + '/' + res.ownershipReleasable + ' reads=' + res.readsInFlight + ')');
      ok(ms >= 2900, name + '/the teardown waited for the step (drain, ' + Math.round(ms) + ' ms)');
      const stagedOpens = () => opened.filter((x) => x.endsWith('.stage')).length;
      const before = stagedOpens(); const sentBefore = port.sendCount;
      let readCalls = 0; const readNow = env.staging.readGrantedBlock.bind(env.staging);
      env.staging.readGrantedBlock = async (grant) => { readCalls++; return readNow(grant); };
      gate.open(); await flush(); await new Promise((x) => setTimeout(x, 50)); await flush();
      ok(stagedOpens() === before && port.sendCount === sentBefore && port.responses.filter((x) => x.code === 0).length === 0,
        name + '/the late completion starts no read and no write');
      if (name !== 'ed-m02-ensure-root') {
        ok(readCalls === 0, name + '/the late step does not even call readGrantedBlock (' + readCalls + ')');
      }
      ok(env.staging.readsInFlight() === 0, name + '/nothing left reading');
    } finally { await dispose(env); }
  });
}
await inFlightScenario('ed-m02-authorize', (env, g, wait) => {
  const real = env.catalog.authorizeBlock.bind(env.catalog);
  env.catalog.authorizeBlock = async (...a) => { await wait(); return real(...a); };
});
await inFlightScenario('ed-m02-verify', (env, g, wait) => {
  const real = g.guard.verifyState.bind(g.guard);
  g.guard.verifyState = async (d, stage) => { if (stage === 'serve') await wait(); return real(d, stage); };
});
await inFlightScenario('ed-m02-ensure-root', (env, g, wait) => {
  const real = env.staging.ensureRoot.bind(env.staging);
  let armed = false;
  const realRead = env.staging.readGrantedBlock.bind(env.staging);
  env.staging.readGrantedBlock = async (grant) => { armed = true; return realRead(grant); };
  env.staging.ensureRoot = async () => { if (armed) await wait(); return real(); };
});
await check('ed-m02-ensure-root-counted', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const budget = await env.catalog.requestBudget(g.published);
    const file = g.manifest.files[0];
    const grant = await env.catalog.authorizeBlock(g.published, { id: 1, folder: FOLDER, name: file.name, offset: file.blocks[0].offset,
      size: file.blocks[0].size, hash: file.blocks[0].hash, fromTemporary: false, blockNo: 0 }, env.authorization, budget);
    const gate = gateOf(); const real = env.staging.ensureRoot.bind(env.staging);
    env.staging.ensureRoot = async () => { await gate.p; return real(); };
    const reading = env.staging.readGrantedBlock(grant).then(() => 'bytes', (e) => e.code);
    await flush();
    ok(env.staging.readsInFlight() === 1, 'ed-m02/an ensureRoot in flight counts as a read in flight (' + env.staging.readsInFlight() + ')');
    budget.abort();
    gate.open();
    ok((await reading) === 'ended' || (await reading) === 'grant_inactive', 'ed-m02/a grant that ended during ensureRoot opens nothing (' + (await reading) + ')');
    ok(env.staging.readsInFlight() === 0, 'ed-m02/the count returns to 0');
    grant.release();
  } finally { await dispose(env); }
});

await check('ed-m02-hash-counted', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const budget = await env.catalog.requestBudget(g.published);
    const file = g.manifest.files[0];
    const grant = await env.catalog.authorizeBlock(g.published, { id: 1, folder: FOLDER, name: file.name, offset: file.blocks[0].offset,
      size: file.blocks[0].size, hash: file.blocks[0].hash, fromTemporary: false, blockNo: 0 }, env.authorization, budget);
    const crypto = await import(pathToFileURL(join(temp, '__shim_crypto.ts')).href);
    const realMd = crypto.cryptoFramework.createMd;
    const gate = gateOf(); let hashing = false;
    crypto.cryptoFramework.createMd = (n) => { const md = realMd(n); const d = md.digest; md.digest = async () => { hashing = true; await gate.p; return d(); }; return md; };
    const reading = env.staging.readGrantedBlock(grant).then(() => 'bytes', (e) => e.code);
    for (let i = 0; i < 200 && !hashing; i++) await new Promise((x) => setTimeout(x, 5));
    ok(hashing && env.staging.readsInFlight() === 1, 'ed-m02/the hash of a read counts as a read in flight (' + env.staging.readsInFlight() + ')');
    crypto.cryptoFramework.createMd = realMd;
    gate.open();
    ok((await reading) === 'bytes' && env.staging.readsInFlight() === 0, 'ed-m02/the count returns to 0 after the hash');
    grant.release(); budget.abort();
  } finally { await dispose(env); }
});

// ---------- E-D.1 ED-M03: an abort during the connection setup ends it; nothing is published ----------
async function setupAbort(name, tweak, ourClusters, extra) {
  await check(name, async () => {
    const env = await newEnv();
    try {
      const g = await generation(env, TWO);
      let responder = null;
      const port = peerPort();
      tweak(port, env, g, () => responder);
      const t = new PinnedTlsTransport(port, PIN, async (d) => sha(d));
      responder = new Responder(config(), inputOf(env, g), t);
      const t0 = performance.now();
      const res = await responder.run();
      port.runMs = performance.now() - t0;
      ok(res.outcome === 'partial_aborted' && res.code === 'ABORTED', name + '/the abort is the first cause (' + res.outcome + '/' + res.code + ')');
      ok(port.indexes.length === 0 && !res.indexSent, name + '/no Index is published');
      const ordinary = port.frames.filter((f) => f.messageType !== 7 && f.messageType !== 0).length;
      const clusters = port.frames.filter((f) => f.messageType === 0).length;
      ok(ordinary === 0 && clusters === ourClusters, name + '/no further ordinary frame after the abort (clusters ' + clusters + ', other ' + ordinary + ')');
      ok(res.closeOutcome === 'confirmed' && res.pendingNativeOps === 0 && res.ownershipReleasable, name + '/the owner closed the transport, nothing pending');
      if (extra) extra(res, port, g, name);
    } finally { await dispose(env); }
  });
}
await setupAbort('ed-m03-open', (port, env, g, get) => {
  port.connect = async () => { port.connects++; get().abort('during open'); await new Promise((x) => setTimeout(x, 20)); };
}, 0, (res, port, g, name) => { ok(port.sends.length === 0, name + '/not even our Hello is written (' + port.sends.length + ')'); });
await setupAbort('ed-m03-hello', (port, env, g, get) => {
  const realSend = port.send; let first = true;
  port.send = (b) => { const r = realSend(b); if (first) { first = false; get().abort('during hello'); } return r; };
}, 0);
await setupAbort('ed-m03-cluster', (port, env, g, get) => {
  const realFeed = port.feed;
  port.feed = (b) => { const n = port.frames.length; realFeed(b); if (port.frames.length > n && port.frames[port.frames.length - 1].messageType === 0) get().abort('during cluster'); };
}, 1);
const PEER_CLUSTER_HEX = hexOf(frame(0, PEER_CLUSTER));
await setupAbort('ed-m03-cluster-silent-peer', (port, env, g, get) => {
  // the peer never sends its ClusterConfig: after the abort during our ClusterConfig nothing waits for it (helloMs 3 s)
  const realDeliver = port.deliver; port.deliver = (b) => { if (hexOf(b) !== PEER_CLUSTER_HEX) realDeliver(b); };
  const realFeed = port.feed;
  port.feed = (b) => { const n = port.frames.length; realFeed(b); if (port.frames.length > n && port.frames[port.frames.length - 1].messageType === 0) get().abort('during cluster'); };
}, 1, (res, port, g, name) => { ok(port.runMs < 1500, name + '/no wait for the peer after the abort (' + Math.round(port.runMs) + ' ms)'); });
await setupAbort('ed-m03-peer-cluster-wait', (port, env, g, get) => {
  // the abort comes while we wait for the peer's ClusterConfig: nothing after it is verified or published
  const realDeliver = port.deliver; port.deliver = (b) => { if (hexOf(b) === PEER_CLUSTER_HEX) setTimeout(() => realDeliver(b), 80); else realDeliver(b); };
  const realFeed = port.feed;
  port.feed = (b) => { const n = port.frames.length; realFeed(b); if (port.frames.length > n && port.frames[port.frames.length - 1].messageType === 0) setTimeout(() => get().abort('during wait'), 20); };
}, 1, (res, port, g, name) => { ok(res.verifyStateCalls === g.descriptors.length, name + '/no verifyState after the abort (' + res.verifyStateCalls + ')'); });
await setupAbort('ed-m03-verify', (port, env, g, get) => {
  const real = g.guard.verifyState.bind(g.guard); let calls = 0;
  g.guard.verifyState = async (d, stage) => { calls++; if (stage === 'publish' && calls === g.descriptors.length + 1) get().abort('during verify'); return real(d, stage); };
}, 1);
await check('ed-m03-open-pending-native', async () => {
  // the abort during a connect that never completes: the owner's close ends the pending open, the outcome stays the abort
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    let responder = null;
    const port = peerPort();
    port.connect = () => { port.connects++; setTimeout(() => responder.abort('during open'), 20); return new Promise(() => { }); };
    const t = new PinnedTlsTransport(port, PIN, async (d) => sha(d));
    responder = new Responder(config({ connectMs: 400 }), inputOf(env, g), t);
    const res = await responder.run();
    ok(res.code === 'ABORTED' && port.sends.length === 0, 'ed-m03/a pending open: the abort stays the first cause, nothing written (' + res.code + ')');
    ok(res.pendingNativeOps >= 1 && !res.ownershipReleasable && res.outcome === 'uncertain' && res.restartRequired,
      'ed-m03/the unsettled native connect keeps ownership: quarantine (' + res.pendingNativeOps + ')');
  } finally { await dispose(env); }
});

// ---------- E-D.1 ED-M04: a corrupted staging copy is marked in the catalog and the generation discarded ----------
await check('ed-m04', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const staged = g.items[1].record.stagedPath;
    const before = readFileSync(staged);
    const port = peerPort({ onIndex: async (p) => {
      const fd = openSync(staged, 'r+'); writeSync(fd, new Uint8Array([0xAA, 0xBB, 0xCC]), 0, 3, 10); closeSync(fd);
      p.request(p.index.files.find((f) => f.name === 'b.bin'), 0);
    } });
    const { r } = responderOf(env, g, port);
    const res = await r.run();
    ok(res.code === 'GENERATION_INVALID' && res.generationInvalid, 'ed-m04/refused GENERATION_INVALID (' + res.code + ')');
    const st = await env.catalog.generationOf(g.gid);
    ok(st.state === 'discarded', 'ed-m04/the generation is discarded in the catalog (' + st.state + ')');
    const recs = await env.catalog.stagingRecords(g.gid);
    const rb = recs.find((x) => x.itemKey === 'item-b'); const ra = recs.find((x) => x.itemKey === 'item-a');
    ok(rb && rb.state === 'stale', 'ed-m04/the staging record of the corrupted copy is marked stale (' + (rb && rb.state) + ')');
    ok(ra && ra.state === 'verified', 'ed-m04/the other copy keeps its record');
    let refusal = null;
    try { await env.catalog.requestBudget(g.published); } catch (e) { refusal = e; }
    ok(refusal instanceof OutboundBlockedError, 'ed-m04/the generation is no longer servable (' + (refusal && refusal.detail) + ')');
    const now = readFileSync(staged);
    ok(now.length === before.length && now[10] === 0xAA, 'ed-m04/the corrupted file is not repaired in place');
  } finally { await dispose(env); }
});

// ---------- E-D.1 ED-M05: the index identity of a generation ----------
await check('ed-m05', async () => {
  const env = await newEnv();
  try {
    const g1 = await generation(env, TWO);
    const once = async (g) => {
      const port = peerPort({ onIndex: async (p) => { p.peerClose(); } });
      const { r } = responderOf(env, g, port);
      await r.run();
      return { cluster: hexOf(port.clusters[0]), index: hexOf(port.indexes[0]) };
    };
    const a = await once(g1); const b = await once(g1);
    ok(a.cluster === b.cluster && a.index === b.index, 'ed-m05/a reconnect of the same generation sends the same identity and the same Index');
    const g2 = await generation(env, TWO);           // the same content as a NEW generation: sequences restart at 1
    const c = await once(g2);
    ok(indexIdOf(g1.published.manifestId) !== indexIdOf(g2.published.manifestId) && a.cluster !== c.cluster,
      'ed-m05/a new generation with the same content (sequence reset) gets a different index identity');
    for (const id of [indexIdOf(g1.published.manifestId), indexIdOf(g2.published.manifestId)]) {
      ok(/^[1-9][0-9]*$/.test(id) && Number(id) <= Number.MAX_SAFE_INTEGER, 'ed-m05/a positive 52-bit identity, never 0 (' + id + ')');
    }
    let threw = 0;
    for (const bad of ['0'.repeat(64), 'zz', '', 'A'.repeat(64)]) { try { indexIdOf(bad); } catch (e) { threw++; } }
    ok(threw === 4, 'ed-m05/an all-zero or malformed manifest id gives no identity');
  } finally { await dispose(env); }
});

// ---------- R-D8 / R-D7: a Response write that never settles in time ----------
await check('r-d8', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    let hung = null;
    const port = peerPort({
      sendHook: (p, bytes) => {
        if (p.indexes.length === 1 && !p.hung && bytes.length > 100000) { p.hung = true; return new Promise((r) => { hung = r; }); }
        return null;
      },
      onIndex: async (p) => { p.request(p.index.files[0], 0); },
    });
    const { t, r } = responderOf(env, g, port, { sendMs: 300 });
    const res = await r.run();
    ok(res.outcome === 'uncertain' && res.code === 'LINK_UNCERTAIN' && res.restartRequired, 'r-d8/a Response write past its deadline -> uncertain (' + res.code + ')');
    ok(res.closeOutcome === 'uncertain_skipped' && port.closes === 0 && !res.ownershipReleasable,
      'r-d7/the socket is not closed under the unsettled write; ownership retained (' + res.closeOutcome + ')');
    const framesBefore = port.sendCount;
    hung(); await flush();
    ok(t.lateNativeCompletions() >= 1 && port.sendCount === framesBefore && port.closes === 0, 'r-d8/the late completion is only counted: no I/O, no close');
    ok(res.outcome === 'uncertain', 'r-d8/the terminal result is unchanged by the late completion');
  } finally { await dispose(env); }
});

await check('ed-m01-release-failure', async () => {
  // runs before r-d7: it needs a process without a retained lease, and it retains one itself. A release whose real close fails (or is retained by the lease itself) is reported as not released
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const port = peerPort({ onIndex: downloadAll });
    const { r } = responderOf(env, g, port);
    const res = await r.run();
    ok(res.ownershipReleasable && !res.restartRequired, 'ed-m01/precondition: a releasable session in a process without quarantine');
    await env.catalog.close();
    const realFinish = env.lease.finish.bind(env.lease);
    env.lease.finish = async (u) => { await realFinish(true); };      // the lease retains itself (e.g. an FS budget expired meanwhile)
    let threw = false; let out = null;
    try { out = await r.release(); } catch (e) { threw = true; }
    ok(!threw && out === false, 'ed-m01/a lease that was retained instead of closed is reported as not released (' + out + ')');
  } finally { await dispose(env); }
});

await check('ed-m01-quarantine-after-run', async () => {
  // release() judges the process quarantine as it is NOW, not as run() saw it. Host-only reset: the static list of retained leases of
  // the earlier test is emptied (a JS test reaches the private static; production code cannot), so run() sees a clean process, then a
  // real quarantine (another lease retained) appears after run() and before release().
  LifecycleLease.retained.length = 0;
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const port = peerPort({ onIndex: downloadAll });
    const { r } = responderOf(env, g, port);
    const res = await r.run();
    ok(res.ownershipReleasable && !res.restartRequired && !LifecycleLease.hasRetained(), 'ed-m01/precondition: run() saw no quarantine');
    const otherDir = join(env.root, 'other'); mkdirSync(otherDir, { recursive: true });
    const other = await LifecycleLease.acquire(otherDir); await other.finish(true);
    await env.catalog.close();
    ok((await r.release()) === false, 'ed-m01/a quarantine that appeared after run() still keeps the lease');
  } finally { await dispose(env); }
});

await check('ed-m01-release-throws', async () => {
  // host-only reset as above; the real close of the lease fails (LeaseReleaseError): release() reports false and never throws
  LifecycleLease.retained.length = 0;
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const port = peerPort({ onIndex: downloadAll });
    const { r } = responderOf(env, g, port);
    const res = await r.run();
    ok(res.ownershipReleasable && !res.restartRequired, 'ed-m01/precondition: a releasable session');
    await env.catalog.close();
    env.lease.finish = async () => { throw new Error('close failed'); };
    let threw = false; let out = null;
    try { out = await r.release(); } catch (e) { threw = true; }
    ok(!threw && out === false, 'ed-m01/a failed lease close is reported as not released (' + out + ')');
  } finally { await dispose(env); }
});

// ---------- R-D7: a close that is not confirmed keeps ownership (runs last: it retains the lease process-wide) ----------
await check('r-d7', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const port = peerPort({ closeMode: 'reject', onIndex: downloadAll });
    const { r } = responderOf(env, g, port);
    const res = await r.run();
    ok(res.closeOutcome === 'rejected' && res.outcome === 'uncertain' && !res.ownershipReleasable && res.restartRequired,
      'r-d7/close not confirmed -> uncertain, ownership kept, restart required (' + res.outcome + '/' + res.closeOutcome + ')');
    await env.catalog.close();
    ok((await r.release()) === false && LifecycleLease.hasRetained(), 'r-d7/the lease is retained (quarantine), never released');
  } finally { await dispose(env); }
});

// ---------- E-D.1 ED-M01: the caller cannot talk release() into releasing a quarantined session ----------
await check('ed-m01', async () => {
  const env = await newEnv();
  try {
    const g = await generation(env, TWO);
    const port = peerPort({ closeMode: 'reject', onIndex: downloadAll });
    const { r } = responderOf(env, g, port);
    const res = await r.run();
    ok(res.outcome === 'uncertain' && !res.ownershipReleasable && res.restartRequired, 'ed-m01/precondition: an uncertain session');
    res.ownershipReleasable = true; res.restartRequired = false; res.outcome = 'served'; res.closeOutcome = 'confirmed';
    const before = LifecycleLease.retainedCount();
    await env.catalog.close();
    ok((await r.release()) === false, 'ed-m01/a mutated result does not release the lease');
    ok(LifecycleLease.retainedCount() === before + 1, 'ed-m01/the lease is retained (quarantine)');
    const again = r.result();
    ok(again.outcome === 'uncertain' && !again.ownershipReleasable && again.restartRequired, 'ed-m01/the responder reports its own terminal state, not the mutated copy');
  } finally { await dispose(env); }
});
for(const at of [29000,31000,119000,120000,121000]) await check('D2-D T6 request '+at,async()=>{
 const env=await newEnv();try{const g=await generation(env,TWO),clock=movingClock();let response=false;
 const port=peerPort({onIndex:async p=>{await flush();clock.off+=at;p.request(p.index.files[0],0);if(at<120000){await p.nextResponse();response=true;}p.peerClose()}});
 const t=new PinnedTlsTransport(port,PIN,async d=>sha(d),clock),r=new Responder(config({idleMs:RESPONDER_IDLE_MS}),inputOf(env,g),t,clock);
 const result=await r.run();ok(at<120000?response:!response && result.code==='IDLE','D2-D request timing '+at+' '+result.code);
 }finally{await dispose(env)}
});
await check('D2-D T6 request resets idle',async()=>{
 const env=await newEnv();try{const g=await generation(env,TWO),clock=movingClock();let responses=0;
 const port=peerPort({onIndex:async p=>{await flush();clock.off+=119000;await p.ask(p.index.files[0],0);responses++;await flush();clock.off+=119000;await p.ask(p.index.files[0],0);responses++;p.peerClose()}});
 const t=new PinnedTlsTransport(port,PIN,async d=>sha(d),clock),r=new Responder(config({idleMs:RESPONDER_IDLE_MS}),inputOf(env,g),t,clock);await r.run();ok(responses===2,'D2-D request did not reset idle');
 }finally{await dispose(env)}
});
await check('D2-D T6 ping does not reset idle',async()=>{
 const env=await newEnv();try{const g=await generation(env,TWO),clock=movingClock();
 const port=peerPort({onIndex:async p=>{await flush();clock.off+=119000;p.deliver(frame(6,new Uint8Array(0)));await flush();clock.off+=2000;p.deliver(frame(6,new Uint8Array(0)))}});
 const t=new PinnedTlsTransport(port,PIN,async d=>sha(d),clock),r=new Responder(config({idleMs:RESPONDER_IDLE_MS}),inputOf(env,g),t,clock);const result=await r.run();ok(result.code==='IDLE'&&result.requestsServed===0,'D2-D ping reset idle');
 }finally{await dispose(env)}
});
await check('D2-D T6 uncertain close after idle',async()=>{
 const env=await newEnv();try{const g=await generation(env,TWO),clock=movingClock();
 const port=peerPort({closeMode:'reject',onIndex:async p=>{await flush();clock.off+=121000;p.deliver(frame(6,new Uint8Array(0)))}});
 const t=new PinnedTlsTransport(port,PIN,async d=>sha(d),clock),r=new Responder(config({idleMs:RESPONDER_IDLE_MS}),inputOf(env,g),t,clock);const result=await r.run();
 ok(result.closeOutcome==='rejected'&&result.outcome==='uncertain'&&result.restartRequired&&!result.ownershipReleasable,'D2-D idle close uncertainty lost');
 }finally{await dispose(env)}
});
await check('D2-D T6 cancel wakes silent next',async()=>{
 const env=await newEnv();try{const g=await generation(env,TWO),port=peerPort(),transport=new PinnedTlsTransport(port,PIN,async d=>sha(d));
 const r=new Responder(config({idleMs:30000}),inputOf(env,g),transport),pending=r.run();
 while(port.indexes.length===0)await flush();r.abort('user');
 const got=await Promise.race([pending,new Promise(resolve=>setTimeout(()=>resolve(null),200))]);
 if(got===null){port.peerClose();await pending;}ok(got!==null && got.code==='ABORTED','D2-D cancel did not wake silent next');
 }finally{await dispose(env)}
});
await flush();
ok(unhandled === 0, 'no unhandled rejection (' + unhandled + ')');
const total = passed + failures.length;
for (const f of failures) console.log('FAIL ' + f);
console.log('H013.2 E-D responder (host): ' + passed + '/' + total + ' checks passed');
process.exit(failures.length === 0 ? 0 : 1);
