// Host check of the frames a REAL Syncthing 1.27.2 / 2.1.2 sent in the isolated lab run, decoded by the
// PRODUCTION modules: FrameRules.decodeFrame (LZ4, caps, skip budget), BepCodec.checkCluster (I28 / AC-ENC
// folder guard) and IndexCodec.scanIndex (AC-ENC entry predicate). Only the platform text codecs are adapted.
//
// This is host class evidence. It does not replace A013.1b.4: the application session itself runs on the
// emulator over socket.TLSSocket.
//
// usage: node experiments/H013-1B/live/decode_live_frames.mjs <evidence-dir of run_host_live.py>
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';

const here = fileURLToPath(new URL('.', import.meta.url));
const repo = resolve(here, '../../..');
const coreDir = process.env.H013_CORE_SOURCE_DIR ? resolve(process.env.H013_CORE_SOURCE_DIR)
  : join(repo, 'app/core/src/main/ets');
const evDir = resolve(process.argv[2] ?? '');
if (!process.argv[2]) { console.error('usage: node decode_live_frames.mjs <evidence-dir>'); process.exit(2); }
const summary = JSON.parse(readFileSync(join(evDir, 'summary.json'), 'utf8'));
const FOLDER = summary.folder;
const temp = mkdtempSync(join(tmpdir(), 'h0131b-livedecode-'));

const shimArkts = [
  'export const util = {',
  '  TextEncoder: class { encodeInto(s) { return new globalThis.TextEncoder().encode(s); } },',
  '  TextDecoder: { create(encoding, options) { const d = new globalThis.TextDecoder(encoding, options);',
  '    return { decodeToString(data) { return d.decode(data); } }; } },',
  '};',
  '',
].join('\n');
writeFileSync(join(temp, '__shim_arkts.ts'), shimArkts);

const FILES = {
  BepCodec: join(coreDir, 'BepCodec.ets'),
  FrameRules: join(coreDir, 'outbound/FrameRules.ets'),
  Wire: join(coreDir, 'outbound/Wire.ets'),
  Lz4: join(coreDir, 'outbound/Lz4.ets'),
  IndexCodec: join(coreDir, 'IndexCodec.ets'),
};
const sources = {};
for (const [name, path] of Object.entries(FILES)) sources[name] = readFileSync(path, 'utf8');
function exportsOf(source) {
  const types = new Set(); const values = new Set();
  for (const m of source.matchAll(/export\s+(interface|type|class|function|const|async\s+function)\s+([A-Za-z0-9_]+)/g)) {
    const kind = m[1].replace('async', '').trim();
    (kind === 'interface' || kind === 'type' ? types : values).add(m[2]);
  }
  return { types, values };
}
function targetOf(spec) {
  if (spec === '@kit.ArkTS') return '__shim_arkts';
  return spec.split('/').pop().replace(/\.ts$/, '');
}
function transform(name, source) {
  let out = source.replace(/import\s*\{([^}]*)\}\s*from\s*'([^']+)';/g, (full, names, spec) => {
    const target = targetOf(spec);
    if (sources[target] === undefined && target !== '__shim_arkts') throw new Error('unresolved import ' + spec + ' in ' + name);
    const cls = exportsOf(sources[target] ?? '');
    const list = names.split(',').map((s) => s.trim()).filter(Boolean);
    const t = list.filter((n) => cls.types.has(n));
    const v = list.filter((n) => !cls.types.has(n));
    const parts = [];
    if (t.length) parts.push("import type { " + t.join(', ') + " } from './" + target + ".ts';");
    if (v.length) parts.push("import { " + v.join(', ') + " } from './" + target + ".ts';");
    return parts.join('\n');
  });
  out = out.replace(/from\s*'([^']+)'/g, (full, spec) => "from './" + targetOf(spec) + ".ts'");
  return out;
}
for (const [name, source] of Object.entries(sources)) writeFileSync(join(temp, name + '.ts'), transform(name, source));
const M = {};
for (const name of Object.keys(FILES)) M[name] = await import(pathToFileURL(join(temp, name + '.ts')).href);
const { decodeFrame, SessionState, Allocator, RESPONSE_UNCHECKED } = M.FrameRules;
const { checkCluster } = M.BepCodec;
const { scanIndex } = M.IndexCodec;

let passed = 0; const failures = []; const notes = [];
function ok(cond, label) { if (cond) { passed++; } else { failures.push(label); } }
function unhex(s) { const o = new Uint8Array(s.length / 2); for (let i = 0; i < o.length; i++) { o[i] = parseInt(s.substring(i * 2, i * 2 + 2), 16); } return o; }
class RecAlloc extends Allocator {
  constructor() { super(); this.calls = 0; this.largest = 0; }
  alloc(n) { this.calls++; if (n > this.largest) { this.largest = n; } return super.alloc(n); }
}

const report = { evidence: evDir, folder: FOLDER, versions: {} };
for (const [ver, vdata] of Object.entries(summary.versions)) {
  report.versions[ver] = { binary: vdata.binary, scenarios: {} };
  for (const [sid, sc] of Object.entries(vdata.scenarios)) {
    const ident = summary.identities[ver + '/' + sid];
    const local = unhex(ident.our_cert_sha256);
    const remote = unhex(ident.syncthing_cert_sha256);
    const dir = join(evDir, ver, sid);
    const st = new SessionState();
    const rows = [];
    let expectedIndexFiles = null; let expectedMarked = null; let wireEncryptedFolder = null;
    for (const rec of sc.frames) {
      if (rec.error) { rows.push({ file: rec.file, note: rec.error }); continue; }
      const raw = new Uint8Array(readFileSync(join(dir, rec.file)));
      const tag = ver + '/' + sid + '/' + rec.file;
      ok(createHash('sha256').update(raw).digest('hex') === rec.sha256, tag + ' frame sha256 matches the capture');
      const mem = new RecAlloc();
      const r = decodeFrame(raw, st, RESPONSE_UNCHECKED, mem);
      const row = { file: rec.file, type: r.messageType, kind: r.kind, category: r.category, reason: r.reason,
        consumed: r.consumed, bytes: raw.length, alloc: mem.largest, captureType: rec.type, captureCompression: rec.compression };
      ok(r.kind === 'frame', tag + ' decodes as a frame (' + r.kind + ' ' + r.reason + ')');
      ok(r.messageType === rec.type, tag + ' message type matches the capture');
      if (r.kind !== 'frame') { rows.push(row); continue; }
      if (r.messageType === 0) {
        const v = checkCluster(r.body, local, remote, FOLDER);
        row.cluster = { ok: v.ok, category: v.category };
        const folders = rec.cluster?.folders ?? [];
        const wire = folders[0] ?? {};
        const devs = wire.devices ?? [];
        const token = devs.some((d) => d.encryption_password_token !== undefined);
        const digests = devs.map((d) => d.digest);
        const identityOk = folders.length === 1 && wire.id === FOLDER && devs.length === 2
          && digests.includes(ident.our_cert_sha256) && digests.includes(ident.syncthing_cert_sha256);
        wireEncryptedFolder = identityOk && ((wire.field3 === 3) || token);
        row.wire = { folderId: wire.id ?? null, field3: wire.field3 ?? 0, field7: wire.field7 ?? 0, devices: devs.length, token, identityOk };
        // The expected verdict is derived from the wire, not from the outcome: identity first, then
        // encryption, then pause (the order of the production checkCluster).
        const want = !identityOk ? 'identity' : (wireEncryptedFolder ? 'unsupported_encrypted' : (wire.field7 ? 'peer_paused' : ''));
        ok(v.category === want, tag + ' checkCluster verdict ' + v.category + ' matches the wire (' + want + ')');
        if (wireEncryptedFolder) { notes.push(tag + ': the real peer advertises an encrypted folder; production refuses with ' + v.category); }
        if (!identityOk) { notes.push(tag + ': the frame carries no usable ClusterConfig (body ' + r.body.length + ' B); production verdict ' + v.category); }
      }
      if (r.messageType === 1 || r.messageType === 2) {
        const s = scanIndex(r.body, FOLDER);
        row.index = { ok: s.ok, category: s.category, files: s.files, supported: s.supported, encrypted: s.encrypted };
        expectedIndexFiles = rec.index?.files ?? null;
        expectedMarked = (rec.index?.marked ?? []).length;
        ok(s.ok, tag + ' scanIndex accepts the body (' + s.category + ')');
        ok(expectedIndexFiles === null || s.files === expectedIndexFiles, tag + ' scanIndex file count ' + s.files + ' equals the independent parse ' + expectedIndexFiles);
        ok(expectedMarked === null || s.encrypted === expectedMarked, tag + ' scanIndex encrypted count ' + s.encrypted + ' equals the independent parse ' + expectedMarked);
      }
      if (r.messageType === 4) {
        const bound = (rec.response?.data_len ?? 0) + 32;
        // A Response is never the first frame of a session: the state must already carry a known frame,
        // exactly as the frozen R018 suite does it (ready()).
        const ready = new SessionState(); ready.firstKnownSeen = true;
        const strict = decodeFrame(raw, ready, bound, new RecAlloc());
        row.response = { dataLen: rec.response?.data_len ?? null, hashOk: rec.response?.sha256_matches_block_hash ?? null,
          inBound: strict.kind === 'frame' };
        if (rec.response?.data_len) { ok(strict.kind === 'frame', tag + ' Response accepted inside the request bound'); }
      }
      rows.push(row);
    }
    ok(st.skippedFrames === 0, ver + '/' + sid + ' no unknown-type frame had to be skipped');
    report.versions[ver].scenarios[sid] = { folderType: sc.folder_type, ourClusterMode: sc.our_cluster_mode,
      ourEmptyIndexSent: sc.our_empty_index_sent, remoteIndexUpdatedForUs: sc.remote_index_updated_for_us,
      wireEncryptedFolder, frames: rows };
    // T02: the measurement must be sensitive to what we send.
    if (sid === 'default') { ok(sc.remote_index_updated_for_us === false, ver + '/default: Syncthing logged no RemoteIndexUpdated for us (we sent no Index)'); }
    if (sid === 'empty-index') { ok(sc.remote_index_updated_for_us === true, ver + '/empty-index: Syncthing logged RemoteIndexUpdated for our empty Index (measurement is sensitive)'); }
  }
}
report.passed = passed; report.failures = failures; report.notes = notes;
writeFileSync(join(evDir, 'production-decode.json'), JSON.stringify(report, null, 1));
console.log('passed=' + passed + ' failed=' + failures.length);
for (const f of failures) { console.log('FAIL ' + f); }
for (const n of notes) { console.log('NOTE ' + n); }
process.exit(failures.length ? 1 : 0);
