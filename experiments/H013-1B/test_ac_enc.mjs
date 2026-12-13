// Host checks of AC-ENC over the production Index decoder and the production index assembly: an entry
// that carries FileInfo.encrypted (field 19) or FileInfo.encryption_trailer_size (field 1003) must be
// identified, counted and never transferable, and ordinary entries must behave exactly as before.
// Only the platform seam (@kit.ArkTS text codecs) is adapted to Node; every module under test is production.
// usage: node experiments/H013-1B/test_ac_enc.mjs
//        H013_CORE_SOURCE_DIR=<dir with BepCodec.ets, IndexCodec.ets, IndexAssembly.ets and outbound/> node ...
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL, fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));
const repo = resolve(here, '../..');
const coreDir = process.env.H013_CORE_SOURCE_DIR ? resolve(process.env.H013_CORE_SOURCE_DIR)
  : join(repo, 'app/core/src/main/ets');
const fixtures = join(repo, 'experiments/R018-interop');
const temp = mkdtempSync(join(tmpdir(), 'h0131b-acenc-'));

const shimArkts = [
  'export const util = {',
  '  TextEncoder: class { encodeInto(s) { return new globalThis.TextEncoder().encode(s); } },',
  '  TextDecoder: { create(encoding, options) { const d = new globalThis.TextDecoder(encoding, options);',
  '    return { decodeToString(data) { return d.decode(data); } }; } },',
  '};',
  '',
].join('\n');
writeFileSync(join(temp, '__shim_arkts.ts'), shimArkts);
writeFileSync(join(temp, '__shim_basics.ts'), 'export class BusinessError extends Error { code = 0; }\nexport const systemDateTime = { TimeType: { STARTUP: 0, ACTIVE: 1 }, getUptime(t, ns) { const ms = performance.now(); return ns ? Math.round(ms * 1e6) : Math.round(ms); } };\n');   // E-D: MonoTime (D9a clock)

const FILES = {
  BepCodec: join(coreDir, 'BepCodec.ets'),
  CoreLog: join(coreDir, 'CoreLog.ets'),
  Lz4: join(coreDir, 'outbound/Lz4.ets'),
  Wire: join(coreDir, 'outbound/Wire.ets'),
  FrameRules: join(coreDir, 'outbound/FrameRules.ets'),
  Deadline: join(coreDir, 'outbound/Deadline.ets'), MonoTime: join(coreDir, 'outbound/MonoTime.ets'),
  PeerLink: join(coreDir, 'outbound/PeerLink.ets'),
  IndexCodec: join(coreDir, 'IndexCodec.ets'),
  IndexAssembly: join(coreDir, 'IndexAssembly.ets'),
};
const sources = {};
for (const [name, path] of Object.entries(FILES)) sources[name] = readFileSync(path, 'utf8');
function exportsOf(source) {
  const types = new Set();
  for (const m of source.matchAll(/export\s+(interface|type)\s+([A-Za-z0-9_]+)/g)) types.add(m[2]);
  return types;
}
function transform(name, source) {
  let out = source.replace(/import\s*\{([^}]*)\}\s*from\s*'([^']+)';/g, (full, names, spec) => {
    const base = spec === '@kit.ArkTS' ? '__shim_arkts' : spec === '@kit.BasicServicesKit' ? '__shim_basics' : spec.split('/').pop().replace(/\.ts$/, '');
    if (sources[base] === undefined && base !== '__shim_arkts' && base !== '__shim_basics') { throw new Error('unresolved import ' + spec + ' in ' + name); }
    const types = exportsOf(sources[base] ?? '');
    const list = names.split(',').map((s) => s.trim()).filter(Boolean);
    const t = list.filter((n) => types.has(n));
    const v = list.filter((n) => !types.has(n));
    const parts = [];
    if (t.length) { parts.push("import type { " + t.join(', ') + " } from './" + base + ".ts';"); }
    if (v.length) { parts.push("import { " + v.join(', ') + " } from './" + base + ".ts';"); }
    return parts.join('\n');
  });
  out = out.replace(/from\s*'([^']+)'/g, (full, spec) => {
    const base = spec === '@kit.ArkTS' ? '__shim_arkts' : spec === '@kit.BasicServicesKit' ? '__shim_basics' : spec.split('/').pop().replace(/\.ts$/, '');
    return "from './" + base + ".ts'";
  });
  return out;
}
for (const [name, source] of Object.entries(sources)) { writeFileSync(join(temp, name + '.ts'), transform(name, source)); }
const M = {};
for (const name of Object.keys(FILES)) { M[name] = await import(pathToFileURL(join(temp, name + '.ts')).href); }
const { encodeIndex, decodeIndex, scanIndex, transferable } = M.IndexCodec;
const { InitialIndex } = M.IndexAssembly;
const FR = M.FrameRules;

let passed = 0; const failures = [];
function ok(cond, label) { if (cond) { passed++; } else { failures.push(label); } }
// Until the production decoder offers the AC-ENC surface the checks fail; they never crash the run.
function encBytes(f) { return f !== undefined && f.encrypted !== undefined && f.encrypted !== null ? f.encrypted.length : -1; }
function trailerSize(f) { return f !== undefined && f.encryptionTrailerSize !== undefined ? f.encryptionTrailerSize : -1; }
function isTransferable(f) { return typeof transferable === 'function' ? transferable(f) : false; }
function scan(body) { return typeof scanIndex === 'function' ? scanIndex(body, FOLDER) : undefined; }
function load(rel) { return new Uint8Array(readFileSync(join(fixtures, rel))); }
function varint(n) { const o = []; while (n >= 128) { o.push((n % 128) + 128); n = Math.floor(n / 128); } o.push(n); return o; }
function concat(a, b) { const o = new Uint8Array(a.length + b.length); o.set(a, 0); o.set(b, a.length); return o; }
function readVarint(bytes, p) { let v = 0; let m = 1; let b = 0; do { b = bytes[p.i++]; v += (b % 128) * m; m *= 128; } while (b >= 128); return v; }

const FOLDER = 'r018-lab';
const hash = new Uint8Array(32).fill(7);
function plainFile(name, sequence) {
  return {
    name: name, type: 0, size: '4', permissions: 0, modifiedS: '0', modifiedNs: 0, modifiedBy: '0',
    deleted: false, invalid: false, noPermissions: false, version: [], sequence: String(sequence),
    blockSize: 131072, blocks: [{ offset: '0', size: 4, hash: hash }], symlinkTarget: '',
    encrypted: new Uint8Array(0), encryptionTrailerSize: 0,
  };
}
// The outer Index is rebuilt by hand so an injected marker stays a valid Index.
function splitIndex(index) {
  const p = { i: 0 };
  if (index[p.i++] !== 10) { throw new Error('unexpected first tag ' + index[0]); }
  const flen = readVarint(index, p);
  const folder = index.subarray(p.i, p.i + flen); p.i += flen;
  const files = [];
  while (p.i < index.length) {
    if (index[p.i++] !== 18) { throw new Error('unexpected file tag at ' + p.i); }
    const len = readVarint(index, p);
    files.push(index.subarray(p.i, p.i + len)); p.i += len;
  }
  return { folder: folder, files: files };
}
function rebuildIndex(folder, files) {
  const out = [10].concat(varint(folder.length), Array.from(folder));
  for (const f of files) { out.push(18); out.push(...varint(f.length)); out.push(...Array.from(f)); }
  return new Uint8Array(out);
}
const ENCRYPTED_MARKER = new Uint8Array(varint(154).concat(varint(4), [1, 2, 3, 4]));
const TRAILER_MARKER = new Uint8Array(varint(8024).concat(varint(16)));
const ZERO_TRAILER_MARKER = new Uint8Array(varint(8024).concat(varint(0)));
const EMPTY_ENCRYPTED_MARKER = new Uint8Array(varint(154).concat(varint(0)));
function indexWith(markers, seqStart, prefix) {
  const start = seqStart === undefined ? 1 : seqStart;
  const p = prefix === undefined ? 'f' : prefix;
  const files = markers.map((m, i) => plainFile(p + (start + i) + '.dat', start + i));
  const parts = splitIndex(encodeIndex({ folder: FOLDER, files: files }));
  const rebuilt = parts.files.map((f, i) => (markers[i] === null ? f : concat(f, markers[i])));
  return rebuildIndex(parts.folder, rebuilt);
}

// ---------- identification in the production decoder ----------
{
  const plain = decodeIndex(encodeIndex({ folder: FOLDER, files: [plainFile('plain.dat', 1)] }), FOLDER).files[0];
  ok(encBytes(plain) === 0 && trailerSize(plain) === 0
    && isTransferable(plain) === true,
    'acenc/a plain entry carries no encryption marker and is transferable');
}
{
  const enc = decodeIndex(indexWith([ENCRYPTED_MARKER]), FOLDER).files[0];
  ok(encBytes(enc) === 4 && isTransferable(enc) === false,
    'acenc/an entry with FileInfo.encrypted (field 19) is identified and never transferable');
}
{
  const trailer = decodeIndex(indexWith([TRAILER_MARKER]), FOLDER).files[0];
  ok(trailerSize(trailer) === 16 && isTransferable(trailer) === false,
    'acenc/an entry with encryption_trailer_size (field 1003) is identified and never transferable');
}
{
  const zero = decodeIndex(indexWith([ZERO_TRAILER_MARKER]), FOLDER).files[0];
  ok(trailerSize(zero) === 0 && isTransferable(zero) === true,
    'acenc/a zero trailer and an empty encrypted field stay ordinary entries');
}
{
  // A peer may repeat a field. The marker must survive: a later empty or zero occurrence may never clear
  // what an earlier occurrence carried, because the entry on the wire does carry a marker.
  const dup = decodeIndex(indexWith([concat(ENCRYPTED_MARKER, EMPTY_ENCRYPTED_MARKER)]), FOLDER).files[0];
  ok(encBytes(dup) === 4 && isTransferable(dup) === false,
    'acenc/a repeated FileInfo.encrypted (field 19) is never cleared by a later empty occurrence');
}
{
  const dup = decodeIndex(indexWith([concat(TRAILER_MARKER, ZERO_TRAILER_MARKER)]), FOLDER).files[0];
  ok(trailerSize(dup) === 16 && isTransferable(dup) === false,
    'acenc/a repeated encryption_trailer_size (field 1003) is never cleared by a later zero');
}
{
  // The order of the occurrences must not matter either: an empty field followed by a marker still marks
  // the entry, because the strongest occurrence decides, never the first or the last one.
  const dup = decodeIndex(indexWith([concat(EMPTY_ENCRYPTED_MARKER, ENCRYPTED_MARKER)]), FOLDER).files[0];
  ok(encBytes(dup) === 4 && isTransferable(dup) === false,
    'acenc/a repeated FileInfo.encrypted (field 19) is identified in either order');
}
{
  const dup = decodeIndex(indexWith([concat(ZERO_TRAILER_MARKER, TRAILER_MARKER)]), FOLDER).files[0];
  ok(trailerSize(dup) === 16 && isTransferable(dup) === false,
    'acenc/a repeated encryption_trailer_size (field 1003) is identified in either order');
}
{
  // Two markers of different strength: the decoder keeps the strongest occurrence, never a weaker earlier
  // one, so no later accounting (payload length, trailer size) can be computed from a weaker value.
  const weaker = new Uint8Array(varint(154).concat(varint(2), [9, 9]));
  const dup = decodeIndex(indexWith([concat(weaker, ENCRYPTED_MARKER)]), FOLDER).files[0];
  ok(encBytes(dup) === 4 && isTransferable(dup) === false,
    'acenc/the strongest FileInfo.encrypted (field 19) occurrence is kept');
}
{
  const weaker = new Uint8Array(varint(8024).concat(varint(8)));
  const dup = decodeIndex(indexWith([concat(weaker, TRAILER_MARKER)]), FOLDER).files[0];
  ok(trailerSize(dup) === 16 && isTransferable(dup) === false,
    'acenc/the largest encryption_trailer_size (field 1003) occurrence is kept');
}
{
  const s = scan(indexWith([concat(ENCRYPTED_MARKER, EMPTY_ENCRYPTED_MARKER)]));
  ok(s !== undefined && s.ok === true && s.files === 1 && s.supported === 0 && s.encrypted === 1,
    'acenc/scanIndex counts an entry whose marker was repeated');
}
{
  const enc = decodeIndex(indexWith([ENCRYPTED_MARKER]), FOLDER).files[0];
  const trailer = decodeIndex(indexWith([TRAILER_MARKER]), FOLDER).files[0];
  enc.name = 'enc.dat'; trailer.name = 'trailer.dat';
  const back = decodeIndex(encodeIndex({ folder: FOLDER, files: [enc, trailer] }), FOLDER).files;
  ok(back.length === 2 && encBytes(back[0]) === 4 && trailerSize(back[1]) === 16
    && isTransferable(back[0]) === false && isTransferable(back[1]) === false,
    'acenc/encodeIndex preserves the markers, so a snapshot can never launder an encrypted entry');
}

// ---------- scanIndex of the frozen R018 fixtures ----------
const INDEX_CASES = [
  ['policy/I01_all_plain.bin', true, '', 3, 3, 0],
  ['policy/I02_two_encrypted.bin', true, '', 3, 1, 2],
  ['policy/I03_wrong_folder.bin', false, 'identity', 0, 0, 0],
  ['policy/I04_truncated.bin', false, 'protocol_error', 0, 0, 0],
];
for (const [file, wantOk, wantCategory, files, supported, encrypted] of INDEX_CASES) {
  const s = scan(load('fixtures/' + file));
  ok(s !== undefined && s.ok === wantOk && s.category === wantCategory && s.files === files
    && s.supported === supported && s.encrypted === encrypted,
    'acenc/scanIndex ' + file + ' got ' + (s === undefined ? 'undefined' : [s.ok, s.category, s.files, s.supported, s.encrypted].join('/')));
}

// ---------- scanIndex of real captured indexes (Syncthing 1.27.2 and 2.1.2) ----------
class Alloc { alloc(n) { return new Uint8Array(n); } }
for (const file of ['1.27.2-S4a-index.bin', '1.27.2-S4b-index.bin', '1.27.2-S5b-index.bin', '1.27.2-S5c-index.bin',
  '2.1.2-S4a-index.bin', '2.1.2-S4b-index.bin', '2.1.2-S5b-index.bin', '2.1.2-S5c-index.bin']) {
  const st = new FR.SessionState(); st.firstKnownSeen = true;
  const r = FR.decodeFrame(load('fixtures/captured/' + file), st, FR.RESPONSE_UNCHECKED, new Alloc());
  if (r.kind !== 'frame') { ok(false, 'acenc/captured ' + file + ' decodes'); continue; }
  const s = scan(r.body);
  ok(s !== undefined && s.ok === true && s.files === 40 && s.encrypted === 0 && s.supported === 40,
    'acenc/captured ' + file + ' stays an ordinary index of 40 files');
}

// ---------- the inbound assembly counts them and reports an incomplete view ----------
{
  const gather = new InitialIndex(FOLDER, { indexId: '1', maxSequence: '3' });
  gather.accept(1, indexWith([null, ENCRYPTED_MARKER, TRAILER_MARKER]));
  const report = gather.report();
  ok(report.entries === 3 && report.unsupportedEntries === 2 && report.sequenceComplete === true
    && report.complete === false,
    'acenc/the session reports unsupported entries and the completeness verdict is not a success');
  const result = gather.result();
  ok(result.files.length === 3 && result.files.filter((f) => isTransferable(f)).length === 1,
    'acenc/the markers survive into the session result, one sibling stays transferable');
}
{
  const gather = new InitialIndex(FOLDER, { indexId: '1', maxSequence: '2' });
  gather.accept(1, indexWith([null, null]));
  const report = gather.report();
  ok(report.unsupportedEntries === 0 && report.complete === true && report.sequenceComplete === true,
    'acenc/an ordinary index is unchanged: no unsupported entry, view complete');
}
{
  const gather = new InitialIndex(FOLDER, { indexId: '1', maxSequence: '3' });
  gather.accept(1, indexWith([null, null]));
  gather.accept(2, indexWith([ENCRYPTED_MARKER], 3, 'u'));
  const report = gather.report();
  ok(report.entries === 3 && report.unsupportedEntries === 1 && report.complete === false
    && report.sequenceComplete === true,
    'acenc/an encrypted entry of an IndexUpdate is counted too');
}

// ---------- F9: the predicate is total and fail-closed ----------
{
  const bare = plainFile('bare.dat', 1);
  delete bare.encrypted; delete bare.encryptionTrailerSize;
  let threw = false; let value = null;
  try { value = isTransferable(bare); } catch (e) { threw = true; }
  ok(!threw && value === false, 'acenc/an entry without the encryption fields is refused, it does not throw');
}
{
  const wrong = plainFile('wrong.dat', 2);
  wrong.encrypted = 'not bytes'; wrong.encryptionTrailerSize = '0';
  let threw = false; let value = null;
  try { value = isTransferable(wrong); } catch (e) { threw = true; }
  ok(!threw && value === false, 'acenc/an entry whose markers have the wrong type is refused');
}
{
  // A marker of another type is not a marker of zero bytes: an empty plain array must not pass for an
  // empty Uint8Array, or a caller could launder an unreadable marker into an ordinary entry.
  const array = plainFile('array.dat', 4);
  array.encrypted = [];
  let threw = false; let value = null;
  try { value = isTransferable(array); } catch (e) { threw = true; }
  ok(!threw && value === false, 'acenc/an entry whose encrypted field is not a byte array is refused, even when empty');
}
{
  // The same for the trailer size: only the number zero is a trailer size of zero.
  const text = plainFile('text.dat', 5);
  text.encryptionTrailerSize = '0';
  let threw = false; let value = null;
  try { value = isTransferable(text); } catch (e) { threw = true; }
  ok(!threw && value === false, 'acenc/an entry whose trailer size is not a number is refused');
}
{
  ok(isTransferable(plainFile('plain.dat', 3)) === true, 'acenc/an ordinary entry is still transferable');
}

console.log('H013.1b AC-ENC (host): passed=' + passed + ' failed=' + failures.length);
for (const f of failures) { console.log('  FAIL', f); }
process.exit(failures.length ? 1 : 0);
