// Measures the AC-ENC state of the production Index decoder and reports it as a check.
//
// Before A02 (2026-12-07) this script measured a gap: an Index entry that carried FileInfo.encrypted
// (field 19) or FileInfo.encryption_trailer_size (field 1003) decoded to a FileInfo structurally equal to
// a plain entry, and exit 0 meant 'the gap is still there'. Prerequisite P1 of
// experiments/H013-1B/PREREKVIZITY-H013-2.md is now satisfied, so the contract is inverted:
//
// exit 0 = the production decoder reads both markers, the single predicate of IndexCodec refuses such an
//          entry and scanIndex counts it (the state the register records)
// exit 1 = the gap is back: an encrypted entry cannot be told from a plain one
//
// usage: node experiments/H013-1B/test_encrypted_index_gap.mjs
//        H013_CORE_SOURCE_DIR=<dir with BepCodec.ets, IndexCodec.ets and outbound/> node ...
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL, fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));
const repo = resolve(here, '../..');
const coreDir = process.env.H013_CORE_SOURCE_DIR ? resolve(process.env.H013_CORE_SOURCE_DIR)
  : join(repo, 'app/core/src/main/ets');
const temp = mkdtempSync(join(tmpdir(), 'h0131b-encgap-'));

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
    if (sources[base] === undefined && base !== '__shim_arkts' && base !== '__shim_basics') throw new Error('unresolved import ' + spec + ' in ' + name);
    const types = exportsOf(sources[base] ?? '');
    const list = names.split(',').map((s) => s.trim()).filter(Boolean);
    const t = list.filter((n) => types.has(n));
    const v = list.filter((n) => !types.has(n));
    const parts = [];
    if (t.length) parts.push("import type { " + t.join(', ') + " } from './" + base + ".ts';");
    if (v.length) parts.push("import { " + v.join(', ') + " } from './" + base + ".ts';");
    return parts.join('\n');
  });
  out = out.replace(/from\s*'([^']+)'/g, (full, spec) => {
    const base = spec === '@kit.ArkTS' ? '__shim_arkts' : spec === '@kit.BasicServicesKit' ? '__shim_basics' : spec.split('/').pop().replace(/\.ts$/, '');
    return "from './" + base + ".ts'";
  });
  return out;
}
for (const [name, source] of Object.entries(sources)) writeFileSync(join(temp, name + '.ts'), transform(name, source));
const M = {};
for (const name of Object.keys(FILES)) M[name] = await import(pathToFileURL(join(temp, name + '.ts')).href);
const { encodeIndex, decodeIndex, transferable, scanIndex } = M.IndexCodec;

const FOLDER = 'r018-lab';
function varint(n) { const o = []; while (n >= 128) { o.push((n % 128) + 128); n = Math.floor(n / 128); } o.push(n); return o; }
function concat(a, b) { const o = new Uint8Array(a.length + b.length); o.set(a, 0); o.set(b, a.length); return o; }

// One valid entry of the production encoder, then the same entry with an encrypted marker injected into
// the FileInfo sub-message. The outer Index is rebuilt by hand so the fixture stays a valid Index.
const hash = new Uint8Array(32).fill(7);
const plain = {
  name: 'plain.dat', type: 0, size: '4', permissions: 0, modifiedS: '0', modifiedNs: 0, modifiedBy: '0',
  deleted: false, invalid: false, noPermissions: false, version: [], sequence: '1', blockSize: 131072,
  blocks: [{ offset: '0', size: 4, hash }], symlinkTarget: '',
  encrypted: new Uint8Array(0), encryptionTrailerSize: 0,
};
function split(index) {
  // field 1 (folder, wire 2) then field 2 (files, wire 2): the shape encodeIndex always produces.
  let p = 1;
  if (index[0] !== 10) { throw new Error('unexpected first tag ' + index[0]); }
  let len = 0; let m = 1; let b = 0;
  do { b = index[p++]; len += (b % 128) * m; m *= 128; } while (b >= 128);
  const folder = index.subarray(p, p + len); p += len;
  if (index[p] !== 18) { throw new Error('unexpected second tag ' + index[p]); }
  p++; len = 0; m = 1;
  do { b = index[p++]; len += (b % 128) * m; m *= 128; } while (b >= 128);
  const file = index.subarray(p, p + len);
  return { folder, file };
}
function rebuild(folder, file) {
  const out = [10].concat(varint(folder.length), Array.from(folder), [18], varint(file.length), Array.from(file));
  return new Uint8Array(out);
}
const plainBody = encodeIndex({ folder: FOLDER, files: [plain] });
const base = split(plainBody);
const withEncrypted = rebuild(base.folder, concat(base.file, new Uint8Array(varint(154).concat(varint(4), [1, 2, 3, 4]))));
const withTrailer = rebuild(base.folder, concat(base.file, new Uint8Array(varint(8024).concat(varint(16)))));

function shape(f) { return JSON.stringify(f, (k, v) => (v instanceof Uint8Array ? Array.from(v) : v)); }
const plainDecoded = decodeIndex(plainBody, FOLDER).files[0];
const encDecoded = decodeIndex(withEncrypted, FOLDER).files[0];
const trailerDecoded = decodeIndex(withTrailer, FOLDER).files[0];

console.log('production IndexCodec, entry with FileInfo.encrypted (field 19, 4 bytes):');
console.log('  decoded entry equals the plain entry:', shape(encDecoded) === shape(plainDecoded));
console.log('  decoded entry carries an encrypted marker:', !transferable(encDecoded));
console.log('production IndexCodec, entry with FileInfo.encryption_trailer_size (field 1003, 16):');
console.log('  decoded entry equals the plain entry:', shape(trailerDecoded) === shape(plainDecoded));
console.log('  decoded entry carries a trailer marker:', !transferable(trailerDecoded));
console.log('FileInfo fields of the decoded entry:', Object.keys(encDecoded).join(','));

const results = [];
function check(name, ok, detail) {
  results.push({ name, ok: ok === true });
  console.log((ok === true ? 'PASS ' : 'FAIL ') + name + (detail ? ' :: ' + detail : ''));
}
const policy = join(repo, 'experiments/R018-interop/fixtures/policy');
function fixture(name) { return new Uint8Array(readFileSync(join(policy, name))); }
function scan(f) { return scanIndex(f, FOLDER); }

check('a plain entry stays transferable', transferable(plainDecoded) === true);
check('FileInfo.encrypted (field 19) is read',
  encDecoded.encrypted instanceof Uint8Array && encDecoded.encrypted.length === 4);
check('FileInfo.encryption_trailer_size (field 1003) is read', trailerDecoded.encryptionTrailerSize === 16);
check('an entry with FileInfo.encrypted is not transferable', transferable(encDecoded) === false);
check('an entry with an encryption trailer size is not transferable', transferable(trailerDecoded) === false);
check('an encrypted entry is not structurally equal to a plain one', shape(encDecoded) !== shape(plainDecoded));
const roundTrip = decodeIndex(encodeIndex({ folder: FOLDER, files: [encDecoded] }), FOLDER).files[0];
check('the markers survive an encode/decode round trip', transferable(roundTrip) === false);

const sEncrypted = scan(withEncrypted);
check('scanIndex counts an entry with FileInfo.encrypted',
  sEncrypted.ok === true && sEncrypted.files === 1 && sEncrypted.supported === 0 && sEncrypted.encrypted === 1,
  JSON.stringify(sEncrypted));
const sTrailer = scan(withTrailer);
check('scanIndex counts an entry with an encryption trailer size',
  sTrailer.ok === true && sTrailer.files === 1 && sTrailer.supported === 0 && sTrailer.encrypted === 1,
  JSON.stringify(sTrailer));
const sPlain = scan(plainBody);
check('scanIndex counts a plain body as supported',
  sPlain.ok === true && sPlain.files === 1 && sPlain.supported === 1 && sPlain.encrypted === 0,
  JSON.stringify(sPlain));

const i01 = scan(fixture('I01_all_plain.bin'));
check('frozen I01_all_plain is 3 supported entries',
  i01.ok === true && i01.files === 3 && i01.supported === 3 && i01.encrypted === 0, JSON.stringify(i01));
const i02 = scan(fixture('I02_two_encrypted.bin'));
check('frozen I02_two_encrypted is 3 entries, 2 of them encrypted',
  i02.ok === true && i02.files === 3 && i02.supported === 1 && i02.encrypted === 2, JSON.stringify(i02));
const i03 = scan(fixture('I03_wrong_folder.bin'));
check('frozen I03_wrong_folder is refused as identity',
  i03.ok === false && i03.category === 'identity' && i03.files === 0, JSON.stringify(i03));
const i04 = scan(fixture('I04_truncated.bin'));
check('frozen I04_truncated is refused as protocol_error',
  i04.ok === false && i04.category === 'protocol_error' && i04.files === 0, JSON.stringify(i04));

const failed = results.filter((r) => !r.ok);
console.log('\n' + (results.length - failed.length) + '/' + results.length + ' AC-ENC prerequisite checks passed');
if (failed.length > 0) {
  console.log('PREREQUISITE OPEN: the production decoder cannot tell an encrypted entry from a plain one.');
  process.exit(1);
}
console.log('PREREQUISITE SATISFIED: the production decoder marks encrypted entries; see PREREKVIZITY-H013-2.md.');
