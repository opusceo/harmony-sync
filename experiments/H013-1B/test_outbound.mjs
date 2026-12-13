// Host checks over the real ArkTS sources. Only platform UTF-8, SHA and file IO are adapted to Node.
// These are host adaptations, not a substitute for the native IO evidence of the Oniro probe.
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, existsSync, openSync, closeSync,
  truncateSync, utimesSync, renameSync, unlinkSync, lstatSync, symlinkSync, chmodSync, readdirSync,
  writeSync as writeFd } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';

const here = fileURLToPath(new URL('.', import.meta.url));
const repo = resolve(here, '../..');
const temp = mkdtempSync(join(tmpdir(), 'h013-outbound-'));

// ---------- platform shims (host adaptations) ----------
const shimArkts = `export const util = {
  TextEncoder: class { encodeInto(s) { return new globalThis.TextEncoder().encode(s); } },
  TextDecoder: { create(encoding, options) { const d = new globalThis.TextDecoder(encoding, options);
    return { decodeToString(data) { return d.decode(data); } }; } },
};`;
const shimCrypto = `import { createHash } from 'node:crypto';
export const cryptoFramework = { createMd(name) {
  const h = createHash(name.toLowerCase().replace('-', ''));
  return { async update(blob) { h.update(blob.data); },
    async digest() { return { data: new Uint8Array(h.digest()) }; } };
} };`;
const shimCoreFile = `import fs from 'node:fs';
export const OpenMode = { READ_ONLY: 0o0, WRITE_ONLY: 0o1, READ_WRITE: 0o2, CREATE: 0o100, TRUNC: 0o1000,
  APPEND: 0o2000, NONBLOCK: 0o4000, DIR: 0o200000, NOFOLLOW: 0o400000, SYNC: 0o4010000 };
export const io = { opens: 0, closes: 0, reads: 0, lstats: 0, maxBuffer: 0, open: new Set(),
  modes: new Map(), shortRead: undefined, failReadAt: -1, failClose: false, hangClose: false,
  onRead: undefined, onClose: undefined, shortWrite: undefined, failList: undefined,
  onOpen: undefined, failCloseFd: undefined, failDirectoryFsync: false, blockOpen: undefined,
  blockList: undefined };
function fail(code, message) { const e = new Error(message); e.code = code; throw e; }
function toPath(value) {
  if (typeof value !== 'string') return value;
  if (value.startsWith('file://')) return value.slice('file://'.length);
  return value;
}
function flagsFrom(mode) {
  const acc = mode & 0o3;
  let f = acc === 0o1 ? fs.constants.O_WRONLY : acc === 0o2 ? fs.constants.O_RDWR : fs.constants.O_RDONLY;
  if (mode & OpenMode.CREATE) f |= fs.constants.O_CREAT;
  if (mode & OpenMode.TRUNC) f |= fs.constants.O_TRUNC;
  if (mode & OpenMode.APPEND) f |= fs.constants.O_APPEND;
  if (mode & OpenMode.NOFOLLOW) f |= fs.constants.O_NOFOLLOW;
  if (mode & OpenMode.DIR) f |= fs.constants.O_DIRECTORY;
  if (mode & OpenMode.NONBLOCK) f |= fs.constants.O_NONBLOCK;
  return f;
}
function toStat(st) { return { ino: BigInt(st.ino), mode: st.mode, uid: st.uid, gid: st.gid, size: st.size,
  atime: Math.floor(st.atimeMs / 1000), mtime: Math.floor(st.mtimeMs / 1000),
  isFile: () => st.isFile(), isDirectory: () => st.isDirectory(), isSymbolicLink: () => st.isSymbolicLink() }; }
export const fileIo = {
  OpenMode,
  async open(path, mode = OpenMode.READ_ONLY) { const fd = fs.openSync(toPath(path), flagsFrom(mode), 0o600);
    io.opens++; io.open.add(fd); io.modes.set(fd, mode);
    if (io.onOpen) io.onOpen({ fd, path }, fd, mode);
    if (io.blockOpen) { const pending = io.blockOpen({ fd, path }, fd, mode); if (pending) await pending; }
    return { fd, path }; },
  async close(file) { const fd = typeof file === 'number' ? file : file.fd;
    if (io.hangClose) { return new Promise(() => {}); }
    if (io.failClose) { io.failClose = false; fail(13900005, 'injected close failure'); }
    if (io.failCloseFd && io.failCloseFd(file, fd)) fail(13900005, 'injected close failure');
    if (!io.open.has(fd)) fail(13900008, 'bad file descriptor');
    if (io.onClose) io.onClose(file, fd);
    fs.closeSync(fd); io.open.delete(fd); io.modes.delete(fd); io.closes++; },
  async read(fd, buffer, options) {
    if (!io.open.has(fd)) fail(13900008, 'bad file descriptor');
    io.reads++; io.maxBuffer = Math.max(io.maxBuffer, buffer.byteLength);
    const offset = options && options.offset !== undefined ? options.offset : null;
    if (io.onRead) io.onRead(io.reads, fd, offset === null ? -1 : offset, buffer.byteLength);
    if (io.failReadAt === io.reads) { io.failReadAt = -1; fail(13900005, 'injected read error'); }
    let want = buffer.byteLength;
    if (options && options.length !== undefined) want = Math.min(want, options.length);
    if (io.shortRead && io.shortRead(io.reads, want)) want = Math.max(1, Math.floor(want / 2));
    const view = new Uint8Array(buffer);
    return offset === null ? fs.readSync(fd, view, 0, want) : fs.readSync(fd, view, 0, want, offset);
  },
  async write(fd, data, options) { const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    const offset = options && options.offset !== undefined ? options.offset : null;
    if (io.shortWrite && io.shortWrite(fd, bytes.byteLength)) {
      const half = Math.max(1, Math.floor(bytes.byteLength / 2));
      return offset === null ? fs.writeSync(fd, bytes, 0, half) : fs.writeSync(fd, bytes, 0, half, offset);
    }
    return offset === null ? fs.writeSync(fd, bytes) : fs.writeSync(fd, bytes, 0, bytes.byteLength, offset); },
  async stat(file) { return toStat(typeof file === 'number' ? fs.fstatSync(file) : fs.statSync(file)); },
  async lstat(path) { io.lstats++; return toStat(fs.lstatSync(toPath(path))); },
  async access(path) { try { fs.accessSync(toPath(path)); return true; } catch { return false; } },
  async listFile(path) { if (io.failList && io.failList(path)) fail(13900005, 'injected list failure');
    const entries = fs.readdirSync(toPath(path));
    // The listing is computed first and only then held, so a caller can be stopped between reading the
    // directory and acting on what it read.
    if (io.blockList) { const pending = io.blockList(path, entries); if (pending) await pending; }
    return entries; },
  async mkdir(path) { fs.mkdirSync(path); },
  async rename(from, to) { fs.renameSync(from, to); },
  async unlink(path) { fs.unlinkSync(path); },
  async rmdir(path) { fs.rmdirSync(path); },
  async fsync(fd) { if (io.failDirectoryFsync && fs.fstatSync(fd).isDirectory()) {
      io.failDirectoryFsync = false; fail(13900005, 'injected directory fsync failure'); }
    fs.fsyncSync(fd); },
};
const held = new Set();
export const share = { calls: [] };
export function grantUri(uri) { held.add(uri); }
export function revokeUri(uri) { held.delete(uri); }
export const fileShare = {
  OperationMode: { READ_MODE: 1, WRITE_MODE: 2, CREATE_MODE: 4, DELETE_MODE: 8 },
  async checkPersistentPermission(policies) { share.calls.push('check');
    return policies.map((p) => held.has(p.uri)); },
  async activatePermission(policies) { share.calls.push('activate');
    for (const p of policies) if (!held.has(p.uri)) fail(13900001, 'no persistent permission'); },
  async persistPermission(policies) { share.calls.push('persist'); for (const p of policies) held.add(p.uri); },
  async revokePermission(policies) { share.calls.push('revoke'); for (const p of policies) held.delete(p.uri); },
  async deactivatePermission(policies) { share.calls.push('deactivate'); },
};
`;
writeFileSync(join(temp, '__shim_arkts.ts'), shimArkts);
writeFileSync(join(temp, '__shim_crypto.ts'), shimCrypto);
writeFileSync(join(temp, '__shim_corefile.ts'), shimCoreFile);
// P1: FsBoundary decides its budgets on the D9a monotonic clock (MonoTime reads systemDateTime).
writeFileSync(join(temp, '__shim_basics.ts'), 'export class BusinessError extends Error { code = 0; }\nexport const systemDateTime = { TimeType: { STARTUP: 0, ACTIVE: 1 },\n  getUptime(t, ns) { const ms = performance.now(); return ns ? Math.round(ms * 1e6) : Math.round(ms); } };');

// ---------- real ArkTS sources, flattened into one directory ----------
const CORE = ['BepCodec', 'IndexCodec', 'FsBoundary', 'CoreLog', 'ProcessOwner'];
const OUTBOUND = ['Deadline', 'MonoTime', 'Lz4', 'Wire', 'FrameRules', 'ManifestBuilder', 'SourceScanner', 'ContentReader', 'BlockHasher', 'GenerationGuard', 'OutboundGeneration', 'SandboxAuthorization', 'VerifiedStaging'];
const sources = {};
for (const name of CORE) sources[name] = readFileSync(join(repo, 'app/core/src/main/ets', name + '.ets'), 'utf8');
const outboundDir = process.env.H013_OUTBOUND_SOURCE_DIR ?? join(repo, 'app/core/src/main/ets/outbound');
for (const name of OUTBOUND) {
  const p = join(outboundDir, name + '.ets');
  if (existsSync(p)) sources[name] = readFileSync(p, 'utf8');
}
const KIT = { '@kit.ArkTS': '__shim_arkts.ts', '@kit.CryptoArchitectureKit': '__shim_crypto.ts',
  '@kit.CoreFileKit': '__shim_corefile.ts', '@kit.BasicServicesKit': '__shim_basics.ts' };
function exportsOf(source) {
  const types = new Set(), values = new Set();
  for (const m of source.matchAll(/export\s+(interface|type|class|function|const|async\s+function)\s+([A-Za-z0-9_]+)/g)) {
    const kind = m[1].replace('async', '').trim();
    (kind === 'interface' || kind === 'type' ? types : values).add(m[2]);
  }
  return { types, values };
}
function transform(name, source) {
  let out = source.replace(/import\s*\{([^}]*)\}\s*from\s*'(\.\.?\/[^']+)';/g, (full, names, spec) => {
    const base = spec.split('/').pop();
    const cls = exportsOf(sources[base] ?? '');
    const list = names.split(',').map((s) => s.trim()).filter(Boolean);
    const t = list.filter((n) => cls.types.has(n));
    const v = list.filter((n) => !cls.types.has(n));
    const parts = [];
    if (t.length) parts.push(`import type { ${t.join(', ')} } from './${base}.ts';`);
    if (v.length) parts.push(`import { ${v.join(', ')} } from './${base}.ts';`);
    return parts.join('\n');
  });
  out = out.replace(/from\s+'([^']+)'/g, (full, spec) => {
    if (KIT[spec]) return `from './${KIT[spec]}'`;
    const base = spec.split('/').pop().replace(/\.ts$/, '');
    if (sources[base] === undefined) throw new Error('unresolved import ' + spec + ' in ' + name);
    return `from './${base}.ts'`;
  });
  return out;
}
for (const [name, source] of Object.entries(sources)) writeFileSync(join(temp, name + '.ts'), transform(name, source));

const missing = OUTBOUND.filter((n) => sources[n] === undefined);
let M = {};
for (const name of CORE) M[name] = await import(pathToFileURL(join(temp, name + '.ts')).href);
if (missing.length === 0) {
  for (const name of OUTBOUND) M[name] = await import(pathToFileURL(join(temp, name + '.ts')).href);
}
const { io, grantUri, revokeUri, share, fileShare } = await import(pathToFileURL(join(temp, '__shim_corefile.ts')).href);
const { FsBoundary } = M.FsBoundary ?? {};

// ---------- deterministic content shared with the native probe ----------
const BASE = new Uint8Array(1048576);
{
  let s = 0x9E3779B9 >>> 0;
  for (let i = 0; i < BASE.length; i++) {
    s = (s ^ (s << 13)) >>> 0; s = (s ^ (s >>> 17)) >>> 0; s = (s ^ (s << 5)) >>> 0;
    BASE[i] = s & 0xFF;
  }
}
function chunkAt(offset, length) {
  const out = new Uint8Array(length);
  const start = offset % 1048576;
  for (let i = 0; i < length; i++) out[i] = BASE[(start + i) % 1048576];
  for (let r = Math.floor(offset / 131072); r * 131072 < offset + length; r++) {
    for (let k = 0; k < 8; k++) {
      const at = r * 131072 + k;
      if (at >= offset && at < offset + length) out[at - offset] = (r >>> (8 * k)) & 0xFF;
    }
  }
  return out;
}
function writeContent(path, size) {
  const fd = openSync(path, 'w');
  try {
    for (let offset = 0; offset < size; offset += 1048576) {
      const length = Math.min(1048576, size - offset);
      const bytes = chunkAt(offset, length);
      writeFd(fd, Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength), 0, length, offset);
    }
  } finally { closeSync(fd); }
}
function hostBlocks(size, blockSize) {
  const out = [];
  for (let offset = 0; offset < size; offset += blockSize) {
    const length = Math.min(blockSize, size - offset);
    const bytes = chunkAt(offset, length);
    out.push({ offset: String(offset), size: length, hash: createHash('sha256').update(bytes).digest('hex') });
  }
  return out;
}
const hex = (b) => Buffer.from(b).toString('hex');
const sha = (b) => createHash('sha256').update(b).digest('hex');

// ---------- fixtures ----------
let dirCounter = 0;
let currentRoot = null;
function newDir() { const d = join(temp, 'case' + (++dirCounter)); mkdirSync(d, { recursive: true }); currentRoot = d; return d; }
// The authorized roots are supplied by the test fixture. A candidate can never contribute a root.
function authFor(roots) {
  const SA = M.SandboxAuthorization?.SandboxAuthorization;
  if (!SA) throw new Error('SandboxAuthorization module missing');
  return new SA(roots ?? [currentRoot]);
}
const uriOf = (path) => 'file://' + path;
function candidate(name, uri, extra = {}) {
  return { itemKey: 'item-' + name, name, kind: 'file', sourceUri: uri,
    grant: { grantId: 'grant-' + name, kind: 'sandbox' },
    versionJson: '[{"id":"1","value":"1"}]', sequence: '1', ...extra };
}
function generationInput(candidates, blockSize = 131072, extra = {}) {
  return { generationId: 'generation-A', epoch: 1, folderId: 'fixture-folder', blockSize, candidates, ...extra };
}
let retainedBaseline = 0;
function resetIo() { io.opens = 0; io.closes = 0; io.reads = 0; io.lstats = 0; io.maxBuffer = 0; io.shortRead = undefined;
  io.failReadAt = -1; io.failClose = false; io.hangClose = false; io.onRead = undefined;
  io.onClose = undefined; io.shortWrite = undefined; io.failList = undefined;
  io.onOpen = undefined; io.failCloseFd = undefined; io.failDirectoryFsync = false;
  io.blockOpen = undefined; io.blockList = undefined;
  share.calls.length = 0;
  retainedBaseline = FsBoundary.retainedCount(); }
function assertNoLeak(expectedRetained = 0) {
  assert.equal(io.open.size, 0, 'file descriptors still open');
  assert.equal(io.opens, io.closes, 'open/close accounting unbalanced');
  assert.equal(FsBoundary.retainedCount(), retainedBaseline + expectedRetained, 'retained handles after teardown');
}
// A descriptor whose close failed stays retained on purpose; the test releases it for hygiene.
function releaseRetained() {
  for (const fd of [...io.open]) { try { closeSync(fd); } catch { /* already gone */ }
    io.open.delete(fd); io.modes.delete(fd); io.closes++; }
}
const BLOCK = 131072;
const results = [];
async function test(name, fn, options = {}) {
  const selected = process.env.H013_OUTBOUND_ISOLATED;
  if (selected && selected !== name) return;
  if (!selected && options.retained) {
    const env = { ...process.env, H013_OUTBOUND_ISOLATED: name }; delete env.H013_OUTBOUND_REPORT;
    const child = spawnSync(process.execPath, [fileURLToPath(import.meta.url)], { env, encoding: 'utf8', timeout: 120000 });
    try { const report = JSON.parse(child.stdout); const result = report.results[0];
      results.push(result ?? { name, passed: false, error: 'isolated result missing' });
    } catch { results.push({ name, passed: false, error: 'isolated child failed: ' + child.stderr }); }
    return;
  }
  resetIo();
  if (missing.length > 0) { results.push({ name, passed: false, error: 'module not implemented: ' + missing.join(', ') }); return; }
  try { await fn(); assertNoLeak(options.retained ?? 0); results.push({ name, passed: true }); }
  catch (error) {
    // A failed case must not hand its descriptors to the next one.
    releaseRetained();
    results.push({ name, passed: false, error: String(error.message ?? error) });
  }
}

// ---------- SourceScanner ----------
await test('scanner reports real metadata and identity from the platform stat', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 300000);
  const out = await new M.SourceScanner.SourceScanner(authFor()).scan([candidate('a.bin', p)], BLOCK);
  assert.equal(out.length, 1);
  const st = lstatSync(p);
  assert.equal(out[0].size, '300000');
  assert.equal(out[0].identity.ino, String(st.ino));
  assert.equal(out[0].identity.mtimeS, Math.floor(st.mtimeMs / 1000));
  assert.equal(out[0].mtimeMs, Math.floor(st.mtimeMs / 1000) * 1000);
  assert.equal(out[0].blockSize, BLOCK);
  assert.equal(out[0].blockCount, 3);
});
await test('scanner accepts a zero-byte source with zero blocks', async () => {
  const d = newDir(); const p = join(d, 'z.bin'); writeContent(p, 0);
  const out = await new M.SourceScanner.SourceScanner(authFor()).scan([candidate('z.bin', p)], BLOCK);
  assert.equal(out[0].size, '0'); assert.equal(out[0].blockCount, 0);
});
await test('scanner refuses directories, symlinks and missing sources', async () => {
  const d = newDir(); const real = join(d, 'r.bin'); writeContent(real, 10);
  const link = join(d, 'l.bin'); symlinkSync(real, link);
  const scanner = new M.SourceScanner.SourceScanner(authFor());
  await assert.rejects(scanner.scan([candidate('dir', d)], BLOCK), /authorized root, not a source file/);
  await assert.rejects(scanner.scan([candidate('l.bin', link)], BLOCK), /symbolic link/);
  await assert.rejects(scanner.scan([candidate('gone.bin', join(d, 'gone.bin'))], BLOCK), /not accessible/);
});
await test('scanner refuses unsupported kinds, grant kinds and unsafe names', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  const scanner = new M.SourceScanner.SourceScanner(authFor());
  await assert.rejects(scanner.scan([candidate('a.bin', p, { kind: 'document' })], BLOCK), /unsupported source kind/);
  await assert.rejects(scanner.scan([candidate('a.bin', p, { grant: { grantId: 'g', kind: 'unknown' } })], BLOCK), /unsupported grant kind/);
  for (const name of ['../x', '/abs', 'a//b', 'e\u0301']) {
    await assert.rejects(scanner.scan([candidate(name, p)], BLOCK), /unsafe path|invalid/);
  }
});
await test('scanner refuses duplicate names and duplicate item identities', async () => {
  const d = newDir(); const a = join(d, 'a.bin'); const b = join(d, 'b.bin');
  writeContent(a, 10); writeContent(b, 10);
  const scanner = new M.SourceScanner.SourceScanner(authFor());
  await assert.rejects(scanner.scan([candidate('a.bin', a), candidate('a.bin', b)], BLOCK), /duplicate source identity/);
  const second = candidate('b.bin', b, { itemKey: 'item-a.bin' });
  await assert.rejects(scanner.scan([candidate('a.bin', a), second], BLOCK), /duplicate source identity/);
});
await test('scanner uses the IndexCodec block-size authority', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  const scanner = new M.SourceScanner.SourceScanner(authFor());
  await assert.rejects(scanner.scan([candidate('a.bin', p)], 100000), /invalid block size/);
  await assert.rejects(scanner.scan([candidate('a.bin', p)], 0), /invalid block size/);
  for (const size of [131072, 262144, 1048576, 4194304, 16777216]) {
    const out = await scanner.scan([candidate('a.bin', p)], size);
    assert.equal(out[0].blockSize, size);
  }
});
await test('scanner enforces the per-file size limit and the total block limit', async () => {
  const d = newDir();
  const huge = join(d, 'huge.bin'); writeFileSync(huge, ''); truncateSync(huge, 4294967297);
  const big = join(d, 'big.bin'); writeFileSync(big, ''); truncateSync(big, 1073741825);
  const scanner = new M.SourceScanner.SourceScanner(authFor());
  await assert.rejects(scanner.scan([candidate('huge.bin', huge)], BLOCK), /file size limit/);
  await assert.rejects(scanner.scan([candidate('big.bin', big)], BLOCK), /block count limit/);
  const exact = join(d, 'exact.bin'); writeFileSync(exact, ''); truncateSync(exact, 1073741824);
  const ok = await scanner.scan([candidate('exact.bin', exact)], BLOCK);
  assert.equal(ok[0].blockCount, 8192);
});
await test('scanner enforces the source count limit', async () => {
  const d = newDir(); const list = [];
  for (let i = 0; i < 1001; i++) { const p = join(d, 'f' + i); writeContent(p, 1); list.push(candidate('f' + i, p)); }
  await assert.rejects(new M.SourceScanner.SourceScanner(authFor()).scan(list, BLOCK), /source count limit/);
});

// ---------- ContentReader ----------
await test('open requires a held platform grant for uri sources', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  const scanner = new M.SourceScanner.SourceScanner(authFor());
  const c = candidate('a.bin', uriOf(p), { grant: { grantId: 'g', kind: 'uri' } });
  // The scan is an authorization point too: an unheld grant is refused before any metadata is collected.
  await assert.rejects(scanner.scan([c], BLOCK), /persistent read permission not held/);
  assert.equal(io.opens, 0, 'no descriptor may be opened without a grant');
  grantUri(uriOf(p));
  const source = (await scanner.scan([c], BLOCK))[0];
  const reader = new M.ContentReader.ContentReader(authFor());
  revokeUri(uriOf(p));
  await assert.rejects(reader.open(source, 'open'), /grant lost/);
  assert.equal(io.opens, 0, 'no descriptor may be opened without a grant');
  grantUri(uriOf(p));
  share.calls.length = 0;
  const handle = await reader.open(source, 'open');
  assert.deepEqual(share.calls, ['check', 'activate', 'check']);
  await handle.close(undefined);
  revokeUri(uriOf(p));
});
await test('open refuses a source whose descriptor identity no longer matches', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 1000);
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([candidate('a.bin', p)], BLOCK))[0];
  const other = join(d, 'other.bin'); writeContent(other, 1000);
  renameSync(other, p);
  const reader = new M.ContentReader.ContentReader(authFor());
  await assert.rejects(reader.open(source, 'open'), /source changed/);
});
await test('reads handle partial reads and stop exactly at end of file', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 3 * BLOCK + 17);
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([candidate('a.bin', p)], BLOCK))[0];
  const reader = new M.ContentReader.ContentReader(authFor());
  const handle = await reader.open(source, 'open');
  io.shortRead = (call) => call % 2 === 0;
  const hasher = new M.BlockHasher.BlockHasher(BLOCK, 65536);
  const pass = await hasher.hashPass(handle, source.size);
  await handle.close(undefined);
  const expected = hostBlocks(3 * BLOCK + 17, BLOCK);
  assert.equal(pass.blocks.length, expected.length);
  for (let i = 0; i < expected.length; i++) {
    assert.equal(pass.blocks[i].offset, expected[i].offset);
    assert.equal(pass.blocks[i].size, expected[i].size);
    assert.equal(hex(pass.blocks[i].hash), expected[i].hash);
  }
  assert.equal(pass.bytesRead, String(3 * BLOCK + 17));
});
await test('unexpected end of file is an error and never a silent truncation', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 3 * BLOCK);
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([candidate('a.bin', p)], BLOCK))[0];
  const reader = new M.ContentReader.ContentReader(authFor());
  const handle = await reader.open(source, 'open');
  io.onRead = (call) => { if (call === 2) truncateSync(p, BLOCK); };
  const hasher = new M.BlockHasher.BlockHasher(BLOCK, BLOCK);
  await assert.rejects(hasher.hashPass(handle, source.size), /unexpected end of file/);
  await handle.close(new Error('primary'));
});
await test('a read error preserves the primary error and a failed close stays accounted', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 2 * BLOCK);
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([candidate('a.bin', p)], BLOCK))[0];
  const reader = new M.ContentReader.ContentReader(authFor());
  const handle = await reader.open(source, 'open');
  io.failReadAt = 2;
  io.failClose = true;
  const hasher = new M.BlockHasher.BlockHasher(BLOCK, BLOCK);
  await assert.rejects(hasher.hashPass(handle, source.size), /read failed/);
  await handle.close(new Error('primary read failure'));
  assert.equal(handle.state, 'uncertain', 'a failed close is never a confirmed close');
  assert.equal(handle.isClosedConfirmed, false);
  assert.equal(handle.isEnded, true);
  assert.ok(handle.detail.length > 0, 'an uncertain handle must say why');
  assert.equal(io.open.size, 1, 'a failed close must not be reported as a completed close');
  assert.equal(FsBoundary.retainedCount(), retainedBaseline + 1, 'the descriptor must stay tracked as retained');
  releaseRetained();
}, { retained: 1 });
await test('a failing close without a primary error is reported', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([candidate('a.bin', p)], BLOCK))[0];
  const handle = await new M.ContentReader.ContentReader(authFor()).open(source, 'open');
  io.failClose = true;
  await assert.rejects(handle.close(undefined), /close/);
  assert.equal(handle.state, 'uncertain');
  assert.equal(handle.isClosedConfirmed, false);
  await assert.rejects(handle.readAt(0, new ArrayBuffer(16)), /already closed/);
  assert.equal(io.open.size, 1, 'the descriptor stays retained when close fails');
  assert.equal(FsBoundary.retainedCount(), retainedBaseline + 1, 'the descriptor must stay tracked as retained');
  releaseRetained();
}, { retained: 1 });

// ---------- BlockHasher ----------
await test('block hashes match independent SHA-256 for the required sizes', async () => {
  const d = newDir();
  for (const size of [0, 1, BLOCK - 1, BLOCK, BLOCK + 1]) {
    const p = join(d, 's' + size + '.bin'); writeContent(p, size);
    const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([candidate('s' + size + '.bin', p)], BLOCK))[0];
    const handle = await new M.ContentReader.ContentReader(authFor()).open(source, 'open');
    const pass = await new M.BlockHasher.BlockHasher(BLOCK, BLOCK).hashPass(handle, source.size);
    await handle.close(undefined);
    const expected = hostBlocks(size, BLOCK);
    assert.equal(pass.blocks.length, expected.length, 'block count for size ' + size);
    for (let i = 0; i < expected.length; i++) assert.equal(hex(pass.blocks[i].hash), expected[i].hash, 'size ' + size + ' block ' + i);
  }
});
await test('block offsets and lengths are contiguous and only the final block may be short', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 2 * BLOCK + 5);
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([candidate('a.bin', p)], BLOCK))[0];
  const handle = await new M.ContentReader.ContentReader(authFor()).open(source, 'open');
  const pass = await new M.BlockHasher.BlockHasher(BLOCK, BLOCK).hashPass(handle, source.size);
  await handle.close(undefined);
  let offset = 0;
  for (let i = 0; i < pass.blocks.length; i++) {
    assert.equal(pass.blocks[i].offset, String(offset));
    assert.equal(pass.blocks[i].size, i === pass.blocks.length - 1 ? 5 : BLOCK);
    assert.equal(pass.blocks[i].hash.length, 32);
    offset += pass.blocks[i].size;
  }
  assert.equal(String(offset), source.size);
});
await test('a zero-byte source performs no read at all', async () => {
  const d = newDir(); const p = join(d, 'z.bin'); writeContent(p, 0);
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([candidate('z.bin', p)], BLOCK))[0];
  const handle = await new M.ContentReader.ContentReader(authFor()).open(source, 'open');
  const readsBefore = io.reads;
  const pass = await new M.BlockHasher.BlockHasher(BLOCK, BLOCK).hashPass(handle, source.size);
  await handle.close(undefined);
  assert.equal(pass.blocks.length, 0);
  assert.equal(io.reads, readsBefore, 'zero-byte source must not read');
});
await test('the read buffer never exceeds the configured chunk', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 5 * BLOCK + 3);
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([candidate('a.bin', p)], BLOCK))[0];
  const handle = await new M.ContentReader.ContentReader(authFor()).open(source, 'open');
  const hasher = new M.BlockHasher.BlockHasher(BLOCK, 65536);
  assert.equal(hasher.readChunkBytes, 65536);
  await hasher.hashPass(handle, source.size);
  await handle.close(undefined);
  assert.equal(io.maxBuffer, 65536);
});
await test('the second pass detects a content change with preserved size and mtime', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 2 * BLOCK);
  const before = lstatSync(p);
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([candidate('a.bin', p)], BLOCK))[0];
  const reader = new M.ContentReader.ContentReader(authFor());
  const first = await (async () => { const h = await reader.open(source, 'pass-1'); try { return await new M.BlockHasher.BlockHasher(BLOCK, BLOCK).hashPass(h, source.size); } finally { await h.close(undefined); } })();
  writeContent(p, 2 * BLOCK);
  const fd = openSync(p, 'r+'); const patch = Buffer.alloc(1, 0x5A); writeFd(fd, patch, 0, 1, BLOCK + 10); closeSync(fd);
  utimesSync(p, before.atime, before.mtime);
  const after = lstatSync(p);
  assert.equal(after.size, before.size); assert.equal(Math.floor(after.mtimeMs / 1000), Math.floor(before.mtimeMs / 1000));
  const second = await (async () => { const h = await reader.open(source, 'pass-2'); try { return await new M.BlockHasher.BlockHasher(BLOCK, BLOCK).hashPass(h, source.size); } finally { await h.close(undefined); } })();
  assert.throws(() => M.BlockHasher.BlockHasher.verify(first.blocks, second.blocks), /block hash changed/);
});

// ---------- OutboundGeneration (integration with the existing ManifestBuilder) ----------
await test('a verified generation becomes a ManifestBuilder manifest with real blocks', async () => {
  const d = newDir(); const a = join(d, 'a.bin'); const b = join(d, 'b.bin');
  writeContent(a, 2 * BLOCK + 9); writeContent(b, 0);
  const out = await new M.OutboundGeneration.OutboundGenerationBuilder(authFor()).build(
    generationInput([candidate('a.bin', a), candidate('b.bin', b)], BLOCK));
  const m = out.manifest;
  assert.equal(m.serveMode, 'reverify');
  assert.equal(m.files.length, 2);
  assert.equal(m.files[0].name, 'a.bin');
  assert.equal(m.files[0].origin, 'source');
  assert.equal(m.files[0].stagedSha256, '');
  assert.equal(m.files[1].blocks.length, 0);
  const expected = hostBlocks(2 * BLOCK + 9, BLOCK);
  assert.equal(m.files[0].blocks.length, expected.length);
  for (let i = 0; i < expected.length; i++) assert.equal(hex(m.files[0].blocks[i].hash), expected[i].hash);
  assert.equal(m.digest, sha(Buffer.from(m.canonical, 'utf8')));
  assert.ok(!m.canonical.includes(d), 'no source location may enter the canonical manifest');
  assert.ok(!JSON.stringify(m.toFileIndex()).includes(d), 'no source location may enter the wire index');
});
await test('the wire index of a verified generation round-trips through IndexCodec', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, BLOCK + 1);
  const out = await new M.OutboundGeneration.OutboundGenerationBuilder(authFor()).build(generationInput([candidate('a.bin', p)], BLOCK));
  const wire = out.manifest.toFileIndex();
  const back = M.IndexCodec.decodeIndex(M.IndexCodec.encodeIndex(wire), 'fixture-folder');
  assert.equal(back.files[0].size, String(BLOCK + 1));
  assert.equal(back.files[0].blockSize, BLOCK);
  assert.equal(back.files[0].blocks.length, 2);
  assert.equal(back.files[0].modifiedS, String(Math.floor(lstatSync(p).mtimeMs / 1000)));
});
await test('a removed source discards the whole generation and returns nothing', async () => {
  const d = newDir(); const a = join(d, 'a.bin'); const b = join(d, 'b.bin');
  writeContent(a, BLOCK); writeContent(b, BLOCK);
  io.onRead = (call) => { if (call === 2) unlinkSync(b); };
  await assert.rejects(new M.OutboundGeneration.OutboundGenerationBuilder(authFor()).build(
    generationInput([candidate('a.bin', a), candidate('b.bin', b)], BLOCK)), /invalidated/);
});
await test('a replaced source discards the whole generation', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 2 * BLOCK);
  const other = join(d, 'other.bin'); writeContent(other, 2 * BLOCK);
  io.onRead = (call) => { if (call === 2) renameSync(other, p); };
  await assert.rejects(new M.OutboundGeneration.OutboundGenerationBuilder(authFor()).build(
    generationInput([candidate('a.bin', p)], BLOCK)), /invalidated/);
});
await test('a content change with preserved size and mtime discards the whole generation', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 2 * BLOCK);
  const before = lstatSync(p);
  io.onRead = (call) => {
    if (call === 3) { const fd = openSync(p, 'r+'); writeFd(fd, Buffer.alloc(1, 0x33), 0, 1, BLOCK + 7); closeSync(fd);
      utimesSync(p, before.atime, before.mtime); }
  };
  await assert.rejects(new M.OutboundGeneration.OutboundGenerationBuilder(authFor()).build(
    generationInput([candidate('a.bin', p)], BLOCK)), /invalidated/);
});
await test('a grant lost between the two passes discards the whole generation', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 2 * BLOCK);
  grantUri(uriOf(p));
  const c = candidate('a.bin', uriOf(p), { grant: { grantId: 'grant-a.bin', kind: 'uri' } });
  io.onRead = (call) => { if (call === 3) revokeUri(uriOf(p)); };
  await assert.rejects(new M.OutboundGeneration.OutboundGenerationBuilder(authFor()).build(generationInput([c], BLOCK)), /invalidated/);
});
await test('access lost before open discards the generation without opening a descriptor', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, BLOCK);
  const c = candidate('a.bin', uriOf(p), { grant: { grantId: 'grant-a.bin', kind: 'uri' } });
  // Held at scan time, revoked before the first checkpoint: the guard refuses before anything is opened.
  grantUri(uriOf(p));
  await assert.rejects(new M.OutboundGeneration.OutboundGenerationBuilder(authFor()).build(
    generationInput([c], BLOCK, { onStage: async (stage) => { if (stage === 'before-first-pass') revokeUri(uriOf(p)); } })),
    /invalidated at before-first-pass/);
  assert.equal(io.opens, 0, 'no descriptor may be opened without a grant');
  // Not held at all: the scan refuses it and collects no metadata of it.
  const lstatsBefore = io.lstats;
  await assert.rejects(new M.OutboundGeneration.OutboundGenerationBuilder(authFor()).build(generationInput([c], BLOCK)),
    /source not authorized/);
  assert.equal(io.opens, 0, 'no descriptor may be opened without a grant');
  assert.equal(io.lstats, lstatsBefore, 'no metadata of an unauthorized source may be collected');
  grantUri(uriOf(p));
});
await test('an access loss during the first pass is detected before the second pass starts', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 4 * BLOCK);
  let pass2Reads = 0;
  io.onRead = (call) => { if (call === 3) chmodSync(p, 0o000); };
  const builder = new M.OutboundGeneration.OutboundGenerationBuilder(authFor());
  await assert.rejects(builder.build(generationInput([candidate('a.bin', p)], BLOCK)), /invalidated/);
  pass2Reads = io.reads;
  chmodSync(p, 0o600);
  assert.equal(pass2Reads, 4, 'only the four first-pass block reads may happen; the second pass must not start');
});
await test('every terminating path closes the descriptor', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 3 * BLOCK);
  const io2 = io;
  io2.failReadAt = 2;
  await assert.rejects(new M.OutboundGeneration.OutboundGenerationBuilder(authFor()).build(generationInput([candidate('a.bin', p)], BLOCK)), /invalidated/);
  assert.equal(io.open.size, 0);
});
await test('the manifest limits still apply to a real generation', async () => {
  const d = newDir(); const p = join(d, 'big.bin'); writeFileSync(p, ''); truncateSync(p, 1073741825);
  await assert.rejects(new M.OutboundGeneration.OutboundGenerationBuilder(authFor()).build(generationInput([candidate('big.bin', p)], BLOCK)), /block count limit/);
});

await test('the stage observer sees the documented checkpoint order', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 2 * BLOCK);
  const stages = [];
  await new M.OutboundGeneration.OutboundGenerationBuilder(authFor()).build(
    generationInput([candidate('a.bin', p)], BLOCK, { onStage: async (stage) => { stages.push(stage); } }));
  assert.deepEqual(stages, ['before-first-pass', 'first-pass', 'between-passes', 'second-pass', 'verify-passes',
    'after-second-pass', 'final-generation-check']);
});
await test('a change made during the first pass with preserved identity is caught by the second pass', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 4 * BLOCK);
  const before = lstatSync(p);
  await assert.rejects(new M.OutboundGeneration.OutboundGenerationBuilder(authFor()).build(
    generationInput([candidate('a.bin', p)], BLOCK, {
      onBlock: async (index) => {
        if (index !== 1) return;
        const fd = openSync(p, 'r+'); writeFd(fd, Buffer.alloc(1, 0x7E), 0, 1, BLOCK + 3); closeSync(fd);
        utimesSync(p, before.atime, before.mtime);
      },
    })), /invalidated at verify-passes/);
});
await test('a grant lost exactly before the second pass is reported at that stage', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 2 * BLOCK);
  grantUri(uriOf(p));
  const c = candidate('a.bin', uriOf(p), { grant: { grantId: 'grant-a.bin', kind: 'uri' } });
  await assert.rejects(new M.OutboundGeneration.OutboundGenerationBuilder(authFor()).build(
    generationInput([c], BLOCK, { onStage: async (stage) => { if (stage === 'second-pass') revokeUri(uriOf(p)); } })),
    /invalidated at second-pass/);
  grantUri(uriOf(p));
});
// ---------- grant checker: only a verified true is an authorization ----------
function uriCandidate(name, p) { return candidate(name, uriOf(p), { grant: { grantId: 'grant-' + name, kind: 'uri' } }); }
await test('a false permission answer is never an authorization', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  grantUri(uriOf(p));
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([uriCandidate('a.bin', p)], BLOCK))[0];
  share.calls.length = 0;
  const original = fileShare.checkPersistentPermission;
  fileShare.checkPersistentPermission = async () => { share.calls.push('check'); return [false]; };
  try {
    await assert.rejects(new M.ContentReader.ContentReader(authFor()).open(source, 'open'), /persistent read permission not held/);
  } finally { fileShare.checkPersistentPermission = original; revokeUri(uriOf(p)); }
  assert.equal(io.opens, 0, 'a false answer must not open a descriptor');
  assert.deepEqual(share.calls, ['check'], 'activation must not be attempted for a false answer');
});
await test('a thrown permission check is never an authorization', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  grantUri(uriOf(p));
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([uriCandidate('a.bin', p)], BLOCK))[0];
  const original = fileShare.checkPersistentPermission;
  fileShare.checkPersistentPermission = async () => { throw new Error('permission service unavailable'); };
  try {
    await assert.rejects(new M.ContentReader.ContentReader(authFor()).open(source, 'open'), /permission check failed/);
  } finally { fileShare.checkPersistentPermission = original; revokeUri(uriOf(p)); }
  assert.equal(io.opens, 0, 'a thrown check must not open a descriptor');
});
await test('an unverifiable permission answer is never an authorization', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  grantUri(uriOf(p));
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([uriCandidate('a.bin', p)], BLOCK))[0];
  const reader = new M.ContentReader.ContentReader(authFor());
  const original = fileShare.checkPersistentPermission;
  try {
    for (const answer of [null, undefined, [], [true, false], {}, 'true', 1, [1], ['true'], [null]]) {
      fileShare.checkPersistentPermission = async () => answer;
      await assert.rejects(reader.open(source, 'open'),
        /permission state could not be verified|persistent read permission not held/,
        'answer ' + JSON.stringify(answer) + ' must not authorize');
      assert.equal(io.opens, 0, 'no descriptor for answer ' + JSON.stringify(answer));
    }
  } finally { fileShare.checkPersistentPermission = original; revokeUri(uriOf(p)); }
});
await test('a failing activation is never an authorization', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  grantUri(uriOf(p));
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([uriCandidate('a.bin', p)], BLOCK))[0];
  const original = fileShare.activatePermission;
  fileShare.activatePermission = async () => { throw new Error('no persistent permission'); };
  try {
    await assert.rejects(new M.ContentReader.ContentReader(authFor()).open(source, 'open'), /activation failed/);
  } finally { fileShare.activatePermission = original; revokeUri(uriOf(p)); }
  assert.equal(io.opens, 0, 'a failed activation must not open a descriptor');
});
await test('an unsupported grant kind never reaches the platform', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([candidate('a.bin', p)], BLOCK))[0];
  source.grant.kind = 'unknown';
  await assert.rejects(new M.ContentReader.ContentReader(authFor()).open(source, 'open'), /unsupported grant kind/);
  assert.equal(io.opens, 0);
  assert.deepEqual(share.calls, [], 'no platform call may be made for an unknown grant kind');
});
await test('a sandbox source must be an absolute path inside an authorized root', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  const scanner = new M.SourceScanner.SourceScanner(authFor());
  for (const location of ['file://other.bundle/data/storage/el2/base/haps/entry/files/a.bin',
    'file://' + p, 'a.bin', '', 'media://asset/1']) {
    await assert.rejects(scanner.scan([candidate('a.bin', location)], BLOCK),
      /source not authorized|invalid source location/, 'location ' + JSON.stringify(location) + ' must not authorize');
    assert.equal(io.opens, 0, 'no descriptor for location ' + JSON.stringify(location));
    assert.deepEqual(share.calls, [], 'no platform call for a location that is not an authorized path');
  }
});
await test('an authorized absolute path stays a sandbox source without a platform call', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([candidate('a.bin', p)], BLOCK))[0];
  assert.equal(source.location, p, 'the descriptor carries the canonical path that may be opened');
  const handle = await new M.ContentReader.ContentReader(authFor()).open(source, 'open');
  await handle.close(undefined);
  assert.deepEqual(share.calls, []);
});
await test('a sandbox source makes no platform permission call', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([candidate('a.bin', p)], BLOCK))[0];
  const handle = await new M.ContentReader.ContentReader(authFor()).open(source, 'open');
  await handle.close(undefined);
  assert.deepEqual(share.calls, [], 'a sandbox source needs no platform grant');
});

// ---------- sandbox authorization: the grant kind authorizes nothing ----------
await test('the grant kind sandbox alone authorizes nothing without a root', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  await assert.rejects(new M.SourceScanner.SourceScanner(authFor([])).scan([candidate('a.bin', p)], BLOCK),
    /source not authorized/);
  await assert.rejects(new M.OutboundGeneration.OutboundGenerationBuilder(authFor([]))
    .build(generationInput([candidate('a.bin', p)], BLOCK)), /source not authorized/);
  assert.equal(io.opens, 0, 'nothing may be opened without an authorized root');
  assert.equal(io.reads, 0, 'nothing may be read without an authorized root');
});
await test('a source outside every authorized root is never opened, read or published', async () => {
  const root = newDir(); const other = newDir();
  const outside = join(other, 'outside.bin'); writeContent(outside, 4096);
  const authorization = authFor([root]);
  await assert.rejects(new M.SourceScanner.SourceScanner(authorization).scan([candidate('outside.bin', outside)], BLOCK),
    /source not authorized/);
  let result = undefined;
  await assert.rejects((async () => {
    result = await new M.OutboundGeneration.OutboundGenerationBuilder(authorization)
      .build(generationInput([candidate('outside.bin', outside)], BLOCK));
  })(), /source not authorized/);
  assert.equal(result, undefined, 'no manifest and no metadata of an unauthorized source may be handed over');
  assert.equal(io.opens, 0, 'an unauthorized source must not be opened');
  assert.equal(io.reads, 0, 'an unauthorized source must not be hashed');
  assert.deepEqual(share.calls, [], 'a sandbox source needs no platform call');
});
await test('an authorized root must be an absolute directory', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  for (const roots of [['relative'], [''], ['/'], [p], ['/tmp/does-not-exist-h0131b']]) {
    await assert.rejects(new M.SourceScanner.SourceScanner(authFor(roots)).scan([candidate('a.bin', p)], BLOCK),
      /source not authorized/, 'roots ' + JSON.stringify(roots) + ' must not authorize');
  }
  assert.equal(io.opens, 0);
});
await test('a parent directory reference is refused even when it stays inside the root', async () => {
  const d = newDir(); const sub = join(d, 'sub'); mkdirSync(sub, { recursive: true });
  const p = join(d, 'a.bin'); writeContent(p, 10);
  const scanner = new M.SourceScanner.SourceScanner(authFor([d]));
  await assert.rejects(scanner.scan([candidate('a.bin', sub + '/../a.bin')], BLOCK), /parent directory reference/);
  assert.equal(io.opens, 0);
  // A '.' component is normalized away and the canonical path is what the descriptor carries.
  const out = await scanner.scan([candidate('a.bin', d + '/./a.bin')], BLOCK);
  assert.equal(out[0].location, p, 'the descriptor must carry the normalized canonical path');
});
await test('a symbolic link anywhere below an authorized root is refused', async () => {
  const d = newDir(); const other = newDir();
  const outside = join(other, 'outside.bin'); writeContent(outside, 4096);
  const linkDir = join(d, 'linkdir'); symlinkSync(other, linkDir);
  const linkFile = join(d, 'linkfile.bin'); symlinkSync(outside, linkFile);
  const scanner = new M.SourceScanner.SourceScanner(authFor([d]));
  await assert.rejects(scanner.scan([candidate('via-dir.bin', linkDir + '/outside.bin')], BLOCK), /symbolic link/);
  await assert.rejects(scanner.scan([candidate('linkfile.bin', linkFile)], BLOCK), /symbolic link/);
  assert.equal(io.opens, 0, 'no descriptor may be opened through a symbolic link');
  assert.equal(io.reads, 0, 'nothing may be read through a symbolic link');
});
await test('a second authorized root grants exactly that directory and nothing else', async () => {
  const first = newDir(); const second = newDir();
  const p = join(second, 'b.bin'); writeContent(p, 2 * BLOCK + 5);
  const out = await new M.OutboundGeneration.OutboundGenerationBuilder(authFor([first, second]))
    .build(generationInput([candidate('b.bin', p)], BLOCK));
  assert.equal(out.manifest.files.length, 1);
  const expected = hostBlocks(2 * BLOCK + 5, BLOCK);
  assert.equal(out.manifest.files[0].blocks.length, expected.length);
  for (let i = 0; i < expected.length; i++) assert.equal(hex(out.manifest.files[0].blocks[i].hash), expected[i].hash);
  await assert.rejects(new M.OutboundGeneration.OutboundGenerationBuilder(authFor([first]))
    .build(generationInput([candidate('b.bin', p)], BLOCK)), /source not authorized/);
});
await test('a location that leaves its authorized root between the check and the open is refused', async () => {
  const d = newDir(); const other = newDir();
  const sub = join(d, 'sub'); mkdirSync(sub, { recursive: true });
  const p = join(sub, 'a.bin'); writeContent(p, BLOCK);
  writeContent(join(other, 'a.bin'), BLOCK);
  const authorization = authFor([d]);
  let result = undefined;
  await assert.rejects((async () => {
    result = await new M.OutboundGeneration.OutboundGenerationBuilder(authorization)
      .build(generationInput([candidate('a.bin', p)], BLOCK, {
        onStage: async (stage) => {
          if (stage !== 'before-first-pass') return;
          renameSync(sub, sub + '.old'); symlinkSync(other, sub);
        } }));
  })(), /invalidated/);
  assert.equal(result, undefined, 'no manifest may be handed over');
  assert.equal(io.open.size, 0, 'no descriptor may stay open');
});
await test('a re-verified location must be the canonical path', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([candidate('a.bin', p)], BLOCK))[0];
  source.location = d + '/./a.bin';
  await assert.rejects(new M.ContentReader.ContentReader(authFor()).open(source, 'open'), /not canonical/);
  assert.equal(io.opens, 0);
});
await test('an authorized root that changes identity stops authorizing', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  const authorization = authFor([d]);
  const source = (await new M.SourceScanner.SourceScanner(authorization).scan([candidate('a.bin', p)], BLOCK))[0];
  const moved = d + '.moved'; renameSync(d, moved);
  try {
    await assert.rejects(new M.ContentReader.ContentReader(authorization).open(source, 'open'), /authorized root/);
    assert.equal(io.opens, 0);
  } finally { renameSync(moved, d); }
});
await test('a uri grant must name a URI and stays bound to exactly that location', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  const scanner = new M.SourceScanner.SourceScanner(authFor());
  await assert.rejects(scanner.scan([candidate('a.bin', p, { grant: { grantId: 'g', kind: 'uri' } })], BLOCK),
    /uri grant location is not a URI/);
  const uri = uriOf(p);
  grantUri(uri);
  const source = (await scanner.scan([candidate('a.bin', uri, { grant: { grantId: 'g', kind: 'uri' } })], BLOCK))[0];
  assert.equal(source.location, uri, 'the permission is checked for exactly the location that is opened');
  share.calls.length = 0;
  const handle = await new M.ContentReader.ContentReader(authFor()).open(source, 'open');
  await handle.close(undefined);
  assert.deepEqual(share.calls, ['check', 'activate', 'check']);
  revokeUri(uri);
});
await test('a permission that is not held after activation is refused', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  const uri = uriOf(p); grantUri(uri);
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([uriCandidate('a.bin', p)], BLOCK))[0];
  const original = fileShare.checkPersistentPermission;
  let calls = 0;
  fileShare.checkPersistentPermission = async () => { share.calls.push('check'); calls++; return calls === 1 ? [true] : [false]; };
  try {
    await assert.rejects(new M.ContentReader.ContentReader(authFor()).open(source, 'open'), /permission not held after activation/);
  } finally { fileShare.checkPersistentPermission = original; revokeUri(uri); }
  assert.equal(io.opens, 0, 'no descriptor without a permission that is still held');
});

// ---------- GenerationGuard reuse and publication of an invalidated generation ----------
await test('an invalidated guard refuses every later check', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([candidate('a.bin', p)], BLOCK))[0];
  const boundary = new FsBoundary();
  const reader = new M.ContentReader.ContentReader(authFor(), boundary);
  const guard = new M.GenerationGuard.GenerationGuard('generation-A', boundary, reader);
  assert.equal(guard.isInvalidated, false);
  assert.throws(() => guard.fail(source, 'first-pass', 'manual invalidation'), /invalidated at first-pass/);
  assert.equal(guard.isInvalidated, true);
  assert.equal(guard.reason, 'first-pass: manual invalidation');
  await assert.rejects(guard.verifyState(source, 'second-pass'), /generation already invalidated/);
  await assert.rejects(guard.probeAccess(source, 'second-pass'), /generation already invalidated/);
  assert.equal(io.opens, 0, 'an invalidated guard must not open a descriptor');
});
await test('an invalidated generation does not poison the next generation', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 2 * BLOCK);
  const before = lstatSync(p);
  const builder = new M.OutboundGeneration.OutboundGenerationBuilder(authFor());
  await assert.rejects(builder.build(generationInput([candidate('a.bin', p)], BLOCK, {
    onBlock: async (index) => {
      if (index !== 0) return;
      const fd = openSync(p, 'r+'); writeFd(fd, Buffer.alloc(1, 0x44), 0, 1, 5); closeSync(fd);
      utimesSync(p, before.atime, before.mtime);
    } })), /invalidated at verify-passes/);
  writeContent(p, 2 * BLOCK);
  const out = await builder.build(generationInput([candidate('a.bin', p)], BLOCK));
  assert.equal(out.manifest.files.length, 1);
  assert.equal(out.manifest.files[0].blocks.length, 2);
  const expected = hostBlocks(2 * BLOCK, BLOCK);
  for (let i = 0; i < expected.length; i++) assert.equal(hex(out.manifest.files[0].blocks[i].hash), expected[i].hash);
});
await test('a later failing source publishes nothing of the earlier verified source', async () => {
  const d = newDir(); const a = join(d, 'a.bin'); const b = join(d, 'b.bin');
  writeContent(a, 2 * BLOCK); writeContent(b, 2 * BLOCK);
  const before = lstatSync(b);
  let calls = 0; let result = undefined;
  await assert.rejects((async () => {
    result = await new M.OutboundGeneration.OutboundGenerationBuilder(authFor()).build(
      generationInput([candidate('a.bin', a), candidate('b.bin', b)], BLOCK, {
        onBlock: async () => {
          calls++;
          if (calls !== 5) return;
          const fd = openSync(b, 'r+'); writeFd(fd, Buffer.alloc(1, 0x55), 0, 1, 7); closeSync(fd);
          utimesSync(b, before.atime, before.mtime);
        } }));
  })(), /invalidated at verify-passes for b\.bin/);
  assert.equal(result, undefined, 'no manifest may be handed over');
  assert.ok(calls >= 5, 'the second source must have been read before the generation was discarded');
});

// ---------- limits: 8192 blocks per generation, 4 GiB per file, blockSize choice ----------
function sparseFile(dir, name, size) { const p = join(dir, name); writeFileSync(p, ''); truncateSync(p, size); return p; }
function fakeBlocks(count, blockSize) {
  const out = [];
  for (let i = 0; i < count; i++) out.push({ offset: String(i * blockSize), size: blockSize, hash: new Uint8Array(32).fill(i & 0xFF) });
  return out;
}
function manifestFile(name, count, blockSize) {
  return { itemKey: 'item-' + name, name, kind: 'file', size: String(count * blockSize), blockSize,
    blocks: fakeBlocks(count, blockSize), mtimeMs: 0, versionJson: '[{"id":"1","value":"1"}]', sequence: '1',
    deleted: false, origin: 'source', stagedSha256: '', grantId: 'grant-' + name };
}
await test('the block budget is 8192 blocks per generation and interacts with blockSize', async () => {
  const d = newDir(); const GiB = 1073741824;
  const scanner = new M.SourceScanner.SourceScanner(authFor());
  const one = sparseFile(d, 'one.bin', GiB);
  const two = sparseFile(d, 'two.bin', 2 * GiB);
  const four = sparseFile(d, 'four.bin', 4 * GiB);
  // at 128 KiB the block budget binds at 1 GiB
  assert.equal((await scanner.scan([candidate('one.bin', one)], 131072))[0].blockCount, 8192);
  await assert.rejects(scanner.scan([candidate('more.bin', sparseFile(d, 'more.bin', GiB + 1))], 131072), /block count limit/);
  // the budget accumulates over the sources of one generation
  const half = sparseFile(d, 'half.bin', 4096 * 131072);
  const half2 = sparseFile(d, 'half2.bin', 4096 * 131072);
  const halfPlus = sparseFile(d, 'halfplus.bin', 4097 * 131072);
  const pair = await scanner.scan([candidate('half.bin', half), candidate('half2.bin', half2)], 131072);
  assert.equal(pair[0].blockCount + pair[1].blockCount, 8192);
  await assert.rejects(scanner.scan([candidate('half.bin', half), candidate('halfplus.bin', halfPlus)], 131072), /block count limit/);
  // the effective per-file ceiling is min(4 GiB, 8192 x blockSize)
  assert.equal((await scanner.scan([candidate('two.bin', two)], 262144))[0].blockCount, 8192);
  assert.equal((await scanner.scan([candidate('four.bin', four)], 524288))[0].blockCount, 8192);
  assert.equal((await scanner.scan([candidate('four.bin', four)], 1048576))[0].blockCount, 4096);
  assert.equal((await scanner.scan([candidate('four.bin', four)], 16777216))[0].blockCount, 256);
  // a file inside the size limit can still be refused by the block budget
  await assert.rejects(scanner.scan([candidate('four.bin', four)], 131072), /block count limit/);
  // the file size limit binds from 512 KiB upwards
  await assert.rejects(scanner.scan([candidate('fourplus.bin', sparseFile(d, 'fourplus.bin', 4 * GiB + 1))], 524288), /file size limit/);
  // block sizes outside the IndexCodec set are refused
  for (const bad of [65536, 131073, 33554432]) {
    await assert.rejects(scanner.scan([candidate('one.bin', one)], bad), /invalid block size/);
  }
});
await test('the manifest module enforces the same 8192 block budget per generation', async () => {
  const generation = (files) => ({ generationId: 'generation-A', epoch: 1, folderId: 'fixture-folder',
    state: 'closed', serveMode: 'reverify', files });
  const ok = await new M.ManifestBuilder.ManifestBuilder().build(generation([
    manifestFile('a.bin', 4096, 131072), manifestFile('b.bin', 4096, 131072)]));
  assert.equal(ok.files.length, 2);
  await assert.rejects(new M.ManifestBuilder.ManifestBuilder().build(generation([
    manifestFile('a.bin', 4096, 131072), manifestFile('b.bin', 4097, 131072)])), /block count limit/);
});

// ---------- N01: authorization before any metadata and before any read ----------
await test('no metadata is collected for a uri grant that is not held', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  const scanner = new M.SourceScanner.SourceScanner(authFor());
  const before = io.lstats;
  await assert.rejects(scanner.scan([uriCandidate('a.bin', p)], BLOCK), /persistent read permission not held/);
  assert.equal(io.lstats, before, 'an unverified uri grant must not lead to a single metadata call');
  assert.equal(io.opens, 0);
});
await test('no metadata is collected for a location outside every authorized root', async () => {
  const root = newDir(); const other = newDir();
  const outside = join(other, 'outside.bin'); writeContent(outside, 4096);
  const before = io.lstats;
  await assert.rejects(new M.SourceScanner.SourceScanner(authFor([root])).scan([candidate('outside.bin', outside)], BLOCK),
    /source not authorized/);
  assert.equal(io.lstats, before, 'no metadata of an unauthorized location may be collected');
  assert.equal(io.opens, 0);
});
await test('the guard authorizes before it collects metadata', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  grantUri(uriOf(p));
  const boundary = new FsBoundary();
  const source = (await new M.SourceScanner.SourceScanner(authFor(), boundary).scan([uriCandidate('a.bin', p)], BLOCK))[0];
  revokeUri(uriOf(p));
  const guard = new M.GenerationGuard.GenerationGuard('generation-A', boundary,
    new M.ContentReader.ContentReader(authFor(), boundary));
  const before = io.lstats;
  await assert.rejects(guard.verifyState(source, 'before-first-pass'), /invalidated at before-first-pass/);
  assert.equal(io.lstats, before, 'the grant is checked before the source metadata is read');
  assert.ok(guard.reason.indexOf('persistent read permission not held') >= 0, 'reason was ' + guard.reason);
  assert.equal(io.opens, 0);
  grantUri(uriOf(p));
});

// ---------- N02: the whole generation is re-verified before the manifest ----------
await test('a source changed after it was read is caught by the final generation check', async () => {
  const d = newDir(); const a = join(d, 'a.bin'); const b = join(d, 'b.bin');
  writeContent(a, 2 * BLOCK); writeContent(b, 2 * BLOCK);
  let completed = 0; let result = undefined;
  await assert.rejects((async () => {
    result = await new M.OutboundGeneration.OutboundGenerationBuilder(authFor()).build(
      generationInput([candidate('a.bin', a), candidate('b.bin', b)], BLOCK, {
        onStage: async (stage) => {
          if (stage === 'after-second-pass') completed++;
          // the first source is complete and verified; it changes while the second one is being read
          if (stage === 'second-pass' && completed === 1) truncateSync(a, BLOCK);
        } }));
  })(), /invalidated at final-generation-check for a\.bin/);
  assert.equal(result, undefined, 'no manifest may be handed over');
});
await test('the final generation check re-authorizes every source', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 2 * BLOCK);
  grantUri(uriOf(p));
  let result = undefined;
  await assert.rejects((async () => {
    result = await new M.OutboundGeneration.OutboundGenerationBuilder(authFor()).build(
      generationInput([uriCandidate('a.bin', p)], BLOCK,
        { onStage: async (stage) => { if (stage === 'final-generation-check') revokeUri(uriOf(p)); } }));
  })(), /invalidated at final-generation-check/);
  assert.equal(result, undefined, 'no manifest may be handed over');
  grantUri(uriOf(p));
});

// ---------- N03: the generation works on its own copy of the input ----------
await test('an input changed right after the call cannot change what is scanned', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, BLOCK);
  const input = generationInput([candidate('a.bin', p)], BLOCK);
  const promise = new M.OutboundGeneration.OutboundGenerationBuilder(authFor()).build(input);
  // The copy is taken before the first await: the caller's object changes immediately after the call.
  input.candidates[0].sourceUri = join(d, 'does-not-exist.bin');
  await assert.rejects(promise, (e) => e instanceof M.OutboundGeneration.OutboundInputChangedError &&
    e.field === 'candidates[0]' && !/not authorized/.test(String(e.message)));
  assert.equal(io.opens, 0, 'nothing may be opened for a rejected generation');
});
await test('an input changed by an observer invalidates the generation before anything is read', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 2 * BLOCK);
  const input = generationInput([candidate('a.bin', p)], BLOCK);
  input.onStage = async (stage) => { if (stage === 'before-first-pass') input.blockSize = 262144; };
  let result = undefined;
  await assert.rejects((async () => {
    result = await new M.OutboundGeneration.OutboundGenerationBuilder(authFor()).build(input);
  })(), /input changed while the generation was being built: blockSize/);
  assert.equal(result, undefined, 'no manifest may be handed over');
  assert.equal(io.opens, 0);
});
await test('a candidate added by the caller during the build never reaches the generation', async () => {
  const d = newDir(); const a = join(d, 'a.bin'); const b = join(d, 'b.bin');
  writeContent(a, BLOCK); writeContent(b, BLOCK);
  const input = generationInput([candidate('a.bin', a)], BLOCK);
  input.onStage = async (stage) => { if (stage === 'first-pass') input.candidates.push(candidate('b.bin', b)); };
  await assert.rejects(new M.OutboundGeneration.OutboundGenerationBuilder(authFor()).build(input),
    /input changed while the generation was being built: candidates/);
  assert.equal(io.opens, 0, 'the added source must not be opened');
});

// ---------- N04: the first invalidation reason is kept ----------
await test('the first invalidation reason survives every later refusal', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); const q = join(d, 'b.bin'); writeContent(p, 10); writeContent(q, 10);
  const boundary = new FsBoundary();
  const sources = await new M.SourceScanner.SourceScanner(authFor(), boundary)
    .scan([candidate('a.bin', p), candidate('b.bin', q)], BLOCK);
  const guard = new M.GenerationGuard.GenerationGuard('generation-A', boundary,
    new M.ContentReader.ContentReader(authFor(), boundary));
  assert.throws(() => guard.fail(sources[0], 'first-pass', 'manual invalidation'), /invalidated at first-pass/);
  assert.equal(guard.reason, 'first-pass: manual invalidation');
  await assert.rejects(guard.verifyState(sources[0], 'second-pass'), /generation already invalidated/);
  assert.equal(guard.reason, 'first-pass: manual invalidation', 'a later state check must not replace the first reason');
  await assert.rejects(guard.probeAccess(sources[1], 'verify-passes'), /generation already invalidated/);
  assert.equal(guard.reason, 'first-pass: manual invalidation', 'a later access probe must not replace the first reason');
  assert.throws(() => guard.fail(sources[1], 'third', 'another reason'), /invalidated at third/);
  assert.equal(guard.reason, 'first-pass: manual invalidation', 'a later refusal must not replace the first reason');
  assert.equal(io.opens, 0);
});

// ---------- N05: the authorized roots are the only trusted input ----------
await test('a candidate field cannot add or widen an authorized root', async () => {
  const root = newDir(); const other = newDir();
  const p = join(other, 'a.bin'); writeContent(p, 10);
  const c = candidate('a.bin', p);
  c.root = other; c.authorizedRoot = other; c.grant.root = other;
  await assert.rejects(new M.SourceScanner.SourceScanner(authFor([root])).scan([c], BLOCK), /source not authorized/);
  assert.equal(io.opens, 0);
  assert.equal(io.lstats, 0, 'no metadata of a location outside the roots may be collected');
});

// ---------- N06: descriptor lifecycle ----------
await test('a handle reports a confirmed close and refuses every later read', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, BLOCK);
  const source = (await new M.SourceScanner.SourceScanner(authFor()).scan([candidate('a.bin', p)], BLOCK))[0];
  const handle = await new M.ContentReader.ContentReader(authFor()).open(source, 'open');
  assert.equal(handle.state, 'open');
  assert.equal(handle.isEnded, false);
  assert.equal(handle.isClosedConfirmed, false);
  await handle.close(undefined);
  assert.equal(handle.state, 'closed');
  assert.equal(handle.isClosedConfirmed, true);
  assert.equal(handle.isEnded, true);
  assert.equal(handle.detail, '');
  await assert.rejects(handle.readAt(0, new ArrayBuffer(16)), /already closed/);
  await handle.close(undefined);
});
// ---------- verified staging ----------
function stagingSetup(root, authorization, boundary) {
  const dir = join(root, 'staging');
  mkdirSync(dir, { recursive: true });
  const reader = new M.ContentReader.ContentReader(authorization, boundary);
  return { dir, staging: new M.VerifiedStaging.VerifiedStaging(authorization, dir, reader, boundary) };
}
function generationDirectoryOf(dir, generationId) {
  return join(dir, createHash('sha256').update('generation\u0000' + generationId).digest('hex'));
}
function itemNameOf(generationId, itemKey, suffix) {
  return createHash('sha256').update('item\u0000' + generationId + '\u0000' + itemKey).digest('hex') + suffix;
}
await test('staging writes a verified copy and the manifest becomes a staging manifest', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 2 * BLOCK + 9);
  const authorization = authFor([d]); const boundary = new FsBoundary();
  const { dir, staging } = stagingSetup(d, authorization, boundary);
  const out = await new M.OutboundGeneration.OutboundGenerationBuilder(authorization, boundary)
    .build(generationInput([candidate('a.bin', p)], BLOCK, { staging }));
  assert.equal(out.manifest.serveMode, 'staging');
  assert.equal(out.manifest.files[0].origin, 'staging');
  assert.match(out.manifest.files[0].stagedSha256, /^[0-9a-f]{64}$/);
  assert.equal(out.staging.length, 1);
  const record = out.staging[0];
  const stored = readFileSync(record.stagedPath);
  assert.equal(stored.length, 2 * BLOCK + 9);
  assert.equal(sha(stored), record.stagedSha256, 'the staged bytes must hash to the recorded digest');
  assert.equal(out.manifest.files[0].stagedSha256, record.stagedSha256);
  const expected = hostBlocks(2 * BLOCK + 9, BLOCK);
  for (let i = 0; i < expected.length; i++) assert.equal(hex(record.blocks[i].hash), expected[i].hash);
  assert.ok(record.stagedPath.startsWith(dir + '/'), 'the copy must lie inside the staging root');
});
await test('a zero-byte source stages an empty verified copy', async () => {
  const d = newDir(); const p = join(d, 'z.bin'); writeContent(p, 0);
  const authorization = authFor([d]); const boundary = new FsBoundary();
  const { staging } = stagingSetup(d, authorization, boundary);
  const out = await new M.OutboundGeneration.OutboundGenerationBuilder(authorization, boundary)
    .build(generationInput([candidate('z.bin', p)], BLOCK, { staging }));
  assert.equal(out.staging[0].size, '0');
  assert.equal(out.staging[0].blocks.length, 0);
  assert.equal(readFileSync(out.staging[0].stagedPath).length, 0);
  assert.equal(out.manifest.files[0].stagedSha256, sha(Buffer.alloc(0)));
});
await test('staging refuses an incomplete leftover of an interrupted run', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, BLOCK);
  const authorization = authFor([d]); const boundary = new FsBoundary();
  const { dir, staging } = stagingSetup(d, authorization, boundary);
  const builder = new M.OutboundGeneration.OutboundGenerationBuilder(authorization, boundary);
  const input = () => generationInput([candidate('a.bin', p)], BLOCK, { staging });
  const genDir = generationDirectoryOf(dir, 'generation-A');
  mkdirSync(genDir, { recursive: true });
  // The name is the one this module derives, so the leftover is provably an owned staging object.
  const partial = join(genDir, itemNameOf('generation-A', 'item-a.bin', '.partial'));
  writeFileSync(partial, 'unverified');
  assert.deepEqual(await staging.incomplete('generation-A'), [partial]);
  await assert.rejects(builder.build(input()), /incomplete staging file of an interrupted run exists/);
  assert.equal(existsSync(partial), true, 'a refused run must not remove what it did not create');
  assert.equal((await staging.discardIncomplete('generation-A')).state, 'removed');
  assert.equal(existsSync(partial), false);
  assert.deepEqual(await staging.incomplete('generation-A'), []);
});
await test('a staging directory that cannot be listed is refused and never reported as cleaned', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, BLOCK);
  const authorization = authFor([d]); const boundary = new FsBoundary();
  const { dir, staging } = stagingSetup(d, authorization, boundary);
  const builder = new M.OutboundGeneration.OutboundGenerationBuilder(authorization, boundary);
  const input = () => generationInput([candidate('a.bin', p)], BLOCK, { staging });
  const genDir = generationDirectoryOf(dir, 'generation-A');
  mkdirSync(genDir, { recursive: true });
  const partial = join(genDir, itemNameOf('generation-A', 'item-a.bin', '.partial'));
  writeFileSync(partial, 'unverified');
  io.failList = () => true;
  // An unlistable directory is an unverifiable state: the leftover may be there without being visible.
  await assert.rejects(builder.build(input()), /the staging directory could not be listed/);
  assert.equal(existsSync(partial), true, 'a refused run must not remove what it did not create');
  await assert.rejects(staging.incomplete('generation-A'), /the staging directory could not be listed/);
  const outcome = await staging.discardIncomplete('generation-A');
  assert.equal(outcome.state, 'uncertain', 'an unknown state must never be reported as a confirmed removal');
  assert.equal(existsSync(partial), true, 'the leftover must still be there');
  io.failList = undefined;
  assert.deepEqual(await staging.incomplete('generation-A'), [partial]);
  assert.equal((await staging.discardIncomplete('generation-A')).state, 'removed');
});
await test('staging never overwrites or adopts an existing verified copy', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, BLOCK);
  const authorization = authFor([d]); const boundary = new FsBoundary();
  const { dir, staging } = stagingSetup(d, authorization, boundary);
  const builder = new M.OutboundGeneration.OutboundGenerationBuilder(authorization, boundary);
  const input = () => generationInput([candidate('a.bin', p)], BLOCK, { staging });
  const first = await builder.build(input());
  assert.equal(first.staging.length, 1);
  const staged = first.staging[0].stagedPath;
  const before = readFileSync(staged);
  assert.equal(before.length, BLOCK);
  await assert.rejects(builder.build(input()), /a staging file of this item already exists/);
  assert.deepEqual(readFileSync(staged), before, 'the verified copy must be untouched');
  assert.deepEqual(await staging.incomplete('generation-A'), [],
    'a refused run must not leave a temporary staging file behind');
});
await test('a staging path offered by a candidate is ignored', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, BLOCK);
  const authorization = authFor([d]); const boundary = new FsBoundary();
  const { dir, staging } = stagingSetup(d, authorization, boundary);
  const c = candidate('a.bin', p);
  c.stagedPath = join(d, 'attacker.bin'); c.stagingPath = join(d, 'attacker.bin');
  const out = await new M.OutboundGeneration.OutboundGenerationBuilder(authorization, boundary)
    .build(generationInput([c], BLOCK, { staging }));
  assert.equal(existsSync(join(d, 'attacker.bin')), false, 'no staging path of the candidate may be used');
  assert.ok(out.staging[0].stagedPath.startsWith(dir + '/'), 'the staging path must lie inside the staging root');
});
await test('a source that changes before it is staged invalidates the generation and leaves no copy', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 2 * BLOCK);
  const before = lstatSync(p);
  const authorization = authFor([d]); const boundary = new FsBoundary();
  const { dir, staging } = stagingSetup(d, authorization, boundary);
  let result = undefined;
  await assert.rejects((async () => {
    result = await new M.OutboundGeneration.OutboundGenerationBuilder(authorization, boundary).build(
      generationInput([candidate('a.bin', p)], BLOCK, { staging, onStage: async (stage) => {
        if (stage !== 'staging') return;
        const fd = openSync(p, 'r+'); writeFd(fd, Buffer.alloc(1, 0x77), 0, 1, 5); closeSync(fd);
        utimesSync(p, before.atime, before.mtime);
      } }));
  })(), /invalidated at staging/);
  assert.equal(result, undefined, 'no manifest may be handed over');
  const genDir = generationDirectoryOf(dir, 'generation-A');
  assert.equal(existsSync(genDir) ? readdirSync(genDir).length : 0, 0, 'no staging copy may survive');
});
await test('corrupted stored bytes are caught by the independent read-back', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 2 * BLOCK);
  const authorization = authFor([d]); const boundary = new FsBoundary();
  const { dir, staging } = stagingSetup(d, authorization, boundary);
  io.onClose = (file) => {
    if (typeof file === 'object' && file && file.path && String(file.path).endsWith('.partial')) {
      const fd = openSync(file.path, 'r+'); writeFd(fd, Buffer.alloc(1, 0x5A), 0, 1, 3); closeSync(fd);
    }
  };
  let result = undefined;
  await assert.rejects((async () => {
    result = await new M.OutboundGeneration.OutboundGenerationBuilder(authorization, boundary)
      .build(generationInput([candidate('a.bin', p)], BLOCK, { staging }));
  })(), /invalidated at staging/);
  assert.equal(result, undefined, 'no manifest may be handed over');
  const genDir = generationDirectoryOf(dir, 'generation-A');
  assert.equal(existsSync(genDir) ? readdirSync(genDir).length : 0, 0, 'the corrupted copy must be removed');
});
await test('a short write is a failure and never progress', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 2 * BLOCK);
  const authorization = authFor([d]); const boundary = new FsBoundary();
  const { staging } = stagingSetup(d, authorization, boundary);
  io.shortWrite = () => true;
  let result = undefined;
  await assert.rejects((async () => {
    result = await new M.OutboundGeneration.OutboundGenerationBuilder(authorization, boundary)
      .build(generationInput([candidate('a.bin', p)], BLOCK, { staging }));
  })(), /invalidated at staging/);
  assert.equal(result, undefined, 'no manifest may be handed over');
});
await test('a staging root outside the authorized roots is refused before anything is written', async () => {
  const root = newDir(); const other = newDir();
  const p = join(root, 'a.bin'); writeContent(p, BLOCK);
  const outside = join(other, 'staging'); mkdirSync(outside, { recursive: true });
  const authorization = authFor([root]); const boundary = new FsBoundary();
  const staging = new M.VerifiedStaging.VerifiedStaging(authorization, outside,
    new M.ContentReader.ContentReader(authorization, boundary), boundary);
  await assert.rejects(new M.OutboundGeneration.OutboundGenerationBuilder(authorization, boundary)
    .build(generationInput([candidate('a.bin', p)], BLOCK, { staging })), /staging failed at staging-root/);
  assert.equal(io.opens, 0, 'no descriptor may be opened');
  assert.equal(readdirSync(outside).length, 0, 'nothing may be written into an unowned staging root');
});

await test('an invalidated generation removes the staging copies it already made', async () => {
  const d = newDir(); const a = join(d, 'a.bin'); const b = join(d, 'b.bin');
  writeContent(a, 2 * BLOCK); writeContent(b, 2 * BLOCK);
  const authorization = authFor([d]); const boundary = new FsBoundary();
  const { dir, staging } = stagingSetup(d, authorization, boundary);
  let stagingCalls = 0; let result = undefined;
  await assert.rejects((async () => {
    result = await new M.OutboundGeneration.OutboundGenerationBuilder(authorization, boundary).build(
      generationInput([candidate('a.bin', a), candidate('b.bin', b)], BLOCK, { staging, onStage: async (stage) => {
        if (stage !== 'staging') return;
        stagingCalls++;
        // the first source is already staged and verified; the second one disappears before it is staged
        if (stagingCalls === 2) unlinkSync(b);
      } }));
  })(), /invalidated at staging/);
  assert.equal(result, undefined, 'no manifest may be handed over');
  const genDir = generationDirectoryOf(dir, 'generation-A');
  assert.equal(existsSync(genDir) ? readdirSync(genDir).length : 0, 0,
    'no staging copy of an invalidated generation may survive');
});
await test('a removal is refused for everything that is not an owned staging object', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, BLOCK);
  const authorization = authFor([d]); const boundary = new FsBoundary();
  const { dir, staging } = stagingSetup(d, authorization, boundary);
  await staging.prepare('generation-A');
  const genDir = generationDirectoryOf(dir, 'generation-A');
  // a foreign name inside the generation directory
  const foreign = join(genDir, 'not-a-staging-object.txt');
  writeFileSync(foreign, 'foreign');
  // a symbolic link that carries a staging name
  const link = join(genDir, 'a'.repeat(64) + '.partial');
  symlinkSync(foreign, link);
  // a staging name one directory too deep
  const deepDir = join(genDir, 'b'.repeat(64));
  mkdirSync(deepDir, { recursive: true });
  const deep = join(deepDir, 'c'.repeat(64) + '.partial');
  writeFileSync(deep, 'deep');
  // a staging name reached through a symbolic link that replaces the generation directory
  const viaTarget = join(genDir, 'e'.repeat(64) + '.partial');
  writeFileSync(viaTarget, 'target');
  const linkDir = join(dir, 'd'.repeat(64));
  symlinkSync(genDir, linkDir);
  const viaLink = join(linkDir, 'e'.repeat(64) + '.partial');
  const cases = [foreign, link, deep, viaLink, p];
  for (const path of cases) {
    const outcome = await staging.discard(path);
    assert.equal(outcome.state, 'not-attempted', 'must refuse ' + path + ': ' + outcome.detail);
  }
  for (const path of cases) {
    assert.equal(existsSync(path), true, 'a refused removal must not touch ' + path);
  }
});

await test('an owned staging directory that is not empty is never removed', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, BLOCK);
  const authorization = authFor([d]); const boundary = new FsBoundary();
  const { dir, staging } = stagingSetup(d, authorization, boundary);
  await staging.prepare('generation-A');
  const genDir = generationDirectoryOf(dir, 'generation-A');
  // The rmdir of the device removes the content of a directory as well, so an owned directory that holds
  // anything is a removal of objects this module never created. It must be refused before anything is touched.
  const claim = join(genDir, 'f'.repeat(64) + '.claim');
  mkdirSync(claim);
  const inner = join(claim, 'inner.bin');
  writeFileSync(inner, 'inner');
  const outcome = await staging.discard(claim);
  assert.equal(outcome.state, 'not-attempted', 'must refuse a directory that is not empty: ' + outcome.detail);
  assert.equal(existsSync(inner), true, 'the content of the refused directory must still exist');
  assert.equal(readFileSync(inner, 'utf8'), 'inner', 'the content of the refused directory must be untouched');
  // Only an empty owned directory is removed, and the removal is confirmed.
  unlinkSync(inner);
  const emptied = await staging.discard(claim);
  assert.equal(emptied.state, 'removed', 'an empty owned directory must be removed: ' + emptied.detail);
  assert.equal(existsSync(claim), false, 'the owned directory must be gone');
});

await test('a run that read the directory before the claim was taken cannot claim the item', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 2 * BLOCK);
  const authorization = authFor([d]); const boundary = new FsBoundary();
  const { dir, staging } = stagingSetup(d, authorization, boundary);
  const builder = new M.OutboundGeneration.OutboundGenerationBuilder(authorization, boundary);
  let announce = false; let owned = false; let listed = false;
  let releaseList = undefined; let releaseOpen = undefined; let sawList = undefined; let sawOwn = undefined;
  const listGate = new Promise((resolve) => { releaseList = resolve; });
  const openGate = new Promise((resolve) => { releaseOpen = resolve; });
  const listReached = new Promise((resolve) => { sawList = resolve; });
  const ownReached = new Promise((resolve) => { sawOwn = resolve; });
  // The second run lists the generation directory and is held right after the listing was computed.
  io.blockList = (path, entries) => {
    if (listed) return undefined;
    listed = true; sawList();
    return listGate;
  };
  // The first run is held while it opens its source for the staging copy: it owns the item and has not
  // created the temporary file yet.
  io.blockOpen = (file, fd, mode) => {
    if (!announce || owned) return undefined;
    owned = true; sawOwn();
    return openGate;
  };
  const second = builder.build(generationInput([candidate('a.bin', p)], BLOCK, { staging }));
  const secondOutcome = second.then((value) => ({ value }), (error) => ({ error }));
  await Promise.race([listReached, new Promise((resolve) => setTimeout(resolve, 5000))]);
  assert.ok(listed, 'the second run must have read the directory before the claim existed');
  const first = builder.build(generationInput([candidate('a.bin', p)], BLOCK, { staging,
    onStage: async (stage) => { if (stage === 'staging') announce = true; } }));
  // Both runs are settled through their own handler, so a case that fails before a gate is released can
  // never leave an unhandled rejection behind.
  const firstOutcome = first.then((value) => ({ value }), (error) => ({ error }));
  await Promise.race([ownReached, new Promise((resolve) => setTimeout(resolve, 5000))]);
  assert.ok(owned, 'the first run must own the item at this moment');
  // The second run now acts on a listing that is already outdated: only the claim can keep it out.
  releaseList();
  const outcome = await secondOutcome;
  assert.ok(outcome.error, 'the second run must be refused');
  assert.match(outcome.error.message, /could not be claimed exclusively/);
  releaseOpen();
  const settled = await firstOutcome;
  assert.equal(settled.error, undefined,
    'the owning run must finish: ' + (settled.error ? settled.error.message : ''));
  const result = settled.value;
  assert.equal(result.staging.length, 1, 'the owning run must finish');
  const genDir = generationDirectoryOf(dir, 'generation-A');
  assert.deepEqual(readdirSync(genDir), [itemNameOf('generation-A', 'item-a.bin', '.stage')],
    'exactly one verified copy and no leftover may remain');
  assert.equal(readFileSync(result.staging[0].stagedPath).length, 2 * BLOCK);
});

await test('an abandoned claim of an interrupted operation blocks the item until it is removed explicitly', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, BLOCK);
  const authorization = authFor([d]); const boundary = new FsBoundary();
  const { dir, staging } = stagingSetup(d, authorization, boundary);
  const builder = new M.OutboundGeneration.OutboundGenerationBuilder(authorization, boundary);
  const input = () => generationInput([candidate('a.bin', p)], BLOCK, { staging });
  const genDir = generationDirectoryOf(dir, 'generation-A');
  mkdirSync(genDir, { recursive: true });
  const claimPath = join(genDir, itemNameOf('generation-A', 'item-a.bin', '.claim'));
  mkdirSync(claimPath);
  assert.deepEqual(await staging.incomplete('generation-A'), [claimPath]);
  await assert.rejects(builder.build(input()), /incomplete staging file of an interrupted run exists/);
  assert.equal(existsSync(claimPath), true, 'a refused run must not remove a claim it does not own');
  assert.equal((await staging.discardIncomplete('generation-A')).state, 'removed');
  assert.equal(existsSync(claimPath), false);
  const result = await builder.build(input());
  assert.equal(result.staging.length, 1, 'staging must succeed after a confirmed cleanup');
});

await test('an uncertain finalization never leaves a completed staging file behind', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 2 * BLOCK);
  const authorization = authFor([d]); const boundary = new FsBoundary();
  const { dir, staging } = stagingSetup(d, authorization, boundary);
  const source = (await new M.SourceScanner.SourceScanner(authorization, boundary)
    .scan([candidate('a.bin', p)], BLOCK))[0];
  const reader = new M.ContentReader.ContentReader(authorization, boundary);
  const handle = await reader.open(source, 'first-pass');
  const pass = await new M.BlockHasher.BlockHasher(BLOCK).hashPass(handle, source.size);
  await handle.close(undefined);
  // The directory synchronization fails after the copy was already renamed to its final name.
  io.failDirectoryFsync = true;
  await assert.rejects(staging.stage('generation-A', source, pass.blocks), (error) => {
    assert.match(error.message, /already been renamed to its final name/);
    assert.equal(error.cleanup.state, 'removed', 'the cleanup must be reported as what it is');
    return true;
  });
  const genDir = generationDirectoryOf(dir, 'generation-A');
  assert.deepEqual(readdirSync(genDir), [], 'an uncertain finalization must not leave a staging file behind');
});

await test('a read-back descriptor that cannot be closed is never reported as a verified copy', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 2 * BLOCK);
  const authorization = authFor([d]); const boundary = new FsBoundary();
  const { dir, staging } = stagingSetup(d, authorization, boundary);
  const builder = new M.OutboundGeneration.OutboundGenerationBuilder(authorization, boundary);
  let readBack = -1;
  io.onOpen = (file, fd, mode) => {
    if (String(file.path).endsWith('.partial') && (mode & 0o3) === 0) readBack = fd;
  };
  io.failCloseFd = (file, fd) => fd === readBack;
  let result = undefined;
  await assert.rejects((async () => {
    result = await builder.build(generationInput([candidate('a.bin', p)], BLOCK, { staging }));
  })(), /the read-back descriptor could not be closed/);
  assert.equal(result, undefined, 'no manifest may be handed over');
  const genDir = generationDirectoryOf(dir, 'generation-A');
  assert.equal(FsBoundary.hasUncertain(), true, 'failed close must quarantine the process');
  assert.deepEqual(readdirSync(genDir).sort(), [itemNameOf('generation-A', 'item-a.bin', '.claim'), itemNameOf('generation-A', 'item-a.bin', '.partial')].sort(), 'quarantine retains unfinished staging without publishing a verified copy');
  releaseRetained();
}, { retained: 1 });

// The timeout and quarantine rules of the boundary are process-wide and irreversible, so this is the last
// case of the run: after it every later native operation of every boundary instance is refused.
await test('a close timeout keeps the primary error and never reports a confirmed close', async () => {
  const d = newDir(); const p = join(d, 'a.bin'); writeContent(p, 10);
  const boundary = new FsBoundary(new M.FsBoundary.FsLimits(200, 200, 200));
  const source = (await new M.SourceScanner.SourceScanner(authFor(), boundary).scan([candidate('a.bin', p)], BLOCK))[0];
  const reader = new M.ContentReader.ContentReader(authFor(), boundary);
  const first = await reader.open(source, 'open');
  const second = await reader.open(source, 'open');
  io.hangClose = true;
  // A close timeout while a primary error is in flight stays a secondary diagnostic: it must not throw.
  await first.close(new Error('primary read failure'));
  assert.equal(first.state, 'uncertain', 'a timed-out close is never a confirmed close');
  assert.equal(first.isClosedConfirmed, false);
  assert.equal(FsBoundary.hasOverdue(), true, 'the timeout must start the process-wide quarantine');
  assert.equal(FsBoundary.retainedCount(), retainedBaseline + 1, 'the descriptor must stay retained');
  // A quarantined boundary retains instead of closing: a silent retain is not a confirmed close either.
  await assert.rejects(second.close(undefined), /uncertain/);
  assert.equal(second.state, 'uncertain');
  assert.equal(second.isClosedConfirmed, false);
  assert.equal(FsBoundary.retainedCount(), retainedBaseline + 2);
  releaseRetained();
}, { retained: 2 });
const report = { passed: results.filter((x) => x.passed).length, total: results.length, results,
  scope: 'host adaptation of real ArkTS sources; platform UTF-8, SHA and file IO are Node shims; not native IO proof',
  missing_modules: missing };
if (process.env.H013_OUTBOUND_REPORT) writeFileSync(process.env.H013_OUTBOUND_REPORT, JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify(report, null, 2));
process.exitCode = report.passed === report.total ? 0 : 1;
