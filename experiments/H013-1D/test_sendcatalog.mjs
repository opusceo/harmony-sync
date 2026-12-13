// Host checks of the outbound catalog over the real ArkTS sources.
// Only the platform seams are adapted to Node: UTF-8, SHA-256, file IO and the relational store
// (node:sqlite executes the real DDL, the real triggers and the real CHECK constraints). These are host
// adaptations and are not a substitute for the native evidence of the Oniro probe.
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, existsSync, openSync, closeSync,
  renameSync, unlinkSync, lstatSync, symlinkSync, readdirSync, rmSync, writeSync as writeFd } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';

const here = fileURLToPath(new URL('.', import.meta.url));
const repo = resolve(here, '../..');
const temp = mkdtempSync(join(tmpdir(), 'h013-sendcatalog-'));

// ---------- platform shims (host adaptations) ----------
const shimArkts = `export const util = {
  TextEncoder: class { encodeInto(s) { return new globalThis.TextEncoder().encode(s); } },
  TextDecoder: { create(encoding, options) { const d = new globalThis.TextDecoder(encoding, options);
    return { decodeToString(data) { return d.decode(data); } }; } },
};`;
const shimCrypto = `import { createHash, randomBytes } from 'node:crypto';
export const cryptoFramework = {
  createRandom() { return { async generateRandom(n) {
    if (process.env.H013_RANDOM_FAIL === '1') { throw new Error('injected random failure'); }
    return { data: new Uint8Array(randomBytes(n)) }; } }; },
  createMd(name) {
  const h = createHash(name.toLowerCase().replace('-', ''));
  return { async update(blob) { h.update(blob.data); },
    async digest() { return { data: new Uint8Array(h.digest()) }; } };
} };`;
const shimBasics = `export class BusinessError extends Error { code = 0; }\nexport const systemDateTime = { TimeType: { STARTUP: 0, ACTIVE: 1 },\n  getUptime(t, ns) { const ms = performance.now(); return ns ? Math.round(ms * 1e6) : Math.round(ms); } };`;
const shimAbility = `export const common = {};`;
const shimArkData = `import { DatabaseSync } from 'node:sqlite';
import { join } from 'node:path';
function normalize(value) {
  if (value === undefined) return null;
  if (value instanceof Uint8Array) return value;
  if (typeof value === 'boolean') return value ? 1 : 0;
  return value;
}
class ResultSet {
  constructor(rows, names) { this.rows = rows; this.names = names; this.index = -1; }
  goToFirstRow() { this.index = 0; return this.rows.length > 0; }
  goToNextRow() { this.index = this.index + 1; return this.index < this.rows.length; }
  goToLastRow() { this.index = this.rows.length - 1; return this.rows.length > 0; }
  getString(i) { const v = this.rows[this.index][this.names[i]]; return v === null || v === undefined ? '' : String(v); }
  getLong(i) { const v = this.rows[this.index][this.names[i]]; return v === null || v === undefined ? 0 : Number(v); }
  getBlob(i) { const v = this.rows[this.index][this.names[i]];
    if (v === null || v === undefined) return new Uint8Array(0);
    return v instanceof Uint8Array ? v : new Uint8Array(v); }
  close() { this.rows = []; this.names = []; }
}
class Transaction {
  constructor(db, onEnd) { this.db = db; this.open = true; this.onEnd = onEnd; }
  async execute(sql, args) {
    if (args === undefined || args.length === 0) { this.db.exec(sql); return 0; }
    return this.db.prepare(sql).run(...args.map(normalize)).changes;
  }
  async querySql(sql, args) {
    const stmt = this.db.prepare(sql);
    const rows = (args === undefined || args.length === 0) ? stmt.all() : stmt.all(...args.map(normalize));
    return new ResultSet(rows, stmt.columns().map((c) => c.name));
  }
  async commit() { if (this.open) { this.db.exec('COMMIT'); this.open = false; this.onEnd(); } }
  async rollback() { if (this.open) { this.db.exec('ROLLBACK'); this.open = false; this.onEnd(); } }
}
class RdbStore {
  constructor(db) { this.db = db; this.depth = 0; }
  async executeSql(sql, args) {
    if (args === undefined || args.length === 0) { this.db.exec(sql); return 0; }
    return this.db.prepare(sql).run(...args.map(normalize)).changes;
  }
  async querySql(sql, args) {
    const stmt = this.db.prepare(sql);
    const rows = (args === undefined || args.length === 0) ? stmt.all() : stmt.all(...args.map(normalize));
    return new ResultSet(rows, stmt.columns().map((c) => c.name));
  }
  async createTransaction() {
    if (this.depth > 0) { throw new Error('nested transaction'); }
    this.depth = this.depth + 1;
    this.db.exec('BEGIN IMMEDIATE');
    return new Transaction(this.db, () => { this.depth = this.depth - 1; });
  }
  async close() { this.db.close(); }
}
export const relationalStore = {
  SecurityLevel: { S1: 1, S2: 2, S3: 3, S4: 4 },
  TransactionType: { DEFERRED: 0, IMMEDIATE: 1, EXCLUSIVE: 2 },
  async getRdbStore(ctx, options) {
    const db = new DatabaseSync(join(ctx.filesDir, options.name));
    db.exec('PRAGMA foreign_keys = ON');
    return new RdbStore(db);
  },
};`;
const shimCoreFile = `import fs from 'node:fs';
export const OpenMode = { READ_ONLY: 0o0, WRITE_ONLY: 0o1, READ_WRITE: 0o2, CREATE: 0o100, TRUNC: 0o1000,
  APPEND: 0o2000, NONBLOCK: 0o4000, DIR: 0o200000, NOFOLLOW: 0o400000, SYNC: 0o4010000 };
export const io = { opens: 0, closes: 0, reads: 0, lstats: 0, open: new Set(), locks: new Set(),
  failReadAt: -1, failUnlink: false, failRmdir: false, failList: undefined, failAccess: false,
  failClose: false, failDirectoryFsync: false, paths: new Map() };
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
  async open(path, mode = OpenMode.READ_ONLY) {
    const real = toPath(path);
    const fd = fs.openSync(real, flagsFrom(mode), 0o600);
    io.opens++; io.open.add(fd); io.paths.set(fd, real);
    const file = { fd, path: real, locked: undefined,
      tryLock() {
        const key = fs.realpathSync(real);
        if (io.locks.has(key)) { const e = new Error('Operation would block'); e.code = 13900034; throw e; }
        io.locks.add(key); file.locked = key; return true;
      } };
    return file;
  },
  async close(file) {
    const fd = typeof file === 'number' ? file : file.fd;
    if (io.failClose) { io.failClose = false; fail(13900005, 'injected close failure'); }
    if (!io.open.has(fd)) fail(13900008, 'bad file descriptor');
    if (file && file.locked) { io.locks.delete(file.locked); file.locked = undefined; }
    fs.closeSync(fd); io.open.delete(fd); io.paths.delete(fd); io.closes++;
  },
  async read(fd, buffer, options) {
    if (!io.open.has(fd)) fail(13900008, 'bad file descriptor');
    io.reads++;
    if (io.failReadAt === io.reads) { io.failReadAt = -1; fail(13900005, 'injected read error'); }
    const offset = options && options.offset !== undefined ? options.offset : null;
    const view = new Uint8Array(buffer);
    return offset === null ? fs.readSync(fd, view, 0, buffer.byteLength)
      : fs.readSync(fd, view, 0, buffer.byteLength, offset);
  },
  async write(fd, data, options) {
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    const offset = options && options.offset !== undefined ? options.offset : null;
    return offset === null ? fs.writeSync(fd, bytes) : fs.writeSync(fd, bytes, 0, bytes.byteLength, offset);
  },
  async stat(file) { return toStat(typeof file === 'number' ? fs.fstatSync(file) : fs.statSync(file)); },
  async lstat(path) { io.lstats++; return toStat(fs.lstatSync(toPath(path))); },
  lstatSync(path) { return toStat(fs.lstatSync(toPath(path))); },
  statSync(path) { return toStat(fs.statSync(toPath(path))); },
  listFileSync(path) { return fs.readdirSync(toPath(path)); },
  mkdirSync(path, recursive) { fs.mkdirSync(toPath(path), { recursive: !!recursive }); },
  async access(path) {
    if (io.failAccess) { io.failAccess = false; fail(13900005, 'injected access failure'); }
    try { fs.accessSync(toPath(path)); return true; } catch { return false; }
  },
  async listFile(path) {
    if (io.failList && io.failList(toPath(path))) fail(13900005, 'injected list failure');
    return fs.readdirSync(toPath(path));
  },
  async mkdir(path) { fs.mkdirSync(toPath(path)); },
  async rename(from, to) { fs.renameSync(toPath(from), toPath(to)); },
  async unlink(path) {
    if (io.failUnlink) { io.failUnlink = false; fail(13900005, 'injected unlink failure'); }
    fs.unlinkSync(toPath(path));
  },
  async rmdir(path) {
    if (io.failRmdir) { io.failRmdir = false; fail(13900005, 'injected rmdir failure'); }
    fs.rmdirSync(toPath(path));
  },
  async fsync(fd) {
    if (io.failDirectoryFsync && fs.fstatSync(fd).isDirectory()) {
      io.failDirectoryFsync = false; fail(13900005, 'injected directory fsync failure');
    }
    fs.fsyncSync(fd);
  },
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
writeFileSync(join(temp, '__shim_basics.ts'), shimBasics);
writeFileSync(join(temp, '__shim_ability.ts'), shimAbility);
writeFileSync(join(temp, '__shim_arkdata.ts'), shimArkData);
writeFileSync(join(temp, '__shim_corefile.ts'), shimCoreFile);

// ---------- real ArkTS sources, flattened into one directory ----------
const CORE = ['BepCodec', 'IndexCodec', 'FsBoundary', 'CoreLog', 'CatalogDDL', 'CatalogStore',
  'TransactionBoundary', 'SessionAdmission', 'LifecycleLease', 'SafeTree', 'BlockCodec'];
const OUTBOUND = ['ManifestBuilder', 'SourceScanner', 'ContentReader', 'BlockHasher', 'GenerationGuard',
  'OutboundGeneration', 'SandboxAuthorization', 'VerifiedStaging', 'OutboundDDL', 'SendCatalog',
  'FrameRules', 'Lz4', 'Wire', 'Deadline', 'MonoTime', 'ProcessBoot', 'VersionAnchor'];
const sources = {};
const coreDir = process.env.H013_CORE_SOURCE_DIR ?? join(repo, 'app/core/src/main/ets');
const outboundDir = process.env.H013_OUTBOUND_SOURCE_DIR ?? join(repo, 'app/core/src/main/ets/outbound');
for (const name of CORE) sources[name] = readFileSync(join(coreDir, name + '.ets'), 'utf8');
if (existsSync(join(coreDir, 'ProcessOwner.ets'))) sources.ProcessOwner = readFileSync(join(coreDir, 'ProcessOwner.ets'), 'utf8');
// P1: a module that the source tree under test does not have (RED run against an older tree) is left out, not faked.
for (const name of OUTBOUND) if (existsSync(join(outboundDir, name + '.ets'))) sources[name] = readFileSync(join(outboundDir, name + '.ets'), 'utf8');
const shimHscatalog = `import { DatabaseSync } from 'node:sqlite';
import { chmodSync } from 'node:fs';
// Host adaptation of libhscatalog.so over node:sqlite: same protocol and semantics (one owned
// connection per id, allowlist, FK checks, limits, poison-on-uncertain) for the host suites.
// Not a proof of native behaviour; the device runs the real amalgamation backend.
function firstKeyword(sql) {
  let i = 0;
  const n = sql.length;
  while (i < n) {
    const c = sql[i];
    if (c === ' ' || c === '\\t' || c === '\\n' || c === '\\r') { i++; continue; }
    if (c === '-' && sql[i + 1] === '-') { while (i < n && sql[i] !== '\\n') i++; continue; }
    if (c === '/' && sql[i + 1] === '*') { i += 2; while (i + 1 < n && !(sql[i] === '*' && sql[i + 1] === '/')) i++; i = i + 1 < n ? i + 2 : n; continue; }
    break;
  }
  let kw = '';
  while (i < n && /[A-Za-z_]/.test(sql[i])) { kw += sql[i].toUpperCase(); i++; }
  return kw;
}
function pragmaName(sql) {
  const m = sql.match(/PRAGMA\\s+([A-Za-z_][A-Za-z0-9_]*)/i);
  return m ? m[1].toUpperCase() : '';
}
const READ_PRAGMAS = new Set(['FOREIGN_KEYS','FOREIGN_KEY_CHECK','INTEGRITY_CHECK','QUICK_CHECK','JOURNAL_MODE','SYNCHRONOUS','TABLE_INFO','TABLE_XINFO','INDEX_LIST','INDEX_INFO','INDEX_XINFO','FOREIGN_KEY_LIST','USER_VERSION','SCHEMA_VERSION','DATA_VERSION','DATABASE_LIST','APPLICATION_ID','ENCODING','FREELIST_COUNT','PAGE_COUNT','MAX_PAGE_COUNT','COMPILE_OPTIONS','FUNCTION_LIST','MODULE_LIST']);
function allowed(sql) {
  const kw = firstKeyword(sql);
  if (['SELECT','INSERT','UPDATE','DELETE','REPLACE','CREATE','DROP','WITH'].includes(kw)) return true;
  if (kw === 'PRAGMA') {
    const name = pragmaName(sql);
    if (!READ_PRAGMAS.has(name)) return false;
    if (sql.includes('=')) return false;
    const INFO = new Set(['TABLE_INFO','TABLE_XINFO','INDEX_LIST','INDEX_INFO','INDEX_XINFO','FOREIGN_KEY_LIST']);
    if (sql.indexOf('(') >= 0 && !INFO.has(name)) return false;
    return true;
  }
  return false;
}
function convBind(v) {
  if (v !== null && typeof v === 'object' && !(v instanceof Uint8Array) && typeof v.int64 === 'string') return BigInt(v.int64);
  return v === undefined ? null : v;
}
function convVal(v) {
  if (typeof v === 'bigint') {
    return (v > 9007199254740991n || v < -9007199254740991n) ? { int64: String(v) } : Number(v);
  }
  return v === undefined ? null : v;
}
function mapErr(e) {
  const m = String((e && e.message) || e);
  if (/FOREIGN KEY/.test(m)) return 'FK_VIOLATION';
  if (/locked/i.test(m)) return 'BUSY';
  if (e && typeof e.errcode === 'number' && (e.errcode & 0xff) === 19) return 'CONSTRAINT';
  if (/constraint failed/.test(m)) return 'CONSTRAINT';
  return 'SQLITE_ERROR';
}
function err(code) { const e = new Error(code); e.code = code; return e; }
class Handler {
  constructor() { this.db = null; this.poisoned = false; this.opened = false; this.token = 0; }
  pragmaInt(name) { const row = this.db.prepare('PRAGMA ' + name).get(); return row ? Number(Object.values(row)[0]) : -1; }
  fail(code) { throw err(code); }
  op(m) {
    try {
      return this.dispatch(m);
    } catch (e) {
      if (this.poisoned) throw err('UNCERTAIN');
      if (e && e.code && e.code !== 'ERR_SQLITE_ERROR') throw e;
      throw err(mapErr(e));
    }
  }
  dispatch(m) {
    if (this.poisoned && m.op !== 'close') this.fail('UNCERTAIN');
    if (m.op === 'open') {
      if (this.opened) this.fail('BAD_STATE');
      this.db = new DatabaseSync(m.arg);
      this.db.exec('PRAGMA journal_mode=DELETE');
      this.db.exec('PRAGMA synchronous=FULL');
      this.db.exec('PRAGMA busy_timeout=1000');
      this.db.exec('PRAGMA foreign_keys=ON');
      if (this.pragmaInt('foreign_keys') !== 1) this.fail('CONFIG_FAILED');
      try { chmodSync(m.arg, 0o600); } catch (e) { }
      this.opened = true;
      return { version: '3.55.0', sourceId: 'host-shim' };
    }
    if (!this.opened) this.fail('CLOSED');
    if (m.op === 'close') {
      if (this.poisoned) return { closed: false };
      this.db.close();
      this.db = null;
      this.opened = false;
      this.token = 0;
      return { closed: true };
    }
    if (m.op === 'foreignKeys') return { value: this.pragmaInt('foreign_keys') };
    if (m.op === 'begin') {
      if (this.token !== 0) this.fail('TX_ACTIVE');
      let fk = this.pragmaInt('foreign_keys');
      if (fk !== 1) { this.db.exec('PRAGMA foreign_keys=ON'); fk = this.pragmaInt('foreign_keys'); if (fk !== 1) this.fail('FK_UNAVAILABLE'); }
      this.db.exec('BEGIN IMMEDIATE');
      if (this.pragmaInt('foreign_keys') !== 1) {
        let rolled = true;
        try { this.db.exec('ROLLBACK'); } catch (e) { rolled = false; }
        if (!rolled) { this.poisoned = true; this.fail('UNCERTAIN'); }
        this.fail('FK_UNAVAILABLE');
      }
      this.token = m.token;
      return {};
    }
    if (m.op === 'commit' || m.op === 'rollback') {
      if (m.token !== this.token || this.token === 0) this.fail('TX_STALE');
      this.token = 0;
      try { this.db.exec(m.op === 'commit' ? 'COMMIT' : 'ROLLBACK'); }
      catch (e) { this.poisoned = true; this.fail('UNCERTAIN'); }
      return {};
    }
    if (m.op === 'exec' || m.op === 'query') {
      if (m.token !== this.token || this.token === 0) this.fail('TX_STALE');
      if (!allowed(m.arg)) this.fail('NOT_ALLOWED');
      const params = (m.params || []).map(convBind);
      if (m.op === 'exec') {
        const res = this.db.prepare(m.arg).run(...params);
        return { changes: Number(res.changes) };
      }
      const stmt = this.db.prepare(m.arg);
      if (stmt.setReadBigInts) { try { stmt.setReadBigInts(true); } catch (e) { } }
      const columns = stmt.columns().map((c) => c.name);
      const rows = [];
      let bytes = 0;
      for (const row of stmt.iterate(...params)) {
        if (rows.length >= 10000) this.fail('LIMIT_EXCEEDED');
        const out = columns.map((c) => {
          const v = row[c];
          if (typeof v === 'string' || v instanceof Uint8Array) bytes += v.length;
          bytes += 16;
          return convVal(v);
        });
        if (bytes > 32 * 1024 * 1024) this.fail('LIMIT_EXCEEDED');
        rows.push(out);
      }
      return { columns: columns, rows: rows };
    }
    this.fail('BAD_ARG');
  }
}
const handlers = new Map();
let nextId = 1;
export function version() { return '3.55.0'; }
export function sourceId() { return 'host-shim'; }
export function create() { const id = nextId++; handlers.set(id, new Handler()); return id; }
export async function asyncOp(id, op, token, arg, params) {
  const h = handlers.get(id);
  if (!h) throw err('BAD_ARG');
  return h.op({ op: op, token: token, arg: arg, params: params });
}
export default { version: version, sourceId: sourceId, create: create, asyncOp: asyncOp };`;
writeFileSync(join(temp, '__shim_hscatalog.ts'), shimHscatalog);

const KIT = { '@kit.ArkTS': '__shim_arkts.ts', '@kit.CryptoArchitectureKit': '__shim_crypto.ts',
  '@kit.CoreFileKit': '__shim_corefile.ts', '@kit.ArkData': '__shim_arkdata.ts',
  '@kit.AbilityKit': '__shim_ability.ts', '@kit.BasicServicesKit': '__shim_basics.ts', 'libhscatalog.so': '__shim_hscatalog.ts' };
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
    if (t.length) parts.push("import type { " + t.join(', ') + " } from './" + base + ".ts';");
    if (v.length) parts.push("import { " + v.join(', ') + " } from './" + base + ".ts';");
    return parts.join('\n');
  });
  out = out.replace(/from\s+'([^']+)'/g, (full, spec) => {
    if (KIT[spec]) return "from './" + KIT[spec] + "'";
    const base = spec.split('/').pop().replace(/\.ts$/, '');
    if (sources[base] === undefined) throw new Error('unresolved import ' + spec + ' in ' + name);
    return "from './" + base + ".ts'";
  });
  return out;
}
for (const [name, source] of Object.entries(sources)) writeFileSync(join(temp, name + '.ts'), transform(name, source));

const M = {};
for (const name of [...CORE, ...OUTBOUND].filter((n) => sources[n] !== undefined)) M[name] = await import(pathToFileURL(join(temp, name + '.ts')).href);
const { io, share, grantUri, revokeUri } = await import(pathToFileURL(join(temp, '__shim_corefile.ts')).href);
const { relationalStore } = await import(pathToFileURL(join(temp, '__shim_arkdata.ts')).href);

const { SendCatalog, OutboundBlockedError, STAGING_STATE_CLAIMED, STAGING_STATE_VERIFIED,
  STAGING_STATE_REMOVED, STAGING_STATE_MISSING, STAGING_STATE_STALE, STAGING_STATE_UNCERTAIN } = M.SendCatalog;
const { OUTBOUND_TABLES, OUTBOUND_TRIGGERS, OUTBOUND_SCHEMA_VERSION_KEY } = M.OutboundDDL;
// P1: the current schema version (2 since P1); the M1/D20 checks compare with it instead of a literal.
const SCHEMA_VERSION = M.OutboundDDL.OUTBOUND_SCHEMA_VERSION;
const { VerifiedStaging, CLEANUP_REMOVED } = M.VerifiedStaging;
const { ContentReader } = M.ContentReader;
const { BlockHasher } = M.BlockHasher;
const { SourceScanner } = M.SourceScanner;
const { SandboxAuthorization } = M.SandboxAuthorization;
const { ManifestBuilder } = M.ManifestBuilder;
const { encodeIndex, transferable } = M.IndexCodec;
const { LifecycleLease } = M.LifecycleLease;
const { SessionRejectedError } = M.SessionAdmission;
const { FsBoundary } = M.FsBoundary;

const BLOCK = 131072;
const FOLDER = 'fixture-folder';

// ---------- fixtures ----------
let envCounter = 0;
function defaultTargets(overrides = {}) {
  return { async readTargets() {
    return [{ deviceId: new Uint8Array(32).fill(7), shortId: 'ABCDEFG',
      certSha256: new Uint8Array(32).fill(9), folderId: FOLDER, label: 'lab', localRoot: '.',
      ...overrides }];
  } };
}
async function newEnv(options = {}) {
  const root = join(temp, 'env' + (++envCounter));
  const files = join(root, 'files');
  mkdirSync(files, { recursive: true });
  mkdirSync(join(files, 'sources'), { recursive: true });
  mkdirSync(join(files, 'staging'), { recursive: true });
  const ctx = { filesDir: files };
  const authorization = new SandboxAuthorization([files]);
  const lease = await LifecycleLease.acquire(files);
  const reader = new ContentReader(authorization);
  const staging = new VerifiedStaging(authorization, join(files, 'staging'), reader);
  const targets = options.targets ?? defaultTargets();
  // One database name per environment: an instance that a failing check leaves registered in this
  // process can never block the next check.
  const name = options.name ?? ('harmonysync-outbound-' + envCounter + '.db');
  const catalog = await SendCatalog.open(ctx, name, lease, targets);
  return { root, files, ctx, authorization, lease, reader, staging, targets, name, catalog,
    sources: join(files, 'sources'), stagingRoot: join(files, 'staging') };
}
async function dispose(env) {
  try { await env.catalog.close(); } catch (e) { /* the test already reported it */ }
  try { await env.lease.finish(); } catch (e) { /* the test already reported it */ }
}
async function reopen(env) {
  await env.catalog.close();
  await env.lease.finish();
  const lease = await LifecycleLease.acquire(env.files);
  env.lease = lease;
  env.catalog = await SendCatalog.open(env.ctx, env.name, lease, env.targets);
  return env.catalog;
}
function writeSource(path, size) {
  const fd = openSync(path, 'w');
  try {
    const bytes = new Uint8Array(size);
    for (let i = 0; i < size; i++) { bytes[i] = (i * 31 + 7) & 0xFF; }
    writeFd(fd, Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength), 0, size, 0);
  } finally { closeSync(fd); }
}
function candidateFor(name, itemKey, path, kind = 'sandbox') {
  return { itemKey, name, kind: 'file', sourceUri: kind === 'uri' ? 'file://' + path : path,
    grant: { grantId: 'grant-' + itemKey, kind },
    versionJson: '[{"id":"1","value":"1"}]', sequence: '1' };
}
async function scanOne(env, candidate) {
  const scanner = new SourceScanner(env.authorization);
  const descriptors = await scanner.scan([candidate], BLOCK);
  return descriptors[0];
}
async function firstPassBlocks(env, descriptor) {
  const handle = await env.reader.open(descriptor, 'host-first-pass');
  try { return (await new BlockHasher(BLOCK).hashPass(handle, descriptor.size)).blocks; }
  finally { await handle.close(undefined); }
}
// H013.2 P2: the local device of these checks; versions are assigned by the catalog (assignVersions), never by the test
const LOCAL_DEVICE = new Uint8Array(32).fill(13);
async function manifestOf(env, generationId, epoch, files) {
  let versioned = files;
  if (typeof env.catalog.assignVersions === 'function') {
    try {
      const assigned = await env.catalog.assignVersions(generationId, LOCAL_DEVICE, files);
      const byName = new Map(assigned.map((a) => [a.name, a.versionJson]));
      versioned = files.map((f) => ({ ...f, versionJson: byName.get(f.name) ?? f.versionJson }));
    } catch (e) {
      // a case whose generation cannot be versioned (open, foreign, unknown) is refused by recordManifest; that refusal is under test
    }
  }
  return await new ManifestBuilder().build({ generationId, epoch, folderId: FOLDER, state: 'closed',
    serveMode: 'staging', files: versioned });
}
// H013.2 P2: a manifest of any serve mode whose versions the catalog assigned
async function buildVersioned(env, spec) {
  const assigned = await env.catalog.assignVersions(spec.generationId, LOCAL_DEVICE, spec.files);
  const byName = new Map(assigned.map((a) => [a.name, a.versionJson]));
  return await new ManifestBuilder().build({ ...spec, files: spec.files.map((f) => ({ ...f, versionJson: byName.get(f.name) })) });
}
function manifestFileFrom(record) {
  return { itemKey: record.itemKey, name: record.name, kind: 'file', size: record.size,
    blockSize: record.blockSize, blocks: record.blocks, mtimeMs: 1700000000000,
    versionJson: '[{"id":"1","value":"1"}]', sequence: '1', deleted: false,
    origin: 'staging', stagedSha256: record.stagedSha256, grantId: record.grantId };
}
/** One generation with one staged item, closed and recorded: the positive base of most cases. */
async function stagedGeneration(env, options = {}) {
  const generationId = options.generationId ?? 'generation-A';
  const epoch = options.epoch ?? 1;
  const itemKey = options.itemKey ?? 'item-a';
  const name = options.name ?? 'a.bin';
  const size = options.size ?? 300000;
  const path = join(env.sources, name);
  writeSource(path, size);
  const candidate = candidateFor(name, itemKey, path, options.grantKind ?? 'sandbox');
  if (options.grantKind === 'uri') { grantUri(candidate.sourceUri); }
  const descriptor = await scanOne(env, candidate);
  const blocks = await firstPassBlocks(env, descriptor);
  await env.catalog.beginGeneration({ generationId, epoch, folderId: FOLDER, root: env.sources,
    grantSnapshot: JSON.stringify({ [itemKey]: candidate.grant.grantId }), itemCount: 1 });
  const record = await env.catalog.stageItem(generationId, descriptor, blocks, env.staging);
  if (options.close !== false) { await env.catalog.closeGeneration(generationId); }
  if (options.manifest !== false) {
    const manifest = await manifestOf(env, generationId, epoch, [manifestFileFrom(record)]);
    await env.catalog.recordManifest(manifest);
    return { generationId, epoch, itemKey, name, path, candidate, descriptor, blocks, record, manifest };
  }
  return { generationId, epoch, itemKey, name, path, candidate, descriptor, blocks, record };
}
/** Two staged items of one closed generation: a manifest whose entries are not all of the same shape. */
async function stagedPair(env) {
  const generationId = 'generation-pair';
  const epoch = 1;
  const specs = [['item-a', 'a.bin', 300000], ['item-b', 'b.bin', 200000]];
  const scanned = [];
  for (const [itemKey, name, size] of specs) {
    const path = join(env.sources, name);
    writeSource(path, size);
    const candidate = candidateFor(name, itemKey, path);
    const descriptor = await scanOne(env, candidate);
    scanned.push({ candidate, descriptor, blocks: await firstPassBlocks(env, descriptor) });
  }
  const grantSnapshot = {};
  for (const item of scanned) { grantSnapshot[item.candidate.itemKey] = item.candidate.grant.grantId; }
  await env.catalog.beginGeneration({ generationId, epoch, folderId: FOLDER, root: env.sources,
    grantSnapshot: JSON.stringify(grantSnapshot), itemCount: specs.length });
  const records = [];
  for (const item of scanned) {
    records.push(await env.catalog.stageItem(generationId, item.descriptor, item.blocks, env.staging));
  }
  await env.catalog.closeGeneration(generationId);
  return { generationId, epoch, records };
}
async function rawSql(env, name, statements) {
  const store = await relationalStore.getRdbStore(env.ctx, { name: name ?? env.name });
  try {
    for (const statement of statements) {
      if (typeof statement === 'string') { await store.executeSql(statement); }
      else { await store.executeSql(statement[0], statement[1]); }
    }
  } finally { await store.close(); }
}
async function rawRows(env, sql, args, name) {
  const store = await relationalStore.getRdbStore(env.ctx, { name: name ?? env.name });
  try {
    const rs = await store.querySql(sql, args ?? []);
    const out = [];
    if (rs.goToFirstRow()) { do { out.push(rs.getString(0)); } while (rs.goToNextRow()); }
    rs.close();
    return out;
  } finally { await store.close(); }
}
function hexOf(bytes) { return Buffer.from(bytes).toString('hex'); }
/**
 * The index the recorded rows of one manifest describe, rebuilt from the columns of the database alone.
 * It shares no code with the catalog: an independent read of what was actually stored.
 */
async function storedFileIndex(env, manifestId) {
  const store = await relationalStore.getRdbStore(env.ctx, { name: env.name });
  try {
    const head = await store.querySql('SELECT folder_id FROM manifests WHERE manifest_id=?', [manifestId]);
    let folder = '';
    try { if (head.goToFirstRow()) { folder = head.getString(0); } } finally { head.close(); }
    const rs = await store.querySql('SELECT name,size,block_size,modified_s,modified_ns,modified_by,permissions,' +
      'deleted,version_json,sequence,symlink_target FROM manifest_files WHERE manifest_id=? ORDER BY name', [manifestId]);
    const files = [];
    try {
      if (rs.goToFirstRow()) {
        do {
          const name = rs.getString(0);
          const blocks = [];
          const brs = await store.querySql('SELECT offset,size,hash FROM manifest_blocks WHERE manifest_id=? AND name=? ORDER BY idx',
            [manifestId, name]);
          try {
            if (brs.goToFirstRow()) {
              do { blocks.push({ offset: brs.getString(0), size: brs.getLong(1), hash: brs.getBlob(2).slice() }); }
              while (brs.goToNextRow());
            }
          } finally { brs.close(); }
          files.push({ name, type: 0, size: rs.getString(1), permissions: rs.getLong(6),
            modifiedS: rs.getString(3), modifiedNs: rs.getLong(4), modifiedBy: rs.getString(5),
            deleted: rs.getLong(7) === 1, invalid: false, noPermissions: true,
            version: JSON.parse(rs.getString(8)), sequence: rs.getString(9),
            blockSize: rs.getLong(2), blocks, symlinkTarget: rs.getString(10),
            // AC-ENC: the schema records no column for either marker, so a recorded row carries none.
            encrypted: new Uint8Array(0), encryptionTrailerSize: 0 });
        } while (rs.goToNextRow());
      }
    } finally { rs.close(); }
    return { folder, files };
  } finally { await store.close(); }
}
function resetIo() {
  io.opens = 0; io.closes = 0; io.reads = 0; io.lstats = 0; io.failReadAt = -1;
  io.failUnlink = false; io.failRmdir = false; io.failList = undefined; io.failAccess = false;
  io.failClose = false; io.failDirectoryFsync = false; share.calls.length = 0;
}


// ---------- P1: a second process (restart) ----------
// The parent runs this very file again as a child process with H013_P1_CHILD set: the child loads its own copy of the modules (its
// own ProcessBoot, so its own boot id) over the SAME source tree (the H013_*_SOURCE_DIR variables are inherited), works on the
// database of the parent's environment and exits before any check runs. A child process is a real second process, not a copy of
// module state.
const THIS_FILE = fileURLToPath(import.meta.url);
async function envAt(files, name) {
  const ctx = { filesDir: files };
  const authorization = new SandboxAuthorization([files]);
  const lease = await LifecycleLease.acquire(files);
  const reader = new ContentReader(authorization);
  const staging = new VerifiedStaging(authorization, join(files, 'staging'), reader);
  const targets = defaultTargets();
  const catalog = await SendCatalog.open(ctx, name, lease, targets);
  return { root: join(files, '..'), files, ctx, authorization, lease, reader, staging, targets, name, catalog,
    sources: join(files, 'sources'), stagingRoot: join(files, 'staging') };
}
function runChild(mode, env, extra = {}) {
  const r = spawnSync(process.execPath, [THIS_FILE], { encoding: 'utf8', timeout: 120000,
    env: { ...process.env, H013_SENDCATALOG_REPORT: '', H013_P1_CHILD: mode, H013_P1_FILES: env.files, H013_P1_NAME: env.name, ...extra } });
  const line = (r.stdout || '').split('\n').find((l) => l.startsWith('P1CHILD '));
  if (r.status !== 0 || line === undefined) { throw new Error('child ' + mode + ' failed: ' + (r.stderr || r.stdout || '').slice(-400)); }
  return JSON.parse(line.slice('P1CHILD '.length));
}
if (process.env.H013_P1_CHILD) {
  const mode = process.env.H013_P1_CHILD;
  const env = await envAt(process.env.H013_P1_FILES, process.env.H013_P1_NAME);
  const out = { mode };
  try {
    if (mode === 'generation' || mode === 'closed-no-manifest') {
      const base = await stagedGeneration(env, { generationId: 'generation-old', epoch: 1, manifest: mode === 'generation' });
      out.generationId = base.generationId; out.epoch = base.epoch; out.name = base.name;
      out.manifestId = base.manifest ? base.manifest.manifestId : '';
      out.blocks = base.blocks.map((b) => ({ offset: b.offset, size: b.size, hash: hexOf(b.hash) }));
      const f = manifestFileFrom(base.record);
      out.file = { ...f, blocks: f.blocks.map((b) => ({ offset: b.offset, size: b.size, hash: hexOf(b.hash) })) };
    } else if (mode === 'nobootid') {
      try { await stagedGeneration(env, { generationId: 'generation-nb', epoch: 1 }); out.begin = 'begun'; }
      catch (e) { out.begin = 'refused'; out.message = String(e && e.message); }
      out.generations = (await env.catalog.generations()).map((g) => g.generationId);
    }
  } finally { await env.catalog.close(); await env.lease.finish(); }
  console.log('P1CHILD ' + JSON.stringify(out));
  process.exit(0);
}

// ---------- runner ----------
const results = [];
// H013_SENDCATALOG_ONLY=<prefix>: only the checks whose name starts with the prefix run (the P1 mutation check uses 'P1 ').
const ONLY = process.env.H013_SENDCATALOG_ONLY ?? '';
async function check(name, fn) {
  if (ONLY.length > 0 && !name.startsWith(ONLY)) { return; }
  try { await fn(); results.push({ name, ok: true }); console.log('PASS ' + name); }
  catch (e) { results.push({ name, ok: false, error: String((e && e.message) || e) }); console.log('FAIL ' + name + ' :: ' + ((e && e.message) || e)); }
}
const blocked = (reason) => (e) => e instanceof OutboundBlockedError && e.reason === reason;

// ---------- M1: schema and version ----------
await check('M1 fresh open creates the named outbound objects and its own version key', async () => {
  const env = await newEnv();
  try {
    const tables = (await rawRows(env, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")).sort();
    const expected = [...OUTBOUND_TABLES].sort();
    assert.deepEqual(tables, expected);
    const triggers = (await rawRows(env, "SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name")).sort();
    assert.deepEqual(triggers, [...OUTBOUND_TRIGGERS].sort());
    assert.deepEqual(await rawRows(env, 'SELECT value FROM schema_meta WHERE key=?', [OUTBOUND_SCHEMA_VERSION_KEY]), [SCHEMA_VERSION]);
  } finally { await dispose(env); }
});

await check('M1 the outbound file carries no inbound table and no inbound version key', async () => {
  const env = await newEnv();
  try {
    const tables = await rawRows(env, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'");
    for (const inbound of ['devices', 'folders', 'remote_files', 'transfers', 'transfer_blocks']) {
      assert.equal(tables.indexOf(inbound), -1, 'inbound table present: ' + inbound);
    }
    assert.deepEqual(await rawRows(env, "SELECT value FROM schema_meta WHERE key='schema_version'"), []);
  } finally { await dispose(env); }
});

await check('M1 reopening an initialized catalog is idempotent', async () => {
  const env = await newEnv();
  try {
    await reopen(env);
    assert.deepEqual(await rawRows(env, 'SELECT value FROM schema_meta WHERE key=?', [OUTBOUND_SCHEMA_VERSION_KEY]), [SCHEMA_VERSION]);
    assert.equal((await rawRows(env, 'SELECT count(*) FROM backup_targets'))[0], '1');
  } finally { await dispose(env); }
});

await check('M1 a database that carries the inbound schema marker is refused and left unchanged', async () => {
  const env = await newEnv();
  try {
    await env.catalog.close();
    await env.lease.finish();
    await rawSql(env, 'inbound.db', [
      'CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)',
      "INSERT INTO schema_meta(key,value) VALUES ('schema_version','1')",
      'CREATE TABLE remote_files (id INTEGER PRIMARY KEY, name TEXT)',
      "INSERT INTO remote_files(id,name) VALUES (1,'kept')",
    ]);
    const lease = await LifecycleLease.acquire(env.files);
    env.lease = lease;
    await assert.rejects(SendCatalog.open(env.ctx, 'inbound.db', lease), blocked('catalog_inconsistent'));
    assert.deepEqual(await rawRows(env, "SELECT value FROM schema_meta WHERE key='schema_version'", [], 'inbound.db'), ['1']);
    assert.deepEqual(await rawRows(env, 'SELECT name FROM remote_files', [], 'inbound.db'), ['kept']);
    assert.deepEqual(await rawRows(env, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name", [], 'inbound.db'),
      ['remote_files', 'schema_meta']);
  } finally { await dispose(env); }
});

await check('M1 a database with another outbound version is refused', async () => {
  const env = await newEnv();
  try {
    await env.catalog.close();
    await env.lease.finish();
    await rawSql(env, env.name, ["UPDATE schema_meta SET value='5' WHERE key='" + OUTBOUND_SCHEMA_VERSION_KEY + "'"]);
    const lease = await LifecycleLease.acquire(env.files);
    env.lease = lease;
    await assert.rejects(SendCatalog.open(env.ctx, env.name, lease), blocked('catalog_inconsistent'));
    assert.deepEqual(await rawRows(env, 'SELECT value FROM schema_meta WHERE key=?', [OUTBOUND_SCHEMA_VERSION_KEY]), ['5']);
  } finally { await dispose(env); }
});

await check('M1 recorded evidence without a version row is refused, never completed', async () => {
  const env = await newEnv();
  try {
    await env.catalog.close();
    await env.lease.finish();
    await rawSql(env, env.name, [
      "DELETE FROM schema_meta WHERE key='" + OUTBOUND_SCHEMA_VERSION_KEY + "'",
      "INSERT INTO source_generations(generation_id,epoch,folder_id,root,grant_snapshot,started_ms,state,item_count) VALUES('g',1,'" + FOLDER + "','/x','{}',1,'closed',0)",
    ]);
    const lease = await LifecycleLease.acquire(env.files);
    env.lease = lease;
    await assert.rejects(SendCatalog.open(env.ctx, env.name, lease), blocked('catalog_inconsistent'));
    assert.deepEqual(await rawRows(env, 'SELECT value FROM schema_meta WHERE key=?', [OUTBOUND_SCHEMA_VERSION_KEY]), []);
    assert.deepEqual(await rawRows(env, 'SELECT generation_id FROM source_generations'), ['g']);
  } finally { await dispose(env); }
});

await check('M1 an interrupted initialization without evidence is completed cleanly', async () => {
  const env = await newEnv();
  try {
    await env.catalog.close();
    await env.lease.finish();
    await rawSql(env, env.name, [
      "DELETE FROM schema_meta WHERE key='" + OUTBOUND_SCHEMA_VERSION_KEY + "'",
      'DROP TABLE manifest_blocks',
    ]);
    const lease = await LifecycleLease.acquire(env.files);
    const catalog = await SendCatalog.open(env.ctx, env.name, lease, env.targets);
    env.lease = lease; env.catalog = catalog;
    assert.deepEqual(await rawRows(env, 'SELECT value FROM schema_meta WHERE key=?', [OUTBOUND_SCHEMA_VERSION_KEY]), [SCHEMA_VERSION]);
    const tables = (await rawRows(env, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")).sort();
    assert.deepEqual(tables, [...OUTBOUND_TABLES].sort());
  } finally { await dispose(env); }
});

await check('M1 a database with unrelated tables is refused', async () => {
  const env = await newEnv();
  try {
    await env.catalog.close();
    await env.lease.finish();
    await rawSql(env, 'foreign.db', ['CREATE TABLE something_else (a INTEGER)']);
    const lease = await LifecycleLease.acquire(env.files);
    env.lease = lease;
    await assert.rejects(SendCatalog.open(env.ctx, 'foreign.db', lease), blocked('catalog_inconsistent'));
    assert.deepEqual(await rawRows(env, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'", [], 'foreign.db'),
      ['something_else']);
  } finally { await dispose(env); }
});

await check('M1 a database with schema_meta and an unrelated table is refused', async () => {
  const env = await newEnv();
  try {
    await env.catalog.close();
    await env.lease.finish();
    await rawSql(env, 'half.db', [
      'CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)',
      'CREATE TABLE something_else (a INTEGER)',
    ]);
    const lease = await LifecycleLease.acquire(env.files);
    env.lease = lease;
    await assert.rejects(SendCatalog.open(env.ctx, 'half.db', lease), blocked('catalog_inconsistent'));
    assert.deepEqual(await rawRows(env, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name", [], 'half.db'),
      ['schema_meta', 'something_else']);
  } finally { await dispose(env); }
});

// ---------- M2: target bootstrap ----------
await check('M2 the target snapshot is copied from the inbound source', async () => {
  const env = await newEnv();
  try {
    assert.deepEqual(await rawRows(env, 'SELECT short_id FROM backup_targets'), ['ABCDEFG']);
    assert.deepEqual(await rawRows(env, 'SELECT source FROM backup_targets'), ['inbound']);
  } finally { await dispose(env); }
});

await check('M2 the bootstrap is idempotent on every open', async () => {
  const env = await newEnv();
  try {
    await reopen(env);
    await reopen(env);
    assert.equal((await rawRows(env, 'SELECT count(*) FROM backup_targets'))[0], '1');
  } finally { await dispose(env); }
});

await check('M2 a target that differs from the recorded one blocks and is never updated', async () => {
  const env = await newEnv();
  try {
    await env.catalog.close();
    await env.lease.finish();
    const lease = await LifecycleLease.acquire(env.files);
    env.lease = lease;
    await assert.rejects(SendCatalog.open(env.ctx, env.name, lease,
      { async readTargets() { return [{ deviceId: new Uint8Array(32).fill(7), shortId: 'CHANGED',
        certSha256: new Uint8Array(32).fill(9), folderId: FOLDER, label: 'lab', localRoot: '.' }]; } }),
      blocked('identity_mismatch'));
    assert.deepEqual(await rawRows(env, 'SELECT short_id FROM backup_targets'), ['ABCDEFG']);
    assert.deepEqual(await rawRows(env, 'SELECT count(*) FROM backup_targets'), ['1']);
  } finally { await dispose(env); }
});

// ---------- ownership ----------
await check('D03 every operation requires the current lifecycle lease', async () => {
  const env = await newEnv();
  try {
    await env.lease.finish();
    await assert.rejects(env.catalog.beginGeneration({ generationId: 'g', epoch: 1, folderId: FOLDER, root: env.sources, grantSnapshot: '{}', itemCount: 0 }));
    await assert.rejects(env.catalog.upsertSourceItem({ itemKey: 'i', folderId: FOLDER, name: 'n', kind: 'file', sourceUri: '/x', fileId: '', grantId: 'g', grantPersisted: false, available: true, unavailableReason: '' }));
    await assert.rejects(env.catalog.recordStagingIntent({ generationId: 'g', epoch: 1, folderId: FOLDER, itemKey: 'i', grantId: 'g', stagedPath: '/x' }));
    await assert.rejects(env.catalog.available(FOLDER));
    await assert.rejects(env.catalog.stagingRecords('g'));
    await assert.rejects(env.catalog.recover(env.staging, env.authorization));
    assert.equal((await rawRows(env, 'SELECT count(*) FROM source_generations'))[0], '0');
  } finally { await dispose(env); }
});

await check('D03 a catalog opened with a lease of another sandbox root is refused', async () => {
  const env = await newEnv();
  try {
    await env.catalog.close();
    await env.lease.finish();
    const other = join(env.root, 'other');
    mkdirSync(other, { recursive: true });
    const lease = await LifecycleLease.acquire(other);
    env.lease = lease;
    await assert.rejects(SendCatalog.open(env.ctx, 'elsewhere.db', lease), (e) => e instanceof SessionRejectedError);
    assert.equal(existsSync(join(env.files, 'elsewhere.db')), false, 'a refused open created a database file');
  } finally { await dispose(env); }
});

await check('D03 a second instance of the same outbound catalog is refused in this process', async () => {
  const env = await newEnv();
  try {
    await assert.rejects(SendCatalog.open(env.ctx, env.name, env.lease), (e) => e instanceof SessionRejectedError);
  } finally { await dispose(env); }
});

await check('D03 a second lifecycle lease of the same sandbox root is refused', async () => {
  const env = await newEnv();
  try {
    await assert.rejects(LifecycleLease.acquire(env.files), (e) => e instanceof SessionRejectedError);
  } finally { await dispose(env); }
});

await check('D03 an abandoned claim is never released by the passage of time', async () => {
  const env = await newEnv();
  try {
    await env.catalog.beginGeneration({ generationId: 'gen-time', epoch: 1, folderId: FOLDER, root: env.sources, grantSnapshot: '{}', itemCount: 1 });
    await env.catalog.upsertSourceItem({ itemKey: 'item-t', folderId: FOLDER, name: 't.bin', kind: 'file', sourceUri: join(env.sources, 't.bin'), fileId: '', grantId: 'grant-item-t', grantPersisted: false, available: true, unavailableReason: '' });
    await env.catalog.bindGenerationItem('gen-time', 'item-t', FOLDER, 'grant-item-t', join(env.sources, 't.bin'));
    const paths = await env.staging.objectPaths('gen-time', 'item-t');
    await env.catalog.recordStagingIntent({ generationId: 'gen-time', epoch: 1, folderId: FOLDER, itemKey: 'item-t', grantId: 'grant-item-t', stagedPath: paths.final });
    mkdirSync(join(env.stagingRoot, await env.staging.generationDirectoryName('gen-time')), { recursive: true });
    mkdirSync(paths.claim);
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(existsSync(paths.claim), true, 'the claim disappeared without an owner');
    assert.deepEqual(await rawRows(env, 'SELECT state FROM staging_records'), [STAGING_STATE_CLAIMED]);
  } finally { await dispose(env); }
});

// ---------- generation, linkage, availability ----------
await check('D02 a generation is recorded as open and its epoch must grow', async () => {
  const env = await newEnv();
  try {
    await env.catalog.beginGeneration({ generationId: 'g1', epoch: 2, folderId: FOLDER, root: env.sources, grantSnapshot: '{}', itemCount: 0 });
    assert.equal((await env.catalog.generationOf('g1')).state, 'open');
    await assert.rejects(env.catalog.beginGeneration({ generationId: 'g2', epoch: 2, folderId: FOLDER, root: env.sources, grantSnapshot: '{}', itemCount: 0 }));
    await assert.rejects(env.catalog.beginGeneration({ generationId: 'g3', epoch: 1, folderId: FOLDER, root: env.sources, grantSnapshot: '{}', itemCount: 0 }));
  } finally { await dispose(env); }
});

await check('D02 a closed generation cannot be reopened and its identity cannot change', async () => {
  const env = await newEnv();
  try {
    await env.catalog.beginGeneration({ generationId: 'g1', epoch: 1, folderId: FOLDER, root: env.sources, grantSnapshot: '{}', itemCount: 0 });
    await env.catalog.closeGeneration('g1');
    await assert.rejects(env.catalog.closeGeneration('g1'));
    await assert.rejects(rawSql(env, env.name, ["UPDATE source_generations SET epoch=9 WHERE generation_id='g1'"]));
    await assert.rejects(rawSql(env, env.name, ["UPDATE source_generations SET state='open' WHERE generation_id='g1'"]));
  } finally { await dispose(env); }
});

await check('D02 staging into a generation that is not open is refused', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env, { manifest: false, close: false });
    await env.catalog.closeGeneration(base.generationId);
    const second = join(env.sources, 'second.bin');
    writeSource(second, 1000);
    const descriptor = await scanOne(env, candidateFor('second.bin', 'item-second', second));
    const blocks = await firstPassBlocks(env, descriptor);
    await assert.rejects(env.catalog.stageItem(base.generationId, descriptor, blocks, env.staging), /open generation/);
    assert.equal((await rawRows(env, 'SELECT count(*) FROM staging_records'))[0], '1');
  } finally { await dispose(env); }
});

await check('D02 a manifest from an open generation is refused', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env, { close: false, manifest: false });
    const manifest = await manifestOf(env, base.generationId, base.epoch, [manifestFileFrom(base.record)]);
    await assert.rejects(env.catalog.recordManifest(manifest), /requires a closed generation/);
    assert.equal((await rawRows(env, 'SELECT count(*) FROM manifests'))[0], '0');
  } finally { await dispose(env); }
});

await check('D02 a manifest is linked to its generation, epoch, folder, items, blocks and grant', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    assert.equal((await rawRows(env, 'SELECT count(*) FROM manifests'))[0], '1');
    assert.deepEqual(await rawRows(env, 'SELECT generation_id||\' \'||epoch||\' \'||folder_id FROM manifests'),
      [base.generationId + ' ' + base.epoch + ' ' + FOLDER]);
    assert.deepEqual(await rawRows(env, 'SELECT name||\' \'||source_item_key||\' \'||origin FROM manifest_files'),
      [base.name + ' ' + base.itemKey + ' staging']);
    assert.deepEqual(await rawRows(env, 'SELECT manifest_id FROM staging_records'), [base.manifest.manifestId]);
    assert.deepEqual(await rawRows(env, 'SELECT grant_id FROM staging_records'), [base.candidate.grant.grantId]);
    assert.equal((await rawRows(env, 'SELECT count(*) FROM manifest_blocks'))[0], String(base.blocks.length));
    assert.deepEqual(await rawRows(env, 'SELECT size FROM staging_records'), [base.record.size]);
  } finally { await dispose(env); }
});

await check('D02 a manifest whose identity does not match the generation is refused', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env, { manifest: false });
    const wrongEpoch = await manifestOf(env, base.generationId, base.epoch + 1, [manifestFileFrom(base.record)]);
    await assert.rejects(env.catalog.recordManifest(wrongEpoch), /manifest identity does not match/);
    assert.equal((await rawRows(env, 'SELECT count(*) FROM manifests'))[0], '0');
  } finally { await dispose(env); }
});

await check('D02 a staged manifest file without a verified staging record is refused', async () => {
  const env = await newEnv();
  try {
    // A claim that was recorded and never verified: the state a staging operation leaves when it is
    // interrupted between the intent and the read-back.
    await env.catalog.beginGeneration({ generationId: 'gen-claimed', epoch: 1, folderId: FOLDER, root: env.sources, grantSnapshot: '{}', itemCount: 1 });
    await env.catalog.upsertSourceItem({ itemKey: 'item-c', folderId: FOLDER, name: 'c.bin', kind: 'file', sourceUri: join(env.sources, 'c.bin'), fileId: '', grantId: 'grant-item-c', grantPersisted: false, available: true, unavailableReason: '' });
    await env.catalog.bindGenerationItem('gen-claimed', 'item-c', FOLDER, 'grant-item-c', join(env.sources, 'c.bin'));
    const paths = await env.staging.objectPaths('gen-claimed', 'item-c');
    await env.catalog.recordStagingIntent({ generationId: 'gen-claimed', epoch: 1, folderId: FOLDER, itemKey: 'item-c', grantId: 'grant-item-c', stagedPath: paths.final });
    await env.catalog.closeGeneration('gen-claimed');
    const file = manifestFileFrom({ itemKey: 'item-c', name: 'c.bin', size: '100', blockSize: BLOCK,
      blocks: [{ offset: '0', size: 100, hash: new Uint8Array(32) }], stagedSha256: 'a'.repeat(64), grantId: 'grant-item-c' });
    const manifest = await manifestOf(env, 'gen-claimed', 1, [file]);
    await assert.rejects(env.catalog.recordManifest(manifest), /staging record is not verified/);
    assert.equal((await rawRows(env, 'SELECT count(*) FROM manifests'))[0], '0');
    assert.equal((await rawRows(env, 'SELECT count(*) FROM manifest_files'))[0], '0');
  } finally { await dispose(env); }
});

await check('D02 a staged manifest file whose digest differs from the record is refused', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env, { manifest: false });
    const file = manifestFileFrom(base.record);
    file.stagedSha256 = 'f'.repeat(64);
    const manifest = await manifestOf(env, base.generationId, base.epoch, [file]);
    await assert.rejects(env.catalog.recordManifest(manifest), /staging record does not match/);
  } finally { await dispose(env); }
});

await check('D02 recorded manifest rows are immutable', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    await assert.rejects(rawSql(env, env.name, ['UPDATE manifest_files SET size=1']));
    await assert.rejects(rawSql(env, env.name, ['DELETE FROM manifest_blocks']));
    await assert.rejects(rawSql(env, env.name, ['UPDATE manifests SET epoch=7']));
    await assert.rejects(rawSql(env, env.name, ['DELETE FROM staging_records']));
    await assert.rejects(rawSql(env, env.name, ["UPDATE staging_records SET staged_path='/other'"]));
    assert.equal((await rawRows(env, 'SELECT count(*) FROM manifest_files'))[0], '1');
  } finally { await dispose(env); }
});

await check('D02 a file of a closed generation with a verified record is available', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    const available = await env.catalog.available(FOLDER);
    assert.equal(available.length, 1);
    assert.equal(available[0].name, base.name);
    assert.equal(available[0].stagedPath, base.record.stagedPath);
    assert.equal(available[0].stagedSha256, base.record.stagedSha256);
    assert.equal(available[0].blocks.length, base.blocks.length);
    assert.equal(available[0].grantId, base.candidate.grant.grantId);
  } finally { await dispose(env); }
});

await check('D02 a file of an unfinished generation is never available', async () => {
  const env = await newEnv();
  try {
    await stagedGeneration(env, { close: false, manifest: false });
    assert.deepEqual(await env.catalog.available(FOLDER), []);
  } finally { await dispose(env); }
});

await check('D02 an invalidated generation is never available', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    assert.equal((await env.catalog.available(FOLDER)).length, 1);
    await env.catalog.discardGeneration(base.generationId, 'host test');
    assert.deepEqual(await env.catalog.available(FOLDER), []);
  } finally { await dispose(env); }
});

await check('D02 a file whose recorded blocks do not add up is omitted, never available', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    await env.catalog.beginGeneration({ generationId: 'gen-corrupt', epoch: base.epoch + 1, folderId: FOLDER, root: env.sources, grantSnapshot: '{}', itemCount: 1 });
    await env.catalog.upsertSourceItem({ itemKey: 'item-corrupt', folderId: FOLDER, name: 'corrupt.bin', kind: 'file', sourceUri: join(env.sources, 'corrupt.bin'), fileId: '', grantId: 'grant-c', grantPersisted: false, available: true, unavailableReason: '' });
    await env.catalog.bindGenerationItem('gen-corrupt', 'item-corrupt', FOLDER, 'grant-c', join(env.sources, 'corrupt.bin'));
    await env.catalog.closeGeneration('gen-corrupt');
    await rawSql(env, env.name, [
      ['INSERT INTO manifests(manifest_id,folder_id,generation_id,epoch,grant_id,serve_mode,created_ms,digest,file_count,total_size) VALUES(?,?,?,?,?,?,?,?,?,?)',
        ['m-corrupt', FOLDER, 'gen-corrupt', base.epoch + 1, null, 'reverify', Date.now(), new Uint8Array(32), 1, '100']],
      ['INSERT INTO manifest_files(manifest_id,name,source_item_key,origin,size,block_size,modified_s,modified_ns,version_json,sequence,symlink_target) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
        ['m-corrupt', 'corrupt.bin', 'item-corrupt', 'source', '100', BLOCK, '1', 0, '[]', '1', '']],
      ['INSERT INTO manifest_blocks(manifest_id,name,idx,offset,size,hash) VALUES(?,?,?,?,?,?)',
        ['m-corrupt', 'corrupt.bin', 0, '0', 10, new Uint8Array(32)]],
    ]);
    const available = await env.catalog.available(FOLDER);
    assert.deepEqual(available.map((f) => f.name), [base.name]);
  } finally { await dispose(env); }
});

await check('D02 a file whose staging record is no longer verified is omitted, never available', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    assert.equal((await env.catalog.available(FOLDER)).length, 1);
    await env.catalog.recordStagingState(base.generationId, base.itemKey, STAGING_STATE_MISSING, 'host test');
    assert.deepEqual(await env.catalog.available(FOLDER), []);
    assert.deepEqual(await rawRows(env, 'SELECT state FROM staging_records'), [STAGING_STATE_MISSING]);
  } finally { await dispose(env); }
});

await check('D02 a staging file that no record accounts for is never adopted', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    const dir = join(env.stagingRoot, await env.staging.generationDirectoryName(base.generationId));
    const unrecorded = join(dir, 'b'.repeat(64) + '.stage');
    writeFileSync(unrecorded, 'not recorded anywhere');
    resetIo();
    const available = await env.catalog.available(FOLDER);
    assert.equal(io.opens, 0, 'the catalog read the filesystem to decide what is available');
    assert.equal(available.length, 1);
    assert.equal(available[0].stagedPath, base.record.stagedPath);
    const report = await env.catalog.recover(env.staging, env.authorization);
    assert.equal(report.unrecorded.indexOf(unrecorded) >= 0, true, 'the unrecorded object was not reported');
    assert.equal(existsSync(unrecorded), true, 'an unrecorded object was removed');
  } finally { await dispose(env); }
});

// ---------- staging lifecycle ----------
await check('D04 a staged item is recorded as verified with the recorded path, size and digest', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env, { manifest: false });
    const records = await env.catalog.stagingRecords(base.generationId);
    assert.equal(records.length, 1);
    assert.equal(records[0].state, STAGING_STATE_VERIFIED);
    assert.equal(records[0].stagedPath, base.record.stagedPath);
    assert.equal(records[0].size, base.record.size);
    assert.equal(records[0].stagedSha256, base.record.stagedSha256);
    assert.equal(records[0].blockCount, base.blocks.length);
    assert.equal(records[0].grantId, base.candidate.grant.grantId);
  } finally { await dispose(env); }
});

await check('D04 a failing staging operation records the confirmed removal of what it created', async () => {
  const env = await newEnv();
  try {
    await env.catalog.beginGeneration({ generationId: 'gen-fail', epoch: 1, folderId: FOLDER, root: env.sources, grantSnapshot: '{}', itemCount: 1 });
    const path = join(env.sources, 'gone.bin');
    writeSource(path, 1000);
    const descriptor = await scanOne(env, candidateFor('gone.bin', 'item-gone', path));
    const blocks = await firstPassBlocks(env, descriptor);
    unlinkSync(path);
    await assert.rejects(env.catalog.stageItem('gen-fail', descriptor, blocks, env.staging));
    assert.deepEqual(await rawRows(env, 'SELECT state FROM staging_records'), [STAGING_STATE_REMOVED]);
    const dir = join(env.stagingRoot, await env.staging.generationDirectoryName('gen-fail'));
    assert.deepEqual(existsSync(dir) ? readdirSync(dir) : [], []);
  } finally { await dispose(env); }
});

await check('D04 a cleanup removes recorded objects and leaves unrecorded ones', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env, { manifest: false, close: false });
    const dir = join(env.stagingRoot, await env.staging.generationDirectoryName(base.generationId));
    const unrecorded = join(dir, 'c'.repeat(64) + '.stage');
    writeFileSync(unrecorded, 'not recorded');
    const report = await env.catalog.recover(env.staging, env.authorization);
    assert.equal(existsSync(base.record.stagedPath), false, 'the recorded copy was not removed');
    assert.equal(existsSync(unrecorded), true, 'an unrecorded object was removed');
    assert.equal(report.discardedGenerations.indexOf(base.generationId) >= 0, true);
  } finally { await dispose(env); }
});

await check('D04 a confirmed removal failure is reported as refused, never as removed or uncertain', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env, { manifest: false, close: false });
    resetIo();
    io.failUnlink = true;
    const report = await env.catalog.recover(env.staging, env.authorization);
    assert.equal(report.removed, 0);
    assert.equal(report.uncertain, 0);
    assert.equal(report.refused > 0, true);
    assert.equal(existsSync(base.record.stagedPath), true);
    assert.deepEqual(await rawRows(env, 'SELECT state FROM staging_records'), [STAGING_STATE_VERIFIED]);
  } finally { await dispose(env); }
});

await check('D04 the staging root and its identity are verified before a recovery touches anything', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    const elsewhere = join(env.root, 'elsewhere');
    mkdirSync(elsewhere, { recursive: true });
    rmSync(env.stagingRoot, { recursive: true, force: true });
    symlinkSync(elsewhere, env.stagingRoot);
    await assert.rejects(env.catalog.recover(env.staging, env.authorization));
    assert.equal((await env.catalog.generationOf(base.generationId)).state, 'closed');
    assert.deepEqual(await rawRows(env, 'SELECT state FROM staging_records'), [STAGING_STATE_VERIFIED]);
  } finally { await dispose(env); }
});

// ---------- recovery ----------
await check('D05 an unfinished generation is invalidated and its recorded objects are removed', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env, { manifest: false, close: false });
    const report = await env.catalog.recover(env.staging, env.authorization);
    assert.equal(report.discardedGenerations.indexOf(base.generationId) >= 0, true);
    assert.equal(existsSync(base.record.stagedPath), false);
    assert.deepEqual(await env.catalog.available(FOLDER), []);
    assert.deepEqual(await rawRows(env, 'SELECT state FROM staging_records'), [STAGING_STATE_REMOVED]);
  } finally { await dispose(env); }
});

await check('D19 an abandoned copy of a closed generation invalidates the whole generation and settles every recorded object in the first run', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    const abandonedKey = 'item-b';
    writeSource(join(env.sources, 'b.bin'), 1000);
    await env.catalog.upsertSourceItem({ itemKey: abandonedKey, folderId: FOLDER, name: 'b.bin', kind: 'file', sourceUri: join(env.sources, 'b.bin'), fileId: '', grantId: 'grant-item-b', grantPersisted: false, available: true, unavailableReason: '' });
    await env.catalog.bindGenerationItem(base.generationId, abandonedKey, FOLDER, 'grant-item-b', join(env.sources, 'b.bin'));
    const paths = await env.staging.objectPaths(base.generationId, abandonedKey);
    await env.catalog.recordStagingIntent({ generationId: base.generationId, epoch: base.epoch, folderId: FOLDER, itemKey: abandonedKey, grantId: 'grant-item-b', stagedPath: paths.final });
    mkdirSync(paths.claim);
    writeFileSync(paths.partial, 'interrupted');
    // The generation is not complete: a bound item with a recorded staging object is not part of its
    // manifest. It is invalidated as a whole and every recorded object is settled in this same run.
    const report = await env.catalog.recover(env.staging, env.authorization);
    assert.equal(report.abandoned, 1);
    assert.equal(report.discardedGenerations.indexOf(base.generationId) >= 0, true);
    assert.equal(report.uncertain, 0);
    assert.equal(existsSync(paths.claim), false);
    assert.equal(existsSync(paths.partial), false);
    assert.equal(existsSync(base.record.stagedPath), false, 'the verified copy of the invalidated generation stayed');
    assert.deepEqual(await rawRows(env, 'SELECT state FROM staging_records ORDER BY item_key'), [STAGING_STATE_REMOVED, STAGING_STATE_REMOVED]);
    assert.deepEqual(await env.catalog.available(FOLDER), []);
    // Nothing is left for a second run.
    const second = await env.catalog.recover(env.staging, env.authorization);
    assert.equal(second.removed, 0);
    assert.equal(second.uncertain, 0);
    assert.equal(second.discardedGenerations.length, 0);
    assert.deepEqual(await rawRows(env, 'SELECT state FROM staging_records ORDER BY item_key'), [STAGING_STATE_REMOVED, STAGING_STATE_REMOVED]);
  } finally { await dispose(env); }
});

await check('D05 the leftovers of an interrupted finalization are removed and the verified copy stays available', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    const paths = await env.staging.objectPaths(base.generationId, base.itemKey);
    writeFileSync(paths.partial, 'interrupted finalize');
    mkdirSync(paths.claim);
    const report = await env.catalog.recover(env.staging, env.authorization);
    assert.equal(report.verified, 1);
    assert.equal(existsSync(paths.partial), false);
    assert.equal(existsSync(paths.claim), false);
    assert.equal(existsSync(base.record.stagedPath), true);
    assert.equal((await env.catalog.generationOf(base.generationId)).state, 'closed');
    assert.deepEqual((await env.catalog.available(FOLDER)).map((f) => f.name), [base.name]);
  } finally { await dispose(env); }
});

await check('D05 a missing copy invalidates the generation and is never available', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    unlinkSync(base.record.stagedPath);
    const report = await env.catalog.recover(env.staging, env.authorization);
    assert.equal(report.missing, 1);
    assert.equal(report.discardedGenerations.indexOf(base.generationId) >= 0, true);
    assert.deepEqual(await rawRows(env, 'SELECT state FROM staging_records'), [STAGING_STATE_MISSING]);
    assert.deepEqual(await env.catalog.available(FOLDER), []);
  } finally { await dispose(env); }
});

await check('D05 a hash mismatch invalidates the generation and the damaged copy is removed', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    const fd = openSync(base.record.stagedPath, 'r+');
    try { writeFd(fd, Buffer.from([0xFF]), 0, 1, 10); } finally { closeSync(fd); }
    const report = await env.catalog.recover(env.staging, env.authorization);
    assert.equal(report.stale, 1);
    assert.equal(report.discardedGenerations.indexOf(base.generationId) >= 0, true);
    assert.equal(existsSync(base.record.stagedPath), false);
    assert.deepEqual(await env.catalog.available(FOLDER), []);
  } finally { await dispose(env); }
});

await check('D05 a lost authorization invalidates the generation and never widens a grant', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env, { grantKind: 'uri' });
    resetIo();
    revokeUri(base.candidate.sourceUri);
    const report = await env.catalog.recover(env.staging, env.authorization);
    assert.equal(report.discardedGenerations.indexOf(base.generationId) >= 0, true);
    assert.equal(share.calls.indexOf('persist'), -1, 'a recovery created a grant');
    assert.deepEqual(await env.catalog.available(FOLDER), []);
    assert.equal(existsSync(base.record.stagedPath), false);
  } finally { await dispose(env); }
});

await check('D05 a lost source of a sandbox generation invalidates it', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    unlinkSync(base.path);
    const report = await env.catalog.recover(env.staging, env.authorization);
    assert.equal(report.discardedGenerations.indexOf(base.generationId) >= 0, true);
    assert.deepEqual(await env.catalog.available(FOLDER), []);
  } finally { await dispose(env); }
});

await check('D05 a recovery without the current lease changes nothing', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    await env.lease.finish();
    await assert.rejects(env.catalog.recover(env.staging, env.authorization));
    assert.deepEqual(await rawRows(env, 'SELECT state FROM source_generations'), ['closed']);
    assert.deepEqual(await rawRows(env, 'SELECT state FROM staging_records'), [STAGING_STATE_VERIFIED]);
    assert.equal(existsSync(base.record.stagedPath), true);
  } finally { await dispose(env); }
});

await check('D05 a verified copy survives a recovery and a second recovery changes nothing', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    const first = await env.catalog.recover(env.staging, env.authorization);
    assert.equal(first.verified, 1);
    assert.equal(first.discardedGenerations.length, 0);
    const second = await env.catalog.recover(env.staging, env.authorization);
    assert.equal(second.discardedGenerations.length, 0);
    assert.equal(second.removed, 0);
    assert.equal(second.uncertain, 0);
    assert.equal((await env.catalog.generationOf(base.generationId)).state, 'closed');
    assert.deepEqual(await rawRows(env, 'SELECT state FROM staging_records'), [STAGING_STATE_VERIFIED]);
    assert.deepEqual((await env.catalog.available(FOLDER)).map((f) => f.name), [base.name]);
  } finally { await dispose(env); }
});

await check('D05 a second recovery reports no removal of what was already gone', async () => {
  const env = await newEnv();
  try {
    await stagedGeneration(env, { manifest: false, close: false });
    const first = await env.catalog.recover(env.staging, env.authorization);
    assert.equal(first.removed, 1, 'the first recovery did not remove the copy it found');
    assert.equal(first.absent, 0, 'the first recovery reported an absent object it had to remove');
    const second = await env.catalog.recover(env.staging, env.authorization);
    assert.equal(second.removed, 0, 'a second recovery reported a removal it did not perform');
    assert.equal(second.absent, 1, 'a second recovery did not report the object that was already gone');
    assert.equal(second.uncertain, 0);
    assert.deepEqual(await rawRows(env, 'SELECT state FROM staging_records'), [STAGING_STATE_REMOVED]);
  } finally { await dispose(env); }
});

await check('D05 a recovery reports objects of a generation directory it has no record for', async () => {
  const env = await newEnv();
  try {
    await stagedGeneration(env);
    const foreign = join(env.stagingRoot, 'd'.repeat(64));
    mkdirSync(foreign, { recursive: true });
    writeFileSync(join(foreign, 'e'.repeat(64) + '.stage'), 'foreign');
    const report = await env.catalog.recover(env.staging, env.authorization);
    assert.equal(report.unrecorded.indexOf('generation-directory:' + 'd'.repeat(64)) >= 0, true);
    assert.equal(existsSync(join(foreign, 'e'.repeat(64) + '.stage')), true);
  } finally { await dispose(env); }
});

// ---------- descriptors ----------
await check('HOST no file descriptor of a staged generation is left open', async () => {
  const env = await newEnv();
  try {
    resetIo();
    const openBefore = io.open.size;
    const retainedBefore = FsBoundary.retainedCount();
    await stagedGeneration(env);
    await env.catalog.recover(env.staging, env.authorization);
    assert.equal(io.open.size, openBefore, 'descriptors still open: ' + JSON.stringify([...io.paths.values()]));
    assert.equal(io.opens, io.closes, 'open and close are unbalanced');
    assert.equal(FsBoundary.retainedCount(), retainedBefore, 'the filesystem boundary retained a descriptor');
  } finally { await dispose(env); }
});

// ---------- D16: ownership of a composite operation ----------
await check('D16 an operation that loses the borrowed lease stops before its next effect', async () => {
  const env = await newEnv();
  try {
    const path = join(env.sources, 'lease.bin');
    writeSource(path, 2000);
    const descriptor = await scanOne(env, candidateFor('lease.bin', 'item-lease', path));
    const blocks = await firstPassBlocks(env, descriptor);
    await env.catalog.beginGeneration({ generationId: 'gen-lease', epoch: 1, folderId: FOLDER, root: env.sources, grantSnapshot: '{}', itemCount: 1 });
    const staging = Object.create(env.staging);
    staging.stage = async (...args) => { await env.lease.finish(); return await env.staging.stage(...args); };
    await assert.rejects(env.catalog.stageItem('gen-lease', descriptor, blocks, staging),
      (e) => e instanceof SessionRejectedError);
    // The copy exists, but the operation that lost the lease did not record it as verified.
    assert.deepEqual(await rawRows(env, 'SELECT state FROM staging_records'), [STAGING_STATE_CLAIMED]);
    // The operation released its ownership: the next call fails on the lease, not on a running operation.
    await assert.rejects(env.catalog.available(FOLDER), /lease/);
  } finally { await dispose(env); }
});

await check('D16 a close during a running operation is refused and the catalog stays usable', async () => {
  const env = await newEnv();
  try {
    const path = join(env.sources, 'close.bin');
    writeSource(path, 2000);
    const descriptor = await scanOne(env, candidateFor('close.bin', 'item-close', path));
    const blocks = await firstPassBlocks(env, descriptor);
    await env.catalog.beginGeneration({ generationId: 'gen-close', epoch: 1, folderId: FOLDER, root: env.sources, grantSnapshot: '{}', itemCount: 1 });
    let closeError = null;
    const staging = Object.create(env.staging);
    staging.stage = async (...args) => {
      try { await env.catalog.close(); } catch (e) { closeError = e; }
      return await env.staging.stage(...args);
    };
    const record = await env.catalog.stageItem('gen-close', descriptor, blocks, staging);
    assert.equal(closeError instanceof SessionRejectedError, true, 'the close was not refused');
    assert.equal(record.stagedPath.length > 0, true);
    assert.deepEqual(await rawRows(env, 'SELECT state FROM staging_records'), [STAGING_STATE_VERIFIED]);
    assert.equal((await env.catalog.stagingRecords('gen-close')).length, 1, 'the catalog was closed');
  } finally { await dispose(env); }
});

await check('D16 no second operation may start while a composite operation owns the catalog', async () => {
  const env = await newEnv();
  try {
    const path = join(env.sources, 'busy.bin');
    writeSource(path, 2000);
    const descriptor = await scanOne(env, candidateFor('busy.bin', 'item-busy', path));
    const blocks = await firstPassBlocks(env, descriptor);
    await env.catalog.beginGeneration({ generationId: 'gen-busy', epoch: 1, folderId: FOLDER, root: env.sources, grantSnapshot: '{}', itemCount: 1 });
    const rejections = [];
    const staging = Object.create(env.staging);
    staging.stage = async (...args) => {
      for (const attempt of [
        () => env.catalog.available(FOLDER),
        () => env.catalog.stagingRecords('gen-busy'),
        () => env.catalog.recover(env.staging, env.authorization),
      ]) {
        try { await attempt(); rejections.push('accepted'); } catch (e) { rejections.push(String(e.message)); }
      }
      return await env.staging.stage(...args);
    };
    await env.catalog.stageItem('gen-busy', descriptor, blocks, staging);
    assert.equal(rejections.length, 3);
    for (const message of rejections) {
      assert.equal(/running another operation/.test(message), true, 'a second operation was accepted: ' + message);
    }
  } finally { await dispose(env); }
});

// ---------- D17: immutable grant binding ----------
await check('D17 the binding of an item to a generation is immutable', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    assert.deepEqual(await rawRows(env, "SELECT generation_id||' '||item_key||' '||grant_id||' '||source_uri FROM generation_items"),
      [base.generationId + ' ' + base.itemKey + ' ' + base.candidate.grant.grantId + ' ' + base.candidate.sourceUri]);
    await assert.rejects(rawSql(env, env.name, ["UPDATE generation_items SET grant_id='other'"]));
    await assert.rejects(rawSql(env, env.name, ['DELETE FROM generation_items']));
    await assert.rejects(env.catalog.bindGenerationItem(base.generationId, base.itemKey, FOLDER, 'grant-other', base.candidate.sourceUri));
    assert.deepEqual(await rawRows(env, 'SELECT grant_id FROM generation_items'), [base.candidate.grant.grantId]);
  } finally { await dispose(env); }
});

await check('D17 a newer grant never authorizes an older generation', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    const served = await env.catalog.assertServable(base.manifest.manifestId, base.name, env.authorization);
    assert.equal(served.grantId, base.candidate.grant.grantId);
    await env.catalog.upsertSourceItem({ itemKey: base.itemKey, folderId: FOLDER, name: base.name, kind: 'file',
      sourceUri: base.candidate.sourceUri, fileId: '', grantId: 'grant-new', grantPersisted: false,
      available: true, unavailableReason: '' });
    const available = await env.catalog.available(FOLDER);
    assert.equal(available.length, 1);
    assert.equal(available[0].grantId, base.candidate.grant.grantId, 'availability reported the newer grant');
    assert.equal(available[0].currentGrantId, 'grant-new');
    await assert.rejects(env.catalog.assertServable(base.manifest.manifestId, base.name, env.authorization),
      blocked('not_servable'));
    const report = await env.catalog.recover(env.staging, env.authorization);
    assert.equal(report.discardedGenerations.indexOf(base.generationId) >= 0, true);
    assert.deepEqual(await env.catalog.available(FOLDER), []);
  } finally { await dispose(env); }
});

await check('D17 an available file is not servable once the authorization is gone', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env, { grantKind: 'uri' });
    assert.equal((await env.catalog.available(FOLDER)).length, 1);
    revokeUri(base.candidate.sourceUri);
    await assert.rejects(env.catalog.assertServable(base.manifest.manifestId, base.name, env.authorization));
    // Availability is catalog state; it does not change with the authorization and it never authorizes.
    assert.equal((await env.catalog.available(FOLDER)).length, 1);
  } finally { await dispose(env); }
});

// ---------- D18: manifest completeness ----------
await check('D18 a manifest that does not cover every bound item of the generation is refused', async () => {
  const env = await newEnv();
  try {
    const path = join(env.sources, 'a.bin');
    writeSource(path, 2000);
    const descriptor = await scanOne(env, candidateFor('a.bin', 'item-a', path));
    const blocks = await firstPassBlocks(env, descriptor);
    await env.catalog.beginGeneration({ generationId: 'gen-partial', epoch: 1, folderId: FOLDER, root: env.sources, grantSnapshot: '{}', itemCount: 2 });
    const record = await env.catalog.stageItem('gen-partial', descriptor, blocks, env.staging);
    await env.catalog.upsertSourceItem({ itemKey: 'item-b', folderId: FOLDER, name: 'b.bin', kind: 'file', sourceUri: join(env.sources, 'b.bin'), fileId: '', grantId: 'grant-item-b', grantPersisted: false, available: true, unavailableReason: '' });
    await env.catalog.bindGenerationItem('gen-partial', 'item-b', FOLDER, 'grant-item-b', join(env.sources, 'b.bin'));
    await env.catalog.closeGeneration('gen-partial');
    const manifest = await manifestOf(env, 'gen-partial', 1, [manifestFileFrom(record)]);
    await assert.rejects(env.catalog.recordManifest(manifest), /does not cover every bound item/);
    assert.equal((await rawRows(env, 'SELECT count(*) FROM manifests'))[0], '0');
  } finally { await dispose(env); }
});

await check('D18 a manifest whose digest is not the digest of its canonical form is refused', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env, { manifest: false });
    const manifest = await manifestOf(env, base.generationId, base.epoch, [manifestFileFrom(base.record)]);
    const forged = { files: manifest.files, canonical: manifest.canonical, digest: 'a'.repeat(64),
      manifestId: manifest.manifestId, generationId: manifest.generationId, epoch: manifest.epoch,
      folderId: manifest.folderId, serveMode: manifest.serveMode,
      toFileIndex: () => manifest.toFileIndex() };
    await assert.rejects(env.catalog.recordManifest(forged), /digest does not match/);
    assert.equal((await rawRows(env, 'SELECT count(*) FROM manifests'))[0], '0');
  } finally { await dispose(env); }
});

await check('D18 a generation carries exactly one manifest', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    await assert.rejects(env.catalog.recordManifest(base.manifest), /already carries a manifest/);
    assert.equal((await rawRows(env, 'SELECT count(*) FROM manifests'))[0], '1');
  } finally { await dispose(env); }
});

// ---------- D19: settlement of an invalidated generation ----------
await check('D19 a confirmed removal failure never stops the settlement of the other objects', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env, { manifest: false, close: false });
    const paths = await env.staging.objectPaths(base.generationId, base.itemKey);
    writeFileSync(paths.partial, 'leftover');
    mkdirSync(paths.claim);
    resetIo();
    io.failUnlink = true;
    const report = await env.catalog.recover(env.staging, env.authorization);
    assert.equal(existsSync(base.record.stagedPath), true, 'a confirmed removal failure was reported as a removal');
    assert.equal(existsSync(paths.partial), false, 'the run stopped at the first confirmed failure');
    assert.equal(existsSync(paths.claim), false, 'the run stopped at the first confirmed failure');
    assert.equal(report.refused > 0, true);
    assert.equal(report.uncertain, 0);
    assert.deepEqual(await rawRows(env, 'SELECT state FROM staging_records'), [STAGING_STATE_VERIFIED]);
  } finally { await dispose(env); }
});

// ---------- D20: structure of an existing database ----------
await check('D20 an existing database whose trigger is missing is refused and left unchanged', async () => {
  const env = await newEnv();
  try {
    await env.catalog.close();
    await env.lease.finish();
    await rawSql(env, env.name, ['DROP TRIGGER tr_generation_close_complete']);
    const lease = await LifecycleLease.acquire(env.files);
    env.lease = lease;
    await assert.rejects(SendCatalog.open(env.ctx, env.name, lease, env.targets), blocked('catalog_inconsistent'));
    assert.deepEqual(await rawRows(env, "SELECT name FROM sqlite_master WHERE type='trigger' AND name='tr_generation_close_complete'"), []);
    assert.deepEqual(await rawRows(env, 'SELECT value FROM schema_meta WHERE key=?', [OUTBOUND_SCHEMA_VERSION_KEY]), [SCHEMA_VERSION]);
  } finally { await dispose(env); }
});

await check('D20 an existing database whose table definition differs is refused and not repaired', async () => {
  const env = await newEnv();
  try {
    await env.catalog.close();
    await env.lease.finish();
    // A table without a trigger of its own and without a foreign key child: dropping it removes no other
    // object, so the only difference that remains is the stored definition itself.
    await rawSql(env, env.name, [
      'DROP TABLE local_index_state',
      'CREATE TABLE local_index_state (folder_id TEXT PRIMARY KEY, index_id TEXT NOT NULL)',
    ]);
    const lease = await LifecycleLease.acquire(env.files);
    env.lease = lease;
    await assert.rejects(SendCatalog.open(env.ctx, env.name, lease, env.targets), blocked('catalog_inconsistent'));
    const sql = await rawRows(env, "SELECT sql FROM sqlite_master WHERE type='table' AND name='local_index_state'");
    assert.equal(sql.length, 1);
    assert.equal(sql[0].indexOf('sequence') < 0, true, 'the refused database was repaired');
  } finally { await dispose(env); }
});

await check('D20 an existing database with an object this schema does not define is refused', async () => {
  const env = await newEnv();
  try {
    await env.catalog.close();
    await env.lease.finish();
    await rawSql(env, env.name, ['CREATE INDEX ix_extra ON source_items (name)']);
    const lease = await LifecycleLease.acquire(env.files);
    env.lease = lease;
    await assert.rejects(SendCatalog.open(env.ctx, env.name, lease, env.targets), blocked('catalog_inconsistent'));
    assert.deepEqual(await rawRows(env, "SELECT name FROM sqlite_master WHERE type='index' AND name='ix_extra'"), ['ix_extra']);
  } finally { await dispose(env); }
});

// ---------- D22: authorization consistency ----------
await check('D22 a generation that is no longer closed is never servable', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    assert.equal((await env.catalog.available(FOLDER)).length, 1);
    assert.equal((await env.catalog.assertServable(base.manifest.manifestId, base.name, env.authorization)).name, base.name);
    await env.catalog.discardGeneration(base.generationId, 'test: the generation is no longer closed');
    assert.deepEqual(await env.catalog.available(FOLDER), []);
    await assert.rejects(env.catalog.assertServable(base.manifest.manifestId, base.name, env.authorization),
      blocked('not_servable'));
  } finally { await dispose(env); }
});

await check('D22 an incomplete generation is never servable even when every row of the file is intact', async () => {
  const env = await newEnv();
  try {
    // A reverify generation: the manifest file carries no staging metadata, so nothing in the row itself
    // can reveal the extra recorded object. Only the completeness check of the generation can.
    const path = join(env.sources, 'r.bin');
    writeSource(path, 2000);
    await env.catalog.beginGeneration({ generationId: 'gen-reverify', epoch: 1, folderId: FOLDER,
      root: env.sources, grantSnapshot: '{}', itemCount: 1 });
    await env.catalog.upsertSourceItem({ itemKey: 'item-r', folderId: FOLDER, name: 'r.bin', kind: 'file',
      sourceUri: path, fileId: '', grantId: 'grant-item-r', grantPersisted: false, available: true,
      unavailableReason: '' });
    await env.catalog.bindGenerationItem('gen-reverify', 'item-r', FOLDER, 'grant-item-r', path);
    await env.catalog.closeGeneration('gen-reverify');
    const manifest = await buildVersioned(env, { generationId: 'gen-reverify', epoch: 1, folderId: FOLDER,
      state: 'closed', serveMode: 'reverify', files: [{ itemKey: 'item-r', name: 'r.bin', kind: 'file',
        size: '2000', blockSize: 131072, blocks: [{ offset: '0', size: 2000, hash: new Uint8Array(32).fill(3) }],
        mtimeMs: 1700000000000, versionJson: '[{"id":"1","value":"1"}]', sequence: '1', deleted: false,
        origin: 'source', stagedSha256: '', grantId: 'grant-item-r' }] });
    await env.catalog.recordManifest(manifest);
    assert.equal((await env.catalog.available(FOLDER)).length, 1);
    assert.equal((await env.catalog.assertServable(manifest.manifestId, 'r.bin', env.authorization)).name, 'r.bin');
    // A recorded staging object that is not part of the manifest makes the whole generation incomplete.
    await rawSql(env, env.name, [["INSERT INTO staging_records(generation_id,epoch,folder_id,item_key,grant_id," +
      "staged_path,state,created_ms,updated_ms) VALUES(?,?,?,?,?,?,'claimed',?,?)",
      ['gen-reverify', 1, FOLDER, 'item-r', 'grant-item-r', join(env.stagingRoot, 'foreign'), Date.now(), Date.now()]]]);
    assert.deepEqual(await env.catalog.available(FOLDER), []);
    await assert.rejects(env.catalog.assertServable(manifest.manifestId, 'r.bin', env.authorization),
      blocked('not_servable'));
  } finally { await dispose(env); }
});

await check('D22 assertServable owns the catalog for its whole operation', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    const rejections = [];
    const authorization = { async assertGrant(kind, location) {
      for (const attempt of [
        () => env.catalog.available(FOLDER),
        () => env.catalog.assertServable(base.manifest.manifestId, base.name, env.authorization),
        () => env.catalog.recover(env.staging, env.authorization),
        () => env.catalog.close(),
      ]) {
        try { await attempt(); rejections.push('accepted'); } catch (e) { rejections.push(String(e.message)); }
      }
      return location;
    } };
    const served = await env.catalog.assertServable(base.manifest.manifestId, base.name, authorization);
    assert.equal(served.name, base.name);
    assert.equal(rejections.length, 4);
    for (const message of rejections) {
      assert.equal(/running another operation|busy/.test(message), true, 'a second operation was accepted: ' + message);
    }
    // The ownership ends with the operation: the catalog is usable again.
    assert.equal((await env.catalog.available(FOLDER)).length, 1);
  } finally { await dispose(env); }
});

await check('D22 assertServable as a step of another operation requires the token of that operation', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    await assert.rejects(env.catalog.assertServable(base.manifest.manifestId, base.name, env.authorization, 999),
      (e) => e instanceof SessionRejectedError);
    assert.equal((await env.catalog.available(FOLDER)).length, 1);
  } finally { await dispose(env); }
});

await check('D22 the ownership is verified after the asynchronous grant check', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    const authorization = { async assertGrant(kind, location) {
      // The lifecycle lease of the sandbox root is lost while the grant check is running.
      await env.lease.finish();
      return location;
    } };
    await assert.rejects(env.catalog.assertServable(base.manifest.manifestId, base.name, authorization),
      (err) => err instanceof SessionRejectedError && /lifecycle lease/.test(String(err.message)));
  } finally { await dispose(env); }
});

// ---------- D23: manifest authority ----------
await check('D23 the recorded rows encode to the canonical manifest of ManifestBuilder', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    const stored = await storedFileIndex(env, base.manifest.manifestId);
    assert.equal(stored.files.length, 1);
    assert.equal(hexOf(encodeIndex(stored)), hexOf(encodeIndex(base.manifest.toFileIndex())));
    // The wire metadata of the recorded row is the wire metadata of the manifest, column by column.
    const entry = base.manifest.toFileIndex().files[0];
    assert.equal(stored.files[0].permissions, entry.permissions);
    assert.equal(stored.files[0].modifiedS, entry.modifiedS);
    assert.equal(stored.files[0].modifiedNs, entry.modifiedNs);
    assert.equal(stored.files[0].modifiedBy, entry.modifiedBy);
    assert.equal(stored.files[0].symlinkTarget, entry.symlinkTarget);
    assert.equal(stored.files[0].deleted, entry.deleted);
  } finally { await dispose(env); }
});

await check('D23 a manifest whose wire index is not its file set is refused', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env, { manifest: false });
    const manifest = await manifestOf(env, base.generationId, base.epoch, [manifestFileFrom(base.record)]);
    const index = manifest.toFileIndex();
    index.files[0].version = [{ id: '1', value: '2' }];
    const forged = { files: manifest.files, canonical: manifest.canonical, digest: manifest.digest,
      manifestId: manifest.manifestId, generationId: manifest.generationId, epoch: manifest.epoch,
      folderId: manifest.folderId, serveMode: manifest.serveMode,
      toFileIndex: () => index };
    await assert.rejects(env.catalog.recordManifest(forged), /the recorded rows are not the canonical manifest/);
    assert.equal((await rawRows(env, 'SELECT count(*) FROM manifests'))[0], '0');
  } finally { await dispose(env); }
});

// ---------- AC-ENC: an encrypted entry is never recorded ----------
// The recording boundary of the outbound catalog: a manifest whose wire index carries FileInfo.encrypted
// or a non-zero FileInfo.encryption_trailer_size must be refused before a single row is written.
function forgedManifest(manifest, index) {
  return { files: manifest.files, canonical: manifest.canonical, digest: manifest.digest,
    manifestId: manifest.manifestId, generationId: manifest.generationId, epoch: manifest.epoch,
    folderId: manifest.folderId, serveMode: manifest.serveMode,
    toFileIndex: () => index };
}

await check('AC-ENC the wire index of a recorded manifest carries no encrypted entry', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env);
    const index = base.manifest.toFileIndex();
    assert.equal(index.files.length, 1);
    for (const entry of index.files) { assert.equal(transferable(entry), true); }
    // An ordinary manifest stays servable: the refusal of an encrypted entry never touches a plain one.
    assert.equal((await env.catalog.available(FOLDER)).length, 1);
    const served = await env.catalog.assertServable(base.manifest.manifestId, base.name, env.authorization);
    assert.equal(served.name, base.name);
  } finally { await dispose(env); }
});

await check('AC-ENC a manifest whose wire index carries an encrypted entry is refused before anything is recorded', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env, { manifest: false });
    const manifest = await manifestOf(env, base.generationId, base.epoch, [manifestFileFrom(base.record)]);
    const index = manifest.toFileIndex();
    index.files[0].encrypted = new Uint8Array([1, 2, 3, 4]);
    await assert.rejects(env.catalog.recordManifest(forgedManifest(manifest, index)),
      /the wire index of the manifest carries an unsupported encrypted entry/);
    assert.equal((await rawRows(env, 'SELECT count(*) FROM manifests'))[0], '0');
    assert.equal((await rawRows(env, 'SELECT count(*) FROM manifest_files'))[0], '0');
    assert.equal((await rawRows(env, 'SELECT count(*) FROM manifest_blocks'))[0], '0');
    assert.equal((await env.catalog.available(FOLDER)).length, 0);
  } finally { await dispose(env); }
});

await check('AC-ENC a manifest whose wire index carries an encryption trailer size is refused before anything is recorded', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env, { manifest: false });
    const manifest = await manifestOf(env, base.generationId, base.epoch, [manifestFileFrom(base.record)]);
    const index = manifest.toFileIndex();
    index.files[0].encryptionTrailerSize = 16;
    await assert.rejects(env.catalog.recordManifest(forgedManifest(manifest, index)),
      /the wire index of the manifest carries an unsupported encrypted entry/);
    assert.equal((await rawRows(env, 'SELECT count(*) FROM manifests'))[0], '0');
    assert.equal((await rawRows(env, 'SELECT count(*) FROM manifest_files'))[0], '0');
    assert.equal((await env.catalog.available(FOLDER)).length, 0);
  } finally { await dispose(env); }
});

await check('AC-ENC an encrypted entry that is not the first entry of the manifest is refused', async () => {
  const env = await newEnv();
  try {
    const pair = await stagedPair(env);
    const manifest = await manifestOf(env, pair.generationId, pair.epoch, pair.records.map(manifestFileFrom));
    const index = manifest.toFileIndex();
    assert.equal(index.files.length, 2);
    assert.equal(index.files[0].encrypted.length, 0);
    assert.equal(index.files[1].encrypted.length, 0);
    index.files[1].encrypted = new Uint8Array([9]);
    await assert.rejects(env.catalog.recordManifest(forgedManifest(manifest, index)),
      /the wire index of the manifest carries an unsupported encrypted entry/);
    assert.equal((await rawRows(env, 'SELECT count(*) FROM manifests'))[0], '0');
    assert.equal((await rawRows(env, 'SELECT count(*) FROM manifest_files'))[0], '0');
    assert.equal((await env.catalog.available(FOLDER)).length, 0);
  } finally { await dispose(env); }
});

// ---------- E-C (H013.2): block authorization R06 and request limits R07 ----------
// authorizeBlock decides ONE exact block of ONE published generation; it never reads a file (neither the source nor the staged copy).
// RequestBudget lives in SendCatalog.ets (the design adds no module for E-C); while it is missing (RED) these checks fail.
const EC = M.SendCatalog;
function publishedOf(base, overrides = {}) {
  return { generationId: base.generationId, epoch: base.epoch, manifestId: base.manifest.manifestId, folderId: FOLDER, ...overrides };
}
function requestOf(base, index, overrides = {}) {
  const b = base.blocks[index];
  return { id: index + 1, folder: FOLDER, name: base.name, offset: b.offset, size: b.size, hash: new Uint8Array(b.hash),
    fromTemporary: false, blockNo: index, ...overrides };
}
const refusedAs = (code) => (e) => e instanceof OutboundBlockedError && e.reason === 'block_refused' && e.detail === code;
const limitAs = (code) => (e) => EC.RequestLimitError !== undefined && e instanceof EC.RequestLimitError && e.code === code;
async function ecBase(env, options = {}) {
  const base = await stagedGeneration(env, options);
  assert.equal(base.blocks.length, 3, 'fixture: 300000 bytes in 131072-byte blocks');
  const published = publishedOf(base);
  const budget = await env.catalog.requestBudget(published);
  return { base, published, budget };
}

await check('EC R06 every exact block of the published generation is authorized, bound to the staged copy, without any file read', async () => {
  const env = await newEnv();
  try {
    const { base, published, budget } = await ecBase(env);
    assert.equal(budget.manifestId, base.manifest.manifestId);
    assert.equal(budget.generationBytes, 300000);
    resetIo();
    for (let i = 0; i < 3; i++) {
      const grant = await env.catalog.authorizeBlock(published, requestOf(base, i), env.authorization, budget);
      assert.equal(grant.generationId, base.generationId); assert.equal(grant.epoch, base.epoch);
      assert.equal(grant.manifestId, base.manifest.manifestId); assert.equal(grant.folderId, FOLDER);
      assert.equal(grant.name, base.name); assert.equal(grant.blockIndex, i);
      assert.equal(grant.offset, base.blocks[i].offset); assert.equal(grant.size, base.blocks[i].size);
      assert.equal(hexOf(grant.hash), hexOf(base.blocks[i].hash));
      assert.equal(grant.stagedPath, base.record.stagedPath); assert.equal(grant.stagedSha256, base.record.stagedSha256);
      assert.notEqual(grant.stagedPath, base.path, 'the grant must point at the staged copy, never at the live source');
      assert.equal(budget.inFlight(), 1); grant.release(); grant.release();
      assert.equal(budget.inFlight(), 0);
    }
    assert.equal(io.opens, 0, 'authorization opened a file'); assert.equal(io.reads, 0, 'authorization read a file');
    // (the sandbox grant check of assertServable lstat()s the path components of the bound location: metadata, never content)
    assert.equal(budget.sessionBytes(), 300000);
  } finally { await dispose(env); }
});

// R06 mutants of the request: each must be refused with its stable code, and must leave no reservation behind
for (const [label, mutate, code] of [
  ['a range inside a block (offset + 1)', (b) => requestOf(b, 1, { offset: String(Number(b.blocks[1].offset) + 1), size: b.blocks[1].size - 1 }), 'no_such_block'],
  ['the start of a block with a shorter size', (b) => requestOf(b, 1, { size: 1000 }), 'no_such_block'],
  ['a range spanning two blocks', (b) => requestOf(b, 0, { size: b.blocks[0].size + 10 }), 'no_such_block'],
  ['an offset past the end of the file', (b) => requestOf(b, 2, { offset: '300000', size: 1 }), 'no_such_block'],
  ['another hash (one byte flipped)', (b) => { const q = requestOf(b, 1); q.hash[0] ^= 1; return q; }, 'hash_mismatch'],
  // (blocks 0 and 1 of the fixture have the same content and so the same hash: block 2 is the other block)
  ['the hash of another block of the same file', (b) => requestOf(b, 1, { hash: new Uint8Array(b.blocks[2].hash) }), 'hash_mismatch'],
  ['another folder', (b) => requestOf(b, 1, { folder: 'other-folder' }), 'folder_mismatch'],
]) {
  await check('EC R06 ' + label + ' is refused', async () => {
    const env = await newEnv();
    try {
      const { base, published, budget } = await ecBase(env);
      await assert.rejects(env.catalog.authorizeBlock(published, mutate(base), env.authorization, budget), refusedAs(code));
      assert.equal(budget.inFlight(), 0); assert.equal(budget.outstandingBytes(), 0);
    } finally { await dispose(env); }
  });
}

await check('EC R06 the request is a snapshot: changing it after the call cannot turn a refused block into a granted one', async () => {
  const env = await newEnv();
  try {
    const { base, published, budget } = await ecBase(env);
    const q = requestOf(base, 2); const right = new Uint8Array(q.hash); q.hash[0] ^= 1;
    const pending = env.catalog.authorizeBlock(published, q, env.authorization, budget);
    q.hash.set(right);                                   // the caller (or a buggy decoder) rewrites the buffer while the catalog is read
    await assert.rejects(pending, refusedAs('hash_mismatch'));
    const p2 = { ...published }; const q2 = requestOf(base, 2);
    const pending2 = env.catalog.authorizeBlock(p2, q2, env.authorization, budget);
    p2.generationId = 'generation-other';
    const g = await pending2; assert.equal(g.generationId, base.generationId); g.release();
    assert.equal(budget.inFlight(), 0);
  } finally { await dispose(env); }
});

await check('EC R06 another name (not in the manifest) is refused as not servable', async () => {
  const env = await newEnv();
  try {
    const { base, published, budget } = await ecBase(env);
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 0, { name: 'other.bin' }), env.authorization, budget),
      blocked('not_servable'));
    assert.equal(budget.inFlight(), 0);
  } finally { await dispose(env); }
});

await check('EC R06 a block of another (foreign) generation is refused', async () => {
  const env = await newEnv();
  try {
    const { base, published, budget } = await ecBase(env);
    const other = await stagedGeneration(env, { generationId: 'generation-B', epoch: 2, itemKey: 'item-b', name: 'b.bin', size: 300001 });
    const otherPublished = publishedOf(other);
    const otherBudget = await env.catalog.requestBudget(otherPublished);
    // the request names the file of B while A is published: B's name is not in A's manifest
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(other, 0), env.authorization, budget), blocked('not_servable'));
    // the published identity claims A but carries B's manifest: the rows of B do not belong to generation A
    await assert.rejects(env.catalog.authorizeBlock({ ...otherPublished, generationId: base.generationId }, requestOf(other, 0), env.authorization, otherBudget),
      refusedAs('generation_mismatch'));
    await assert.rejects(env.catalog.authorizeBlock({ ...published, epoch: base.epoch + 1 }, requestOf(base, 0), env.authorization, budget),
      refusedAs('generation_mismatch'));
    await assert.rejects(env.catalog.authorizeBlock({ ...published, folderId: 'other-folder' }, requestOf(base, 0, { folder: 'other-folder' }), env.authorization, budget),
      refusedAs('generation_mismatch'));
    // a budget of another generation never admits a request of this one
    const before = otherBudget.sessionBytes();
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 0), env.authorization, otherBudget), refusedAs('budget_mismatch'));
    assert.equal(budget.inFlight() + otherBudget.inFlight(), 0);
    assert.equal(otherBudget.sessionBytes(), before, 'a budget_mismatch reserved bytes of the other generation');
    // and both still authorize their own blocks
    (await env.catalog.authorizeBlock(published, requestOf(base, 0), env.authorization, budget)).release();
    (await env.catalog.authorizeBlock(otherPublished, requestOf(other, 0), env.authorization, otherBudget)).release();
  } finally { await dispose(env); }
});

for (const [label, field, value] of [
  ['an empty name', 'name', ''], ['a negative offset', 'offset', '-1'], ['an offset with a leading zero', 'offset', '0131072'],
  ['a numeric (not decimal text) offset', 'offset', 131072], ['a zero size', 'size', 0], ['a fractional size', 'size', 1.5],
  ['a hash of 31 bytes', 'hash', new Uint8Array(31)], ['a hash that is not bytes', 'hash', 'abc'], ['no folder', 'folder', ''],
]) {
  await check('EC R06 a malformed request (' + label + ') is refused before any catalog read and reserves nothing', async () => {
    const env = await newEnv();
    try {
      const { base, published, budget } = await ecBase(env);
      await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 1, { [field]: value }), env.authorization, budget),
        refusedAs('request_invalid'));
      assert.equal(budget.inFlight(), 0); assert.equal(budget.sessionBytes(), 0);
    } finally { await dispose(env); }
  });
}

await check('EC R06 an incomplete published identity is refused', async () => {
  const env = await newEnv();
  try {
    const { base, published, budget } = await ecBase(env);
    for (const bad of [{ ...published, generationId: '' }, { ...published, manifestId: '' }, { ...published, epoch: 0 }, { ...published, folderId: '' }, undefined]) {
      await assert.rejects(env.catalog.authorizeBlock(bad, requestOf(base, 0), env.authorization, budget), refusedAs('request_invalid'));
    }
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 0), env.authorization, undefined), refusedAs('request_invalid'));
    assert.equal(budget.inFlight(), 0);
  } finally { await dispose(env); }
});

await check('EC C1 the decision follows the state of the generation at this moment (discarded, staging lost, grant revoked, newer grant)', async () => {
  const env = await newEnv();
  try {
    const { base, published, budget } = await ecBase(env);
    (await env.catalog.authorizeBlock(published, requestOf(base, 0), env.authorization, budget)).release();
    await env.catalog.recordStagingState(base.generationId, base.itemKey, STAGING_STATE_MISSING, 'test: the staged copy is gone');
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 0), env.authorization, budget), blocked('not_servable'));
    assert.equal(budget.inFlight(), 0);
  } finally { await dispose(env); }
  const env2 = await newEnv();
  try {
    const { base, published, budget } = await ecBase(env2);
    await env2.catalog.discardGeneration(base.generationId, 'test: invalidated after publication');
    await assert.rejects(env2.catalog.authorizeBlock(published, requestOf(base, 0), env2.authorization, budget), blocked('not_servable'));
    assert.equal(budget.inFlight(), 0);
  } finally { await dispose(env2); }
  const env3 = await newEnv();
  try {
    const { base, published, budget } = await ecBase(env3, { grantKind: 'uri' });
    (await env3.catalog.authorizeBlock(published, requestOf(base, 0), env3.authorization, budget)).release();
    revokeUri(base.candidate.sourceUri);
    await assert.rejects(env3.catalog.authorizeBlock(published, requestOf(base, 0), env3.authorization, budget));
    assert.equal(budget.inFlight(), 0, 'a refused grant check left a reservation');
  } finally { await dispose(env3); }
  const env4 = await newEnv();
  try {
    const { base, published, budget } = await ecBase(env4);
    await env4.catalog.upsertSourceItem({ itemKey: base.itemKey, folderId: FOLDER, name: base.name, kind: 'file',
      sourceUri: base.candidate.sourceUri, fileId: '', grantId: 'grant-new', grantPersisted: false, available: true, unavailableReason: '' });
    await assert.rejects(env4.catalog.authorizeBlock(published, requestOf(base, 0), env4.authorization, budget), blocked('not_servable'));
    assert.equal(budget.inFlight(), 0);
  } finally { await dispose(env4); }
});

await check('EC C1 recorded block metadata that is not contiguous is refused (defence against a damaged catalog)', async () => {
  const env = await newEnv();
  try {
    const { base, published, budget } = await ecBase(env);
    // damage outside the contract: the immutability trigger is removed and the second block is moved back by 72 bytes (overlap)
    await rawSql(env, env.name, ['DROP TRIGGER tr_manifest_blocks_no_update',
      ["UPDATE manifest_blocks SET offset='131000' WHERE manifest_id=? AND idx=1", [base.manifest.manifestId]]]);
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 1, { offset: '131000' }), env.authorization, budget),
      refusedAs('metadata_invalid'));
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 0), env.authorization, budget), refusedAs('metadata_invalid'));
    assert.equal(budget.inFlight(), 0);
  } finally { await dispose(env); }
});

await check('EC C1 a recorded block larger than the block size is refused even when the spans stay contiguous', async () => {
  const env = await newEnv();
  try {
    const { base, published, budget } = await ecBase(env);
    await rawSql(env, env.name, ['DROP TRIGGER tr_manifest_blocks_no_update',
      ["UPDATE manifest_blocks SET size=131172 WHERE manifest_id=? AND idx=0", [base.manifest.manifestId]],
      ["UPDATE manifest_blocks SET offset='131172' WHERE manifest_id=? AND idx=1", [base.manifest.manifestId]],
      ["UPDATE manifest_blocks SET offset='262244', size=37756 WHERE manifest_id=? AND idx=2", [base.manifest.manifestId]]]);
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 0, { size: 131172 }), env.authorization, budget),
      refusedAs('metadata_invalid'));
    assert.equal(budget.inFlight(), 0);
  } finally { await dispose(env); }
});

await check('EC C4 a reverify generation (bytes would come from the live source) is never authorized', async () => {
  const env = await newEnv();
  try {
    const path = join(env.sources, 'r.bin');
    writeSource(path, 2000);
    await env.catalog.beginGeneration({ generationId: 'gen-reverify', epoch: 1, folderId: FOLDER, root: env.sources, grantSnapshot: '{}', itemCount: 1 });
    await env.catalog.upsertSourceItem({ itemKey: 'item-r', folderId: FOLDER, name: 'r.bin', kind: 'file', sourceUri: path, fileId: '',
      grantId: 'grant-item-r', grantPersisted: false, available: true, unavailableReason: '' });
    await env.catalog.bindGenerationItem('gen-reverify', 'item-r', FOLDER, 'grant-item-r', path);
    await env.catalog.closeGeneration('gen-reverify');
    const hash = new Uint8Array(32).fill(3);
    const manifest = await buildVersioned(env, { generationId: 'gen-reverify', epoch: 1, folderId: FOLDER, state: 'closed', serveMode: 'reverify',
      files: [{ itemKey: 'item-r', name: 'r.bin', kind: 'file', size: '2000', blockSize: 131072, blocks: [{ offset: '0', size: 2000, hash }],
        mtimeMs: 1700000000000, versionJson: '[{"id":"1","value":"1"}]', sequence: '1', deleted: false, origin: 'source', stagedSha256: '', grantId: 'grant-item-r' }] });
    await env.catalog.recordManifest(manifest);
    assert.equal((await env.catalog.assertServable(manifest.manifestId, 'r.bin', env.authorization)).origin, 'source');
    const published = { generationId: 'gen-reverify', epoch: 1, manifestId: manifest.manifestId, folderId: FOLDER };
    await assert.rejects(env.catalog.requestBudget(published), refusedAs('not_staged'));
    const budget = new EC.RequestBudget(manifest.manifestId, 2000);
    resetIo();
    await assert.rejects(env.catalog.authorizeBlock(published, { id: 1, folder: FOLDER, name: 'r.bin', offset: '0', size: 2000, hash,
      fromTemporary: false, blockNo: 0 }, env.authorization, budget), refusedAs('not_staged'));
    assert.equal(io.opens + io.reads, 0, 'the live source was opened or read');
    assert.equal(budget.inFlight(), 0);
  } finally { await dispose(env); }
});

await check('EC C4 AC-ENC: a manifest with an encrypted entry is never recorded, so none of its blocks is ever authorized', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env, { manifest: false });
    const manifest = await manifestOf(env, base.generationId, base.epoch, [manifestFileFrom(base.record)]);
    const index = manifest.toFileIndex();
    index.files[0].encrypted = new Uint8Array([1]);
    await assert.rejects(env.catalog.recordManifest(forgedManifest(manifest, index)), /unsupported encrypted entry/);
    const published = { generationId: base.generationId, epoch: base.epoch, manifestId: manifest.manifestId, folderId: FOLDER };
    await assert.rejects(env.catalog.requestBudget(published), refusedAs('not_servable'));
    const budget = new EC.RequestBudget(manifest.manifestId, 300000);
    const b = base.blocks[0];
    await assert.rejects(env.catalog.authorizeBlock(published, { id: 1, folder: FOLDER, name: base.name, offset: b.offset, size: b.size,
      hash: new Uint8Array(b.hash), fromTemporary: false, blockNo: 0 }, env.authorization, budget), blocked('not_servable'));
    assert.equal(budget.inFlight(), 0);
  } finally { await dispose(env); }
});

await check('EC requestBudget is bound to a closed, complete, staged generation and sums its bytes', async () => {
  const env = await newEnv();
  try {
    const base = await stagedGeneration(env, { manifest: false, close: false });
    await assert.rejects(env.catalog.requestBudget({ generationId: base.generationId, epoch: 1, manifestId: 'f'.repeat(64), folderId: FOLDER }),
      refusedAs('not_servable'));
    const { base: b2, published } = await ecBase(env, { generationId: 'generation-C', epoch: 2, itemKey: 'item-c', name: 'c.bin' });
    await assert.rejects(env.catalog.requestBudget({ ...published, generationId: base.generationId }), refusedAs('generation_mismatch'));
    await assert.rejects(env.catalog.requestBudget({ ...published, epoch: 9 }), refusedAs('generation_mismatch'));
    await assert.rejects(env.catalog.requestBudget({ ...published, manifestId: '' }), refusedAs('request_invalid'));
    assert.equal((await env.catalog.requestBudget(published)).generationBytes, 300000);
  } finally { await dispose(env); }
  const env2 = await newEnv();
  try {
    const pair = await stagedPair(env2);
    const manifest = await manifestOf(env2, pair.generationId, pair.epoch, pair.records.map(manifestFileFrom));
    await env2.catalog.recordManifest(manifest);
    const budget = await env2.catalog.requestBudget({ generationId: pair.generationId, epoch: pair.epoch, manifestId: manifest.manifestId, folderId: FOLDER });
    assert.equal(budget.generationBytes, 500000);
  } finally { await dispose(env2); }
});

await check('EC R07 limits through authorizeBlock: concurrency, outstanding bytes, session total; refusals and errors release', async () => {
  const env = await newEnv();
  try {
    const { base, published } = await ecBase(env);
    const tight = new EC.RequestBudget(base.manifest.manifestId, 300000, { maxConcurrent: 2, maxOutstandingBytes: 8 * 1048576, maxBlockBytes: 1048576, sessionFactor: 2 });
    const g1 = await env.catalog.authorizeBlock(published, requestOf(base, 0), env.authorization, tight);
    const g2 = await env.catalog.authorizeBlock(published, requestOf(base, 1), env.authorization, tight);
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 2), env.authorization, tight), limitAs(EC.LIMIT_CONCURRENT));
    assert.equal(tight.inFlight(), 2, 'the refused third request reserved');
    g1.release(); g2.release(); assert.equal(tight.inFlight(), 0);
    // a tripped budget ends the session: even a valid request is refused afterwards
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 2), env.authorization, tight), limitAs(EC.LIMIT_CONCURRENT));

    const budget = await env.catalog.requestBudget(published);      // allowance 600000 bytes
    for (let round = 0; round < 2; round++) {
      for (let i = 0; i < 3; i++) { (await env.catalog.authorizeBlock(published, requestOf(base, i), env.authorization, budget)).release(); }
    }
    assert.equal(budget.sessionBytes(), 600000);
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 2), env.authorization, budget), limitAs(EC.LIMIT_SESSION));

    const b3 = await env.catalog.requestBudget(published);
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 1, { offset: '131072', size: 2 * 1048576 }), env.authorization, b3),
      limitAs(EC.LIMIT_BLOCK));
    const b4 = await env.catalog.requestBudget(published);
    await assert.rejects(env.catalog.authorizeBlock(published, (() => { const q = requestOf(base, 1); q.hash[3] ^= 7; return q; })(), env.authorization, b4),
      refusedAs('hash_mismatch'));
    assert.equal(b4.inFlight(), 0); assert.equal(b4.outstandingBytes(), 0);
    assert.equal(b4.sessionBytes(), base.blocks[1].size, 'a refused request still counts as requested bytes of the session');
    const failing = { async assertGrant() { throw new Error('grant check failed'); } };
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 1), failing, b4), /grant check failed/);
    assert.equal(b4.inFlight(), 0, 'an error during the decision left a reservation');
    const pending = await env.catalog.authorizeBlock(published, requestOf(base, 0), env.authorization, b4);
    b4.abort();
    assert.equal(b4.inFlight(), 0); pending.release(); assert.equal(b4.inFlight(), 0);
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 0), env.authorization, b4), limitAs(EC.LIMIT_CLOSED));
  } finally { await dispose(env); }
});

await check('EC authorizeBlock owns the catalog for its decision, and as a step requires the token of the owning operation', async () => {
  const env = await newEnv();
  try {
    const { base, published, budget } = await ecBase(env);
    const rejections = [];
    const authorization = { async assertGrant(kind, location) {
      try { await env.catalog.authorizeBlock(published, requestOf(base, 1), env.authorization, budget); rejections.push('accepted'); }
      catch (e) { rejections.push(String(e.message)); }
      return location;
    } };
    (await env.catalog.authorizeBlock(published, requestOf(base, 0), authorization, budget)).release();
    assert.equal(rejections.length, 1); assert.equal(/running another operation|busy/.test(rejections[0]), true, rejections[0]);
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 0), env.authorization, budget, 999), (e) => e instanceof SessionRejectedError);
    assert.equal(budget.inFlight(), 0);
    const lost = { async assertGrant(kind, location) { await env.lease.finish(); return location; } };
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 0), lost, budget), (e) => e instanceof SessionRejectedError);
    assert.equal(budget.inFlight(), 0, 'a lost lease left a reservation');
  } finally { await dispose(env); }
});

// ---------- E-C.1 (H013.2): invariants of a decision that is interrupted while its asynchronous grant check runs ----------
function pausedAuthorization(env) {
  let release; const gate = new Promise((r) => { release = r; }); let entered; const inside = new Promise((r) => { entered = r; });
  return { inside, open: () => release(), authorization: { async assertGrant(kind, location, purpose, write) {
    entered(); await gate; return env.authorization.assertGrant(kind, location, purpose, write);
  } } };
}

await check('EC-M01 a session aborted while the grant check runs yields no grant, and no reservation stays', async () => {
  const env = await newEnv();
  try {
    const { base, published, budget } = await ecBase(env);
    const p = pausedAuthorization(env);
    const pending = env.catalog.authorizeBlock(published, requestOf(base, 0), p.authorization, budget);
    await p.inside;
    assert.equal(budget.inFlight(), 1, 'fixture: the decision holds its reservation while the check runs');
    budget.abort();
    p.open();
    let grant = null; let err = null;
    try { grant = await pending; } catch (e) { err = e; }
    assert.equal(grant, null, 'a BlockGrant was produced after the session was aborted');
    assert.equal(limitAs(EC.LIMIT_CLOSED)(err), true, 'refusal must be budget_closed, got ' + String(err && err.message));
    assert.equal(budget.inFlight(), 0); assert.equal(budget.outstandingBytes(), 0);
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 1), env.authorization, budget), limitAs(EC.LIMIT_CLOSED));
  } finally { await dispose(env); }
});

await check('EC-M01 a limit violation by another request while the grant check runs ends this decision with the first cause', async () => {
  const env = await newEnv();
  try {
    const { base, published, budget } = await ecBase(env);
    const p = pausedAuthorization(env);
    const pending = env.catalog.authorizeBlock(published, requestOf(base, 0), p.authorization, budget);
    await p.inside;
    // a second request of the same session violates the block-size limit (it trips the budget before it reaches the catalog)
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 1, { size: 2 * 1048576 }), env.authorization, budget), limitAs(EC.LIMIT_BLOCK));
    assert.equal(budget.trippedBy(), EC.LIMIT_BLOCK);
    p.open();
    let grant = null; let err = null;
    try { grant = await pending; } catch (e) { err = e; }
    assert.equal(grant, null, 'a BlockGrant was produced by a session whose budget had been tripped');
    assert.equal(limitAs(EC.LIMIT_BLOCK)(err), true, 'refusal must carry the first cause, got ' + String(err && err.message));
    assert.equal(budget.trippedBy(), EC.LIMIT_BLOCK, 'the first cause was replaced');
    assert.equal(budget.inFlight(), 0); assert.equal(budget.outstandingBytes(), 0);
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 2), env.authorization, budget), limitAs(EC.LIMIT_BLOCK));
  } finally { await dispose(env); }
});

await check('EC-M01 a grant reports whether its session still admits it (active) and a late release changes nothing', async () => {
  const env = await newEnv();
  try {
    const { base, published, budget } = await ecBase(env);
    const g0 = await env.catalog.authorizeBlock(published, requestOf(base, 0), env.authorization, budget);
    const g1 = await env.catalog.authorizeBlock(published, requestOf(base, 1), env.authorization, budget);
    assert.equal(typeof g0.active, 'function', 'BlockGrant.active() is missing');
    assert.equal(g0.active() && g1.active(), true);
    g1.release(); assert.equal(g1.active(), false, 'a released grant is still active');
    budget.abort();
    assert.equal(g0.active(), false, 'a grant of an aborted session is still active');
    g0.release(); assert.equal(budget.inFlight(), 0);
    const b2 = await env.catalog.requestBudget(published);
    const g2 = await env.catalog.authorizeBlock(published, requestOf(base, 2), env.authorization, b2);
    assert.throws(() => b2.reserve(2 * 1048576), limitAs(EC.LIMIT_BLOCK));
    assert.equal(g2.active(), false, 'a grant of a tripped session is still active');
    g2.release(); assert.equal(b2.inFlight(), 0);
  } finally { await dispose(env); }
});

await check('EC-M02 a budget cannot be revived: tripped and aborted budgets stay terminal, and it offers no reset', async () => {
  const env = await newEnv();
  try {
    const { base, published, budget } = await ecBase(env);
    for (let round = 0; round < 2; round++) for (let i = 0; i < 3; i++) (await env.catalog.authorizeBlock(published, requestOf(base, i), env.authorization, budget)).release();
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 0), env.authorization, budget), limitAs(EC.LIMIT_SESSION));
    budget.abort();
    await assert.rejects(env.catalog.authorizeBlock(published, requestOf(base, 0), env.authorization, budget), limitAs(EC.LIMIT_SESSION));
    const methods = Object.getOwnPropertyNames(EC.RequestBudget.prototype).filter((n) => n !== 'constructor').sort();
    assert.deepEqual(methods, ['abort', 'inFlight', 'isLive', 'outstandingBytes', 'reserve', 'returned', 'sessionBytes', 'trip', 'trippedBy'].sort(),
      'the budget offers a method beyond the reviewed set (a reset would revive a session)');
    // the generation binding: the manifest id is the SHA-256 of the canonical manifest, which names generation, epoch and folder
    assert.equal(base.manifest.canonical.includes('"generationId":' + JSON.stringify(base.generationId) + ',"epoch":' + String(base.epoch) + ',"folderId":' + JSON.stringify(FOLDER)), true);
    assert.equal(base.manifest.manifestId, base.manifest.digest);
  } finally { await dispose(env); }
});


// ---------- P1: generation identity bound to the process (F-EE0-1), migration of schema 1 ----------
const bootRows = async (env) => await rawRows(env, 'SELECT boot_id FROM generation_boot ORDER BY generation_id');
const childEnvReady = async () => { const env = await newEnv(); await env.catalog.close(); await env.lease.finish(); return env; };
const reopenFresh = async (env) => {
  env.lease = await LifecycleLease.acquire(env.files);
  env.catalog = await SendCatalog.open(env.ctx, env.name, env.lease, env.targets);
  return env.catalog;
};
const unhexBytes = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const staleRefusal = refusedAs(EC.BLOCK_GENERATION_STALE ?? 'generation_stale');

await check('P1 one boot id per process: every generation of this process carries the same 32-hex boot id, across catalogs and a reopen', async () => {
  const env1 = await newEnv(); const env2 = await newEnv();
  try {
    await stagedGeneration(env1);
    await stagedGeneration(env2);
    await reopen(env1);
    await stagedGeneration(env1, { generationId: 'generation-B', epoch: 2, itemKey: 'item-b', name: 'b.bin' });
    const all = [...(await bootRows(env1)), ...(await bootRows(env2))];
    assert.equal(all.length, 3, 'every generation carries a process binding');
    assert.match(all[0], /^[0-9a-f]{32}$/);
    assert.deepEqual(new Set(all).size, 1, 'one process drew more than one boot id: ' + all.join(','));
  } finally { await dispose(env1); await dispose(env2); }
});

await check('P1 a generation of an earlier process is never budgeted, authorized, servable or available, whoever calls (restart)', async () => {
  const env = await childEnvReady();
  try {
    const old = runChild('generation', env);
    await reopenFresh(env);
    const published = { generationId: old.generationId, epoch: old.epoch, manifestId: old.manifestId, folderId: FOLDER };
    await assert.rejects(env.catalog.requestBudget(published), staleRefusal, 'requestBudget');
    await assert.rejects(env.catalog.assertServable(old.manifestId, old.name, env.authorization), staleRefusal, 'assertServable');
    const budget = new EC.RequestBudget(old.manifestId, 300000);
    for (let i = 0; i < old.blocks.length; i++) {
      const b = old.blocks[i];
      await assert.rejects(env.catalog.authorizeBlock(published, { id: i + 1, folder: FOLDER, name: old.name, offset: b.offset, size: b.size,
        hash: unhexBytes(b.hash), fromTemporary: false, blockNo: i }, env.authorization, budget), staleRefusal, 'authorizeBlock ' + i);
    }
    assert.equal(budget.inFlight(), 0); assert.equal(budget.outstandingBytes(), 0);
    assert.deepEqual((await env.catalog.available(FOLDER)).map((f) => f.manifestId), [], 'a stale generation is reported as available');
    const g = await env.catalog.generationOf(old.generationId);
    assert.equal(g.state, 'closed', 'the refusal must not change the recorded generation');
    const boots = await bootRows(env);
    assert.equal(boots.length, 1); assert.match(boots[0], /^[0-9a-f]{32}$/);
    // control: a generation this process begins is served (the refusal is the boot binding, not the data)
    const fresh = await stagedGeneration(env, { generationId: 'generation-new', epoch: 2, itemKey: 'item-n', name: 'n.bin' });
    const pub2 = publishedOf(fresh);
    const b2 = await env.catalog.requestBudget(pub2);
    for (let i = 0; i < 3; i++) (await env.catalog.authorizeBlock(pub2, requestOf(fresh, i), env.authorization, b2)).release();
    const both = await bootRows(env);
    assert.notEqual(both[0], both[1], 'the restarted process reused the boot id of the earlier process');
  } finally { await dispose(env); }
});

await check('P1 a manifest is never recorded for a generation an earlier process began', async () => {
  const env = await childEnvReady();
  try {
    const old = runChild('closed-no-manifest', env);
    await reopenFresh(env);
    const file = { ...old.file, blocks: old.file.blocks.map((b) => ({ offset: b.offset, size: b.size, hash: unhexBytes(b.hash) })) };
    const manifest = await manifestOf(env, old.generationId, old.epoch, [file]);
    await assert.rejects(env.catalog.recordManifest(manifest), /not begun by this process/);
    assert.deepEqual(await rawRows(env, 'SELECT count(*) FROM manifests'), ['0']);
  } finally { await dispose(env); }
});

await check('P1 same process: the same generation is budgeted and authorized again after a session ends and after the catalog is reopened', async () => {
  const env = await newEnv();
  try {
    const { base, published, budget } = await ecBase(env);
    for (let i = 0; i < 3; i++) (await env.catalog.authorizeBlock(published, requestOf(base, i), env.authorization, budget)).release();
    budget.abort();
    const again = await env.catalog.requestBudget(published);
    for (let i = 0; i < 3; i++) (await env.catalog.authorizeBlock(published, requestOf(base, i), env.authorization, again)).release();
    await reopen(env);
    const third = await env.catalog.requestBudget(published);
    for (let i = 0; i < 3; i++) (await env.catalog.authorizeBlock(published, requestOf(base, i), env.authorization, third)).release();
    assert.equal((await env.catalog.assertServable(base.manifest.manifestId, base.name, env.authorization)).generationId, base.generationId);
  } finally { await dispose(env); }
});

const V2_TRIGGERS = ['tr_generation_boot_parent', 'tr_generation_boot_no_update', 'tr_generation_boot_no_delete', 'tr_generation_close_boot'];
// H013.2 P2: the objects of schema version 3 (a real version-1 or version-2 catalog has none of them, and no version anchor)
const V3_DROP = ['tr_version_state_monotonic', 'tr_version_state_no_delete', 'tr_generation_versions_reserved',
  'tr_generation_versions_no_update', 'tr_generation_versions_no_delete', 'tr_file_versions_new', 'tr_file_versions_no_update',
  'tr_file_versions_no_delete'].map((t) => 'DROP TRIGGER ' + t).concat(['DROP TABLE file_versions', 'DROP TABLE generation_versions',
  'DROP TABLE version_state']);
const dropAnchor = (env) => { try { unlinkSync(join(env.files, env.name + '.version-anchor')); } catch (e) { /* none yet */ } };
const legacyIdentityFixture = () => {
  const ddl=M.OutboundDDL.OUTBOUND_DDL, all=['source_items','manifest_files','manifest_blocks','staging_records','generation_items'], children=all.slice(1);
  const table=(n)=>ddl.find(s=>s.startsWith('CREATE TABLE IF NOT EXISTS '+n+' ('));
  const triggerSql=ddl.filter(s=>s.startsWith('CREATE TRIGGER IF NOT EXISTS '));
  return ['BEGIN IMMEDIATE',...all.map(n=>'CREATE TEMP TABLE hs_fixture_'+n+' AS SELECT * FROM '+n),
    ...OUTBOUND_TRIGGERS.map(n=>'DROP TRIGGER '+n),...[...children].reverse().map(n=>'DROP TABLE '+n),'DROP TABLE source_items',
    table('source_items').replace('UNIQUE (folder_id, kind, source_uri, name)','UNIQUE (folder_id, name)'),
    'INSERT INTO source_items SELECT * FROM hs_fixture_source_items',...children.flatMap(n=>[table(n),'INSERT INTO '+n+' SELECT * FROM hs_fixture_'+n]),
    ...triggerSql,...all.map(n=>'DROP TABLE hs_fixture_'+n),'COMMIT'];
};
const toVersion1 = (extra = []) => [...legacyIdentityFixture(),...V3_DROP, ...V2_TRIGGERS.map((t) => 'DROP TRIGGER ' + t), 'DROP TABLE generation_boot',
  "UPDATE schema_meta SET value='1' WHERE key='" + OUTBOUND_SCHEMA_VERSION_KEY + "'", ...extra];

await check('P1 migration: a version-1 catalog is migrated in place; its generations are never served, an open one can never be closed', async () => {
  const env = await newEnv();
  try {
    const g1 = await stagedGeneration(env);
    await stagedGeneration(env, { generationId: 'generation-open', epoch: 2, itemKey: 'item-o', name: 'o.bin', close: false, manifest: false });
    const before = await rawRows(env, 'SELECT count(*) FROM manifest_blocks');
    await env.catalog.close(); await env.lease.finish();
    await rawSql(env, env.name, toVersion1());
    dropAnchor(env);
    assert.deepEqual(await rawRows(env, 'SELECT value FROM schema_meta WHERE key=?', [OUTBOUND_SCHEMA_VERSION_KEY]), ['1']);
    await reopenFresh(env);
    assert.deepEqual(await rawRows(env, 'SELECT value FROM schema_meta WHERE key=?', [OUTBOUND_SCHEMA_VERSION_KEY]), [SCHEMA_VERSION]);
    assert.equal(SCHEMA_VERSION, '4');
    const objects = (await rawRows(env, "SELECT type||':'||name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")).sort();
    assert.deepEqual(objects, [...OUTBOUND_TABLES.map((t) => 'table:' + t), ...OUTBOUND_TRIGGERS.map((t) => 'trigger:' + t)].sort());
    assert.deepEqual(await bootRows(env), [], 'the migration invented a process binding');
    assert.deepEqual(await rawRows(env, 'SELECT count(*) FROM manifest_blocks'), before, 'the migration changed recorded rows');
    await assert.rejects(env.catalog.requestBudget(publishedOf(g1)), staleRefusal);
    await assert.rejects(env.catalog.assertServable(g1.manifest.manifestId, g1.name, env.authorization), staleRefusal);
    await assert.rejects(env.catalog.closeGeneration('generation-open'), /CONSTRAINT|without a process binding/);
    // a new generation of this process can be begun and closed (P1); since P2 a migrated catalog that recorded manifests has no
    // version history, so no version is assigned to it and it is never published (version_state_lost), never versioned from 1 again
    const fresh = await stagedGeneration(env, { generationId: 'generation-new', epoch: 3, itemKey: 'item-n', name: 'n.bin', manifest: false });
    await assert.rejects(env.catalog.assignVersions(fresh.generationId, LOCAL_DEVICE, [manifestFileFrom(fresh.record)]),
      (e) => e.reason === 'version_state_lost');
    await reopen(env);
    assert.deepEqual(await rawRows(env, 'SELECT value FROM schema_meta WHERE key=?', [OUTBOUND_SCHEMA_VERSION_KEY]), [SCHEMA_VERSION], 'reopen is idempotent');
  } finally { await dispose(env); }
});

await check('P1 migration refuses a version-1 catalog whose structure is not version 1 and leaves it exactly as it was', async () => {
  const env = await newEnv();
  try {
    await env.catalog.close(); await env.lease.finish();
    // (a) version row 1 but the version-2 objects are already there
    await rawSql(env, env.name, ["UPDATE schema_meta SET value='1' WHERE key='" + OUTBOUND_SCHEMA_VERSION_KEY + "'"]);
    let lease = await LifecycleLease.acquire(env.files); env.lease = lease;
    await assert.rejects(SendCatalog.open(env.ctx, env.name, lease, env.targets), blocked('catalog_inconsistent'));
    await lease.finish();
    assert.deepEqual(await rawRows(env, 'SELECT value FROM schema_meta WHERE key=?', [OUTBOUND_SCHEMA_VERSION_KEY]), ['1']);
    // (b) a real version-1 shape minus one more trigger: refused, nothing created, version unchanged
    await rawSql(env, env.name, [...V3_DROP, ...V2_TRIGGERS.map((t) => 'DROP TRIGGER ' + t), 'DROP TABLE generation_boot', 'DROP TRIGGER tr_generation_close_complete']);
    lease = await LifecycleLease.acquire(env.files); env.lease = lease;
    await assert.rejects(SendCatalog.open(env.ctx, env.name, lease, env.targets), blocked('catalog_inconsistent'));
    assert.deepEqual(await rawRows(env, 'SELECT value FROM schema_meta WHERE key=?', [OUTBOUND_SCHEMA_VERSION_KEY]), ['1']);
    assert.deepEqual(await rawRows(env, "SELECT name FROM sqlite_master WHERE name='generation_boot' OR name LIKE 'tr_generation_boot%'"), []);
  } finally { try { await env.lease.finish(); } catch (e) { /* reported */ } }
});

await check('P1 the process binding is immutable and is written only for an open generation', async () => {
  const env = await newEnv();
  try {
    const g = await stagedGeneration(env);
    await env.catalog.close(); await env.lease.finish();
    await assert.rejects(rawSql(env, env.name, ["UPDATE generation_boot SET boot_id='" + 'a'.repeat(32) + "'"]), /immutable/);
    await assert.rejects(rawSql(env, env.name, ['DELETE FROM generation_boot']), /immutable/);
    // a row inserted directly as 'closed' bypasses the transition triggers (as before P1), but it has no binding: never available
    await rawSql(env, env.name, ["INSERT INTO source_generations(generation_id,epoch,folder_id,root,grant_snapshot,started_ms,state,item_count) VALUES('g-x',9,'" + FOLDER + "','/x','{}',1,'closed',0)"]);
    // and a binding can never be added afterwards to a generation that is not open
    await assert.rejects(rawSql(env, env.name, ["INSERT INTO generation_boot(generation_id,boot_id) VALUES('g-x','" + 'b'.repeat(32) + "')"]), /not open/);
    await assert.rejects(rawSql(env, env.name, ["INSERT INTO source_generations(generation_id,epoch,folder_id,root,grant_snapshot,started_ms,state,item_count) VALUES('g-y',10,'" + FOLDER + "','/x','{}',1,'open',0)",
      "INSERT INTO generation_boot(generation_id,boot_id) VALUES('g-y','NOT-HEX-NOT-HEX-NOT-HEX-NOT-HEX!')"]), /CHECK/);
    await reopenFresh(env);
    assert.equal((await bootRows(env)).length, 1);
    await assert.rejects(env.catalog.requestBudget({ generationId: 'g-x', epoch: 9, manifestId: g.manifest.manifestId, folderId: FOLDER }),
      refusedAs('generation_mismatch'));
  } finally { await dispose(env); }
});

await check('P1 without a boot id (random generator fails) the process begins no generation', async () => {
  const env = await childEnvReady();
  const r = runChild('nobootid', env, { H013_RANDOM_FAIL: '1' });
  assert.equal(r.begin, 'refused', 'a generation was begun without a boot id');
  assert.match(r.message, /no boot id/);
  assert.deepEqual(r.generations, []);
});

// ---------- report ----------
const failed = results.filter((r) => !r.ok);
const report = { total: results.length, passed: results.length - failed.length, failed: failed.length, results };
if (process.env.H013_SENDCATALOG_REPORT) {
  writeFileSync(process.env.H013_SENDCATALOG_REPORT, JSON.stringify(report, null, 2));
}
console.log('\n' + (results.length - failed.length) + '/' + results.length + ' host checks passed');
if (failed.length > 0) { process.exitCode = 1; }
