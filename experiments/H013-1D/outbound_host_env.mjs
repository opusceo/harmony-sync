// Shared host environment of the outbound E-D checks: the platform shims of test_sendcatalog.mjs (copied verbatim: UTF-8, SHA-256,
// file IO over node:fs, the relational store over node:sqlite) plus systemDateTime for the D9a clock, and the loader that flattens the
// real ArkTS sources into one directory. Host adaptations only; NOT a proof of native behaviour.
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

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
  failClose: false, failDirectoryFsync: false, paths: new Map(), decodeUri: false, lists: 0 };
function fail(code, message) { const e = new Error(message); e.code = code; throw e; }
function toPath(value) {
  if (typeof value !== 'string') return value;
  // io.decodeUri (P5.1, off by default): a file:// URI is percent-decoded like a URI path; NOT verified as the platform's rule
  if (value.startsWith('file://')) return io.decodeUri ? decodeURIComponent(value.slice('file://'.length)) : value.slice('file://'.length);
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
  async listFile(path, options) {
    if (io.failList && io.failList(toPath(path))) fail(13900005, 'injected list failure');
    io.lists = (io.lists ?? 0) + 1;
    const names = fs.readdirSync(toPath(path));
    // listNum as the platform documents it: at most that many names (0 = no limit)
    return options && options.listNum > 0 ? names.slice(0, options.listNum) : names;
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
// prefix: a held folder URI also holds the URIs below it, as the platform's PolicyTrie::CheckPath does (upstream source,
// H004.3 checkout). Off by default: the suites before P5 grant exact URIs only.
export const share = { calls: [], prefix: false };
const holds = (uri) => held.has(uri) || (share.prefix && [...held].some((h) => uri.startsWith(h + '/')));
export function grantUri(uri) { held.add(uri); }
export function revokeUri(uri) { held.delete(uri); }
export const fileShare = {
  OperationMode: { READ_MODE: 1, WRITE_MODE: 2, CREATE_MODE: 4, DELETE_MODE: 8 },
  async checkPersistentPermission(policies) { share.calls.push('check');
    return policies.map((p) => holds(p.uri)); },
  async activatePermission(policies) { share.calls.push('activate');
    for (const p of policies) if (!holds(p.uri)) fail(13900001, 'no persistent permission'); },
  async persistPermission(policies) { share.calls.push('persist'); for (const p of policies) held.add(p.uri); },
  async revokePermission(policies) { share.calls.push('revoke'); for (const p of policies) held.delete(p.uri); },
  async deactivatePermission(policies) { share.calls.push('deactivate'); },
};
`;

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

const KIT = { '@kit.ArkTS': '__shim_arkts.ts', '@kit.CryptoArchitectureKit': '__shim_crypto.ts',
  '@kit.CoreFileKit': '__shim_corefile.ts', '@kit.ArkData': '__shim_arkdata.ts',
  '@kit.AbilityKit': '__shim_ability.ts', '@kit.BasicServicesKit': '__shim_basics.ts',
  'libhscatalog.so': '__shim_hscatalog.ts' };

/** Writes the shims and the transformed sources into temp and imports them. names: { Name: absolute .ets path }. */
export async function loadModules(temp, files) {
  writeFileSync(join(temp, '__shim_arkts.ts'), shimArkts);
  writeFileSync(join(temp, '__shim_crypto.ts'), shimCrypto);
  writeFileSync(join(temp, '__shim_basics.ts'), shimBasics);
  writeFileSync(join(temp, '__shim_ability.ts'), shimAbility);
  writeFileSync(join(temp, '__shim_arkdata.ts'), shimArkData);
  writeFileSync(join(temp, '__shim_corefile.ts'), shimCoreFile);
  writeFileSync(join(temp, '__shim_hscatalog.ts'), shimHscatalog);
  if (files.FsBoundary && !files.ProcessOwner) files = { ...files, ProcessOwner: join(files.FsBoundary, '..', 'ProcessOwner.ets') };
  const sources = {};
  for (const [name, path] of Object.entries(files)) {
    try { sources[name] = readFileSync(path, 'utf8'); } catch (e) { console.log('MODULE MISSING ' + name); process.exit(1); }
  }
  function exportsOf(source) {
    const types = new Set();
    for (const m of source.matchAll(/export\s+(interface|type)\s+([A-Za-z0-9_]+)/g)) types.add(m[2]);
    return types;
  }
  function transform(name, source) {
    let out = source.replace(/import\s*\{([^}]*)\}\s*from\s*'(\.\.?\/[^']+)';/g, (full, names, spec) => {
      const base = spec.split('/').pop();
      if (sources[base] === undefined) throw new Error('unresolved import ' + spec + ' in ' + name);
      const types = exportsOf(sources[base]);
      const list = names.split(',').map((s) => s.trim()).filter(Boolean);
      const t = list.filter((n) => types.has(n)); const v = list.filter((n) => !types.has(n));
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
  for (const name of Object.keys(files)) M[name] = await import(pathToFileURL(join(temp, name + '.ts')).href);
  M.__corefile = await import(pathToFileURL(join(temp, '__shim_corefile.ts')).href);
  M.__arkdata = await import(pathToFileURL(join(temp, '__shim_arkdata.ts')).href);
  return M;
}
