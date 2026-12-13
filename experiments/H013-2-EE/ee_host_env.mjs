// H013.2 E-E0 host environment: the real ArkTS core sources + EeLab.ets flattened by the E-D loader (outbound_host_env.mjs), a
// STATEFUL scripted Syncthing-like peer at the TlsPort seam, and a real TLS TlsPort over node:tls (for the synthetic BEP peer and the host
// interoperability run against a real Syncthing binary). Host adaptations only: NOT native behaviour, NOT the emulator.
import { mkdtempSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import tls from 'node:tls';
import { loadModules } from '../H013-1D/outbound_host_env.mjs';

const here = fileURLToPath(new URL('.', import.meta.url));
export const repo = resolve(here, '../..');
export const sha = (b) => new Uint8Array(createHash('sha256').update(b).digest());
export const hexOf = (b) => Buffer.from(b).toString('hex');

const CORE = ['BepCodec', 'IndexCodec', 'FsBoundary', 'CoreLog', 'CatalogDDL', 'CatalogStore', 'TransactionBoundary', 'SessionAdmission',
  'LifecycleLease', 'SafeTree', 'BlockCodec'];
const OUTBOUND = ['ManifestBuilder', 'SourceScanner', 'ContentReader', 'BlockHasher', 'GenerationGuard', 'OutboundGeneration',
  'SandboxAuthorization', 'VerifiedStaging', 'OutboundDDL', 'SendCatalog', 'FrameRules', 'Lz4', 'Wire', 'Deadline', 'MonoTime',
  'PeerLink', 'PinnedTlsTransport', 'Responder', 'ProcessBoot', 'VersionAnchor'];

/** Loads a fresh, independent copy of the modules (a new "process": own static state, own shims). */
export async function loadEe(tag = 'ee') {
  const coreDir = process.env.H013_CORE_SOURCE_DIR ? resolve(process.env.H013_CORE_SOURCE_DIR) : join(repo, 'app/core/src/main/ets');
  const temp = mkdtempSync(join(tmpdir(), 'h013-' + tag + '-'));
  const files = {};
  for (const n of CORE) files[n] = join(coreDir, n + '.ets');
  for (const n of OUTBOUND) files[n] = join(coreDir, 'outbound', n + '.ets');
  files.EeLab = process.env.H013_EE_LAB ? resolve(process.env.H013_EE_LAB) : join(here, 'EeLab.ets');
  return loadModules(temp, files);
}

/** The host platform of EeExecutor. targets: { name: { port: () => TlsPort, address, portNo, pin } }. */
export function hostPlatform(M, filesDir, local, folderId, targets, journal) {
  return {
    ctx: { filesDir },
    portFor: (t) => targets[t].port(),
    addressOf: (t) => targets[t].address ?? '127.0.0.1',
    portOf: (t) => targets[t].portNo ?? 22000,
    pinOf: (t) => targets[t].pin,
    sha256: async (d) => sha(d),
    localDevice: local,
    folderId,
    out: (line) => { journal.push(line); if (process.env.EE_VERBOSE) console.log('  | ' + line); },
    sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
  };
}

/**
 * A scripted Syncthing-like peer that keeps its state across sessions (like a real peer database): the index identity it last saw from
 * us, the version of every file, and the blocks it holds by hash. In a session it requests only the blocks it lacks of the files whose
 * version changed, verifies each block (SHA-256) and assembles the files. It is a MODEL for the host checks, not Syncthing.
 */
export class ScriptedPeer {
  constructor(M, o) {
    this.M = M; this.o = o;                 // o: { der, pin, local, folder, peerCluster }
    this.files = new Map();                 // name -> { versionKey, size, blocks: [{offset,size,hashHex}] }
    this.blocks = new Map();                // hashHex -> Buffer
    this.sessions = [];
  }

  assembled(name) {
    const f = this.files.get(name);
    if (!f) return null;
    const parts = [];
    for (const b of f.blocks) { const d = this.blocks.get(b.hashHex); if (!d) return null; parts.push(d); }
    return Buffer.concat(parts);
  }

  /** A fresh port for one session. so: { stopAfterResponses, script: 'download' | 'bad-requests' } */
  port(so = {}) {
    const M = this.M; const peer = this;
    const { Stream, frame, helloFrame, closeBody } = M.BepCodec;
    const { decodeIndex } = M.IndexCodec;
    const { encodeRequest, decodeResponse } = M.BlockCodec;
    const { GRANTED_BLOCK_MAX } = M.VerifiedStaging;
    const s = { clusters: [], indexes: [], responses: [], requested: 0, verified: 0, bad: 0, closesSeen: 0, interrupted: false,
      badResults: [], connects: 0, sends: 0 };
    this.sessions.push(s);
    const p = { handlers: null, stream: new Stream(), helloSeen: false, waiters: [], reqId: 0, dead: false };
    const deliver = (bytes) => setImmediate(() => { if (p.handlers && !p.dead) p.handlers.m(bytes); });
    const ask = (q) => new Promise((res) => { p.waiters.push(res); deliver(frame(3, encodeRequest(q))); });
    const peerClose = () => deliver(frame(7, closeBody('done')));
    const interrupt = () => { s.interrupted = true; p.dead = true; setImmediate(() => { if (p.handlers) p.handlers.c(); }); };

    const download = async (index) => {
      for (const f of index.files) {
        const vkey = JSON.stringify(f.version);
        const held = peer.files.get(f.name);
        const blocks = f.blocks.map((b) => ({ offset: Number(b.offset), size: b.size, hashHex: hexOf(b.hash), hash: b.hash }));
        if (!held || held.versionKey !== vkey) peer.files.set(f.name, { versionKey: vkey, size: Number(f.size), blocks, complete: false });
        const one = async (i) => {
          s.requested++;
          const r = await ask({ id: ++p.reqId, folder: f.folder ?? index.folder, name: f.name, offset: String(blocks[i].offset),
            size: blocks[i].size, hash: new Uint8Array(blocks[i].hash), fromTemporary: false, blockNo: i });
          if (r.code === 0 && hexOf(sha(r.data)) === blocks[i].hashHex) { s.verified++; peer.blocks.set(blocks[i].hashHex, Buffer.from(r.data)); }
          else { s.bad++; }
        };
        const need = [];
        for (let i = 0; i < blocks.length; i++) if (!peer.blocks.has(blocks[i].hashHex)) need.push(i);
        if (so.pipeline) {
          // like Syncthing: every Request of the file is sent at once, before any Response (the Responder still serves one at a time)
          await Promise.race([Promise.all(need.map(one)), new Promise((res) => setTimeout(res, 3000))]);
          continue;
        }
        for (const i of need) {
          if (so.stopAfterResponses !== undefined && s.responses.length >= so.stopAfterResponses) { interrupt(); return; }
          await one(i);
        }
      }
      peerClose();
    };

    // unauthorized requests (E-E5): one valid control request first, then the refused kinds; the session must end after maxInvalid
    const badRequests = async (index) => {
      const f = index.files[0]; const b = f.blocks[0];
      const base = { folder: index.folder, name: f.name, offset: String(b.offset), size: b.size, hash: new Uint8Array(b.hash), fromTemporary: false, blockNo: 0 };
      const ctl = await ask({ ...base, id: ++p.reqId });
      s.badResults.push({ kind: 'control', code: ctl.code, len: ctl.data.length, ok: ctl.code === 0 && hexOf(sha(ctl.data)) === hexOf(b.hash) });
      const wrong = new Uint8Array(b.hash); wrong[0] ^= 1;
      const all = {
        'offset+1': { offset: String(Number(b.offset) + 1) },
        'wrong-hash': { hash: wrong },
        'foreign-name': { name: 'not-in-manifest.bin' },
        'other-folder': { folder: 'other-folder' },
        'size-2MiB': { size: 2 * 1048576 },
      };
      for (const kind of (so.kinds ?? Object.keys(all))) {
        const over = all[kind];
        if (p.dead) break;
        const r = await Promise.race([ask({ ...base, ...over, id: ++p.reqId }), new Promise((res) => setTimeout(() => res(null), 3000))]);
        s.badResults.push({ kind, code: r ? r.code : 'no-response', len: r ? r.data.length : 0 });
      }
      peerClose();
    };

    const port = {
      setHandlers(m, e, c) { p.handlers = { m, e, c }; },
      clearHandlers() { },
      async connect() { s.connects++; },
      async protocol() { return 'TLSv1.3'; },
      async remoteCertificateDer() { return peer.o.der; },
      send(bytes) {
        s.sends++;
        if (p.dead) return Promise.reject(new Error('socket closed'));
        const copy = new Uint8Array(bytes);
        p.stream.push(copy);
        if (!p.helloSeen) {
          if (p.stream.nextHello() === null) return Promise.resolve();
          p.helloSeen = true; p.stream.authorize(); p.stream.expectResponse(GRANTED_BLOCK_MAX + 64);
          deliver(helloFrame({ deviceName: 'peer', clientName: 'syncthing', clientVersion: 'v-model' }));
          deliver(frame(0, peer.o.peerCluster));
        }
        let f;
        while ((f = p.stream.nextFrame()) !== null) {
          if (f.messageType === 0) s.clusters.push(hexOf(f.body));
          if (f.messageType === 1) {
            s.indexes.push(hexOf(f.body));
            const index = decodeIndex(f.body, peer.o.folder);
            s.done = new Promise((fin) => setImmediate(() => {
              (so.script === 'bad-requests' ? badRequests(index) : download(index)).catch((e) => { s.scriptError = String(e); }).finally(fin);
            }));
          }
          if (f.messageType === 4) { const r = decodeResponse(f.body); s.responses.push(r); const w = p.waiters.shift(); if (w) w(r); }
          if (f.messageType === 7) s.closesSeen++;
        }
        return Promise.resolve();
      },
      close() { return Promise.resolve(); },
    };
    return port;
  }
}

/** A real TLS client TlsPort over node:tls (host only). TLS 1.3, our certificate and key, no ALPN (like NativeTlsPort). */
export class NodeTlsPort {
  constructor(certPem, keyPem) { this.cert = certPem; this.key = keyPem; this.sock = null; this.h = null; this.pending = []; }
  connect(address, port, timeoutMs) {
    return new Promise((res, rej) => {
      const t = setTimeout(() => { rej(new Error('connect timeout')); try { this.sock && this.sock.destroy(); } catch (e) { } }, timeoutMs);
      this.sock = tls.connect({ host: address, port, cert: this.cert, key: this.key, rejectUnauthorized: false, minVersion: 'TLSv1.3',
        maxVersion: 'TLSv1.3', servername: undefined }, () => { clearTimeout(t); res(); });
      this.sock.on('data', (d) => { const u = new Uint8Array(d); if (this.h) this.h.m(u); else this.pending.push(u); });
      this.sock.on('error', () => { if (this.h) this.h.e('EVENT_ERROR'); });
      this.sock.on('close', () => { if (this.h) this.h.c(); });
      this.sock.once('error', (e) => { clearTimeout(t); rej(new Error('connect failed')); });
    });
  }
  async protocol() { return this.sock.getProtocol(); }
  async remoteCertificateDer() { return new Uint8Array(this.sock.getPeerCertificate(true).raw); }
  send(bytes) { return new Promise((res, rej) => { this.sock.write(Buffer.from(bytes), (e) => (e ? rej(new Error('send failed')) : res())); }); }
  close() { return new Promise((res) => { if (!this.sock || this.sock.destroyed) { res(); return; } this.sock.end(() => res()); setTimeout(res, 500); }); }
  setHandlers(m, e, c) { this.h = { m, e, c }; const q = this.pending; this.pending = []; for (const u of q) m(u); }
  clearHandlers() { this.h = null; }
}
