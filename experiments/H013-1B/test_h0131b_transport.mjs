// Host checks of the H013.1b transport over the real ArkTS sources: the inbound Stream (decoder loop over
// decodeFrame) and the outbound PeerLink (single writer, single reader, skip budget, backpressure).
// Only the platform seam (@kit.ArkTS text codecs) is adapted to Node; every module under test is production.
// usage: node experiments/H013-1B/test_h0131b_transport.mjs
//        H013_CORE_SOURCE_DIR=<dir with BepCodec.ets and outbound/> node ... (used by the mutation check)
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL, fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));
const repo = resolve(here, '../..');
const coreDir = process.env.H013_CORE_SOURCE_DIR ? resolve(process.env.H013_CORE_SOURCE_DIR)
  : join(repo, 'app/core/src/main/ets');
const fixtures = join(repo, 'experiments/R018-interop');
const temp = mkdtempSync(join(tmpdir(), 'h0131b-transport-'));
// A late completion must never surface as an unhandled rejection (L5).
let unhandled = 0;
process.on('unhandledRejection', () => { unhandled++; });

// ---------- platform shim (host adaptation) ----------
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

// ---------- real ArkTS sources, flattened ----------
const FILES = {
  BepCodec: join(coreDir, 'BepCodec.ets'),
  CoreLog: join(coreDir, 'CoreLog.ets'),
  Lz4: join(coreDir, 'outbound/Lz4.ets'),
  Wire: join(coreDir, 'outbound/Wire.ets'),
  FrameRules: join(coreDir, 'outbound/FrameRules.ets'),
  Deadline: join(coreDir, 'outbound/Deadline.ets'), MonoTime: join(coreDir, 'outbound/MonoTime.ets'),
  PeerLink: join(coreDir, 'outbound/PeerLink.ets'),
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
const { Stream, frame, helloFrame, closeBody, hex } = M.BepCodec;
const { FrameError } = M.BepCodec;
const { PeerLink, PeerLinkError, PeerClosedError } = M.PeerLink;

// ---------- helpers ----------
let passed = 0; const failures = [];
function ok(cond, label) { if (cond) { passed++; } else { failures.push(label); } }
function catchError(fn) { try { fn(); return null; } catch (e) { return e; } }
async function catchErrorAsync(fn) { try { await fn(); return null; } catch (e) { return e; } }
function load(rel) { return new Uint8Array(readFileSync(join(fixtures, rel))); }
function concat(a, b) { const o = new Uint8Array(a.length + b.length); o.set(a, 0); o.set(b, a.length); return o; }
function concatAll(parts) { let o = new Uint8Array(0); for (const p of parts) o = concat(o, p); return o; }
function varint(n) { const o = []; while (n >= 128) { o.push((n % 128) + 128); n = Math.floor(n / 128); } o.push(n); return o; }
function mkFrame(type, body, comp) {
  const h = [8].concat(varint(type)); if (comp !== 0) { h.push(16); h.push(comp); }
  const out = new Uint8Array(2 + h.length + 4 + body.length);
  out[0] = Math.floor(h.length / 256); out[1] = h.length % 256; out.set(new Uint8Array(h), 2);
  const n = body.length; const p = 2 + h.length;
  out[p] = Math.floor(n / 16777216) % 256; out[p + 1] = Math.floor(n / 65536) % 256;
  out[p + 2] = Math.floor(n / 256) % 256; out[p + 3] = n % 256;
  out.set(body, p + 4); return out;
}
function parseFrame(bytes) {
  const hlen = bytes[0] * 256 + bytes[1]; let type = 0; let comp = 0; let i = 2; const end = 2 + hlen;
  const readVarint = () => { let v = 0; let m = 1; while (true) { const b = bytes[i++]; v += (b % 128) * m; if (b < 128) break; m *= 128; } return v; };
  while (i < end) { const tag = bytes[i++]; if (tag === 8) type = readVarint(); else if (tag === 16) comp = readVarint(); else throw new Error('unexpected header tag ' + tag); }
  const p = 2 + hlen;
  const n = bytes[p] * 16777216 + bytes[p + 1] * 65536 + bytes[p + 2] * 256 + bytes[p + 3];
  return { type, comp, total: 6 + hlen + n };
}
function isHello(bytes) { return bytes.length >= 6 && bytes[0] === 0x2e && bytes[1] === 0xa7 && bytes[2] === 0xd9 && bytes[3] === 0x0b; }
function tick() { return new Promise((r) => setTimeout(r, 0)); }
async function settle() { await tick(); await tick(); await tick(); }
const PEER_HELLO = { deviceName: 'peer', clientName: 'syncthing', clientVersion: 'v2.1.2' };
const OUR_HELLO = { deviceName: 'harmony', clientName: 'harmony-sync', clientVersion: '0.0.1' };

const C01 = load('fixtures/lz4/C01_cluster_plain.bin');
const C02 = load('fixtures/lz4/C02_index_plain.bin');
const L01 = load('fixtures/lz4/L01_cluster_lz4.bin');
const L02 = load('fixtures/lz4/L02_index_lz4.bin');
const R01 = load('fixtures/lz4/R01_resp_lz4_in_bound.bin');
const M14 = load('fixtures/lz4/M14_compression_2.bin');
const M17 = load('fixtures/lz4/M17_unknown_type.bin');
const UNKNOWN = mkFrame(9, new Uint8Array(10), 0);

function readyStream() {
  const s = new Stream(); s.push(helloFrame(PEER_HELLO)); s.nextHello(); s.authorize(); return s;
}

// ---------- Stream: the inbound decoder loop ----------
{
  const s = readyStream(); s.push(C01); const plain = s.nextFrame();
  const t = readyStream(); t.push(L01); const packed = t.nextFrame();
  ok(plain !== null && packed !== null && plain.messageType === 0 && packed.messageType === 0,
    'stream/LZ4 ClusterConfig decodes');
  ok(plain !== null && packed !== null && hex(plain.body) === hex(packed.body),
    'stream/LZ4 and plain forms decode to identical bytes');
}
{
  const s = readyStream(); s.push(concat(C01, L02));
  const a = s.nextFrame(); const b = s.nextFrame();
  ok(a !== null && b !== null && a.messageType === 0 && b.messageType === 1, 'stream/back-to-back frames');
}
{
  const s = readyStream(); s.push(concatAll([C01, M17, C02]));
  const a = s.nextFrame(); const b = s.nextFrame();
  ok(a !== null && b !== null && a.messageType === 0 && b.messageType === 1 && s.skippedFrames() === 1,
    'stream/unknown type is skipped and the session survives');
}
{
  // A message type beyond int32 is refused, never skipped as unknown: a truncating reader would see another frame.
  const s = readyStream(); s.push(concat(C01, mkFrame(4294967296, new Uint8Array(0), 0)));
  s.nextFrame();
  const e = catchError(() => s.nextFrame());
  ok(e instanceof FrameError && e.category === 'protocol_error' && e.message === 'message type out of range',
    'stream/a message type beyond int32 is a protocol error, not a skip');
}
{
  // A varint whose tenth byte carries more than bit 63 overflows 64 bits and is a malformed header.
  const h = [8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
  const f = new Uint8Array(2 + h.length + 4); f[1] = h.length; f.set(new Uint8Array(h), 2);
  const s = readyStream(); s.push(f);
  const e = catchError(() => s.nextFrame());
  ok(e instanceof FrameError && e.category === 'protocol_error' && e.message === 'malformed header',
    'stream/a varint overflowing 64 bits is a malformed header');
}
{
  const s = readyStream(); s.push(M17); s.push(C02);
  const e = catchError(() => s.nextFrame());
  ok(e !== null && e.message === 'ClusterConfig must be first', 'stream/a skipped frame is not ClusterConfig-first');
}
{
  const s = readyStream(); s.push(concat(M17, C01));
  const a = s.nextFrame();
  ok(a !== null && a.messageType === 0, 'stream/ClusterConfig after an unknown frame is accepted');
}
{
  const s = readyStream(); s.push(M14);
  const e = catchError(() => s.nextFrame());
  ok(e instanceof FrameError && e.category === 'protocol_error' && e.message === 'unknown message compression',
    'stream/compression 2 is a protocol error');
}
{
  const s = readyStream(); s.push(C01); s.nextFrame();
  let skipped = 0;
  for (let i = 0; i < 256; i++) { s.push(UNKNOWN); if (s.nextFrame() === null) skipped++; }
  s.push(UNKNOWN);
  const e = catchError(() => s.nextFrame());
  ok(skipped === 256 && e instanceof FrameError && e.category === 'client_limit',
    'stream/the 257th unknown frame exceeds the skip budget');
}
{
  const s = readyStream(); s.push(concat(C01, R01)); s.nextFrame();
  const e = catchError(() => s.nextFrame());
  ok(e instanceof FrameError && e.message === 'unsolicited compressed response',
    'stream/a compressed Response without an outstanding request is refused');
  const t = readyStream(); t.push(concat(C01, R01)); t.nextFrame(); t.expectResponse(131072 + 32);
  const r = t.nextFrame();
  ok(r !== null && r.messageType === 4, 'stream/a compressed Response within the request is decoded');
  const u = readyStream(); u.push(C01); const bound = catchError(() => u.expectResponse(-1));
  ok(bound !== null, 'stream/an invalid response bound is refused');
}
{
  const s = readyStream(); s.push(concatAll([C01, frame(7, closeBody('bye')), frame(6, new Uint8Array(0))]));
  const a = s.nextFrame(); const e = catchError(() => s.nextFrame());
  ok(a !== null && a.messageType === 0 && e !== null && e.message === 'data after Close',
    'stream/nothing may follow Close');
}
{
  const s = readyStream(); let nulls = 0; let last = null;
  for (let i = 0; i < L01.length; i++) { s.push(L01.subarray(i, i + 1)); const f = s.nextFrame(); if (f === null) nulls++; else last = f; }
  ok(nulls === L01.length - 1 && last !== null && last.messageType === 0,
    'stream/a frame split over many reads is only returned when complete');
}
{
  const s = new Stream(); s.push(C01);
  const e = catchError(() => s.nextFrame());
  ok(e !== null && e.message === 'not authorized', 'stream/a frame before the Hello is refused');
  const t = readyStream(); t.push(C01.subarray(0, 10)); t.nextFrame();
  const f = catchError(() => t.finish());
  ok(f !== null && f.message === 'truncated stream', 'stream/a truncated stream is refused at finish');
}

// ---------- PeerLink: the outbound I/O loop ----------
const allSent = [];
// options: failAt = the one write attempt that rejects, failError = its cause, noResult = the transport
// returns nothing at all (a result we cannot read must never count as a written frame).
function newLink(limits, options) {
  const opts = options === undefined ? {} : options;
  const rec = {
    chunks: [], attempts: 0, concurrent: 0, maxConcurrent: 0, gate: null,
    failAt: opts.failAt === undefined ? -1 : opts.failAt,
    failError: opts.failError === undefined ? new Error('write broke') : opts.failError,
    failMap: opts.failMap === undefined ? null : opts.failMap,
    noResult: opts.noResult === true,
  };
  const transport = {
    sendFrame(bytes) {
      rec.attempts++;
      if (rec.failMap !== null && rec.failMap[rec.attempts] !== undefined) { return Promise.reject(rec.failMap[rec.attempts]); }
      if (rec.failAt >= 0 && rec.attempts === rec.failAt) { return Promise.reject(rec.failError); }
      if (rec.noResult) { return undefined; }
      rec.concurrent++; if (rec.concurrent > rec.maxConcurrent) rec.maxConcurrent = rec.concurrent;
      const finish = () => {
        rec.concurrent--;
        const copy = new Uint8Array(bytes);
        rec.chunks.push(copy); allSent.push(copy);
      };
      if (rec.gate !== null) { return rec.gate.then(finish); }
      return tick().then(finish);
    },
  };
  return { link: new PeerLink(transport, limits), rec };
}
async function handshakeQuiet(link) {
  const p = link.handshake(OUR_HELLO);
  await settle();
  link.push(helloFrame(PEER_HELLO));
  await p;
}

{
  const { link, rec } = newLink();
  const before = await catchErrorAsync(() => link.next(10));
  ok(before !== null, 'peerlink/no frame before the handshake');
  const p = link.handshake(OUR_HELLO);
  await settle();
  ok(rec.chunks.length === 1 && isHello(rec.chunks[0]), 'peerlink/our Hello is written');
  link.push(helloFrame(PEER_HELLO));
  const remote = await p;
  ok(remote.clientName === 'syncthing' && link.status() === 'cluster', 'peerlink/the peer Hello is read');
}
{
  const { link, rec } = newLink(); await handshakeQuiet(link);
  link.push(concat(L01, L02));
  const a = await link.next(1000); const b = await link.next(1000);
  ok(a.messageType === 0 && b.messageType === 1, 'peerlink/LZ4 ClusterConfig and Index are decoded');
  ok(!rec.chunks.some((c) => !isHello(c) && parseFrame(c).type === 7), 'peerlink/no Close for a well-formed session');
}
{
  const { link, rec } = newLink(); await handshakeQuiet(link);
  link.push(concatAll([C01, frame(6, new Uint8Array(0)), C02]));
  const a = await link.next(1000); const b = await link.next(1000);
  ok(a.messageType === 0 && b.messageType === 1, 'peerlink/a Ping between two messages loses no frame');
  // T01: the answer is queued by the reader and written by the writer chain; the reader no longer waits for it.
  await settle();
  ok(rec.chunks.some((c) => !isHello(c) && parseFrame(c).type === 6), 'peerlink/a Ping is answered by the writer');
}
{
  const { link, rec } = newLink(); await handshakeQuiet(link);
  link.push(concatAll([C01, frame(5, new Uint8Array([8, 1])), C02]));
  const a = await link.next(1000); const b = await link.next(1000);
  ok(a.messageType === 0 && b.messageType === 1, 'peerlink/DownloadProgress is dropped');
  ok(!rec.chunks.some((c) => !isHello(c) && parseFrame(c).type === 5), 'peerlink/DownloadProgress is never answered');
}
{
  const { link, rec } = newLink(); await handshakeQuiet(link);
  const unknown = []; for (let i = 0; i < 257; i++) unknown.push(UNKNOWN);
  link.push(concatAll([C01].concat(unknown).concat([C02])));
  const a = await link.next(1000);
  const e = await catchErrorAsync(() => link.next(1000));
  ok(a.messageType === 0 && e instanceof PeerLinkError && e.category === 'client_limit' && link.status() === 'failed',
    'peerlink/the skip budget ends the link');
  ok(link.skippedFrames() === 256, 'peerlink/the skipped frames are counted');
  await settle();
  ok(rec.chunks.some((c) => !isHello(c) && parseFrame(c).type === 7), 'peerlink/a client limit is closed');
}
{
  const { link, rec } = newLink(); await handshakeQuiet(link);
  const first = link.send(1, new Uint8Array([8, 1]));
  const second = link.send(2, new Uint8Array([8, 2]));
  await Promise.all([first, second]);
  const frames = rec.chunks.filter((c) => !isHello(c));
  ok(rec.maxConcurrent === 1, 'peerlink/one writer at a time');
  ok(frames.length === 2 && parseFrame(frames[0]).type === 1 && parseFrame(frames[1]).type === 2,
    'peerlink/concurrent sends keep their order');
  ok(frames.every((c) => parseFrame(c).total === c.length), 'peerlink/frames are never interleaved on the wire');
}
{
  const { link, rec } = newLink(); await handshakeQuiet(link);
  link.push(C01); await link.next(1000);
  const ours = link.send(3, new Uint8Array([8, 1]));
  link.push(C02);
  link.push(frame(3, new Uint8Array([8, 1])));
  link.push(frame(4, new Uint8Array([8, 1])));
  const m1 = await link.next(1000); const m2 = await link.next(1000); const m3 = await link.next(1000);
  await ours;
  ok(m1.messageType === 1 && m2.messageType === 3 && m3.messageType === 4,
    'peerlink/an interleaved session loses no frame (E13)');
  ok(rec.chunks.some((c) => !isHello(c) && parseFrame(c).type === 3), 'peerlink/our Request is still written');
}
{
  let release = null;
  const { link, rec } = newLink({ maxQueuedFrames: 2, maxQueuedBytes: 1048576 });
  await handshakeQuiet(link);
  rec.gate = new Promise((r) => { release = r; });
  const s1 = link.send(1, new Uint8Array([8, 1])); const s2 = link.send(2, new Uint8Array([8, 2]));
  const full = await catchErrorAsync(() => link.send(3, new Uint8Array([8, 3])));
  ok(full instanceof PeerLinkError && full.category === 'client_limit' && full.message === 'outbound queue full',
    'peerlink/a full queue refuses instead of blocking');
  link.push(C01);
  const f = await link.next(1000);
  ok(f.messageType === 0, 'peerlink/reading continues under backpressure');
  rec.gate = null; release();
  await Promise.all([s1, s2]);
}
{
  const { link, rec } = newLink(); await handshakeQuiet(link);
  link.push(M14);
  const e = await catchErrorAsync(() => link.next(1000));
  ok(e instanceof PeerLinkError && e.category === 'protocol_error' && link.status() === 'failed',
    'peerlink/a protocol error fails the link');
  await settle();
  ok(rec.chunks.some((c) => !isHello(c) && parseFrame(c).type === 7), 'peerlink/a protocol error is closed');
  const refused = await catchErrorAsync(() => link.send(1, new Uint8Array([8, 1])));
  ok(refused !== null, 'peerlink/no message after a failure');
}
{
  const { link } = newLink(); await handshakeQuiet(link);
  link.push(concat(C01, frame(7, closeBody('bye'))));
  await link.next(1000);
  const e = await catchErrorAsync(() => link.next(1000));
  ok(e instanceof PeerClosedError && e.reason === 'bye' && link.status() === 'closed',
    'peerlink/a peer Close ends the link');
}
{
  const { link, rec } = newLink(); await handshakeQuiet(link);
  link.markPublishing(); link.markServing();
  ok(link.status() === 'serving', 'peerlink/publishing and serving are entered in order');
  await link.close('done');
  ok(link.status() === 'closed' && rec.chunks.some((c) => !isHello(c) && parseFrame(c).type === 7),
    'peerlink/close writes a Close');
}
{
  const { link } = newLink(); await handshakeQuiet(link);
  link.push(concat(C01, R01)); await link.next(1000);
  const e = await catchErrorAsync(() => link.next(1000));
  ok(e instanceof PeerLinkError && e.category === 'protocol_error' && e.message.indexOf('unsolicited') >= 0,
    'peerlink/an unsolicited compressed Response is refused');
  const second = newLink(); await handshakeQuiet(second.link);
  second.link.push(concat(C01, R01)); await second.link.next(1000);
  second.link.expectResponse(131072 + 32);
  const r = await second.link.next(1000);
  ok(r.messageType === 4, 'peerlink/a Response within the outstanding request is accepted');
}
{
  const source = sources.PeerLink;
  ok(!/@kit\.NetworkKit|TLSSocket|constructTLSSocketInstance|\bsocket\./.test(source),
    'peerlink/no second TLS layer');
  const frames = allSent.filter((c) => !isHello(c));
  ok(frames.length > 0 && frames.every((c) => parseFrame(c).comp === 0), 'peerlink/we never send a compressed frame');
}

// ---------- T01: lifecycle ownership (the closing gate) ----------
{
  const { link } = newLink(); await handshakeQuiet(link);
  const first = link.next(1000).then((x) => x, (e) => ({ messageType: -1, error: e }));
  const second = await catchErrorAsync(() => link.next(1000));
  ok(second !== null && second.category === 'client_limit', 't01/one reader at a time');
  link.push(C01);
  const f = await first;
  ok(f !== null && f.messageType === 0 && link.status() === 'cluster', 't01/the first reader keeps the frames');
}
{
  const { link, rec } = newLink(); await handshakeQuiet(link);
  const waiting = link.next(5000).then(() => 'resolved', (e) => 'rejected:' + e.category + ':' + e.message);
  const closing = link.close('done');
  const raced = await Promise.race([waiting, settle().then(() => 'pending')]);
  // A01/L9: the reader learns that the link is closing; the Close is not confirmed yet.
  ok(raced === 'rejected:closing:the link is closing', 't01/close cancels a waiting reader');
  await closing;
  ok(link.status() === 'closed' && rec.chunks.some((c) => !isHello(c) && parseFrame(c).type === 7),
    't01/close still writes its Close');
}
{
  const { link } = newLink(undefined, { failAt: 2, failError: new Error('write broke') });
  await handshakeQuiet(link);
  const waiting = link.next(5000).then(() => 'resolved', (e) => 'rejected:' + e.category + ':' + e.message);
  const sent = link.send(1, new Uint8Array([8, 1]));
  const sendError = await catchErrorAsync(() => sent);
  ok(sendError !== null && sendError.category === 'uncertain' && sendError.message === 'write broke',
    't01/an uncertain write is never a success');
  const raced = await Promise.race([waiting, settle().then(() => 'pending')]);
  ok(raced === 'rejected:uncertain:write broke', 't01/a failure cancels a waiting reader with the first cause');
  link.push(M14);
  const later = await catchErrorAsync(() => link.next(1000));
  ok(later !== null && later.category === 'uncertain' && later.message === 'write broke',
    't01/a later error does not replace the first cause');
}
{
  const { link, rec } = newLink(undefined, { failAt: 2, failError: new Error('write broke') });
  await handshakeQuiet(link);
  const a = link.send(1, new Uint8Array([8, 1]));
  const b = link.send(2, new Uint8Array([8, 2]));
  const c = link.send(3, new Uint8Array([8, 3]));
  const ea = await catchErrorAsync(() => a);
  const eb = await catchErrorAsync(() => b);
  const ec = await catchErrorAsync(() => c);
  await settle();
  ok(ea !== null && eb !== null && ec !== null, 't01/no queued frame reports a success after a failed write');
  ok(rec.attempts === 2 && !rec.chunks.some((x) => !isHello(x) && parseFrame(x).type !== 1),
    't01/nothing is written after a failed write');
  const later = await catchErrorAsync(() => link.send(4, new Uint8Array([8, 4])));
  await settle();
  ok(later !== null && rec.attempts === 2, 't01/a failed link accepts no further message');
}
{
  const { link, rec } = newLink(undefined, { failMap: { 2: new Error('first broke'), 3: new Error('second broke') } });
  await handshakeQuiet(link);
  const a = link.send(1, new Uint8Array([8, 1]));
  const b = link.send(2, new Uint8Array([8, 2]));
  await catchErrorAsync(() => a);
  const eb = await catchErrorAsync(() => b);
  await settle();
  const reported = await catchErrorAsync(() => link.next(1000));
  ok(eb !== null && eb.message === 'first broke' && reported !== null && reported.message === 'first broke',
    't01/a frame behind a failed write reports the first cause');
}
{
  const { link } = newLink(undefined, { failMap: { 2: new Error('close broke') } });
  await handshakeQuiet(link);
  link.push(M14);
  const first = await catchErrorAsync(() => link.next(1000));
  await settle();
  const again = await catchErrorAsync(() => link.next(1000));
  ok(first !== null && first.category === 'protocol_error' && again !== null && again.category === 'protocol_error'
    && again.message === first.message, 't01/a Close that cannot be written does not replace the first cause');
}
{
  const { link, rec } = newLink(); await handshakeQuiet(link);
  rec.noResult = true;
  const e = await catchErrorAsync(() => link.send(1, new Uint8Array([8, 1])));
  ok(e !== null && e.category === 'uncertain' && link.status() === 'failed',
    't01/a transport that reports no result is uncertain, not a success');
}
{
  const { link } = newLink(undefined, { failAt: 2, failError: new Error('close broke') });
  await handshakeQuiet(link);
  const e = await catchErrorAsync(() => link.close('done'));
  ok(e !== null && link.status() === 'failed', 't01/a Close that cannot be written is not a success');
}
{
  const { link, rec } = newLink(); await handshakeQuiet(link);
  let release = null;
  rec.gate = new Promise((r) => { release = r; });
  link.push(concatAll([C01, frame(6, new Uint8Array(0)), C02]));
  const a = await link.next(1000);
  const b = await Promise.race([link.next(1000).then((f) => f, (e) => ({ messageType: -1, error: e })), settle().then(() => null)]);
  ok(a !== null && a.messageType === 0 && b !== null && b.messageType === 1, 't01/a Ping does not block the receive loop');
  ok(!rec.chunks.some((c) => !isHello(c) && parseFrame(c).type === 6), 't01/the Ping answer waits in the queue');
  rec.gate = null; release(); await settle();
  ok(rec.chunks.some((c) => !isHello(c) && parseFrame(c).type === 6), 't01/the Ping is still answered');
}
{
  const { link, rec } = newLink({ maxQueuedFrames: 1, maxQueuedBytes: 1048576 });
  await handshakeQuiet(link);
  let release = null;
  rec.gate = new Promise((r) => { release = r; });
  const s = link.send(1, new Uint8Array([8, 1]));
  link.push(concatAll([C01, frame(6, new Uint8Array(0)), C02]));
  const a = await link.next(1000);
  const b = await Promise.race([link.next(1000).then((f) => f, (e) => ({ messageType: -1, error: e })), settle().then(() => null)]);
  ok(a !== null && a.messageType === 0 && b !== null && b.messageType === 1, 't01/a full queue does not stop the reader');
  rec.gate = null; release(); await catchErrorAsync(() => s); await settle();
}
{
  const { link, rec } = newLink({ maxQueuedFrames: 1, maxQueuedBytes: 1048576 });
  await handshakeQuiet(link);
  let release = null;
  rec.gate = new Promise((r) => { release = r; });
  const s = link.send(1, new Uint8Array([8, 1]));
  const refused = await catchErrorAsync(() => link.send(2, new Uint8Array([8, 2])));
  rec.gate = null; release();
  await catchErrorAsync(() => s);
  const again = await catchErrorAsync(() => link.send(3, new Uint8Array([8, 3])));
  ok(refused !== null && again === null, 't01/the queue budget is released after a write');
}
{
  const { link } = newLink();
  const p = link.handshake(OUR_HELLO, 25);
  const raced = await Promise.race([
    p.then(() => 'resolved', (e) => e),
    new Promise((r) => setTimeout(() => r('pending'), 250)),
  ]);
  ok(raced !== 'pending' && raced !== 'resolved' && raced.category === 'uncertain' && link.status() === 'failed',
    't01/a handshake deadline fails the link');
}
{
  const { link } = newLink(); await handshakeQuiet(link);
  const first = await catchErrorAsync(() => link.next(20));
  link.push(C01);
  const second = await link.next(1000).then((f) => f, (e) => ({ messageType: -1, error: e }));
  ok(first !== null && first.category === 'timeout' && second !== null && second.messageType === 0,
    't01/a receive deadline frees the reader');
}

// ---------- A01: bounded operations, terminal consistency, transport handover ----------
// Until the link offers the new lifecycle accessors the checks fail; they never crash the run.
function unsettled(link) { return typeof link.unsettledWrites === 'function' ? link.unsettledWrites() : -1; }
function late(link) { return typeof link.lateCompletions === 'function' ? link.lateCompletions() : -1; }
function handoverIsTransport(link) {
  return typeof link.handover === 'function' && link.handover() !== null && link.handover() !== undefined;
}
function handoverIsNull(link) { return typeof link.handover === 'function' && link.handover() === null; }
{
  // L2: the handshake deadline covers the local write of our Hello, not only the wait for the peer Hello.
  const { link, rec } = newLink();
  let release = null;
  rec.gate = new Promise((r) => { release = r; });
  const h = link.handshake(OUR_HELLO, 25).then(() => 'resolved', (e) => e);
  const observed = await Promise.race([h, new Promise((r) => setTimeout(() => r('pending'), 200))]);
  ok(observed !== 'pending' && observed !== 'resolved' && observed.category === 'uncertain'
    && observed.message === 'hello deadline' && link.status() === 'failed',
    'a01/the handshake deadline covers a pending local write');
  ok(rec.attempts === 1 && unsettled(link) === 1,
    'a01/the abandoned write is still unsettled (the transport may still be writing)');
  rec.gate = null; release(); await settle();
  ok(link.status() === 'failed' && late(link) === 1 && rec.attempts === 1,
    'a01/a late completion is observed and changes nothing');
  ok(handoverIsTransport(link), 'a01/a terminal link hands the transport back');
}
{
  // L3/L6: close is bounded; an unconfirmed Close is never a closed link and nothing follows an uncertain outcome.
  const { link, rec } = newLink(); await handshakeQuiet(link);
  let release = null;
  rec.gate = new Promise((r) => { release = r; });
  const pending = link.send(1, new Uint8Array([8, 1])).then(() => 'resolved', (e) => e);
  const closing = link.close('done', 25).then(() => 'resolved', (e) => e);
  const observed = await Promise.race([closing, new Promise((r) => setTimeout(() => r('pending'), 200))]);
  ok(observed !== 'pending' && observed !== 'resolved' && observed.category === 'uncertain'
    && observed.message === 'close deadline' && link.status() === 'failed',
    'a01/close is bounded and an unconfirmed Close is not a closed link');
  ok(!rec.chunks.some((c) => !isHello(c) && parseFrame(c).type === 7),
    'a01/nothing is written after an uncertain outcome');
  rec.gate = null; release(); await settle();
  ok(link.status() === 'failed' && late(link) >= 1 && unsettled(link) === 0,
    'a01/a late Close write does not close a failed link');
  ok(!rec.chunks.some((c) => !isHello(c) && parseFrame(c).type === 7),
    'a01/a queued Close is never written after an uncertain outcome');
  await pending;
}
{
  // L3: 'closed' only after the transport reported our Close.
  const { link, rec } = newLink(); await handshakeQuiet(link);
  let release = null;
  rec.gate = new Promise((r) => { release = r; });
  const closing = link.close('done', 1000).then(() => 'resolved', (e) => e);
  await settle();
  ok(link.status() === 'closing', 'a01/the link stays closing until the transport reports the Close');
  rec.gate = null; release();
  const outcome = await closing;
  ok(outcome === 'resolved' && link.status() === 'closed'
    && rec.chunks.some((c) => !isHello(c) && parseFrame(c).type === 7),
    'a01/a confirmed Close closes the link');
}
{
  // L4: a later deadline never replaces the first cause.
  const { link } = newLink(undefined, { failMap: { 2: new Error('write broke') } });
  await handshakeQuiet(link);
  const first = await catchErrorAsync(() => link.send(1, new Uint8Array([8, 1])));
  const second = await catchErrorAsync(() => link.send(2, new Uint8Array([8, 2]), 5));
  ok(first !== null && first.message === 'write broke' && second !== null && second.message === 'write broke',
    'a01/a later deadline never replaces the first cause');
}
{
  // L2/L5: send is bounded and its late completion is counted, never applied.
  const { link, rec } = newLink(); await handshakeQuiet(link);
  const before = rec.attempts;
  let release = null;
  rec.gate = new Promise((r) => { release = r; });
  const s = link.send(1, new Uint8Array([8, 1]), 25).then(() => 'resolved', (e) => e);
  const observed = await Promise.race([s, new Promise((r) => setTimeout(() => r('pending'), 200))]);
  ok(observed !== 'pending' && observed !== 'resolved' && observed.category === 'uncertain'
    && observed.message === 'send deadline' && link.status() === 'failed', 'a01/a send is bounded');
  ok(unsettled(link) === 1 && rec.attempts === before + 1,
    'a01/an uncertain outcome leaves the write unsettled, it does not pretend it ended');
  rec.gate = null; release(); await settle();
  ok(link.status() === 'failed' && unsettled(link) === 0 && late(link) === 1,
    'a01/a late write of a bounded send is counted, not applied');
}
{
  // L1/L7: nothing is written after a terminal state and the transport goes back to its owner.
  const { link, rec } = newLink(); await handshakeQuiet(link);
  await link.close('done');
  const before = rec.attempts;
  await catchErrorAsync(() => link.send(1, new Uint8Array([8, 1])));
  await settle();
  ok(link.status() === 'closed' && rec.attempts === before, 'a01/a closed link writes nothing');
  ok(handoverIsTransport(link), 'a01/handover after a confirmed close');
}
{
  // L7: a live link keeps its transport.
  const { link } = newLink(); await handshakeQuiet(link);
  ok(handoverIsNull(link), 'a01/a live link keeps its transport');
}
{
  // L1: a late failure of an abandoned write never turns a confirmed terminal state into another one.
  const calls = [];
  let rejectWrite = null;
  const transport = {
    sendFrame(bytes) {
      calls.push(bytes);
      if (calls.length === 1) { return tick(); }
      return new Promise((resolve, reject) => { rejectWrite = reject; });
    },
  };
  const link = new PeerLink(transport);
  const hello = link.handshake(OUR_HELLO);
  await settle();
  link.push(helloFrame(PEER_HELLO));
  await hello;
  const sent = link.send(1, new Uint8Array([8, 1])).then(() => 'resolved', (e) => e);
  await settle();
  link.push(concat(C01, frame(7, closeBody('bye'))));
  const first = await link.next(1000);
  const closed = await catchErrorAsync(() => link.next(1000));
  ok(first !== null && first.messageType === 0 && closed instanceof PeerClosedError && link.status() === 'closed',
    'a01/a peer Close ends the link while a write is in flight');
  rejectWrite(new Error('late write broke'));
  await settle();
  const outcome = await sent;
  ok(link.status() === 'closed' && outcome !== 'resolved' && outcome.message === 'late write broke',
    'a01/a late write failure never turns a closed link into a failed one');
}
{
  // The queue stops at any failure, not only at a dead transport: a frame waiting behind an in-flight
  // write is never written once the link failed for a reason of its own (the transport still carries).
  const { link, rec } = newLink(); await handshakeQuiet(link);
  let release = null;
  rec.gate = new Promise((r) => { release = r; });
  const first = link.send(1, new Uint8Array([8, 1])).then(() => 'resolved', (e) => e);
  const second = link.send(2, new Uint8Array([8, 2])).then(() => 'resolved', (e) => e);
  await settle();
  link.push(M14);
  const failed = await catchErrorAsync(() => link.next(1000));
  ok(failed !== null && failed.category === 'protocol_error' && link.status() === 'failed',
    'a01/a protocol error fails the link while a write is in flight');
  rec.gate = null; release(); await settle();
  const a = await first; const b = await second;
  ok(a !== 'resolved' && b !== 'resolved'
    && !rec.chunks.some((c) => !isHello(c) && parseFrame(c).type === 2),
    'a01/a frame queued behind a write is never written after the link failed');
}
// ---------- A04: one-way lifecycle, one-time handover ----------
{
  // L10: a concurrent close wins; the handshake never resurrects the link into an earlier phase.
  const { link } = newLink();
  const h = link.handshake(OUR_HELLO, 1000).then(() => 'resolved', (e) => 'rejected:' + e.category + ':' + e.message);
  await settle();
  link.push(helloFrame(PEER_HELLO));
  const closing = link.close('review', 1000).catch(() => {});
  const outcome = await h;
  await closing;
  // L9/L10: the handshake reports the moment of the link, never a cause of its own and never 'failed'.
  ok(outcome === 'rejected:closing:the link is closing' || outcome === 'rejected:closed:the link is closed',
    'a04/a concurrent close cannot be overwritten by the handshake');
  ok(link.status() !== 'cluster' && link.status() !== 'hello' && link.status() !== 'new',
    'a04/the link never returns to an earlier phase');
}
{
  // L11: the transport is handed over exactly once and no new I/O starts after it.
  const { link, rec } = newLink(); await handshakeQuiet(link);
  let release = null;
  rec.gate = new Promise((r) => { release = r; });
  const sent = link.send(1, new Uint8Array([8, 1]), 1000).catch(() => {});
  await settle();
  link.push(M14);
  await catchErrorAsync(() => link.next(1000));
  const first = link.handover();
  const before = rec.attempts;
  rec.gate = null; release(); await sent; await settle();
  ok(first !== null && rec.attempts === before, 'a04/no new write starts after the transport was handed over');
  ok(link.handover() === null, 'a04/the transport is handed over exactly once');
  const refused = await catchErrorAsync(() => link.send(2, new Uint8Array([8, 2])));
  ok(refused !== null && rec.attempts === before, 'a04/a new write is refused after the handover');
  // L12: the handover is not a claim about native I/O; the write that was in flight is still observed.
  ok(unsettled(link) === 0 && late(link) >= 1, 'a04/handover does not claim that native I/O ended');
}
{
  // L1/L9: a write that completes after the peer closed the link reports the cause of that moment: the
  // link is closed, never an invented 'failed' reason, and the terminal state does not change.
  const { link, rec } = newLink(); await handshakeQuiet(link);
  let release = null;
  rec.gate = new Promise((r) => { release = r; });
  const sent = link.send(1, new Uint8Array([8, 1]), 1000).then(() => 'resolved', (e) => 'rejected:' + e.category + ':' + e.message);
  await settle();
  link.push(concat(C01, frame(7, closeBody('bye'))));
  const first = await link.next(1000);
  const peer = await catchErrorAsync(() => link.next(1000));
  rec.gate = null; release();
  const outcome = await sent;
  ok(first !== null && peer instanceof PeerClosedError && link.status() === 'closed'
    && outcome === 'rejected:closed:the link is closed',
    'a04/a write that completes after a peer Close reports the closed cause');
}// ---------- E-A (O-1, F8): the transport closed under the link; a peer Close before ClusterConfig ----------
// Until PeerLink.transportClosed exists these checks fail; they never crash the run.
function tclose(link, reason) { if (typeof link.transportClosed === 'function') { link.transportClosed(reason); return true; } return false; }
async function within(promise, ms) {
  const t0 = Date.now();
  const r = await Promise.race([promise.then(() => 'resolved', (e) => e), new Promise((res) => setTimeout(() => res('pending'), ms))]);
  return { r, ms: Date.now() - t0 };
}
{
  // a waiting handshake (no peer Hello yet) is released at once, not after its long deadline
  const { link, rec } = newLink();
  const h = link.handshake(OUR_HELLO, 60000);
  await settle();
  tclose(link, 'socket closed');
  const o = await within(h, 1000);
  ok(o.r !== 'pending' && o.r !== 'resolved' && o.r.category === 'peer_gone' && link.status() === 'failed' && o.ms < 500,
    'ea/a handshake waiting for the Hello is released at once by a transport close');
  ok(rec.attempts === 1, 'ea/nothing is written after the transport closed (only our Hello was)');
  ok(handoverIsTransport(link) && handoverIsNull(link), 'ea/the handover after a transport close is one-shot');
}
{
  const { link, rec } = newLink(); await handshakeQuiet(link);
  const pending = link.next(60000);
  await settle();
  tclose(link, 'socket closed');
  const o = await within(pending, 1000);
  ok(o.r !== 'pending' && o.r.category === 'peer_gone' && o.r.message === 'socket closed' && link.status() === 'failed' && o.ms < 500,
    'ea/a read waiting for the next frame is released at once with the cause');
  const before = rec.attempts;
  const refused = await catchErrorAsync(() => link.send(1, new Uint8Array([8, 1])));
  const closeAfter = await catchErrorAsync(() => link.close('late', 50));
  await settle();
  ok(refused !== null && rec.attempts === before && closeAfter === null, 'ea/no write is attempted after a transport close (not even a Close)');
}
{
  // a transport close during a write that has not settled: uncertain, the write stays unsettled, the late completion is only counted
  const { link, rec } = newLink(); await handshakeQuiet(link);
  let release = null; rec.gate = new Promise((r) => { release = r; });
  const sent = link.send(1, new Uint8Array([8, 1]), 60000);
  await settle();
  tclose(link, 'socket closed');
  const o = await within(sent, 1000);
  ok(o.r !== 'pending' && o.r !== 'resolved' && o.r.category === 'uncertain' && /transport closed/.test(o.r.message) && link.status() === 'failed',
    'ea/a transport close during a write is an uncertain outcome that names the transport close');
  ok(unsettled(link) === 1 && late(link) === 0, 'ea/the unsettled write is reported');
  const attempts = rec.attempts;
  rec.gate = null; release(); await settle();
  ok(link.status() === 'failed' && late(link) === 1 && unsettled(link) === 0 && rec.attempts === attempts,
    'ea/the late completion is counted, changes nothing and starts no write');
  const err = await catchErrorAsync(() => link.send(1, new Uint8Array([8, 2])));
  ok(err !== null && err.category === 'uncertain', 'ea/the first cause is kept for later operations');
}
{
  // a transport close during our own close(): never a confirmed close
  const { link, rec } = newLink(); await handshakeQuiet(link);
  let release = null; rec.gate = new Promise((r) => { release = r; });
  const closing = link.close('done', 60000);
  await settle();
  tclose(link, 'socket closed');
  const o = await within(closing, 1000);
  ok(o.r !== 'pending' && o.r !== 'resolved' && link.status() === 'failed' && link.status() !== 'closed',
    'ea/a transport close during close() is not a confirmed close');
  rec.gate = null; release(); await settle();
  ok(link.status() === 'failed' && late(link) === 1, 'ea/the late write of that Close is counted and does not make the link closed');
}
{
  // after an earlier failure the first cause stays; repeated close/error events change nothing
  const { link, rec } = newLink(undefined, { failAt: 2 });
  await handshakeQuiet(link);
  const err = await catchErrorAsync(() => link.send(1, new Uint8Array([8, 1])));
  ok(err !== null && link.status() === 'failed' && err.category === 'uncertain', 'ea/precondition: the link failed on a write');
  tclose(link, 'socket closed'); tclose(link, 'error again'); tclose(link, 'close again');
  const again = await catchErrorAsync(() => link.send(1, new Uint8Array([8, 2])));
  ok(again !== null && again.category === 'uncertain' && again.message === 'write broke', 'ea/a transport close after a failure keeps the first cause');
}
{
  const { link } = newLink(); await handshakeQuiet(link);
  const pending = link.next(60000).then(() => 'resolved', (e) => e);
  await settle();
  tclose(link, 'first'); tclose(link, 'second'); tclose(link, 'third');
  const e = await pending;
  const later = await catchErrorAsync(() => link.next(50));
  ok(e.category === 'peer_gone' && e.message === 'first' && later !== null && later.message === 'first', 'ea/repeated close/error events keep the first reason');
}
{
  // a link that is already closed (by us or by the peer's Close) is not changed by a later transport event
  const { link } = newLink(); await handshakeQuiet(link);
  await link.close('done'); tclose(link, 'socket closed');
  ok(link.status() === 'closed', 'ea/a transport event after our confirmed close changes nothing');
  const b = newLink(); await handshakeQuiet(b.link);
  b.link.push(concat(C01, frame(7, closeBody('bye'))));
  await b.link.next(1000);
  const peerClose = await catchErrorAsync(() => b.link.next(1000));
  tclose(b.link, 'socket closed');
  ok(peerClose instanceof PeerClosedError && b.link.status() === 'closed', 'ea/a transport event after a peer Close changes nothing');
}
{
  // a link that never started
  const { link, rec } = newLink();
  tclose(link, 'socket closed');
  const e = await catchErrorAsync(() => link.handshake(OUR_HELLO, 50));
  ok(link.status() === 'failed' && e !== null && rec.attempts === 0, 'ea/a transport close before the handshake refuses it without any write');
}
{
  // F8: a peer Close as the first frame (before ClusterConfig) keeps its reason and ends the link
  const { link } = newLink(); await handshakeQuiet(link);
  link.push(frame(7, closeBody('device is paused')));
  const e = await catchErrorAsync(() => link.next(1000));
  ok(e instanceof PeerClosedError && e.reason === 'device is paused' && link.status() === 'closed',
    'ea/f8: a Close before ClusterConfig keeps the peer reason and the link is closed');
  ok(handoverIsTransport(link) && handoverIsNull(link), 'ea/f8: the handover after it is one-shot');
}
{
  // F8 must not open the door: any other frame before ClusterConfig is still refused, and a skipped unknown type does not count as first
  const { link } = newLink(); await handshakeQuiet(link);
  link.push(frame(1, new Uint8Array([10, 1, 120])));
  const e = await catchErrorAsync(() => link.next(1000));
  ok(e !== null && e.category === 'protocol_error' && /ClusterConfig must be first/.test(e.message), 'ea/f8: an Index before ClusterConfig is still a protocol error');
}
{
  // E-A mutation debt: a Close that is queued behind a slow write must not be written after the transport closed (link already terminal)
  const { link, rec } = newLink(); await handshakeQuiet(link);
  let release = null; rec.gate = new Promise((r) => { release = r; });
  const slow = link.send(1, new Uint8Array([8, 1]), 60000).then(() => 'resolved', (e) => e);   // in flight, never settles
  await settle();
  link.push(M14);                                                   // a protocol error: the link fails and queues its Close behind the slow write
  const err = await catchErrorAsync(() => link.next(1000));
  ok(err !== null && link.status() === 'failed', 'ea/precondition: the link failed on a protocol error while a write is in flight');
  const before = rec.attempts;
  tclose(link, 'socket closed');                                    // the link is already terminal
  rec.gate = null; release(); await settle(); await settle();
  ok(rec.attempts === before && !rec.chunks.some((c) => !isHello(c) && parseFrame(c).type === 7),
    'ea/a transport close on an already terminal link stops the queued Close');
}
{
  // E-A mutation debt: our own Close() queued behind a slow write is not written after the transport closed
  const { link, rec } = newLink(); await handshakeQuiet(link);
  let release = null; rec.gate = new Promise((r) => { release = r; });
  link.send(1, new Uint8Array([8, 1]), 60000).then(() => 'resolved', (e) => e);
  await settle();
  const closing = link.close('done', 60000).then(() => 'resolved', (e) => e);   // queued behind the slow write
  await settle();
  const before = rec.attempts;
  tclose(link, 'socket closed');
  const o = await within(closing, 1000);
  rec.gate = null; release(); await settle(); await settle();
  ok(o.r !== 'pending' && link.status() === 'failed' && rec.attempts === before && !rec.chunks.some((c) => !isHello(c) && parseFrame(c).type === 7),
    'ea/a Close queued behind a slow write is not written after a transport close');
}
{
  // E-A mutation debt: the diagnostic of a transport that returns no write result is exact, and nothing is written afterwards
  const { link, rec } = newLink(); await handshakeQuiet(link);
  rec.noResult = true;
  const e = await catchErrorAsync(() => link.send(1, new Uint8Array([8, 1])));
  const n = rec.attempts;
  const e2 = await catchErrorAsync(() => link.send(1, new Uint8Array([8, 2])));
  ok(e !== null && e.category === 'uncertain' && e.message === 'the transport did not report a write result' && e2 !== null && e2.message === e.message && rec.attempts === n,
    'ea/a transport without a write result is reported with the exact reason, as the first cause, and nothing more is written');
}
await settle();
ok(unhandled === 0, 'a01/no unhandled rejection');

console.log('H013.1b transport (host): passed=' + passed + ' failed=' + failures.length);
for (const f of failures) console.log('  FAIL', f);
process.exit(failures.length ? 1 : 0);
