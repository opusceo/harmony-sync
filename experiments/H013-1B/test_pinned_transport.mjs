// Host checks of H013.2 E-B: PinnedTlsTransport (contract T1-T6, R03-R05 on the host) over the real ArkTS sources.
// The platform is a fake TlsPort; the rules under test (pin before any write/read, one owner, T2 forwarding, redaction,
// callbacks never throw) are production code. NOT a proof of native behaviour (see RESULT-E-B for the emulator runs).
// usage: node experiments/H013-1B/test_pinned_transport.mjs     (H013_CORE_SOURCE_DIR=<dir> is used by the mutation check)
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { pathToFileURL, fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));
const repo = resolve(here, '../..');
const coreDir = process.env.H013_CORE_SOURCE_DIR ? resolve(process.env.H013_CORE_SOURCE_DIR) : join(repo, 'app/core/src/main/ets');
const temp = mkdtempSync(join(tmpdir(), 'h013b-pinned-'));
let unhandled = 0;
process.on('unhandledRejection', () => { unhandled++; });

writeFileSync(join(temp, '__shim_arkts.ts'), [
  'export const util = {',
  '  TextEncoder: class { encodeInto(s) { return new globalThis.TextEncoder().encode(s); } },',
  '  TextDecoder: { create(encoding, options) { const d = new globalThis.TextDecoder(encoding, options);',
  '    return { decodeToString(data) { return d.decode(data); } }; } },', '};', ''].join('\n'));
const FILES = {
  BepCodec: join(coreDir, 'BepCodec.ets'), CoreLog: join(coreDir, 'CoreLog.ets'), Lz4: join(coreDir, 'outbound/Lz4.ets'),
  Wire: join(coreDir, 'outbound/Wire.ets'), FrameRules: join(coreDir, 'outbound/FrameRules.ets'),
  Deadline: join(coreDir, 'outbound/Deadline.ets'), MonoTime: join(coreDir, 'outbound/MonoTime.ets'),
  PeerLink: join(coreDir, 'outbound/PeerLink.ets'), PinnedTlsTransport: join(coreDir, 'outbound/PinnedTlsTransport.ets'),
  NativeTlsPort: join(coreDir, 'outbound/NativeTlsPort.ets'),
};
// EB-M08: host stand-ins for the platform kits NativeTlsPort imports, so its event handlers run here (the native socket is a fake).
const KITS = { '@kit.ArkTS': '__shim_arkts', '@kit.BasicServicesKit': '__shim_basics', '@kit.NetworkKit': '__shim_net',
  '@kit.CryptoArchitectureKit': '__shim_crypto', '@kit.DeviceCertificateKit': '__shim_cert' };
writeFileSync(join(temp, '__shim_basics.ts'), 'export class BusinessError extends Error { code = 0; }\nexport const systemDateTime = { TimeType: { STARTUP: 0, ACTIVE: 1 }, getUptime(t, ns) { const ms = performance.now(); return ns ? Math.round(ms * 1e6) : Math.round(ms); } };\n');
writeFileSync(join(temp, '__shim_crypto.ts'), 'export const cryptoFramework = {};\n');
writeFileSync(join(temp, '__shim_cert.ts'), 'export const cert = { createX509Cert: (...a) => globalThis.__d2dCert(...a) };\n');
writeFileSync(join(temp, '__shim_net.ts'), [
  'export const sockets = [];',
  'export const socket = { Protocol: { TLSv13: "TLSv1.3" }, constructTLSSocketInstance() {',
  '  const s = { h: {}, offs: 0, closed: 0, bound: 0, async bind() { s.bound++; }, on(t, f) { s.h[t] = f; }, off(t) { delete s.h[t]; s.offs++; },',
  '    async connect(o) { s.opts = o; }, async getProtocol() { return "TLSv1.3"; }, async send(b) { }, async close() { s.closed++; } };',
  '  sockets.push(s); return s; } };', ''].join('\n'));
const sources = {};
for (const [n, p] of Object.entries(FILES)) { try { sources[n] = readFileSync(p, 'utf8'); } catch (e) { console.log('H013.2 E-B transport (host): MODULE MISSING ' + n); process.exit(1); } }
function exportsOf(src) { const t = new Set(); for (const m of src.matchAll(/export\s+(interface|type)\s+([A-Za-z0-9_]+)/g)) t.add(m[2]); return t; }
function transform(name, src) {
  let out = src.replace(/import\s*\{([^}]*)\}\s*from\s*'([^']+)';/g, (full, names, spec) => {
    const base = KITS[spec] !== undefined ? KITS[spec] : spec.split('/').pop().replace(/\.ts$/, '');
    if (sources[base] === undefined && KITS[spec] === undefined) throw new Error('unresolved import ' + spec + ' in ' + name);
    const types = exportsOf(sources[base] ?? '');
    const list = names.split(',').map((s) => s.trim()).filter(Boolean);
    const t = list.filter((n) => types.has(n)); const v = list.filter((n) => !types.has(n));
    const parts = [];
    if (t.length) parts.push("import type { " + t.join(', ') + " } from './" + base + ".ts';");
    if (v.length) parts.push("import { " + v.join(', ') + " } from './" + base + ".ts';");
    return parts.join('\n');
  });
  return out.replace(/from\s*'([^']+)'/g, (full, spec) => "from './" + (KITS[spec] !== undefined ? KITS[spec] : spec.split('/').pop().replace(/\.ts$/, '')) + ".ts'");
}
for (const [n, s] of Object.entries(sources)) writeFileSync(join(temp, n + '.ts'), transform(n, s));
const M = {};
for (const n of Object.keys(FILES)) M[n] = await import(pathToFileURL(join(temp, n + '.ts')).href);
const { helloFrame, frame, closeBody } = M.BepCodec;
const { PinnedTlsTransport, PinnedOpenError } = M.PinnedTlsTransport;
const { PeerClosedError } = M.PeerLink;

let passed = 0; const failures = [];
function ok(c, l) { if (c) passed++; else failures.push(l); }
const tick = () => new Promise((r) => setTimeout(r, 0));
const settle = async () => { await tick(); await tick(); await tick(); };
const DER = new Uint8Array(Buffer.from('fake-der-certificate-bytes'));
const PIN = new Uint8Array(createHash('sha256').update(DER).digest());
const sha = async (d) => new Uint8Array(createHash('sha256').update(d).digest());
const PEER_HELLO = helloFrame({ deviceName: 'peer', clientName: 'syncthing', clientVersion: 'v2.1.2' });
const OUR_HELLO = { deviceName: 'h', clientName: 'harmony-sync', clientVersion: '0.0.1' };

// A fake platform port. o: connect (default resolves) / hang / reject, version, cert ('der'|'reject'|'empty'), sendMode ('ok'|'reject'|'hang'),
// closeMode ('ok'|'hang'), onConnect: runs inside connect() (the peer talks early, an error event arrives, ...).
function fakePort(o) {
  o = o || {};
  const p = { log: [], sends: [], handlers: null, cleared: 0, closes: 0, connects: 0, sendResolvers: [], setCalls: 0 };
  p.setHandlers = (m, e, c) => { p.setCalls++; p.handlers = { m, e, c }; p.log.push('setHandlers'); };
  p.clearHandlers = () => { p.cleared++; p.log.push('clearHandlers'); };
  p.release = {};   // manual completion of hung native steps: p.release.connect(), .cert(), .close()
  p.connect = async () => { p.connects++; p.log.push('connect'); if (o.onConnect) o.onConnect(p); if (o.connect === 'hang') return new Promise(() => {}); if (o.connect === 'manual') return new Promise((r) => { p.release.connect = r; }); if (o.connect === 'reject') throw new Error('refused /secret/path 10.1.2.3'); };
  p.protocol = async () => { p.log.push('protocol'); return o.version || 'TLSv1.3'; };
  p.remoteCertificateDer = async () => { p.log.push('cert'); if (o.cert === 'manual') return new Promise((r) => { p.release.cert = () => r(o.der || DER); }); if (o.cert === 'reject') throw new Error('no certificate'); if (o.cert === 'empty') return new Uint8Array(0); return o.der || DER; };
  p.send = (bytes) => { p.log.push('send'); p.sends.push(new Uint8Array(bytes)); if (o.sendMode === 'reject') return Promise.reject(new Error(o.sendError || 'code=2303505')); if (o.sendMode === 'hang') return new Promise((r) => { p.sendResolvers.push(r); }); return tick(); };
  p.close = () => { p.closes++; p.log.push('close'); if (o.closeMode === 'throw') throw new Error('sync close fault'); if (o.closeMode === 'reject') return Promise.reject(new Error('close refused /x')); if (o.closeMode === 'hang') return new Promise(() => {}); return Promise.resolve(); };
  return p;
}
async function openOk(o, pin) {
  o = o || {}; const port = fakePort(o); const t = new PinnedTlsTransport(port, pin || PIN, sha);
  const link = await t.open('10.0.2.2', 22000, 5000); return { port, t, link, o };
}
async function fails(fn) { try { await fn(); return null; } catch (e) { return e; } }

// ---- R03 / T1: configuration is complete before the network is touched
for (const [label, pin, addr, port, tmo] of [
  ['pin of 31 bytes', new Uint8Array(31), '10.0.2.2', 22000, 5000], ['pin of 33 bytes', new Uint8Array(33), '10.0.2.2', 22000, 5000],
  ['no pin', undefined, '10.0.2.2', 22000, 5000], ['empty address', PIN, '', 22000, 5000], ['port 0', PIN, '10.0.2.2', 0, 5000],
  ['port 65536', PIN, '10.0.2.2', 65536, 5000], ['fractional port', PIN, '10.0.2.2', 22000.5, 5000], ['no timeout', PIN, '10.0.2.2', 22000, 0],
]) {
  const port0 = fakePort(); const t = new PinnedTlsTransport(port0, pin, sha);
  const e = await fails(() => t.open(addr, port, tmo));
  ok(e instanceof PinnedOpenError && e.code === 'CONFIG_INVALID' && e.message === 'CONFIG_INVALID' && port0.log.length === 0, 'r03/' + label + ' is refused before any platform call');
}
// ---- the happy path and the ordering: nothing is written before the pin is verified, the peer's early data is held, not read
{
  let sendsAtPinCheck = -1; let linkSeenEarly = null;
  const port = fakePort({ onConnect: (p) => { p.handlers.m(PEER_HELLO); } });   // the peer talks the moment TLS is up
  const t = new PinnedTlsTransport(port, PIN, async (d) => { sendsAtPinCheck = port.sends.length; return sha(d); });
  const link = await t.open('10.0.2.2', 22000, 5000);
  ok(sendsAtPinCheck === 0, 'r03/no byte is written before the pin is checked');
  ok(port.log.indexOf('send') === -1 && port.log.indexOf('cert') > port.log.indexOf('connect'), 'r03/connect, protocol, certificate come before any send');
  const h = link.handshake(OUR_HELLO, 2000); const remote = await h;
  ok(remote.clientName === 'syncthing' && port.sends.length === 1, 'r03/the early Hello is delivered only after verification and the handshake writes our Hello');
  ok(t.isVerified() && t.writes() === 1, 'r03/verified transport counts its writes');
  const second = await fails(() => t.open('10.0.2.2', 22000, 5000));
  ok(second instanceof PinnedOpenError && second.code === 'DISPOSED', 'r03/open is one-shot');
  await t.close();
}
// ---- R03 negative identity checks: wrong pin, no certificate, empty certificate, bad TLS version, hashing failure
for (const [label, o, code, shaFn] of [
  ['a foreign certificate', { der: new Uint8Array(Buffer.from('other-cert')) }, 'PIN_MISMATCH'],
  ['no certificate', { cert: 'reject' }, 'CERT_UNAVAILABLE'],
  ['an empty certificate', { cert: 'empty' }, 'CERT_UNAVAILABLE'],
  ['TLS 1.2', { version: 'TLSv1.2' }, 'TLS_VERSION'],
  ['a failing digest', {}, 'CERT_UNAVAILABLE', async () => { throw new Error('digest'); }],
]) {
  const port = fakePort(Object.assign({ onConnect: (p) => { p.handlers.m(PEER_HELLO); } }, o));
  const t = new PinnedTlsTransport(port, PIN, shaFn || sha);
  const e = await fails(() => t.open('10.0.2.2', 22000, 5000));
  await settle();
  ok(e instanceof PinnedOpenError && e.code === code && e.message === code, 'r03/' + label + ' is refused with the stable code ' + code);
  ok(port.sends.length === 0 && t.writes() === 0, 'r03/' + label + ': no application byte is sent to the unverified peer');
  ok(port.closes === 1 && port.cleared >= 1 && !t.isVerified(), 'r03/' + label + ': the connection is closed by the owner');
  const w = await fails(() => t.sendFrame(PEER_HELLO)); ok(w !== null && port.sends.length === 0, 'r03/' + label + ': a later write is refused without a platform call');
}
// ---- connect failures: a rejected connect, an error event during connect (no code), a hung connect
{
  const port = fakePort({ connect: 'reject' }); const t = new PinnedTlsTransport(port, PIN, sha);
  const e = await fails(() => t.open('10.0.2.2', 22000, 5000));
  ok(e instanceof PinnedOpenError && e.code === 'CONNECT_FAILED' && !/secret|10\.1|path/.test(e.message), 'r03/a rejected connect is a redacted CONNECT_FAILED');
}
{
  const port = fakePort({ connect: 'hang', onConnect: (p) => { setTimeout(() => p.handlers.e(undefined), 20); } });
  const t = new PinnedTlsTransport(port, PIN, sha); const t0 = Date.now();
  const e = await fails(() => t.open('10.0.2.2', 22000, 60000));
  ok(e instanceof PinnedOpenError && e.code === 'CONNECT_FAILED' && Date.now() - t0 < 1500, 'r04/an error event without a code ends the connect at once (not after the 60 s deadline)');
}
{
  const port = fakePort({ connect: 'hang' }); const t = new PinnedTlsTransport(port, PIN, sha); const t0 = Date.now();
  const e = await fails(() => t.open('10.0.2.2', 22000, 100));
  await t.close();
  ok(e instanceof PinnedOpenError && e.code === 'CONNECT_TIMEOUT' && Date.now() - t0 < 8000, 'r03/a hung connect ends as CONNECT_TIMEOUT');
  ok(t.isUncertain() && port.closes === 0, 'r03/an outstanding native connect is never raced with a close: uncertain, owner quarantines');
}
{
  const port = fakePort({ onConnect: (p) => { for (let i = 0; i < 5; i++) p.handlers.m(new Uint8Array(300000)); } });
  const t = new PinnedTlsTransport(port, PIN, sha);
  const e = await fails(() => t.open('10.0.2.2', 22000, 5000));
  ok(e instanceof PinnedOpenError && e.code === 'CONNECT_FAILED' && port.sends.length === 0, 'r03/data from an unverified peer is bounded (1 MiB), then the open fails');
}
// ---- a write while the connect/verification is still in progress is refused without a platform call
{
  let attempt = null;
  const port = fakePort({ connect: 'hang' }); const t = new PinnedTlsTransport(port, PIN, sha);
  const opening = t.open('10.0.2.2', 22000, 300).then(() => 'opened', (e) => e);
  await settle();
  attempt = await fails(() => t.sendFrame(PEER_HELLO));
  ok(attempt !== null && port.sends.length === 0 && t.writes() === 0, 'r03/a write during the connect (before verification) is refused without a platform call');
  await opening; await t.close();
}
// ---- R04: the callbacks never throw, whatever the platform delivers
{
  const { port, t, link } = await openOk();
  let threw = 0;
  for (const bad of [undefined, null, 5, 'x', {}]) { try { port.handlers.m(bad); } catch (e) { threw++; } }
  for (const bad of [undefined, null, {}, 7, new Error('x')]) { try { port.handlers.e(bad); } catch (e) { threw++; } }
  try { port.handlers.c(); port.handlers.c(); port.handlers.e(undefined); } catch (e) { threw++; }
  ok(threw === 0, 'r04/native callbacks never throw (garbage events, repeated close/error)');
  await settle();
  ok(link.status() === 'failed', 'r04/the first event ended the link');
  await t.close();
}
{
  // even a fault inside the link while an event is forwarded must not escape into the native callback
  const { port, t, link } = await openOk();
  link.transportClosed = () => { throw new Error('link fault'); };
  let threw = 0; try { port.handlers.c(); port.handlers.e(undefined); } catch (e) { threw++; }
  const w = await fails(() => t.sendFrame(PEER_HELLO));
  ok(threw === 0 && w !== null, 'r04/a fault while forwarding an event does not escape the callback and still stops writes');
  await t.close();
}
// ---- T2: close/error events reach the link; first cause; no new I/O
{
  const { port, t, link } = await openOk();
  const waiting = link.handshake(OUR_HELLO, 60000).then(() => 'resolved', (e) => e);
  await settle();
  const before = port.sends.length;
  port.handlers.e(undefined); port.handlers.c();
  const o = await Promise.race([waiting, new Promise((r) => setTimeout(() => r('pending'), 500))]);
  ok(o !== 'pending' && o.category === 'peer_gone' && /socket error/.test(o.message), 't2/a native error releases the waiting handshake with the first cause');
  const w = await fails(() => t.sendFrame(PEER_HELLO));
  ok(w !== null && port.sends.length === before && t.writes() === before, 't2/no write is attempted after the event');
  const l2 = await fails(() => link.send(1, new Uint8Array([8, 1]))); ok(l2 !== null && port.sends.length === before, 't2/the link refuses writes too');
  await t.close(); ok(port.closes === 1, 't2/the owner closes the socket exactly once');
}
{
  const { port, t, link, o: opt } = await openOk(); await handshake(link, port); opt.sendMode = 'hang';
  const sent = link.send(0, new Uint8Array([1]), 60000).then(() => 'resolved', (e) => e); await settle();
  port.handlers.c();
  const o = await Promise.race([sent, new Promise((r) => setTimeout(() => r('pending'), 500))]);
  ok(o !== 'pending' && o !== 'resolved' && o.category === 'uncertain', 't2/a close during a write is uncertain');
  const n = port.sends.length; port.sendResolvers.forEach((r) => r()); await settle();
  ok(link.status() === 'failed' && link.lateCompletions() === 1 && port.sends.length === n, 't2/the late completion is counted and starts no write');
  await t.close();
}
// ---- T3/redaction: a rejected write is typed and redacted; nothing else is written
{
  const { port, t, link, o: opt } = await openOk(); await handshake(link, port); opt.sendMode = 'reject'; opt.sendError = 'code=2303505 /data/storage/el2/secret.pem 10.1.2.3';
  const e = await fails(() => link.send(0, new Uint8Array([1])));
  ok(e !== null && e.category === 'uncertain' && !/\/|10\.1|secret|pem/.test(e.message) && e.message.length < 80, 'r04/a failed write reports a redacted, bounded reason');
  const n = port.sends.length; const e2 = await fails(() => link.send(0, new Uint8Array([2])));
  ok(e2 !== null && port.sends.length === n, 'r04/after an uncertain write nothing more is written');
  await t.close();
}
// ---- ownership: one owner, idempotent close, one-shot handover, bounded close
{
  const { port, t, link } = await openOk();
  await handshake(link, port);
  await link.close('done', 2000);
  const a = t.close(); const b = t.close(); await Promise.all([a, b]);
  ok(a === b && port.cleared === 1, 'own/a second close returns the same pending close and does not repeat it');
  ok(port.closes === 1 && port.cleared >= 1 && port.log.indexOf('clearHandlers') < port.log.lastIndexOf('close'), 'own/close is idempotent and removes the handlers before closing');
  const h1 = link.handover(); const h2 = link.handover();
  ok(h1 === t && h2 === null, 'own/the transport is handed over exactly once and it is this transport');
  const w = await fails(() => t.sendFrame(PEER_HELLO)); ok(w !== null, 'own/no write after the close');
}
{
  const { port, t, link } = await openOk({ closeMode: 'hang' });
  const t0 = Date.now(); await t.close();
  ok(t.isUncertain() && Date.now() - t0 >= 2500 && Date.now() - t0 < 6000, 'own/a close that does not finish is bounded (3 s) and reported uncertain');
}
{
  const { port, t, link } = await openOk();
  await t.close(); await settle();
  ok(link.status() === 'failed' && port.closes === 1, 'own/closing the transport under a live link ends the link');
}
const acc = (t, n) => (typeof t[n] === 'function' ? t[n]() : -1);
const soon = (p, ms) => Promise.race([p, new Promise((r) => setTimeout(() => r('pending'), ms || 1500))]);
// ================= E-B.1 (mentor findings EB-M01 .. EB-M05) =================
const codeOf = (e) => (e && e.code) || (e ? 'other' : 'none');
// ---- EB-M01: close() racing a pending open()
{
  const port = fakePort({ connect: 'manual' }); const t = new PinnedTlsTransport(port, PIN, sha); const t0 = Date.now();
  const opening = t.open('10.0.2.2', 22000, 60000).then((l) => ({ link: l }), (e) => ({ err: e }));
  await settle();
  const closing = t.close();
  const r = await Promise.race([opening, new Promise((x) => setTimeout(() => x('pending'), 800))]);
  ok(r !== 'pending' && r.err && codeOf(r.err) === 'CLOSED' && Date.now() - t0 < 1000, 'm01/close releases a pending open at once with CLOSED (not after its 60 s deadline)');
  port.release.connect && port.release.connect(); await settle(); await soon(closing);
  ok(!port.log.includes('protocol') && !port.log.includes('cert'), 'm01/a late native connect completion does not continue the open (no protocol/certificate step after the close)');
  ok(!t.isVerified(), 'm01/a closed transport is never verified by a late completion');
  const w = await fails(() => t.sendFrame(PEER_HELLO)); ok(w !== null && port.sends.length === 0, 'm01/no write after the close');
  const again = await fails(() => t.open('10.0.2.2', 22000, 1000)); ok(again && codeOf(again) === 'DISPOSED', 'm01/a closed transport cannot be reopened');
}
{
  const port = fakePort({ cert: 'manual' }); const t = new PinnedTlsTransport(port, PIN, sha);
  const opening = t.open('10.0.2.2', 22000, 60000).then((l) => ({ link: l }), (e) => ({ err: e }));
  await settle(); await settle();
  const closing = t.close(); port.release.cert && port.release.cert();
  const r = await soon(opening); await soon(closing); await settle();
  ok(r.err && codeOf(r.err) === 'CLOSED' && r.link === undefined && !t.isVerified(), 'm01/a close during the certificate step yields no usable link');
}
{
  const port = fakePort({ connect: 'hang', onConnect: (p) => { setTimeout(() => p.handlers.e(undefined), 10); } }); const t = new PinnedTlsTransport(port, PIN, sha);
  const e = await fails(() => t.open('10.0.2.2', 22000, 60000)); const closed = t.close(); await closed;
  const again = await fails(() => t.open('10.0.2.2', 22000, 60000));
  ok(codeOf(e) === 'CONNECT_FAILED' && codeOf(again) === 'DISPOSED', 'm01/the first cause (socket error) is what open reports; the later close does not replace it');
}
{
  const port = fakePort({ connect: 'manual' }); const t = new PinnedTlsTransport(port, PIN, sha);
  const opening = t.open('10.0.2.2', 22000, 60000).then((l) => ({ link: l }), (e) => ({ err: e }));
  await settle(); port.handlers.c();               // socket closed first ...
  const closing = t.close();                        // ... then the owner closes
  const r = await soon(opening); await soon(closing);
  ok(r.err && codeOf(r.err) === 'CONNECT_FAILED', 'm01/a socket event before the owner close stays the reported cause');
}
{
  // the close lands in the gap between a finished native step and the continuation of open(): no further native call may start.
  // The microtask at which close() runs is varied (0..9 ticks after the connect completes) so that one of them is inside the gap.
  let violations = 0; let closedOpens = 0;
  for (let k = 0; k < 10; k++) {
    const port = fakePort({ connect: 'manual' }); let closedFlag = false;
    const protocol = port.protocol; port.protocol = async () => { if (closedFlag) violations++; return protocol(); };
    const cert = port.remoteCertificateDer; port.remoteCertificateDer = async () => { if (closedFlag) violations++; return cert(); };
    const t = new PinnedTlsTransport(port, PIN, sha);
    const opening = t.open('10.0.2.2', 22000, 60000).then((l) => ({ link: l }), (e) => ({ err: e }));
    await settle();
    port.release.connect();
    for (let i = 0; i < k; i++) await Promise.resolve();
    closedFlag = true; t.close();
    const r = await soon(opening, 800);
    if (r.err && codeOf(r.err) === 'CLOSED') closedOpens++;
    if (r.link) violations++;
    await settle();
  }
  ok(violations === 0 && closedOpens >= 1, 'm01/a close at any point between steps of open() starts no further native call and yields no link');
}
// ---- EB-M02: pending native operations are accounted for, whichever way the wait ended
{
  const port = fakePort({ connect: 'manual' }); const t = new PinnedTlsTransport(port, PIN, sha);
  const opening = t.open('10.0.2.2', 22000, 60000).then(() => 'opened', (e) => e);
  await settle();
  ok(acc(t, 'pendingNativeOps') === 1, 'm02/an outstanding native connect is counted');
  const closing = t.close(); await soon(opening);
  ok(acc(t, 'pendingNativeOps') === 1 && port.closes === 0, 'm02/the abandoned native connect stays counted and the socket is not closed underneath it');
  setTimeout(() => port.release.connect(), 150);
  const outcome = await soon(closing);
  ok(outcome === 'confirmed' && port.closes === 1 && acc(t, 'pendingNativeOps') === 0 && acc(t, 'lateNativeCompletions') === 1 && !t.isUncertain(),
    'm02/when the native call completes late the completion is observed, counted, and the socket is then closed');
}
{
  const port = fakePort({ connect: 'manual' }); const t = new PinnedTlsTransport(port, PIN, sha);
  const opening = t.open('10.0.2.2', 22000, 60000).then(() => 'opened', (e) => e);
  await settle(); const t0 = Date.now(); const outcome = await soon(t.close(), 8000); await soon(opening);
  ok(outcome === 'uncertain_skipped' && t.isUncertain() && port.closes === 0 && acc(t, 'pendingNativeOps') === 1 && Date.now() - t0 < 6000,
    'm02/a native call that never completes: bounded wait, outcome uncertain_skipped, quarantine signal, socket retained (never closed underneath)');
  port.release.connect(); await settle();
  ok(acc(t, 'lateNativeCompletions') === 1 && t.isUncertain(), 'm02/a very late completion is counted and does not clear the quarantine signal');
}
{
  const port = fakePort({ connect: 'hang' }); const t = new PinnedTlsTransport(port, PIN, sha);
  const e = await fails(() => t.open('10.0.2.2', 22000, 100));
  ok(codeOf(e) === 'CONNECT_TIMEOUT' && acc(t, 'pendingNativeOps') === 1, 'm02/a timed-out connect is still counted as outstanding (the timer ended the wait, not the operation)');
  await t.close();
}
{
  const port = fakePort({ connect: 'manual' }); const t = new PinnedTlsTransport(port, PIN, sha);
  const opening = t.open('10.0.2.2', 22000, 60000).then(() => 'opened', (e) => e);
  await settle(); port.handlers.e(undefined); await soon(opening);
  ok(acc(t, 'pendingNativeOps') === 1, 'm02/a socket event that ends the wait does not hide the outstanding connect');
  port.release.connect(); await settle(); await t.close();
  ok(acc(t, 'pendingNativeOps') === 0 && acc(t, 'lateNativeCompletions') === 1, 'm02/and its later completion is observed');
}
// ---- EB-M03: the result of the close
for (const [mode, want, uncertain] of [['ok', 'confirmed', false], ['reject', 'rejected', true], ['throw', 'rejected', true], ['hang', 'timeout', true]]) {
  const { port, t } = await openOk({ closeMode: mode });
  const outcome = await soon(t.close(), 8000); const again = await soon(t.close(), 8000);
  ok(outcome === want && again === want && acc(t, 'closeOutcome') === want && t.isUncertain() === uncertain && port.closes === 1,
    'm03/close with a ' + mode + ' native close: typed outcome ' + want + ', resource ' + (uncertain ? 'not confirmed released' : 'released') + ', idempotent');
}
{
  const t = new PinnedTlsTransport(fakePort(), new Uint8Array(3), sha); await fails(() => t.open('a', 1, 1));
  const outcome = await soon(t.close()); ok(outcome === 'not_opened' && !t.isUncertain(), 'm03/a transport that never opened reports not_opened and no native close');
}
// ---- EB-M04: an immutable snapshot of the pin
{
  const pin = new Uint8Array(PIN); const port = fakePort(); const t = new PinnedTlsTransport(port, pin, sha);
  pin.fill(0);                                                   // the caller reuses/wipes its buffer
  const link = await fails(() => t.open('10.0.2.2', 22000, 5000));
  ok(link === null && t.isVerified(), 'm04/the caller wiping its pin buffer does not change the transport (valid snapshot)');
  await t.close();
}
{
  const foreign = new Uint8Array(Buffer.from('foreign-cert'));
  const pin = new Uint8Array(PIN);
  const port = fakePort({ der: foreign, onConnect: () => { pin.set(createHash('sha256').update(foreign).digest()); } });   // attacker-controlled change while connecting
  const t = new PinnedTlsTransport(port, pin, sha);
  const e = await fails(() => t.open('10.0.2.2', 22000, 5000));
  ok(codeOf(e) === 'PIN_MISMATCH' && port.sends.length === 0, 'm04/changing the caller buffer during the connect cannot make a foreign certificate pass');
  await t.close();
}
// ---- EB-M05: bounded early-data buffer, checked before allocation, released at every terminal state
{
  let sliced = 0;
  class Spy extends Uint8Array { slice(...a) { sliced++; return super.slice(...a); } }
  const port = fakePort({ connect: 'manual' }); const t = new PinnedTlsTransport(port, PIN, sha);
  const opening = t.open('10.0.2.2', 22000, 60000).then(() => 'opened', (e) => e);
  await settle();
  port.handlers.m(new Uint8Array(1000000));                     // fits
  const before = sliced; port.handlers.m(new Spy(5 * 1024 * 1024));   // would exceed: must be refused WITHOUT copying
  ok(sliced === before, 'm05/an oversized message is refused before it is copied');
  ok(acc(t, 'heldEarlyBytes') === 0, 'm05/the held data is released when the limit ends the open');
  const e = await soon(opening); ok(codeOf(e) === 'CONNECT_FAILED', 'm05/the open ends with a redacted code');
  await t.close();
}
{
  const port = fakePort({ connect: 'manual' }); const t = new PinnedTlsTransport(port, PIN, sha);
  const opening = t.open('10.0.2.2', 22000, 60000).then(() => 'opened', (e) => e);
  await settle();
  for (let i = 0; i < 1000; i++) port.handlers.m(new Uint8Array(1));
  ok(acc(t, 'heldEarlyChunks') <= 256, 'm05/the number of held parts is bounded');
  const e = await soon(opening); ok(codeOf(e) === 'CONNECT_FAILED' && acc(t, 'heldEarlyChunks') === 0, 'm05/too many parts end the open and are released');
  await t.close();
}
{
  const port = fakePort({ connect: 'manual' }); const t = new PinnedTlsTransport(port, PIN, sha);
  const opening = t.open('10.0.2.2', 22000, 60000).then(() => 'opened', (e) => e);
  await settle(); port.handlers.m(new Uint8Array(500)); port.handlers.m(new Uint8Array(500));
  ok(acc(t, 'heldEarlyBytes') === 1000, 'm05/held bytes are counted');
  const closingNow = t.close();
  ok(acc(t, 'heldEarlyBytes') === 0 && acc(t, 'heldEarlyChunks') === 0, 'm05/the held data is released as soon as the owner closes (synchronously, not by the failing open)');
  await closingNow; await soon(opening);
  port.handlers.m(new Uint8Array(10)); ok(acc(t, 'heldEarlyBytes') === 0, 'm05/nothing is held after the close');
}
{
  const port = fakePort({ connect: 'manual' }); const t = new PinnedTlsTransport(port, PIN, sha);
  const opening = t.open('10.0.2.2', 22000, 60000).then(() => 'opened', (e) => e);
  await settle(); port.handlers.e(undefined);
  port.handlers.m(new Uint8Array(100));
  ok(acc(t, 'heldEarlyBytes') === 0, 'm05/nothing is held once a socket event has ended the open');
  await soon(opening); await t.close();
}
{
  const port = fakePort({ der: new Uint8Array(Buffer.from('other')), onConnect: (p) => { p.handlers.m(PEER_HELLO); } }); const t = new PinnedTlsTransport(port, PIN, sha);
  await fails(() => t.open('10.0.2.2', 22000, 5000));
  ok(acc(t, 'heldEarlyBytes') === 0, 'm05/held data is released when the pin check fails (never interpreted)');
  await t.close();
}
// ================= E-C entry gate: mentor findings EB-M07 .. EB-M09 =================
// ---- EB-M07: a native write is a native operation. close() must not close the socket underneath an unsettled write.
{
  const { port, t, link, o: opt } = await openOk(); await handshake(link, port);
  await link.send(0, new Uint8Array([1]), 2000); await settle();
  ok(acc(t, 'pendingNativeOps') === 0 && acc(t, 'lateNativeCompletions') === 0, 'm07/a write that completed is no longer counted, and it is not late');
  opt.sendMode = 'hang';
  const sent = link.send(0, new Uint8Array([2]), 60000).then(() => 'resolved', (e) => e); await settle();
  ok(acc(t, 'pendingNativeOps') === 1 && link.unsettledWrites() === 1, 'm07/an unsettled native write is counted by the transport as well as by the link');
  const closing = t.close(); await settle();
  ok(port.closes === 0, 'm07/close() does not close the socket while the write is unsettled');
  const o = await soon(sent, 500);
  ok(o !== 'pending' && o !== 'resolved' && o.category === 'uncertain' && link.status() === 'failed', 'm07/the link ends uncertain at once (the write may or may not have reached the peer)');
  setTimeout(() => port.sendResolvers.forEach((r) => r()), 150);
  const outcome = await soon(closing, 8000);
  ok(outcome === 'confirmed' && port.closes === 1 && acc(t, 'pendingNativeOps') === 0 && acc(t, 'lateNativeCompletions') === 1 && !t.isUncertain(),
    'm07/the late completion of the write is observed and counted, and only then is the socket closed (confirmed)');
  ok(link.lateCompletions() === 1 && link.unsettledWrites() === 0, 'm07/the link counts the same late completion (one mechanism, two views)');
}
{
  const { port, t, link, o: opt } = await openOk(); await handshake(link, port); opt.sendMode = 'hang';
  const sent = link.send(0, new Uint8Array([3]), 60000).catch((e) => e); await settle();
  const t0 = Date.now(); const outcome = await soon(t.close(), 8000); await sent;
  ok(outcome === 'uncertain_skipped' && t.isUncertain() && port.closes === 0 && acc(t, 'pendingNativeOps') === 1 && Date.now() - t0 < 6000,
    'm07/a write that never completes: bounded wait, uncertain_skipped, quarantine signal, socket retained (not closed underneath)');
  ok(link.unsettledWrites() === 1 && link.handover() === t, 'm07/the unsettled write stays visible to the owner after the handover');
  const n = port.sends.length; port.sendResolvers.forEach((r) => r()); await settle();
  ok(acc(t, 'lateNativeCompletions') === 1 && acc(t, 'pendingNativeOps') === 0 && t.isUncertain() && acc(t, 'closeOutcome') === 'uncertain_skipped',
    'm07/a very late write completion is counted and changes neither the outcome nor the quarantine signal');
  ok(port.sends.length === n && port.closes === 0, 'm07/the late completion starts no write and no close');
}
{
  const { port, t, link, o: opt } = await openOk(); await handshake(link, port); opt.sendMode = 'reject';
  await fails(() => link.send(0, new Uint8Array([4]), 2000)); await settle();
  ok(acc(t, 'pendingNativeOps') === 0, 'm07/a rejected write is settled (not outstanding)');
  ok((await soon(t.close(), 8000)) === 'confirmed' && port.closes === 1, 'm07/after a rejected write the socket is closed normally');
}
{
  const { port, t, link } = await openOk(); await handshake(link, port);
  port.send = () => { throw new Error('sync fault'); };
  await fails(() => link.send(0, new Uint8Array([5]), 2000)); await settle();
  ok(acc(t, 'pendingNativeOps') === 0, 'm07/a write the platform refused synchronously never became an outstanding operation');
  await t.close();
}
{
  const { port, t, link, o: opt } = await openOk(); await handshake(link, port); opt.sendMode = 'hang';
  const sent = link.send(0, new Uint8Array([6]), 60000).catch((e) => e); await settle();
  port.handlers.c(); await sent;                                     // the peer is gone while the write is unsettled
  const closing = t.close(); await settle();
  ok(port.closes === 0 && acc(t, 'pendingNativeOps') === 1, 'm07/after a socket event the owner still does not close under the unsettled write');
  port.sendResolvers.forEach((r) => r());
  ok((await soon(closing, 8000)) === 'confirmed' && acc(t, 'lateNativeCompletions') === 1, 'm07/the completion after the event is late and the close then confirms');
}
// ---- EB-M08: the native error event, whatever its shape, reaches the owner as a redacted typed cause
{
  const net = await import(pathToFileURL(join(temp, '__shim_net.ts')).href);
  const { NativeTlsPort } = M.NativeTlsPort;
  const shapes = [
    ['no event object', undefined, 'no_event'], ['a null event', null, 'no_event'], ['an event without code', {}, 'no_code'],
    ['a code of null', { code: null }, 'no_code'], ['a textual code', { code: '/data/secret 10.1.2.3' }, 'malformed'],
    ['a fractional code', { code: 1.5 }, 'malformed'], ['a NaN code', { code: NaN }, 'malformed'],
    ['a code that throws on read', { get code() { throw new Error('/secret'); } }, 'malformed'],
    ['a numeric code', { code: 2303501, message: 'connect to /data/x 10.1.2.3 failed' }, 'code=2303501'],
  ];
  for (const [label, ev, want] of shapes) {
    const np = new NativeTlsPort('ca', 'cert', 'key'); const got = [];
    np.setHandlers(() => { }, (k) => { got.push(k); }, () => { });
    await np.connect('10.0.2.2', 22000, 1000);
    const sock = net.sockets[net.sockets.length - 1];
    let threw = false; try { sock.h.error(ev); } catch (e) { threw = true; }
    ok(!threw && got.length === 1 && got[0] === want, 'm08/native error event with ' + label + ' reaches the owner as ' + want + ' (got ' + JSON.stringify(got) + ')');
  }
  {
    const np = new NativeTlsPort('ca', 'cert', 'key'); const got = []; const msgs = [];
    np.setHandlers((b) => { msgs.push(b); }, (k) => { got.push(k); }, () => { });
    await np.connect('10.0.2.2', 22000, 1000);
    const sock = net.sockets[net.sockets.length - 1];
    let threw = false; try { sock.h.message(undefined); sock.h.message({}); } catch (e) { threw = true; }
    ok(!threw && msgs.length === 0 && got.length === 2 && got[0] === 'malformed' && got[1] === 'malformed',
      'm08/a message event without data is not dropped silently: it reaches the owner as a malformed error (got ' + JSON.stringify(got) + ')');
    sock.h.message({ message: new Uint8Array([1, 2]).buffer });
    ok(msgs.length === 1 && msgs[0].length === 2, 'm08/a well-formed message is still delivered');
    // Native run live-emu-eb-1.27.2-20261208T210317: every message of the platform was reported 'malformed' by an `instanceof ArrayBuffer`
    // check. A buffer created in another realm is not `instanceof` this realm's ArrayBuffer; it must still be delivered.
    const { runInNewContext } = await import('node:vm');
    const foreign = runInNewContext('new Uint8Array([7, 8, 9]).buffer');
    ok(!(foreign instanceof ArrayBuffer), 'm08/fixture: the foreign-realm buffer is not instanceof ArrayBuffer');
    sock.h.message({ message: foreign });
    ok(msgs.length === 2 && msgs[1].length === 3 && msgs[1][2] === 9 && got.length === 2, 'm08/a message whose data is an ArrayBuffer of another realm is delivered, not reported malformed');
  }
  // end to end: NativeTlsPort under PinnedTlsTransport, an event without object after verification ends the link with a typed redacted cause
  {
    const np = new NativeTlsPort('ca', 'cert', 'key');
    np.remoteCertificateDer = async () => DER;
    const t = new PinnedTlsTransport(np, PIN, sha); const link = await t.open('10.0.2.2', 22000, 1000);
    const sock = net.sockets[net.sockets.length - 1];
    const waiting = link.handshake(OUR_HELLO, 60000).then(() => 'frame', (e) => e); await settle();
    sock.h.error(undefined);
    const r = await soon(waiting, 500);
    ok(r !== 'pending' && r !== 'frame' && r.category === 'peer_gone' && r.message.indexOf('no_event') >= 0, 'm08/end to end: an error event without object ends the link at once with the typed cause no_event');
    await t.close();
  }
}
// the transport accepts only the closed set of event kinds from its port; anything else is redacted to 'malformed'
{
  const { port, t, link } = await openOk(); await handshake(link, port);
  const waiting = link.next(60000).then(() => 'frame', (e) => e); await settle();
  port.handlers.e('/data/storage/el2/secret.pem 10.1.2.3');
  const r = await soon(waiting, 500);
  ok(r !== 'pending' && r !== 'frame' && !/secret|10\.1|\//.test(r.message) && r.message.indexOf('malformed') >= 0, 'm08/a port that reports a free-text error cause is redacted to malformed');
  await t.close();
}
{
  const { nativeErrorKind } = M.PinnedTlsTransport;
  ok(typeof nativeErrorKind === 'function', 'm08/the event classifier is one exported function');
  if (typeof nativeErrorKind === 'function') {
    ok(nativeErrorKind(undefined) === 'no_code' && nativeErrorKind(null) === 'no_code' && nativeErrorKind(7) === 'code=7' && nativeErrorKind(-1) === 'code=-1' &&
      nativeErrorKind('7') === 'malformed' && nativeErrorKind(2 ** 40) === 'malformed' && nativeErrorKind(Infinity) === 'malformed', 'm08/classifier: number, missing, text, out of range');
  }
}
// ---- EB-M09: the close outcome is a closed set (the type is checked by the ArkTS compiler; here the runtime values)
{
  const { CLOSE_OUTCOMES } = M.PinnedTlsTransport;
  ok(Array.isArray(CLOSE_OUTCOMES) && CLOSE_OUTCOMES.length === 5 && ['confirmed', 'rejected', 'timeout', 'uncertain_skipped', 'not_opened'].every((x) => CLOSE_OUTCOMES.indexOf(x) >= 0),
    'm09/the five close outcomes are one list (read-only for the compiler)');
  const fresh = new PinnedTlsTransport(fakePort(), PIN, sha);
  ok(acc(fresh, 'closeOutcome') === undefined, 'm09/before a close there is no outcome (undefined, not an empty string outside the set)');
}
// D2-D: real NativeTlsPort, delayed native bind; no connect after owner cancellation.
{
 const net=await import(pathToFileURL(join(temp,'__shim_net.ts')).href),np=new M.NativeTlsPort.NativeTlsPort('ca','cert','key');
 const sock=net.sockets[net.sockets.length-1];let release,cancelled=false,connects=0;
 sock.bind=async()=>await new Promise(r=>{release=r});sock.connect=async()=>{connects++};
 const p=np.connect('10.0.2.2',22000,1000,()=>!cancelled).catch(()=>{});await settle();cancelled=true;release();await p;
 ok(connects===0,'D2-D bind cancellation blocks native connect');
}
// D2-D: the real port stops between independently awaited certificate operations.
for (const stage of ['remote','parse']) {
 const net=await import(pathToFileURL(join(temp,'__shim_net.ts')).href),np=new M.NativeTlsPort.NativeTlsPort('ca','cert','key'),sock=net.sockets[net.sockets.length-1];
 let cancelled=false,release,started=false,parses=0,encodes=0;
 sock.getRemoteCertificate=async()=>{if(stage==='remote'){started=true;await new Promise(r=>release=r)}return {data:new Uint8Array([1])}};
 globalThis.__d2dCert=async()=>{parses++;if(stage==='parse'){started=true;await new Promise(r=>release=r)}return {async getEncoded(){encodes++;return {data:new Uint8Array([1])}}}};
 const p=np.remoteCertificateDer(()=>!cancelled).then(()=>false,()=>true);while(!started)await settle();cancelled=true;release();
 ok(await p && encodes===0 && (stage!=='remote'||parses===0),'D2-D certificate cancellation '+stage);
}
{
 const net=await import(pathToFileURL(join(temp,'__shim_net.ts')).href),np=new M.NativeTlsPort.NativeTlsPort('ca','cert','key'),sock=net.sockets[net.sockets.length-1];
 let release,cancelled=false,protocol=0,started=false;sock.connect=async()=>{started=true;await new Promise(r=>release=r)};sock.getProtocol=async()=>{protocol++;return 'TLSv1.3'};
 const t=new PinnedTlsTransport(np,PIN,sha),p=t.open('10.0.2.2',22000,1000,undefined,()=>!cancelled).then(()=>false,()=>true);while(!started)await settle();cancelled=true;release();
 ok(await p && protocol===0,'D2-D cancelled native connect did not advance to TLS protocol');ok(await t.close()==='confirmed','D2-D cancelled connect close confirmed');
}
{
 const kit=await import(pathToFileURL(join(temp,'__shim_crypto.ts')).href);let release,started=false,cancelled=false,digests=0;
 kit.cryptoFramework.createMd=()=>({async update(){started=true;await new Promise(r=>release=r)},async digest(){digests++;return {data:new Uint8Array(32)}}});
 const p=M.NativeTlsPort.nativeSha256(new Uint8Array([1]),()=>!cancelled).then(()=>false,()=>true);while(!started)await settle();cancelled=true;release();
 ok(await p&&digests===0,'D2-D cancelled digest update stops native digest');
}
{
 let release,started=false;const port=fakePort(),t=new PinnedTlsTransport(port,PIN,async()=>{started=true;return await new Promise(r=>release=r)});
 const opening=t.open('10.0.2.2',22000,1000).catch(()=>{});while(!started)await settle();
 const outcome=await t.close();ok(outcome==='uncertain_skipped' && t.pendingNativeOps()===1,'D2-D pending digest cannot be treated as closed');
 release(PIN);await opening;
}
await settle();
ok(unhandled === 0, 'no unhandled rejection');
async function handshake(link, port) { const p = link.handshake(OUR_HELLO, 2000); await settle(); port.handlers.m(PEER_HELLO); await p; }
console.log('H013.2 E-B transport (host): passed=' + passed + ' failed=' + failures.length);
for (const f of failures) console.log('  FAIL', f);
process.exit(failures.length ? 1 : 0);
