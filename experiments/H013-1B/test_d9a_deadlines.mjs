// Host checks of H013.2 E-D, contract D9a (deadlines) over the real ArkTS sources of Deadline, PeerLink and PinnedTlsTransport.
// The monotonic clock is a fake that the test moves; the JS timers are a controlled scheduler that can deliver a timer on time,
// deliver it EARLY, or LOSE it (TIMING-01). The native socket and the link transport are fakes. NOT a proof of native behaviour.
// usage: node experiments/H013-1B/test_d9a_deadlines.mjs     (H013_CORE_SOURCE_DIR=<dir> is used by the mutation check)
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { pathToFileURL, fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));
const repo = resolve(here, '../..');
const coreDir = process.env.H013_CORE_SOURCE_DIR ? resolve(process.env.H013_CORE_SOURCE_DIR) : join(repo, 'app/core/src/main/ets');
const temp = mkdtempSync(join(tmpdir(), 'h013-d9a-'));
let unhandled = 0;
process.on('unhandledRejection', () => { unhandled++; });

const FILES = {
  BepCodec: join(coreDir, 'BepCodec.ets'), CoreLog: join(coreDir, 'CoreLog.ets'), Lz4: join(coreDir, 'outbound/Lz4.ets'),
  Wire: join(coreDir, 'outbound/Wire.ets'), FrameRules: join(coreDir, 'outbound/FrameRules.ets'),
  Deadline: join(coreDir, 'outbound/Deadline.ets'), MonoTime: join(coreDir, 'outbound/MonoTime.ets'),
  PeerLink: join(coreDir, 'outbound/PeerLink.ets'), PinnedTlsTransport: join(coreDir, 'outbound/PinnedTlsTransport.ets'),
};
const KITS = { '@kit.ArkTS': '__shim_arkts', '@kit.BasicServicesKit': '__shim_basics' };
writeFileSync(join(temp, '__shim_arkts.ts'), [
  'export const util = {',
  '  TextEncoder: class { encodeInto(s) { return new globalThis.TextEncoder().encode(s); } },',
  '  TextDecoder: { create(encoding, options) { const d = new globalThis.TextDecoder(encoding, options);',
  '    return { decodeToString(data) { return d.decode(data); } }; } },', '};', ''].join('\n'));
writeFileSync(join(temp, '__shim_basics.ts'), [
  'export class BusinessError extends Error { code = 0; }',
  'export const systemDateTime = { TimeType: { STARTUP: 0, ACTIVE: 1 },',
  '  getUptime(t, ns) { const ms = performance.now(); return ns ? Math.round(ms * 1e6) : Math.round(ms); } };', ''].join('\n'));
const sources = {};
for (const [n, p] of Object.entries(FILES)) { try { sources[n] = readFileSync(p, 'utf8'); } catch (e) { console.log('H013.2 D9a (host): MODULE MISSING ' + n); process.exit(1); } }
function exportsOf(src) { const t = new Set(); for (const m of src.matchAll(/export\s+(interface|type)\s+([A-Za-z0-9_]+)/g)) t.add(m[2]); return t; }
function transform(name, src) {
  const out = src.replace(/import\s*\{([^}]*)\}\s*from\s*'([^']+)';/g, (full, names, spec) => {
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
const { helloFrame, frame } = M.BepCodec;
const { Deadline, DeadlineTimer } = M.Deadline;
const { PeerLink, PeerLinkError } = M.PeerLink;
const { PinnedTlsTransport, PinnedOpenError } = M.PinnedTlsTransport;

let passed = 0; const failures = [];
function ok(c, l) { if (c) passed++; else failures.push(l); }
const realSetTimeout = globalThis.setTimeout; const realClearTimeout = globalThis.clearTimeout; const realDateNow = Date.now;
const flush = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };

// ---- the controlled world: a fake monotonic clock and a timer scheduler tied to it
function world(start = 1000) {
  const w = { t: start, bad: false, timers: new Map(), id: 1, fired: 0 };
  w.clock = { now: () => (w.bad ? NaN : w.t) };
  w.install = () => {
    globalThis.setTimeout = (fn, ms) => { const id = w.id++; w.timers.set(id, { fn, due: w.t + (ms || 0) }); return id; };
    globalThis.clearTimeout = (id) => { w.timers.delete(id); };
  };
  w.restore = () => { globalThis.setTimeout = realSetTimeout; globalThis.clearTimeout = realClearTimeout; Date.now = realDateNow; };
  // deliver every timer that is due by the fake clock (on time)
  w.runDue = () => { for (const [id, x] of [...w.timers]) { if (x.due <= w.t && w.timers.has(id)) { w.timers.delete(id); w.fired++; x.fn(); } } };
  // deliver every pending timer NOW, whatever the clock says (an early wake)
  w.fireAllEarly = () => { for (const [id, x] of [...w.timers]) { if (w.timers.has(id)) { w.timers.delete(id); w.fired++; x.fn(); } } };
  // a lost timer: never delivered
  w.lose = () => { w.timers.clear(); };
  return w;
}
let scenario = 0;
async function inWorld(fn) { const w = world(); w.install(); scenario++; try { const r = await Promise.race([fn(w).then(() => 'done'), new Promise((res) => realSetTimeout(() => res('hung'), 3000))]); if (r === 'hung') failures.push('scenario ' + scenario + ' hung'); } catch (e) { failures.push('scenario ' + scenario + ' threw: ' + e.message); } finally { w.restore(); } }

// a link transport whose writes the test completes (mode 'auto' completes at once)
function linkTransport() {
  const tr = { mode: 'auto', sends: [], pending: [] };
  tr.sendFrame = (bytes) => {
    tr.sends.push(bytes);
    if (tr.mode === 'auto') return Promise.resolve();
    return new Promise((res, rej) => { tr.pending.push({ res, rej }); });
  };
  tr.resolveAll = () => { const p = tr.pending; tr.pending = []; for (const x of p) x.res(); };
  tr.rejectAll = () => { const p = tr.pending; tr.pending = []; for (const x of p) x.rej(new Error('code=5')); };
  return tr;
}
const OUR_HELLO = { deviceName: 'h', clientName: 'harmony-sync', clientVersion: '0.0.1' };
const PEER_HELLO = helloFrame({ deviceName: 'peer', clientName: 'syncthing', clientVersion: 'v2.1.2' });
async function established(w) {
  const tr = linkTransport();
  const link = new PeerLink(tr, undefined, w.clock);
  const h = link.handshake(OUR_HELLO, 10000);
  await flush(); link.push(PEER_HELLO); await h;
  return { tr, link };
}
async function outcome(p) { try { await p; return { ok: true }; } catch (e) { return { ok: false, e }; } }

// ---- Deadline itself
await inWorld(async (w) => {
  const d = new Deadline(w.clock, 100);
  ok(d.remaining() === 100 && !d.expired(), 'd9a/deadline is absolute: 100 ms left at the start');
  w.t += 99; ok(d.remaining() === 1, 'd9a/one ms before the deadline it is still live');
  w.t += 1; ok(d.expired() && d.why() === 'deadline', 'd9a/at the deadline instant it is expired (at or after = late)');
  w.t -= 50; ok(d.expired(), 'd9a/an expired deadline never becomes live again, not even when the clock goes back');
  ok(d.why() === 'deadline', 'd9a/the first cause of an expired deadline is never replaced (a later regression does not rewrite it)');
  const r = new Deadline(w.clock, 100); w.t -= 1;
  ok(r.expired() && r.why() === 'clock_regressed', 'd9a/a clock that goes backwards ends the deadline (fail-closed)');
  w.bad = true; const n = new Deadline(w.clock, 100);
  ok(n.expired() && n.why() === 'clock_invalid', 'd9a/a clock that is not finite at the start is refused');
  const n2 = new Deadline(w.clock, 100); w.bad = false;   // the clock recovers before the deadline is ever checked
  ok(n2.expired() && n2.remaining() === 0 && n2.why() === 'clock_invalid', 'd9a/a deadline started on an invalid clock stays refused when the clock recovers');
  w.bad = true;
  w.bad = false; const m = new Deadline(w.clock, 100); w.bad = true;
  ok(m.expired() && m.why() === 'clock_invalid', 'd9a/a clock that becomes invalid ends the deadline'); w.bad = false;
  for (const ms of [0, -1, NaN, Infinity, 86400001]) { ok(new Deadline(w.clock, ms).expired(), 'd9a/duration ' + ms + ' is refused'); }
  const thrower = new Deadline({ now: () => { throw new Error('x'); } }, 100);
  ok(thrower.expired() && thrower.why() === 'clock_invalid', 'd9a/a clock that throws is a clock fault, not an exception');
  // the wall clock decides nothing
  const wall = new Deadline(w.clock, 100); Date.now = () => realDateNow() + 3600000;
  ok(!wall.expired(), 'd9a/a wall-clock jump of one hour does not expire a monotonic deadline'); Date.now = realDateNow;
  // DeadlineTimer: early wake re-armed, poke decides from the clock, lost timer + poke
  let fired = 0; const dt = new DeadlineTimer(new Deadline(w.clock, 100), () => { fired++; }); dt.start();
  w.t += 97; w.fireAllEarly();
  ok(fired === 0 && dt.earlyWakes() === 1 && w.timers.size === 1, 'd9a/a timer that fires 3 ms early is re-armed for the remainder');
  w.t += 3; w.runDue(); ok(fired === 1 && dt.isDone(), 'd9a/the re-armed timer expires at the deadline');
  let f2 = 0; const lost = new DeadlineTimer(new Deadline(w.clock, 100), () => { f2++; }); lost.start(); w.lose();
  w.t += 500; ok(f2 === 0, 'precondition: a lost timer decides nothing by itself');
  lost.poke(); lost.poke(); ok(f2 === 1, 'd9a/any other event (poke) expires an overdue deadline exactly once');
  let f3 = 0; const c = new DeadlineTimer(new Deadline(w.clock, 100), () => { f3++; }); c.start(); c.cancel(); w.t += 500; c.poke(); w.runDue();
  ok(f3 === 0, 'd9a/a cancelled wake source never fires');
  let f4 = 0; const thr = new DeadlineTimer(new Deadline(w.clock, 1), () => { f4++; throw new Error('boom'); }); thr.start(); w.t += 2;
  let threw = false; try { thr.poke(); } catch (e) { threw = true; } ok(!threw && f4 === 1, 'd9a/an expiry handler that throws does not escape');
});

// ---- PeerLink: a write that completes after its deadline while the timer is lost is late, never a success (R-D10 host part)
await inWorld(async (w) => {
  const { tr, link } = await established(w);
  tr.mode = 'manual';
  const p = outcome(link.send(0, new Uint8Array([1, 2, 3]), 3000)); await flush();
  w.lose(); w.t += 3500; tr.resolveAll(); const r = await p;
  ok(!r.ok && r.e instanceof PeerLinkError && r.e.category === 'uncertain', 'r-d10/late write success with a lost timer -> uncertain, not success');
  ok(link.status() === 'failed', 'r-d10/the link is failed (terminal) after a late completion');
  ok(link.lateCompletions() === 1, 'r-d10/the late completion is counted (' + link.lateCompletions() + ')');
  const before = tr.sends.length; tr.mode = 'auto';
  const again = await outcome(link.send(0, new Uint8Array([4]), 3000));
  ok(!again.ok && tr.sends.length === before, 'r-d10/no I/O after the terminal state');
  ok(link.status() === 'failed', 'r-d10/a terminal state is never restored');
});
await inWorld(async (w) => {
  const { tr, link } = await established(w);
  tr.mode = 'manual';
  const p = outcome(link.send(0, new Uint8Array([1]), 3000)); await flush();
  w.lose(); w.t += 3500; tr.rejectAll(); const r = await p;
  ok(!r.ok && r.e.category === 'uncertain' && link.status() === 'failed', 'r-d10/late write error with a lost timer -> uncertain');
});
// early timer wake: re-armed, never an early expiry
await inWorld(async (w) => {
  const { tr, link } = await established(w);
  tr.mode = 'manual';
  let settled = false;
  const p = outcome(link.send(0, new Uint8Array([1]), 3000)).then((x) => { settled = true; return x; }); await flush();
  w.t += 2999; w.fireAllEarly(); await flush();
  ok(!settled && link.status() !== 'failed', 'd9a/a timer that fires 1 ms before the deadline does not expire the write');
  w.t += 1; w.runDue(); const r = await p;
  ok(!r.ok && r.e.category === 'uncertain' && /send deadline/.test(r.e.message), 'd9a/the re-armed timer expires the write at the deadline');
  tr.resolveAll(); await flush();
  ok(link.lateCompletions() === 1 && link.status() === 'failed', 'd9a/the completion after expiry is only counted');
});
// a write that completes on time stays a success
await inWorld(async (w) => {
  const { tr, link } = await established(w);
  tr.mode = 'manual';
  const p = outcome(link.send(0, new Uint8Array([1]), 3000)); await flush();
  w.t += 2999; tr.resolveAll(); const r = await p;
  ok(r.ok && link.status() !== 'failed' && link.lateCompletions() === 0, 'd9a/a completion before the deadline is on time');
});
// clock regression and invalid clock: refusal
await inWorld(async (w) => {
  const { tr, link } = await established(w);
  tr.mode = 'manual';
  const p = outcome(link.send(0, new Uint8Array([1]), 3000)); await flush();
  w.t -= 5; link.checkDeadlines(); const r = await p;
  ok(!r.ok && r.e.category === 'uncertain' && /clock_regressed/.test(r.e.message), 'd9a/a clock regression during a write ends it as uncertain');
});
await inWorld(async (w) => {
  const { tr, link } = await established(w);
  const before = tr.sends.length;
  w.bad = true; const r = await outcome(link.send(0, new Uint8Array([1]), 3000));
  ok(!r.ok && tr.sends.length === before, 'd9a/an invalid clock refuses a write before the transport is called');
});
// a wall-clock jump changes nothing
await inWorld(async (w) => {
  const { tr, link } = await established(w);
  tr.mode = 'manual';
  Date.now = () => realDateNow() + 3600000;
  const p = outcome(link.send(0, new Uint8Array([1]), 3000)); await flush();
  link.checkDeadlines(); w.runDue(); await flush();
  ok(link.status() !== 'failed', 'd9a/a wall-clock jump forward does not expire a write');
  Date.now = () => realDateNow() - 3600000; link.checkDeadlines(); await flush();
  ok(link.status() !== 'failed', 'd9a/a wall-clock jump back does not expire a write');
  tr.resolveAll(); const r = await p; ok(r.ok, 'd9a/the write completes on time despite the wall-clock jumps');
});
// reads: input after the deadline with a lost timer is not delivered; checkDeadlines wakes an overdue read
await inWorld(async (w) => {
  const { link } = await established(w);
  const p = outcome(link.next(1000)); await flush();
  w.lose(); w.t += 2000; link.push(frame(0, new Uint8Array(0))); const r = await p;
  ok(!r.ok && r.e instanceof PeerLinkError && r.e.category === 'timeout', 'd9a/input that arrives after the read deadline (lost timer) -> timeout');
});
await inWorld(async (w) => {
  const { link } = await established(w);
  const p = outcome(link.next(1000)); await flush();
  w.lose(); w.t += 1500; link.checkDeadlines(); const r = await p;
  ok(!r.ok && r.e.category === 'timeout', 'd9b/a supplementary wake (checkDeadlines) ends an overdue read whose timer was lost');
});
await inWorld(async (w) => {
  const { link } = await established(w);
  const p = outcome(link.next(1000)); await flush();
  w.t += 999; w.fireAllEarly(); await flush(); link.push(frame(0, new Uint8Array(0))); const r = await p;
  ok(r.ok, 'd9a/an early timer wake does not end a read; input before the deadline is delivered');
});
// handshake: a Hello after the deadline (lost timer) fails the link
await inWorld(async (w) => {
  const tr = linkTransport(); const link = new PeerLink(tr, undefined, w.clock);
  const h = outcome(link.handshake(OUR_HELLO, 2000)); await flush();
  w.lose(); w.t += 2500; link.push(PEER_HELLO); const r = await h;
  ok(!r.ok && link.status() === 'failed', 'd9a/a Hello after the handshake deadline (lost timer) fails the link, never establishes it');
});
await inWorld(async (w) => {
  const tr = linkTransport(); tr.mode = 'manual'; const link = new PeerLink(tr, undefined, w.clock);
  const h = outcome(link.handshake(OUR_HELLO, 2000)); await flush();
  w.lose(); w.t += 2500; tr.resolveAll(); link.push(PEER_HELLO); const r = await h;
  ok(!r.ok && link.status() === 'failed' && link.lateCompletions() === 1, 'd9a/our Hello written after the handshake deadline is late');
});
// close: our Close written after the deadline (lost timer) never becomes a confirmed close
await inWorld(async (w) => {
  const { tr, link } = await established(w);
  tr.mode = 'manual';
  const c = outcome(link.close('bye', 1000)); await flush();
  w.lose(); w.t += 1500; tr.resolveAll(); const r = await c;
  ok(!r.ok && link.status() === 'failed', 'd9a/a Close completed after its deadline is not closed but failed/uncertain');
});

// ---- PinnedTlsTransport
const DER = new Uint8Array(Buffer.from('fake-der-certificate-bytes'));
const PIN = new Uint8Array(createHash('sha256').update(DER).digest());
const sha = async (d) => new Uint8Array(createHash('sha256').update(d).digest());
function fakePort(o = {}) {
  const p = { closes: 0, sends: 0, sendResolvers: [], release: {} };
  p.setHandlers = (m, e, c) => { p.handlers = { m, e, c }; };
  p.clearHandlers = () => { };
  p.connect = () => (o.connect === 'manual' ? new Promise((r) => { p.release.connect = r; }) : Promise.resolve());
  p.protocol = async () => 'TLSv1.3';
  p.remoteCertificateDer = async () => DER;
  p.send = () => { p.sends++; if (o.send === 'hang') return new Promise((r) => { p.sendResolvers.push(r); }); return Promise.resolve(); };
  p.close = () => { p.closes++; if (o.close === 'manual') return new Promise((r) => { p.release.close = r; }); return Promise.resolve(); };
  return p;
}
await inWorld(async (w) => {
  const port = fakePort({ connect: 'manual' }); const t = new PinnedTlsTransport(port, PIN, sha, w.clock);
  const o = outcome(t.open('10.0.2.2', 22000, 1000)); await flush();
  w.lose(); w.t += 5000; port.release.connect(); const r = await o;
  ok(!r.ok && r.e instanceof PinnedOpenError && r.e.code === 'CONNECT_TIMEOUT', 'd9a/connect completed after its deadline (lost timer) is a timeout, not a connection (' + (r.ok ? 'ok' : r.e.code) + ')');
  ok(t.lateNativeCompletions() === 1 && t.pendingNativeOps() === 0, 'd9a/the late connect completion is counted');
});
await inWorld(async (w) => {
  const port = fakePort({ connect: 'manual' }); const t = new PinnedTlsTransport(port, PIN, sha, w.clock);
  let settled = false;
  const o = outcome(t.open('10.0.2.2', 22000, 1000)).then((x) => { settled = true; return x; }); await flush();
  w.t += 2999; w.fireAllEarly(); await flush();
  ok(!settled, 'd9a/an early guard timer does not end the connect wait');
  port.release.connect(); const r = await o; ok(r.ok, 'd9a/connect completed before the deadline opens the link');
  await t.close();
});
async function pinnedLink(w, o) {
  const later = o.send; o.send = undefined;          // our Hello is written normally; the mode applies from the first send() on
  const port = fakePort(o); const t = new PinnedTlsTransport(port, PIN, sha, w.clock);
  const link = await t.open('10.0.2.2', 22000, 1000);
  const h = link.handshake(OUR_HELLO, 10000); await flush(); port.handlers.m(PEER_HELLO); await h;
  o.send = later;
  return { port, t, link };
}
await inWorld(async (w) => {
  const { port, t } = await pinnedLink(w, { close: 'manual' });
  const c = t.close(); await flush();
  w.lose(); w.t += 4000; port.release.close(); const r = await c;
  ok(r === 'timeout' && t.isUncertain(), 'd9a/a platform close confirmed after its deadline (lost timer) is timeout, never confirmed (' + r + ')');
});
await inWorld(async (w) => {
  const { port, t, link } = await pinnedLink(w, { send: 'hang' });
  const s = outcome(link.send(0, new Uint8Array([1]), 1000)); await flush();
  const c = t.close(); await flush();
  w.lose(); w.t += 4000; t.checkDeadlines(); const r = await c;
  ok(r === 'uncertain_skipped' && port.closes === 0, 'd9a/unsettled write + lost timer + supplementary wake -> uncertain_skipped, socket NOT closed');
  for (const res of port.sendResolvers) res(); await flush(); await s;
  ok(port.closes === 0 && t.lateNativeCompletions() >= 1, 'd9a/the write settling later does not close the socket; it is counted late');
});
await inWorld(async (w) => {
  const { port, t, link } = await pinnedLink(w, { send: 'hang' });
  const s = outcome(link.send(0, new Uint8Array([1]), 10000)); await flush();
  const c = t.close(); await flush();
  w.lose(); w.t += 3500; for (const res of port.sendResolvers) res(); const r = await c; await s;
  ok(r === 'uncertain_skipped' && port.closes === 0, 'd9a/a write that settles only after the idle wait deadline (lost timer) -> uncertain_skipped, socket not closed (' + r + ')');
});
await inWorld(async (w) => {
  const { port, t, link } = await pinnedLink(w, { send: 'hang' });
  const s = outcome(link.send(0, new Uint8Array([1]), 10000)); await flush();
  const c = t.close(); await flush();
  w.t += 1000; for (const res of port.sendResolvers) res(); const r = await c; await s;
  ok(r === 'confirmed' && port.closes === 1, 'd9a/a write that settles within the idle wait lets the close proceed (' + r + ')');
});

await inWorld(async (w) => {
  const { t, link } = await pinnedLink(w, {});
  const p = outcome(link.next(1000)); await flush();
  w.lose(); w.t += 1500; t.checkDeadlines(); const r = await p;
  ok(!r.ok && r.e.category === 'timeout', 'd9b/the transport forwards a supplementary wake to its link (overdue read ends)');
  await t.close();
});
await flush();
ok(unhandled === 0, 'no unhandled rejection (' + unhandled + ')');
const total = passed + failures.length;
for (const f of failures) console.log('FAIL ' + f);
console.log('H013.2 E-D D9a deadlines (host): ' + passed + '/' + total + ' checks passed');
process.exit(failures.length === 0 ? 0 : 1);
