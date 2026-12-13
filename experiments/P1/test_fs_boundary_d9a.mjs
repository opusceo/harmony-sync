// H013.2 P1, task 5: FsBoundary budgets on D9a (absolute instants of the monotonic clock), host checks over the real ArkTS source.
// Every scenario loads its own copy of the modules (FsBoundary keeps the process-wide OVERDUE state in static fields; a fresh copy
// stands for a fresh process). The clock is a fake MonoClock injected with FsBoundary.useClock (host tests only). File IO is not
// used: the native operation is a controllable promise. Host adaptation, NOT native behaviour.
// usage: node experiments/P1/test_fs_boundary_d9a.mjs   (H013_CORE_SOURCE_DIR=<ets dir> for the RED run and the mutation check)
import { mkdtempSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { loadModules } from '../H013-1D/outbound_host_env.mjs';

const here = fileURLToPath(new URL('.', import.meta.url));
const repo = resolve(here, '../..');
const coreDir = process.env.H013_CORE_SOURCE_DIR ? resolve(process.env.H013_CORE_SOURCE_DIR) : join(repo, 'app/core/src/main/ets');
let unhandled = 0;
process.on('unhandledRejection', () => { unhandled++; });

async function fresh() {
  const temp = mkdtempSync(join(tmpdir(), 'p1-fs-'));
  const files = { FsBoundary: join(coreDir, 'FsBoundary.ets'), CoreLog: join(coreDir, 'CoreLog.ets'),
    Deadline: join(coreDir, 'outbound', 'Deadline.ets'), MonoTime: join(coreDir, 'outbound', 'MonoTime.ets') };
  const M = await loadModules(temp, files);
  const { FsBoundary, FsLimits, FsTimeoutError, FsUncertainError } = M.FsBoundary;
  const clock = { t: 1000, now() { if (typeof this.t === 'function') return this.t(); return this.t; } };
  FsBoundary.useClock(clock);
  const fs = new FsBoundary(new FsLimits(10000, 10000, 10000));
  return { FsBoundary, FsLimits, FsTimeoutError, FsUncertainError, clock, fs, corefile: M.__corefile };
}
function gate() { let resolve, reject; const p = new Promise((a, b) => { resolve = a; reject = b; }); return { p, resolve, reject }; }
const tick = () => new Promise((r) => setImmediate(r));
async function outcome(p) { try { return { ok: true, value: await p }; } catch (e) { return { ok: false, error: e }; } }

const results = [];
async function check(name, fn) {
  try { await fn(); results.push({ name, ok: true }); console.log('PASS ' + name); }
  catch (e) { results.push({ name, ok: false }); console.log('FAIL ' + name + ' :: ' + ((e && e.message) || e)); }
}
function ok(cond, msg) { if (!cond) throw new Error(msg); }

await check('F1 a completion before the deadline resolves; no overdue', async () => {
  const f = await fresh(); const g = gate();
  const run = f.fs.run('read', () => g.p);
  f.clock.t = 1000 + 9999; g.resolve(42);
  const r = await outcome(run);
  ok(r.ok && r.value === 42, 'expected 42, got ' + JSON.stringify(r));
  ok(!f.FsBoundary.hasOverdue(), 'overdue after an on-time completion');
});

await check('F2 lost timer: a completion observed at or after the deadline is late (FsTimeoutError, OVERDUE), never on time', async () => {
  const f = await fresh(); const g = gate(); let late = null;
  const run = f.fs.run('read', () => g.p, (v) => { late = v; });
  f.clock.t = 1000 + 10000; g.resolve(7);
  const r = await outcome(run);
  ok(!r.ok && r.error instanceof f.FsTimeoutError, 'a late completion was delivered as on time: ' + JSON.stringify(r.ok ? r.value : String(r.error)));
  ok(f.FsBoundary.hasOverdue(), 'no OVERDUE after a late completion');
  await tick();
  ok(late === 7, 'the late value was not handed to onLate (a late handle would leak): ' + late);
  ok(f.FsBoundary.timeouts()[0].lateOutcome === 'ok', 'lateOutcome ' + f.FsBoundary.timeouts()[0].lateOutcome);
});

await check('F3 hasOverdue() decides a running operation from the clock even when its timer never fires', async () => {
  const f = await fresh(); const g = gate();
  const run = f.fs.run('fsync', () => g.p);
  ok(!f.FsBoundary.hasOverdue(), 'overdue too early');
  f.clock.t = 1000 + 10001;
  ok(f.FsBoundary.hasOverdue(), 'hasOverdue() did not decide the passed deadline');
  const r = await outcome(run);
  ok(!r.ok && r.error instanceof f.FsTimeoutError, 'the running operation was not rejected as timed out');
});

await check('F4 a late completion never lifts the uncertainty and never lets the next operation start', async () => {
  const f = await fresh(); const g = gate();
  const run = f.fs.run('write', () => g.p);
  f.clock.t = 1000 + 20000;
  ok(f.FsBoundary.hasOverdue(), 'not overdue');
  await outcome(run);
  g.resolve(undefined); await tick(); await tick();
  ok(f.FsBoundary.hasOverdue(), 'a late success lifted OVERDUE');
  ok(f.FsBoundary.timeouts().length === 1, 'timeouts ' + f.FsBoundary.timeouts().length);
  let started = false;
  const r = await outcome(f.fs.run('read', async () => { started = true; return 1; }));
  ok(!r.ok && r.error instanceof f.FsUncertainError && !started, 'an operation started after OVERDUE');
});

await check('F5 a late failure is recorded as late and keeps OVERDUE', async () => {
  const f = await fresh(); const g = gate();
  const run = f.fs.run('rename', () => g.p);
  f.clock.t = 1000 + 10000;
  ok(f.FsBoundary.hasOverdue(), 'not overdue');
  await outcome(run);
  g.reject(new Error('native failure')); await tick(); await tick();
  ok(f.FsBoundary.timeouts()[0].lateOutcome === 'error', 'lateOutcome ' + f.FsBoundary.timeouts()[0].lateOutcome);
  ok(f.FsBoundary.hasOverdue(), 'a late failure lifted OVERDUE');
});

await check('F6 a clock fault before the start: the operation is refused, never started, OVERDUE', async () => {
  const f = await fresh(); let started = false;
  f.clock.t = NaN;
  const r = await outcome(f.fs.run('open', async () => { started = true; return 1; }));
  ok(!r.ok && !started, 'the native operation started although its budget could not be measured');
  ok(f.FsBoundary.hasOverdue(), 'no OVERDUE after a clock fault');
});

await check('F7 a clock that goes backwards during the operation ends it as late', async () => {
  const f = await fresh(); const g = gate();
  const run = f.fs.run('read', () => g.p);
  f.clock.t = 500; g.resolve(1);
  const r = await outcome(run);
  ok(!r.ok && r.error instanceof f.FsTimeoutError, 'a completion after a clock regression was on time');
  ok(f.FsBoundary.hasOverdue(), 'no OVERDUE after a clock regression');
});

await check('F8 a new operation is an event: a passed deadline of a running operation is decided first and the new one is refused', async () => {
  const f = await fresh(); const g = gate(); let started = false;
  const runA = f.fs.run('fsync', () => g.p);
  f.clock.t = 1000 + 10000;
  const rb = await outcome(f.fs.run('read', async () => { started = true; return 1; }));
  ok(!rb.ok && !started, 'the second operation started although the first one had passed its deadline');
  const ra = await outcome(runA);
  ok(!ra.ok && ra.error instanceof f.FsTimeoutError, 'the first operation was not timed out');
});

await check('F9 the timer is still a wake source: a never-completing operation is timed out by the timer alone (real clock)', async () => {
  const f = await fresh();
  f.clock.t = () => performance.now();
  const fs2 = new f.FsBoundary(new f.FsLimits(40, 40, 40));
  const t0 = performance.now();
  // a watchdog of the TEST (not of the code under test): without it a timer that never fires would hang the suite without a verdict
  const watchdog = new Promise((r) => setTimeout(() => r({ ok: true, value: 'watchdog: not timed out within 2000 ms' }), 2000));
  const r = await Promise.race([outcome(fs2.run('read', () => new Promise(() => {}))), watchdog]);
  const ms = performance.now() - t0;
  ok(!r.ok && r.error instanceof f.FsTimeoutError, 'not timed out');
  ok(ms >= 39 && ms < 2000, 'timed out after ' + ms.toFixed(1) + ' ms');
  ok(f.FsBoundary.hasOverdue(), 'no OVERDUE');
});

await check('F10 Date.now() decides nothing (it may throw during an operation)', async () => {
  const f = await fresh(); const g = gate(); const real = Date.now;
  Date.now = () => { throw new Error('Date.now used'); };
  try {
    const run = f.fs.run('read', () => g.p);
    f.clock.t = 1000 + 5; g.resolve(3);
    const r = await outcome(run);
    ok(r.ok && r.value === 3, 'run used Date.now: ' + (r.ok ? r.value : String(r.error && r.error.message)));
  } finally { Date.now = real; }
});

// P1.1 (P1-M01): concurrent and nested operations with lost timers. Only timeouts() is read before the verdict: it decides nothing,
// so what it shows was decided by the completion itself, not by the test asking.
const settledMark = (p) => { const m = { done: false, ok: null, error: null }; p.then((v) => { m.done = true; m.ok = true; m.value = v; }, (e) => { m.done = true; m.ok = false; m.error = e; }); return m; };

await check('F11 concurrent, lost timers: an on-time success of one operation decides the passed deadline of another first; it is not delivered as success', async () => {
  const f = await fresh(); const ga = gate(); const gb = gate(); let late = null;
  const fsB = new f.FsBoundary(new f.FsLimits(5000, 5000, 5000));
  const runA = f.fs.run('read', () => ga.p, (v) => { late = v; });     // budget 10000
  const mb = settledMark(fsB.run('read', () => gb.p));                 // budget 5000
  f.clock.t = 1000 + 6000;                                              // B is due, A is not; no timer was delivered
  ga.resolve('handle-A');
  const ra = await outcome(runA);
  ok(f.FsBoundary.timeouts().length === 1, 'the completion of A did not decide the passed deadline of B (timeouts=' + f.FsBoundary.timeouts().length + ')');
  ok(f.FsBoundary.timeouts()[0].budgetMs === 5000, 'the recorded timeout is not B');
  ok(mb.done && !mb.ok && mb.error instanceof f.FsTimeoutError, 'B was not rejected as timed out when A completed');
  ok(!ra.ok && ra.error instanceof f.FsUncertainError && !(ra.error instanceof f.FsTimeoutError), 'A was delivered as success while the process is quarantined: ' + JSON.stringify(ra.ok ? ra.value : String(ra.error)));
  await tick();
  ok(late === 'handle-A', 'the value of A was not handed to onLate (a handle would leak): ' + late);
  gb.resolve(1); await tick();
  ok(f.FsBoundary.hasOverdue(), 'OVERDUE lifted');
});

await check('F12 concurrent, lost timers: a failure of one operation decides the passed deadline of another as well', async () => {
  const f = await fresh(); const ga = gate(); const gb = gate();
  const fsB = new f.FsBoundary(new f.FsLimits(5000, 5000, 5000));
  const runA = f.fs.run('read', () => ga.p);
  const mb = settledMark(fsB.run('read', () => gb.p));
  f.clock.t = 1000 + 6000;
  ga.reject(new Error('EIO'));
  await outcome(runA);
  ok(f.FsBoundary.timeouts().length === 1, 'the failure of A did not decide the passed deadline of B');
  ok(mb.done && !mb.ok && mb.error instanceof f.FsTimeoutError, 'B was not rejected as timed out when A failed');
});

await check('F13 nested, lost timers: an inner on-time completion decides the passed deadline of the outer operation; the outer action takes no next step', async () => {
  const f = await fresh(); const gi = gate(); let nextStarted = false; let innerSeen = 'none';
  const fs3 = new f.FsBoundary(new f.FsLimits(10000, 10000, 5000));    // outer fsync 5000, inner stat 10000
  const outer = fs3.run('fsync', async () => {
    try { innerSeen = 'ok:' + await fs3.run('stat', () => gi.p); } catch (e) { innerSeen = e instanceof f.FsUncertainError ? 'uncertain' : 'other'; throw e; }
    // a next native step the outer action would take after its inner step (it must never start)
    await fs3.run('read', async () => { nextStarted = true; return 0; });
  });
  f.clock.t = 1000 + 6000;                                              // the outer budget passed, the inner did not
  gi.resolve('st');
  const ro = await outcome(outer);
  ok(innerSeen === 'uncertain', 'the inner step was delivered as ' + innerSeen + ' although the outer budget had passed');
  ok(!nextStarted, 'the outer action started a next native step');
  ok(!ro.ok && ro.error instanceof f.FsTimeoutError, 'the outer operation was not timed out');
  ok(f.FsBoundary.timeouts().length === 1, 'timeouts=' + f.FsBoundary.timeouts().length);
});

await check('F14 a completion with nothing else due is delivered unchanged (no false quarantine)', async () => {
  const f = await fresh(); const ga = gate(); const gb = gate();
  const fsB = new f.FsBoundary(new f.FsLimits(5000, 5000, 5000));
  const runA = f.fs.run('read', () => ga.p);
  const mb = settledMark(fsB.run('read', () => gb.p));
  f.clock.t = 1000 + 4000;
  ga.resolve(5);
  const ra = await outcome(runA);
  ok(ra.ok && ra.value === 5, 'A was not delivered: ' + String(ra.error));
  ok(f.FsBoundary.timeouts().length === 0 && !mb.done, 'B was decided although it is not due');
  gb.resolve(6);
  const rb = await outcome(fsB.run('stat', async () => 7));
  ok(rb.ok && rb.value === 7 && !f.FsBoundary.hasOverdue(), 'a false quarantine');
});

await check('F15 open() completing on time while the process is quarantined: refused, the handle is retained exactly once (never closed, never lost)', async () => {
  const f = await fresh(); const go = gate(); const gb = gate();
  f.corefile.fileIo.open = () => go.p;                                  // the controllable native open of this copy only
  const fsB = new f.FsBoundary(new f.FsLimits(5000, 5000, 5000));
  const before = f.FsBoundary.retainedCount();
  const ro = f.fs.open('/x', 0);                                        // metadata budget 10000
  const mb = settledMark(fsB.run('read', () => gb.p));                  // budget 5000
  f.clock.t = 1000 + 6000;
  go.resolve({ fd: 99 });
  const r = await outcome(ro);
  await tick();
  ok(!r.ok && r.error instanceof f.FsUncertainError, 'the handle was delivered while the process is quarantined');
  ok(mb.done && !mb.ok, 'B was not decided');
  ok(f.FsBoundary.retainedCount() === before + 1, 'retained ' + (f.FsBoundary.retainedCount() - before) + ' times, expected exactly once');
});

const failed = results.filter((r) => !r.ok).length;
console.log('\nP1 FsBoundary D9a (host): passed=' + (results.length - failed) + ' failed=' + failed + ' unhandled=' + unhandled);
if (failed > 0) { process.exitCode = 1; }
