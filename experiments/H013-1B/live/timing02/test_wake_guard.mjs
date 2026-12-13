// H013.2-TIMING-02: host test of the lab deadline model WakeGuard.ets (NOT production). Fake monotonic clock; Date.now() is
// replaced by a jumping wall clock to show that the model never reads it. Run from the repository root:
//   node experiments/H013-1B/live/timing02/test_wake_guard.mjs [path-to-WakeGuard.ets]
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL, fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const here = fileURLToPath(new URL('.', import.meta.url));
const src = process.argv[2] || join(here, 'WakeGuard.ets');
const tmp = mkdtempSync(join(tmpdir(), 'wake-guard-'));
writeFileSync(join(tmp, 'WakeGuard.ts'), readFileSync(src, 'utf8'));
const { DeadlineGuard } = await import(pathToFileURL(join(tmp, 'WakeGuard.ts')).href);

let wall = 1_000_000;
const realNow = Date.now;
Date.now = () => { wall += 3_600_000; return wall; };        // any read of the wall clock jumps one hour

let passed = 0, failed = 0;
function t(name, fn) {
  try { fn(); passed++; } catch (e) { failed++; console.log('FAIL', name, '-', e.message); }
}
function clock(start = 100) { const c = { v: start, now() { return c.v; } }; return c; }
function guard(c, ms = 3000) { const ev = []; const g = new DeadlineGuard(c, ms, (cause, by) => ev.push([cause, by])); return { g, ev }; }

t('deadline is absolute in monotonic time', () => { const c = clock(500); const { g } = guard(c, 3000); assert.equal(g.deadlineAt, 3500); assert.equal(g.armedAt, 500); });
t('check before the deadline keeps armed', () => { const c = clock(); const { g, ev } = guard(c); c.v += 2999; assert.equal(g.check('tick'), 'armed'); assert.equal(ev.length, 0); });
t('check at the deadline expires, once, with source and lateness', () => {
  const c = clock(); const { g, ev } = guard(c); c.v += 3250;
  assert.equal(g.check('tick'), 'expired'); assert.equal(g.expiredBy, 'tick'); assert.equal(g.decisionLatenessMs(), 250);
  assert.equal(g.check('timer'), 'expired'); assert.equal(g.expiredBy, 'tick'); assert.deepEqual(ev, [['deadline', 'tick']]);
});
t('completion before the deadline is on time and terminal', () => {
  const c = clock(); const { g } = guard(c); c.v += 10; assert.equal(g.complete('native'), 'on_time'); assert.equal(g.state, 'completed');
  c.v += 10000; assert.equal(g.check('timer'), 'completed'); assert.equal(g.lateCompletions, 0);
});
t('completion after the deadline with no timer having fired is late, never on time (lost timer)', () => {
  const c = clock(); const { g, ev } = guard(c); c.v += 9000;
  assert.equal(g.complete('native'), 'late'); assert.equal(g.state, 'expired'); assert.equal(g.lateCompletions, 1);
  assert.equal(g.expiredBy, 'native'); assert.deepEqual(ev, [['deadline', 'native']]);
});
t('completion exactly at the deadline is late', () => { const c = clock(); const { g } = guard(c); c.v += 3000; assert.equal(g.complete('native'), 'late'); });
t('completion after expiry is counted as late, state unchanged', () => {
  const c = clock(); const { g } = guard(c); c.v += 3001; g.check('tick'); c.v += 10;
  assert.equal(g.complete('native'), 'late'); assert.equal(g.complete('native'), 'late'); assert.equal(g.lateCompletions, 2); assert.equal(g.state, 'expired');
});
t('failure keeps the first cause; expiry after failure does not overwrite it', () => {
  const c = clock(); const { g, ev } = guard(c); assert.equal(g.fail('peer_gone'), 'failed'); assert.equal(g.fail('other'), 'failed');
  c.v += 9000; assert.equal(g.check('tick'), 'failed'); assert.equal(g.firstCause, 'peer_gone'); assert.equal(ev.length, 0);
});
t('failure after expiry keeps deadline as the first cause', () => {
  const c = clock(); const { g } = guard(c); c.v += 3000; g.check('timer'); g.fail('peer_gone'); assert.equal(g.firstCause, 'deadline'); assert.equal(g.state, 'expired');
});
t('completion after failure is late, not success', () => { const c = clock(); const { g } = guard(c); g.fail('x'); assert.equal(g.complete('native'), 'late'); assert.equal(g.state, 'failed'); });
t('a terminal guard never returns to armed or completed', () => {
  const c = clock(); const { g } = guard(c); c.v += 3000; g.check('t'); for (const f of ['check', 'complete', 'fail']) g[f]('z'); assert.equal(g.state, 'expired'); assert.equal(g.terminal(), true);
});
t('a wall-clock jump does not move the deadline (the model never reads Date.now)', () => {
  const before = wall; const c = clock(); const { g } = guard(c); c.v += 2999; g.check('tick'); g.complete('native');
  assert.equal(wall, before, 'model read the wall clock'); assert.equal(g.state, 'completed');
});
t('a monotonic clock that goes backwards is treated as expired (fail-closed)', () => {
  const c = clock(1000); const { g } = guard(c); c.v = 999; assert.equal(g.check('tick'), 'expired'); assert.equal(g.firstCause, 'clock_regressed');
});
t('a non-finite clock value is treated as expired (fail-closed)', () => {
  const c = clock(); const { g } = guard(c); c.v = NaN; assert.equal(g.complete('native'), 'late'); assert.equal(g.firstCause, 'clock_invalid');
});
t('constructor rejects a non-positive or non-finite duration', () => {
  for (const ms of [0, -1, NaN, Infinity]) assert.throws(() => new DeadlineGuard(clock(), ms, () => {}));
});
t('expiry callback throwing does not undo the decision', () => {
  const c = clock(); const g = new DeadlineGuard(c, 10, () => { throw new Error('boom'); }); c.v += 10;
  assert.equal(g.check('tick'), 'expired'); assert.equal(g.state, 'expired');
});
t('allowsIo is true only while armed and before the deadline', () => {
  const c = clock(); const { g } = guard(c); assert.equal(g.allowsIo(), true); c.v += 3000; assert.equal(g.allowsIo(), false); assert.equal(g.state, 'expired');
  const c2 = clock(); const { g: g2 } = guard(c2); g2.complete('n'); assert.equal(g2.allowsIo(), false);
});

Date.now = realNow;
console.log(`wake_guard: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
