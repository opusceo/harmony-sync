// Host checks of H013.2 E-C / R07: the request limits of contract T4 (RequestBudget) over the real ArkTS source.
// RequestBudget lives in SendCatalog.ets between two markers (the accepted design adds no new module for E-C); that section has no
// import and no platform seam, so it is cut out verbatim and loaded alone. NOT a network test: E-C creates no network path.
// usage: node experiments/H013-1D/test_request_budget.mjs     (H013_OUTBOUND_SOURCE_DIR=<dir> is used by the mutation check)
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL, fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));
const repo = resolve(here, '../..');
const outboundDir = process.env.H013_OUTBOUND_SOURCE_DIR ? resolve(process.env.H013_OUTBOUND_SOURCE_DIR) : join(repo, 'app/core/src/main/ets/outbound');
const temp = mkdtempSync(join(tmpdir(), 'h013-budget-'));
const catalogSource = readFileSync(join(outboundDir, 'SendCatalog.ets'), 'utf8');
const section = catalogSource.match(/\/\/ ---- RequestBudget \(H013\.2 E-C\) begin ----\n([\s\S]*?)\/\/ ---- RequestBudget \(H013\.2 E-C\) end ----/);
if (section === null) { console.log('H013.2 E-C request budget (host): SECTION MISSING RequestBudget in SendCatalog.ets'); process.exit(1); }
const src = section[1];
if (/^\s*import\s/m.test(src)) { console.log('H013.2 E-C request budget (host): the RequestBudget section must not import anything'); process.exit(1); }
const frameRules = readFileSync(join(outboundDir, 'FrameRules.ets'), 'utf8');
const peerLink = readFileSync(join(outboundDir, 'PeerLink.ets'), 'utf8');
const manifestBuilder = readFileSync(join(outboundDir, 'ManifestBuilder.ets'), 'utf8');
writeFileSync(join(temp, 'RequestBudget.ts'), src);
const { RequestBudget, RequestLimitError, REQUEST_LIMITS, LIMIT_CONCURRENT, LIMIT_OUTSTANDING, LIMIT_BLOCK, LIMIT_SESSION, LIMIT_CLOSED, LIMIT_INVALID } =
  await import(pathToFileURL(join(temp, 'RequestBudget.ts')).href);

let passed = 0; const failures = [];
// An exception no check expected (a limit tripped where the check expected admission) ends the suite: report it as a failed check
// with its cause and print the summary, so a mutation run records the real reason instead of a bare crash.
process.on('uncaughtException', (e) => {
  console.log('FAIL uncaught exception: ' + (e && e.message ? e.message : String(e)));
  console.log('H013.2 E-C request budget (host): passed=' + passed + ' failed=' + (failures.length + 1));
  process.exit(1);
});
function ok(c, l) { if (c) passed++; else failures.push(l); }
function fails(fn) { try { fn(); return null; } catch (e) { return e; } }
const codeOf = (e) => (e instanceof RequestLimitError ? e.code : (e ? 'other:' + e.message : 'none'));
const KiB = 1024, MiB = 1024 * 1024;
const num = (re, text) => { const m = text.match(re); return m ? Number(m[1]) : NaN; };

// ---- the values: one place, the documented numbers, consistent with the existing caps
ok(REQUEST_LIMITS.maxConcurrent === 16 && REQUEST_LIMITS.maxBlockBytes === MiB && REQUEST_LIMITS.maxOutstandingBytes === 8 * MiB && REQUEST_LIMITS.sessionFactor === 2,
  'r07/limits: 16 concurrent, 1 MiB per block, 8 MiB outstanding, session total = 2 x generation size');
const responseMax = num(/export const RESPONSE_MAX: number = ([0-9]+) \+ 64;/, frameRules);
const queueBytes = num(/maxQueuedBytes: ([0-9]+) \}/, peerLink);
const maxBlocks = num(/const MAX_BLOCKS:number=([0-9]+);/, manifestBuilder);
const maxFile = num(/const MAX_FILE_SIZE:number=([0-9]+);/, manifestBuilder);
ok(REQUEST_LIMITS.maxBlockBytes <= responseMax && REQUEST_LIMITS.maxBlockBytes < queueBytes, 'r07/a maximal block fits one Response (FrameRules) and the PeerLink queue');
ok(Math.ceil(maxFile / REQUEST_LIMITS.maxBlockBytes) <= maxBlocks, 'r07/every file ManifestBuilder accepts can be cut into blocks within the block limit and the manifest block cap');
ok(REQUEST_LIMITS.maxOutstandingBytes >= 2 * REQUEST_LIMITS.maxBlockBytes && REQUEST_LIMITS.maxOutstandingBytes < REQUEST_LIMITS.maxConcurrent * REQUEST_LIMITS.maxBlockBytes,
  'r07/the outstanding-bytes limit is a distinct limit (binding before concurrency x block size, room for at least two maximal blocks)');
const code = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
ok((code.match(/export const REQUEST_LIMITS/g) || []).length === 1 && !/[^A-Za-z_0-9](16|2|1048576|8388608)[^0-9]/.test(code.replace(/export const REQUEST_LIMITS[\s\S]*?\};/, '')),
  'r07/no limit value is written anywhere in the code except REQUEST_LIMITS');

// ---- concurrency
{
  const b = new RequestBudget('m1', 100 * MiB); const rs = [];
  for (let i = 0; i < 16; i++) rs.push(b.reserve(4 * KiB));
  ok(b.inFlight() === 16 && b.outstandingBytes() === 64 * KiB, 'r07/16 concurrent requests are admitted and counted');
  const e = fails(() => b.reserve(4 * KiB));
  ok(codeOf(e) === LIMIT_CONCURRENT && b.inFlight() === 16, 'r07/the 17th concurrent request is refused with concurrent_requests and reserves nothing');
  ok(b.trippedBy() === LIMIT_CONCURRENT && codeOf(fails(() => b.reserve(1))) === LIMIT_CONCURRENT, 'r07/the violation ends the session budget: later requests get the first cause');
  rs.forEach((r) => r.release());
  ok(b.inFlight() === 0 && b.outstandingBytes() === 0, 'r07/releases after the violation still return every reservation');
  ok(codeOf(fails(() => b.reserve(1))) === LIMIT_CONCURRENT, 'r07/a tripped budget stays tripped after the releases (session ends, no recovery)');
}
{
  const b = new RequestBudget('m1', 100 * MiB);
  for (let round = 0; round < 3; round++) { const rs = []; for (let i = 0; i < 16; i++) rs.push(b.reserve(KiB)); rs.forEach((r) => r.release()); }
  ok(b.inFlight() === 0 && b.trippedBy() === '' && b.sessionBytes() === 48 * KiB, 'r07/sequential rounds of 16 are fine: concurrency counts requests in flight, not requests seen');
}
// ---- outstanding bytes
{
  const b = new RequestBudget('m1', 100 * MiB); const rs = [];
  for (let i = 0; i < 8; i++) rs.push(b.reserve(MiB));
  ok(b.outstandingBytes() === 8 * MiB && b.inFlight() === 8, 'r07/8 MiB outstanding is admitted');
  const e = fails(() => b.reserve(1));
  ok(codeOf(e) === LIMIT_OUTSTANDING && b.outstandingBytes() === 8 * MiB, 'r07/one more byte outstanding is refused with outstanding_bytes (9 requests < 16, so it is not the concurrency limit)');
  rs.forEach((r) => r.release()); ok(b.outstandingBytes() === 0, 'r07/outstanding bytes are released');
}
// ---- block size
{
  const b = new RequestBudget('m1', 100 * MiB);
  ok(b.reserve(MiB) !== null, 'r07/a block of exactly 1 MiB is admitted');
  const e = fails(() => b.reserve(MiB + 1));
  ok(codeOf(e) === LIMIT_BLOCK, 'r07/a block of 1 MiB + 1 is refused with block_size');
}
for (const bad of [0, -1, 1.5, NaN, Infinity, '1', undefined, null]) {
  const b = new RequestBudget('m1', 100 * MiB);
  ok(codeOf(fails(() => b.reserve(bad))) === LIMIT_INVALID && b.inFlight() === 0 && b.sessionBytes() === 0, 'r07/a request size ' + String(bad) + ' is refused as request_invalid and reserves nothing');
}
// ---- session total
{
  const b = new RequestBudget('m1', 3 * MiB);       // allowance 6 MiB
  for (let i = 0; i < 6; i++) b.reserve(MiB).release();
  ok(b.sessionBytes() === 6 * MiB && b.trippedBy() === '', 'r07/requested bytes up to 2 x generation size are admitted (a full retransmission fits)');
  const e = fails(() => b.reserve(1));
  ok(codeOf(e) === LIMIT_SESSION && b.sessionBytes() === 6 * MiB, 'r07/one more byte over the session total is refused with session_bytes');
}
{
  const b = new RequestBudget('m1', 0);
  ok(codeOf(fails(() => b.reserve(1))) === LIMIT_SESSION, 'r07/a generation without bytes admits no request');
}
{
  const b = new RequestBudget('m1', 10 * MiB); const r = b.reserve(MiB); r.release();
  ok(b.sessionBytes() === MiB && b.outstandingBytes() === 0, 'r07/a release returns the outstanding bytes but never the session total (requested bytes stay requested)');
}
// ---- release discipline: error, refusal, abort; idempotence
{
  const b = new RequestBudget('m1', 10 * MiB); const r = b.reserve(MiB);
  r.release(); r.release(); r.release();
  ok(b.inFlight() === 0 && b.outstandingBytes() === 0 && r.isReleased(), 'r07/release is idempotent (a double release never frees another request\'s share)');
  const r2 = b.reserve(KiB); r.release();
  ok(b.inFlight() === 1 && b.outstandingBytes() === KiB, 'r07/a late repeated release of an old reservation does not touch a newer one');
  r2.release();
}
{
  const b = new RequestBudget('m1', 10 * MiB); const r1 = b.reserve(MiB); const r2 = b.reserve(MiB);
  b.abort();
  ok(b.inFlight() === 0 && b.outstandingBytes() === 0 && r1.isReleased() && r2.isReleased(), 'r07/abort (the operation is interrupted) releases every reservation at once');
  r1.release(); r2.release();
  ok(b.inFlight() === 0 && b.outstandingBytes() === 0, 'r07/releases after the abort are no-ops (no negative counts)');
  ok(codeOf(fails(() => b.reserve(1))) === LIMIT_CLOSED, 'r07/an aborted budget admits nothing (budget_closed)');
}
{
  const b = new RequestBudget('m1', 10 * MiB); b.abort(); b.abort();
  ok(b.inFlight() === 0 && codeOf(fails(() => b.reserve(1))) === LIMIT_CLOSED, 'r07/abort is idempotent');
}
{
  const b = new RequestBudget('m1', 10 * MiB);
  const run = (fail) => { const r = b.reserve(MiB); try { if (fail) throw new Error('read failed'); } finally { r.release(); } };
  try { run(true); } catch (e) { }
  run(false);
  ok(b.inFlight() === 0 && b.outstandingBytes() === 0 && b.sessionBytes() === 2 * MiB, 'r07/a failed and a successful operation both return their reservation');
}
// ---- construction: limits can only be tightened, the generation size must be sane
{
  const e1 = fails(() => new RequestBudget('m1', -1)); const e2 = fails(() => new RequestBudget('', 10)); const e3 = fails(() => new RequestBudget('m1', 1.5));
  ok(e1 !== null && e2 !== null && e3 !== null, 'r07/an invalid generation size or an empty manifest id is refused at construction');
  const looser = fails(() => new RequestBudget('m1', 10, { maxConcurrent: 17, maxOutstandingBytes: 8 * MiB, maxBlockBytes: MiB, sessionFactor: 2 }));
  const looser2 = fails(() => new RequestBudget('m1', 10, { maxConcurrent: 16, maxOutstandingBytes: 8 * MiB, maxBlockBytes: MiB, sessionFactor: 3 }));
  ok(looser !== null && looser2 !== null, 'r07/a budget cannot be built with limits looser than REQUEST_LIMITS');
  const tight = new RequestBudget('m1', 10 * MiB, { maxConcurrent: 2, maxOutstandingBytes: 2 * MiB, maxBlockBytes: MiB, sessionFactor: 1 });
  tight.reserve(1); tight.reserve(1);
  ok(codeOf(fails(() => tight.reserve(1))) === LIMIT_CONCURRENT, 'r07/tighter limits (tests) are honoured');
  ok(new RequestBudget('m1', 10).manifestId === 'm1', 'r07/the budget is bound to one manifest');
}

// ---- E-C.1 / EC-M01: isLive() is the session state a responder may consult; it is terminal
{
  const a = new RequestBudget('m1', 10 * MiB); const ra = a.reserve(1);
  ok(a.isLive() === true, 'ec-m01/a fresh budget is live');
  a.abort();
  ok(a.isLive() === false && ra.isReleased() === true, 'ec-m01/an aborted budget is not live and its reservations are released');
  const t = new RequestBudget('m1', 10 * MiB); t.reserve(1);
  fails(() => t.reserve(2 * MiB));
  ok(t.isLive() === false, 'ec-m01/a tripped budget is not live (even while reservations are still held)');
  const t2 = new RequestBudget('m1', 10 * MiB); fails(() => t2.reserve(2 * MiB)); t2.abort();
  ok(t2.isLive() === false && t2.trippedBy() === LIMIT_BLOCK, 'ec-m01/abort after a trip keeps the first cause and the budget stays not live');
}

// ---- E-C.1 / EC-M03: the exported configuration cannot widen the limits. Another module that writes into REQUEST_LIMITS (ArkTS
// rejects that at compile time once the fields are readonly; plain JS here does not) must not loosen what a budget admits.
{
  const saved = { ...REQUEST_LIMITS };
  try {
    try { REQUEST_LIMITS.maxConcurrent = 1000; REQUEST_LIMITS.maxBlockBytes = 16 * MiB; REQUEST_LIMITS.maxOutstandingBytes = 64 * MiB; REQUEST_LIMITS.sessionFactor = 50; } catch (e) { }
    const widened = fails(() => new RequestBudget('m1', 10, { maxConcurrent: 1000, maxOutstandingBytes: 64 * MiB, maxBlockBytes: 16 * MiB, sessionFactor: 50 }));
    ok(widened !== null, 'ec-m03/after a write into REQUEST_LIMITS a budget with the widened limits is still refused');
    const d = new RequestBudget('m1', 100 * MiB); const rs = [];
    for (let i = 0; i < 16; i++) rs.push(d.reserve(1));
    ok(codeOf(fails(() => d.reserve(1))) === LIMIT_CONCURRENT, 'ec-m03/after a write into REQUEST_LIMITS the default budget still refuses the 17th concurrent request');
    const d2 = new RequestBudget('m1', 100 * MiB);
    ok(codeOf(fails(() => d2.reserve(2 * MiB))) === LIMIT_BLOCK, 'ec-m03/after a write into REQUEST_LIMITS the default budget still refuses a block over 1 MiB');
    const d3 = new RequestBudget('m1', MiB);
    d3.reserve(MiB).release(); d3.reserve(MiB).release();
    ok(codeOf(fails(() => d3.reserve(1))) === LIMIT_SESSION, 'ec-m03/after a write into REQUEST_LIMITS the session total is still 2 x the generation');
  } finally { try { Object.assign(REQUEST_LIMITS, saved); } catch (e) { } }
}

console.log('H013.2 E-C request budget (host): passed=' + passed + ' failed=' + failures.length);
for (const f of failures) console.log('  FAIL', f);
process.exit(failures.length ? 1 : 0);
