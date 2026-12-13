// H013.2 P3: the backup status model (outbound/BackupStatus.ets) over the real ArkTS source, as a host check (Node strips the types).
// Four separate claims, an immutable terminal outcome, late completions ignored, served/IDLE never a backup, separate session and
// generation identity, the truthful state after a restart (a REAL second process that is killed with SIGKILL), EN/CS texts.
// Host adaptation, NOT native. usage: node experiments/P3/test_backup_status.mjs   (H013_CORE_SOURCE_DIR=<ets dir>; H013_P3_ONLY=<prefix>)
import { mkdtempSync, existsSync, readFileSync, writeFileSync, renameSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { loadModules } from '../H013-1D/outbound_host_env.mjs';

const here = fileURLToPath(new URL('.', import.meta.url));
const repo = resolve(here, '../..');
const coreDir = process.env.H013_CORE_SOURCE_DIR ? resolve(process.env.H013_CORE_SOURCE_DIR) : join(repo, 'app/core/src/main/ets');
const THIS_FILE = fileURLToPath(import.meta.url);
const SRC = join(coreDir, 'outbound', 'BackupStatus.ets');
const present = existsSync(SRC);
const B = present ? (await loadModules(mkdtempSync(join(tmpdir(), 'p3-mods-')), { BackupStatus: SRC })).BackupStatus : null;

const GEN = 'generation-p3-1';
const SES = 'a'.repeat(31) + '1';
const SES2 = 'b'.repeat(31) + '2';
// P3-M03: the attempts default to the confirmed writes (every started write settled) unless a check sets them
function facts(o = {}) {
  const f = { outcome: 'served', code: 'IDLE', indexSent: true, requestsServed: 3, bytesServed: 393216, restartRequired: false, ...o };
  if (!('indexAttempted' in o)) f.indexAttempted = f.indexSent;
  if (!('responsesAttempted' in o)) f.responsesAttempted = f.requestsServed;
  return f;
}
// P3-M04: the verdict list is a copy since bbd954a+1; the old export is read as a fallback so RED runs report the right failure
const verdicts = () => (B.backupVerdicts ? B.backupVerdicts() : B.BACKUP_VERDICTS);
function writeAtomic(path, text) { writeFileSync(path + '.tmp', text); renameSync(path + '.tmp', path); }

// ---------- child mode: one run in a separate process, its record written as a caller (P4) would, then killed or finished ----------
if (process.env.H013_P3_CHILD) {
  const [mode, path] = process.env.H013_P3_CHILD.split('|');
  const run = B.BackupRun.begin(GEN, SES);
  writeAtomic(path, run.encode());
  run.notePublished(); writeAtomic(path, run.encode());
  run.noteHandedOver(2, 262144); writeAtomic(path, run.encode());
  if (mode === 'kill') { process.kill(process.pid, 'SIGKILL'); }
  run.finish(facts()); writeAtomic(path, run.encode());
  process.exit(0);
}

// ---------- runner ----------
const results = [];
const ONLY = process.env.H013_P3_ONLY ?? '';
async function check(name, fn) {
  if (ONLY.length > 0 && !name.startsWith(ONLY)) return;
  if (!present) { results.push({ name, ok: false }); console.log('FAIL ' + name + ' :: module outbound/BackupStatus.ets absent'); return; }
  try { await fn(); results.push({ name, ok: true }); console.log('PASS ' + name); }
  catch (e) { results.push({ name, ok: false }); console.log('FAIL ' + name + ' :: ' + ((e && e.message) || e)); }
}
function ok(c, m) { if (!c) throw new Error(m); }
const SUCCESS_WORDS = /backed up|backup (is )?(done|complete)|\bdone\b|\bcomplete\b|\bcompleted\b|success|zálohováno|hotovo|dokončen|úspěš/i;
function claims(o) { return [o.published, o.handed, o.peerConfirmed, o.independentlyVerified].join(','); }
function texts(o, locale) { const t = B.outcomeText(o, locale, 'Laptop'); return [t.headline, ...t.lines].join(' | '); }

await check('S1 served with requested parts: claim 1 and 2 only; delivery is not confirmed, never a backup', async () => {
  const o = B.BackupRun.begin(GEN, SES).finish(facts());
  ok(o.verdict === 'offered_parts_handed_over' && o.code === 'IDLE', 'verdict ' + o.verdict + '/' + o.code);
  ok(claims(o) === 'yes,yes,not_claimed,not_claimed', 'claims ' + claims(o));
  ok(o.handedBlocks === 3 && o.handedBytes === 393216 && !o.restartRequired, 'counts or restart');
  for (const l of ['en', 'cs']) {
    const t = texts(o, l);
    ok(!SUCCESS_WORDS.test(t), l + ': success wording: ' + t);
    ok(l === 'en' ? /not confirmed/.test(t) && /not available/.test(t) : /není potvrzeno/.test(t) && /není k dispozici/.test(t), l + ': no disclaimer: ' + t);
  }
});

await check('S2 served/IDLE without any request is not a backup and not a confirmation', async () => {
  const o = B.BackupRun.begin(GEN, SES).finish(facts({ requestsServed: 0, bytesServed: 0 }));
  ok(o.verdict === 'offered_nothing_requested' && claims(o) === 'yes,no,not_claimed,not_claimed', o.verdict + ' ' + claims(o));
  for (const l of ['en', 'cs']) ok(!SUCCESS_WORDS.test(texts(o, l)), l + ': success wording: ' + texts(o, l));
  ok(verdicts().every((v) => !/backed|backup_ok|success|complete|done/.test(v)), 'a success verdict exists: ' + verdicts().join(','));
});

await check('S3 every Responder outcome maps to its own verdict; uncertain always requires a restart', async () => {
  const table = [
    [{ outcome: 'refused', code: 'CONFIG_INVALID', indexSent: false, requestsServed: 0, bytesServed: 0 }, 'refused', 'no,no', false],
    [{ outcome: 'refused', code: 'INVALID_REQUESTS', indexSent: true, requestsServed: 1, bytesServed: 10 }, 'refused', 'yes,yes', false],
    [{ outcome: 'failed', code: 'LINK', indexSent: false, requestsServed: 0, bytesServed: 0 }, 'failed', 'no,no', false],
    [{ outcome: 'uncertain', code: 'LINK_UNCERTAIN', indexSent: true, requestsServed: 2, bytesServed: 20, restartRequired: false }, 'uncertain', 'yes,yes', true],
    [{ outcome: 'partial_aborted', code: 'PEER_GONE', indexSent: true, requestsServed: 0, bytesServed: 0 }, 'partial_aborted', 'yes,no', false],
    [{ outcome: 'failed', code: 'PEER_CLOSED', indexSent: false, requestsServed: 0, bytesServed: 0, restartRequired: true }, 'failed', 'no,no', true],
  ];
  for (const [f, verdict, c12, restart] of table) {
    const o = B.BackupRun.begin(GEN, SES).finish(facts(f));
    ok(o.verdict === verdict && o.code === f.code, f.outcome + '/' + f.code + ' -> ' + o.verdict + '/' + o.code);
    ok(claims(o) === c12 + ',not_claimed,not_claimed', f.code + ' claims ' + claims(o));
    ok(o.restartRequired === restart, f.code + ' restart ' + o.restartRequired);
  }
});

await check('S4 the terminal outcome is immutable; a late completion never changes the issued verdict', async () => {
  const run = B.BackupRun.begin(GEN, SES);
  const o = run.finish(facts({ outcome: 'uncertain', code: 'LINK_UNCERTAIN', requestsServed: 1, bytesServed: 5 }));
  const before = run.encode();
  for (const field of ['verdict', 'code', 'published', 'handed', 'peerConfirmed', 'independentlyVerified', 'restartRequired', 'handedBlocks']) {
    let threw = false;
    try { o[field] = 'yes'; } catch (e) { threw = e instanceof TypeError; }
    ok(threw, 'the field ' + field + ' could be assigned');
  }
  const again = run.finish(facts());                     // a late "served" completion
  run.notePublished(); run.noteHandedOver(9, 999);         // late progress
  ok(again === o && run.outcome() === o, 'a second finish issued another outcome');
  ok(o.verdict === 'uncertain' && o.handedBlocks === 1 && o.restartRequired, 'the issued verdict changed: ' + o.verdict + ' ' + o.handedBlocks);
  ok(run.encode() === before, 'the record changed after the terminal outcome');
  ok(run.lateIgnored() === 3, 'late events not counted: ' + run.lateIgnored());
});

await check('S5 inconsistent facts are never reported as progress: uncertain/STATE_INCONSISTENT with a restart', async () => {
  const bad = [
    facts({ indexSent: false }),                                       // parts handed over without a published manifest
    facts({ outcome: 'served', indexSent: false, requestsServed: 0 }), // served without a manifest
    facts({ requestsServed: -1 }), facts({ bytesServed: 1.5 }), facts({ outcome: 'served_ok' }),
    facts({ requestsServed: 0, bytesServed: 10 }),
    // parts handed over without a published Index, in an outcome other than served (P06 of the first mutation run)
    facts({ outcome: 'failed', code: 'LINK', indexSent: false, requestsServed: 2, bytesServed: 20 }),
    facts({ outcome: 'uncertain', code: 'LINK_UNCERTAIN', indexSent: false, requestsServed: 1, bytesServed: 5 }),
  ];
  for (const f of bad) {
    const o = B.BackupRun.begin(GEN, SES).finish(f);
    ok(o.verdict === 'uncertain' && o.code === 'STATE_INCONSISTENT' && o.restartRequired, JSON.stringify(f) + ' -> ' + o.verdict + '/' + o.code);
    ok(claims(o) === 'unknown,unknown,not_claimed,not_claimed', JSON.stringify(f) + ' claims ' + claims(o));
  }
  const noted = B.BackupRun.begin(GEN, SES); noted.notePublished(); noted.noteHandedOver(4, 40);
  const o2 = noted.finish(facts({ requestsServed: 3, bytesServed: 30 }));   // fewer than already noted
  ok(o2.verdict === 'uncertain' && o2.code === 'STATE_INCONSISTENT', 'noted progress above the final facts: ' + o2.verdict);
  const n3 = B.BackupRun.begin(GEN, SES); n3.notePublished();
  ok(n3.finish(facts({ outcome: 'failed', code: 'LINK', indexSent: false, requestsServed: 0, bytesServed: 0 })).code === 'STATE_INCONSISTENT',
    'a noted publication contradicted by the facts was accepted');
});

await check('S6 session and generation are separate identities', async () => {
  for (const [g, s] of [['', SES], [GEN, ''], [GEN, 'xyz'], [GEN, SES.toUpperCase()], [SES, SES], ['bad id', SES], ['g'.repeat(129), SES]]) {
    let threw = false;
    try { B.BackupRun.begin(g, s); } catch (e) { threw = e instanceof B.BackupStatusError; }
    ok(threw, 'accepted generation ' + JSON.stringify(g) + ' session ' + JSON.stringify(s));
  }
  const a = B.BackupRun.begin(GEN, SES).finish(facts({ outcome: 'failed', code: 'LINK', indexSent: false, requestsServed: 0, bytesServed: 0 }));
  const b = B.BackupRun.begin(GEN, SES2).finish(facts());
  ok(a.generationId === GEN && b.generationId === GEN && a.sessionId === SES && b.sessionId === SES2, 'identities not carried');
  ok(a.verdict === 'failed' && b.verdict === 'offered_parts_handed_over', 'two sessions of one generation share a verdict');
});

await check('S7 the state after a restart is truthful (real processes): an unfinished run is interrupted, a finished one is unchanged', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'p3-restart-'));
  const env = { ...process.env, H013_CORE_SOURCE_DIR: coreDir };
  const k = spawnSync(process.execPath, [THIS_FILE], { env: { ...env, H013_P3_CHILD: 'kill|' + join(dir, 'kill.rec') } });
  ok(k.signal === 'SIGKILL', 'precondition: the child was killed (' + k.signal + '/' + k.status + ')');
  const r = B.restoreAfterRestart(readFileSync(join(dir, 'kill.rec'), 'utf8'));
  ok(r.verdict === 'interrupted' && r.code === 'PROCESS_ENDED' && r.restored && !r.restartRequired, 'killed run restored as ' + r.verdict + '/' + r.code);
  ok(claims(r) === 'yes,yes,not_claimed,not_claimed' && r.handedBlocks === 2, 'killed run claims ' + claims(r) + ' ' + r.handedBlocks);
  ok(r.generationId === GEN && r.sessionId === SES, 'identity lost');
  for (const l of ['en', 'cs']) ok(!SUCCESS_WORDS.test(texts(r, l)), l + ': success wording after restart');
  const f = spawnSync(process.execPath, [THIS_FILE], { env: { ...env, H013_P3_CHILD: 'finish|' + join(dir, 'fin.rec') } });
  ok(f.status === 0, 'precondition: the finishing child exited 0 (' + f.status + ')');
  const t = B.restoreAfterRestart(readFileSync(join(dir, 'fin.rec'), 'utf8'));
  const live = B.BackupRun.begin(GEN, SES).finish(facts());
  ok(t.verdict === live.verdict && t.code === live.code && claims(t) === claims(live) && t.handedBytes === live.handedBytes && t.restored,
    'finished run restored differently: ' + t.verdict + ' ' + claims(t));
  ok(B.restoreAfterRestart(undefined) === null && B.restoreAfterRestart(null) === null, 'no record must mean no previous run');
  // an open record without any progress: nothing is claimed
  const open = B.restoreAfterRestart(B.BackupRun.begin(GEN, SES).encode());
  ok(open.verdict === 'interrupted' && claims(open) === 'unknown,unknown,not_claimed,not_claimed', 'open record claims ' + claims(open));
});

await check('S8 a corrupt or tampered record is never believed: interrupted/RECORD_CORRUPT, nothing claimed', async () => {
  const good = B.BackupRun.begin(GEN, SES); good.finish(facts());
  const text = good.encode();
  const variants = [
    text.slice(0, text.length - 5), text.replace(/\nend\n$/, '\n'), 'garbage\n', text.replace('offered_parts_handed_over', 'backed_up'),
    text.replace(/handed yes 3 393216/, 'handed no 0 0'), text.replace('peer not_claimed', 'peer yes'),
    text.replace('verified not_claimed', 'verified yes'), text.replace(/^[^\n]*\n/, 'harmony-sync-backup-status 9\n'),
    text.replace('restart 0', 'restart 2'), text + 'extra\n',
  ];
  for (const v of variants) {
    const r = B.restoreAfterRestart(v);
    ok(r !== null && r.verdict === 'interrupted' && r.code === 'RECORD_CORRUPT', 'corrupt record believed: ' + JSON.stringify(v.slice(-60)) + ' -> ' + (r && r.verdict));
    ok(claims(r) === 'unknown,unknown,not_claimed,not_claimed', 'corrupt record claims ' + claims(r));
  }
  const urun = B.BackupRun.begin(GEN, SES);
  urun.finish(facts({ outcome: 'uncertain', code: 'CLOCK_FAULT', requestsServed: 0, bytesServed: 0 }));
  const u = B.restoreAfterRestart(urun.encode().replace('restart 1', 'restart 0'));
  ok(u.code === 'RECORD_CORRUPT', 'an uncertain outcome without a restart was believed');
});

await check('S9 texts: EN and CS for every verdict and claim, zh-CN only registered as pending; no success wording anywhere', async () => {
  ok(JSON.stringify(B.backupTextLocales()) === '["en","cs"]' && JSON.stringify(B.backupTextLocalesPending()) === '["zh-CN"]', 'locales');
  const keys = B.backupTextKeys();
  for (const k of keys) ok(typeof B.backupText('cs', k) === 'string', 'CS lacks ' + k);
  let zh = false; try { B.backupText('zh-CN', keys[0]); } catch (e) { zh = true; }
  ok(zh, 'zh-CN texts must not ship before review');
  for (const v of B.backupVerdicts()) ok(keys.includes('VERDICT_' + v.toUpperCase()), 'no text for ' + v);
  for (const l of ['en', 'cs']) for (const k of keys) ok(!SUCCESS_WORDS.test(B.backupText(l, k)), l + '/' + k + ': ' + B.backupText(l, k));
  let threw = false; try { B.outcomeText(B.BackupRun.begin(GEN, SES).finish(facts()), 'zh-CN', 'x'); } catch (e) { threw = true; }
  ok(threw, 'an unreviewed locale was rendered');
});

await check('S10 no input reaches claim 3 or 4: they are never claimed, for any combination of facts', async () => {
  let n = 0;
  for (const outcome of ['served', 'refused', 'failed', 'uncertain', 'partial_aborted'])
    for (const indexSent of [true, false]) for (const req of [0, 1, 1000]) for (const restart of [true, false]) {
      const run = B.BackupRun.begin(GEN, SES);
      if (indexSent) run.notePublished();
      const o = run.finish({ outcome, code: 'X', indexSent, indexAttempted: indexSent, requestsServed: req, bytesServed: req * 7,
        responsesAttempted: req, restartRequired: restart });
      ok(o.peerConfirmed === 'not_claimed' && o.independentlyVerified === 'not_claimed', outcome + ' claimed 3/4');
      ok(!/offered/.test(o.verdict) || (o.published === 'yes' && indexSent), 'offered without a published manifest');
      n++;
    }
  ok(n === 60, 'grid ' + n);
});

// ---------- P3-M01..M04 (mentor review of P3) ----------
await check('S11 P3-M01 an existing empty record is not a missing one: interrupted/RECORD_CORRUPT, nothing claimed', async () => {
  ok(B.restoreAfterRestart(undefined) === null && B.restoreAfterRestart(null) === null, 'a missing record must mean no previous run');
  for (const v of ['', '\n', ' ']) {
    const r = B.restoreAfterRestart(v);
    ok(r !== null && r.verdict === 'interrupted' && r.code === 'RECORD_CORRUPT' && r.restored, JSON.stringify(v) + ' -> ' + (r && r.verdict));
    ok(claims(r) === 'unknown,unknown,not_claimed,not_claimed', JSON.stringify(v) + ' claims ' + claims(r));
  }
});

await check('S12 P3-M02 a restored outcome keeps its historical restart but never quarantines the new process', async () => {
  const run = B.BackupRun.begin(GEN, SES);
  const live = run.finish(facts({ outcome: 'uncertain', code: 'LINK_UNCERTAIN', requestsServed: 1, bytesServed: 5 }));
  ok(live.restartRequired === true && live.restartRequiredAtIssue === true, 'a fresh uncertain outcome must demand a restart now');
  const text = run.encode();
  ok(/\nrestart 1\n/.test(text), 'the record lost the historical restart');
  const r = B.restoreAfterRestart(text);
  ok(r.verdict === 'uncertain' && r.code === 'LINK_UNCERTAIN' && claims(r) === claims(live), 'the historical verdict changed: ' + r.verdict + '/' + r.code);
  ok(r.restartRequiredAtIssue === true, 'the historical restart was dropped');
  ok(r.restartRequired === false, 'a restored record demands a restart of the new process');
  for (const l of ['en', 'cs']) {
    const t = B.outcomeText(r, l, 'Laptop');
    ok(!t.lines.includes(B.backupText(l, 'RESTART_REQUIRED')), l + ': the restored outcome asks for another restart');
    ok(t.headline === B.backupText(l, 'VERDICT_UNCERTAIN_PAST').split('{code}').join('LINK_UNCERTAIN'), l + ': headline ' + t.headline);
    const tl = B.outcomeText(live, l, 'Laptop');
    ok(tl.lines.includes(B.backupText(l, 'RESTART_REQUIRED')), l + ': the live uncertain outcome lost its restart line');
  }
  // the restore is idempotent: the same record restored again gives the same history
  const r2 = B.restoreAfterRestart(text);
  ok(r2.verdict === r.verdict && r2.restartRequiredAtIssue && !r2.restartRequired, 'a second restore differs');
});

await check('S13 P3-M03 zero confirmed writes are not proof of zero transfer: started writes make the claim unknown or a lower bound', async () => {
  // the Index write started and did not settle (timeout): published is unknown, never "no"
  const a = B.BackupRun.begin(GEN, SES).finish(facts({ outcome: 'failed', code: 'TIMEOUT', indexSent: false, indexAttempted: true,
    requestsServed: 0, bytesServed: 0 }));
  ok(a.verdict === 'failed' && a.published === 'unknown' && a.handed === 'no', 'unsettled Index: ' + claims(a));
  // nothing was ever started: "no" is exact
  const n = B.BackupRun.begin(GEN, SES).finish(facts({ outcome: 'failed', code: 'OPEN_CONNECT_FAILED', indexSent: false, requestsServed: 0, bytesServed: 0 }));
  ok(n.published === 'no' && n.handed === 'no' && n.handedExact, 'nothing started: ' + claims(n));
  // a Response write started and did not settle, none confirmed: handed is unknown, not "no"
  const u = B.BackupRun.begin(GEN, SES).finish(facts({ outcome: 'uncertain', code: 'LINK_UNCERTAIN', requestsServed: 0, bytesServed: 0,
    responsesAttempted: 1 }));
  ok(u.published === 'yes' && u.handed === 'unknown' && !u.handedExact, 'unsettled Response: ' + claims(u));
  // two confirmed, three started: yes, but only as a lower bound, and the text says so
  const l = B.BackupRun.begin(GEN, SES).finish(facts({ outcome: 'partial_aborted', code: 'ABORTED', requestsServed: 2, bytesServed: 20,
    responsesAttempted: 3 }));
  ok(l.handed === 'yes' && l.handedBlocks === 2 && l.handedExact === false, 'lower bound: ' + claims(l) + ' exact=' + l.handedExact);
  for (const loc of ['en', 'cs']) {
    const t = B.outcomeText(l, loc, 'Laptop');
    ok(t.lines.includes(B.backupText(loc, 'CLAIM_HANDED_AT_LEAST').split('{n}').join('2').split('{bytes}').join('20')), loc + ': ' + t.lines.join(' | '));
  }
  const e = B.BackupRun.begin(GEN, SES).finish(facts());
  ok(e.handedExact === true && B.outcomeText(e, 'en', 'x').lines[1] === B.backupText('en', 'CLAIM_HANDED_YES').split('{n}').join('3').split('{bytes}').join('393216'),
    'settled writes must stay exact');
  // the records keep the distinction across a restart
  for (const o of [a, u, l, n]) {
    const run = B.BackupRun.begin(GEN, SES); run.finish(facts({ outcome: o.verdict === 'partial_aborted' ? 'partial_aborted' : o.verdict,
      code: o.code, indexSent: o.published === 'yes', indexAttempted: o.published !== 'no', requestsServed: o.handedBlocks,
      bytesServed: o.handedBytes, responsesAttempted: o === u ? 1 : (o === l ? 3 : o.handedBlocks) }));
    const r = B.restoreAfterRestart(run.encode());
    ok(r.verdict === o.verdict && claims(r) === claims(o) && r.handedExact === o.handedExact, 'restored ' + o.code + ': ' + r.verdict + ' ' + claims(r));
  }
  // contradictions of attempts and confirmations are inconsistent
  for (const f of [facts({ indexAttempted: false }), facts({ responsesAttempted: 2 }), facts({ responsesAttempted: 4 }),
    facts({ outcome: 'failed', code: 'LINK', indexSent: false, indexAttempted: true, requestsServed: 0, bytesServed: 0, responsesAttempted: 1 }),
    facts({ indexAttempted: 'yes' }), facts({ responsesAttempted: -1 })]) {
    const o = B.BackupRun.begin(GEN, SES).finish(f);
    ok(o.code === 'STATE_INCONSISTENT', 'accepted ' + JSON.stringify(f) + ' -> ' + o.verdict + '/' + o.code);
  }
  // a record whose "no" is a lower bound, or whose unknown hand-over is exact, is not believed
  const nt = (() => { const r = B.BackupRun.begin(GEN, SES); r.finish(facts({ outcome: 'failed', code: 'LINK', indexSent: false, requestsServed: 0, bytesServed: 0 })); return r.encode(); })();
  ok(B.restoreAfterRestart(nt.replace('handed no 0 0 exact', 'handed no 0 0 atleast')).code === 'RECORD_CORRUPT', 'a non-exact no was believed');
  const ut = (() => { const r = B.BackupRun.begin(GEN, SES); r.finish(facts({ outcome: 'uncertain', code: 'LINK_UNCERTAIN', requestsServed: 0, bytesServed: 0, responsesAttempted: 1 })); return r.encode(); })();
  ok(B.restoreAfterRestart(ut.replace('handed unknown 0 0 atleast', 'handed unknown 0 0 exact')).code === 'RECORD_CORRUPT', 'an exact unknown was believed');
});

await check('S14 P3-M04 a caller cannot change the decision tables or the texts', async () => {
  ok(B.BACKUP_VERDICTS === undefined && B.BACKUP_TEXTS === undefined && B.BACKUP_TEXT_LOCALES === undefined &&
    B.BACKUP_TEXT_LOCALES_PENDING === undefined, 'a mutable table is still exported');
  const v = B.backupVerdicts(); v.push('backed_up'); v[0] = 'backed_up';
  ok(!B.backupVerdicts().includes('backed_up') && B.backupVerdicts()[0] === 'offered_parts_handed_over', 'the verdict table changed');
  const good = B.BackupRun.begin(GEN, SES); good.finish(facts());
  ok(B.restoreAfterRestart(good.encode().replace('offered_parts_handed_over', 'backed_up')).code === 'RECORD_CORRUPT', 'a pushed verdict was accepted');
  const loc = B.backupTextLocales(); loc.push('zh-CN'); B.backupTextLocalesPending().length = 0;
  let threw = false; try { B.outcomeText(good.outcome(), 'zh-CN', 'x'); } catch (e) { threw = true; }
  ok(threw && JSON.stringify(B.backupTextLocales()) === '["en","cs"]' && JSON.stringify(B.backupTextLocalesPending()) === '["zh-CN"]', 'the locale table changed');
  const keys = B.backupTextKeys(); keys.push('VERDICT_BACKED_UP'); keys.length = 0;
  ok(B.backupTextKeys().length > 0 && !B.backupTextKeys().includes('VERDICT_BACKED_UP'), 'the key list changed');
  const before = B.outcomeText(good.outcome(), 'en', 'Laptop').headline;
  const t = B.outcomeText(good.outcome(), 'en', 'Laptop'); t.headline = 'Backed up'; t.lines.length = 0;
  ok(B.outcomeText(good.outcome(), 'en', 'Laptop').headline === before && !SUCCESS_WORDS.test(before), 'a rendered text fed back into the table');
  let unknownKey = false; try { B.backupText('en', 'toString'); } catch (e) { unknownKey = true; }
  ok(unknownKey, 'an inherited property was served as a text');
});

const failed = results.filter((r) => !r.ok).length;
console.log('\nP3 backup status (host): passed=' + (results.length - failed) + ' failed=' + failed);
process.exit(failed === 0 ? 0 : 1);
