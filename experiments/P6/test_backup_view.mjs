// P6: the pure view model of the Backup screen (app/entry_prod/.../model/BackupViewModel.ets), run unchanged under Node strip-types.
// H013_P6_VIEW_SOURCE=<file> runs the same checks against another copy (RED / mutants).
import { copyFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const src = process.env.H013_P6_VIEW_SOURCE ?? join(root, 'app/entry_prod/src/main/ets/model/BackupViewModel.ets');
const dir = mkdtempSync(join(tmpdir(), 'p6view-'));
copyFileSync(src, join(dir, 'BackupViewModel.ts'));
const V = await import(pathToFileURL(join(dir, 'BackupViewModel.ts')).href);

const results = [];
const only = process.env.H013_P6_ONLY ?? '';
function ok(c, m) { if (!c) throw new Error(m); }
function check(name, fn) {
  if (only && !name.startsWith(only)) return;
  try { fn(); results.push({ name, ok: true }); console.log('PASS ' + name); }
  catch (e) { results.push({ name, ok: false }); console.log('FAIL ' + name + ' :: ' + e.message); }
}
const base = () => ({ enabled: true, folderCode: 'FOLDER_SELECTED', knownCount: 0, historyFull: false, running: false,
  cancelRequested: false, grantBusy: false, restartRequired: false, result: undefined });
const res = (code, errorClass, manualRetry = false, restartRequired = false) => ({ code, errorClass, manualRetry, restartRequired });
const view = (o) => V.backupViewOf({ ...base(), ...o });
const ALL_PHASES = ['backup_phase_idle', 'backup_phase_running', 'backup_phase_cancelling', 'backup_phase_cancelled', 'backup_phase_offered',
  'backup_phase_failed', 'backup_phase_busy', 'backup_phase_uncertain', 'backup_phase_restart'];

check('V01 P51-M05 a cancellation request is "cancelling" while the start runs, never "cancelled"', () => {
  const v = view({ running: true, cancelRequested: true });
  ok(v.phaseKey === 'backup_phase_cancelling' && !v.canCancel && !v.canStart && !v.canChoose && !v.canForgetCurrent, JSON.stringify(v));
  const r = view({ running: true });
  ok(r.phaseKey === 'backup_phase_running' && r.canCancel && !r.canStart, JSON.stringify(r));
  // even a stale result from an earlier start does not leak into a running start
  const s = view({ running: true, cancelRequested: true, result: res('CANCELLED', 'cancelled', true) });
  ok(s.phaseKey === 'backup_phase_cancelling' && s.resultCode === '' && s.adviceKey === '', JSON.stringify(s));
});

check('V02 P51-M05 "cancelled" only after the start ended with class cancelled; uncertain cancellation shows a restart', () => {
  ok(view({ result: res('CANCELLED', 'cancelled', true) }).phaseKey === 'backup_phase_cancelled', 'cancelled');
  for (const code of ['CANCEL_UNCERTAIN', 'GENERATION_DISCARD_UNCERTAIN']) {
    const v = view({ result: res(code, 'uncertain', false, true) });
    ok(v.phaseKey === 'backup_phase_uncertain' && v.adviceKey === 'advice_restart' && v.resultCode === code, code + ' ' + JSON.stringify(v));
  }
  const u = view({ result: res('X', 'cancelled', false, true) });
  ok(u.phaseKey === 'backup_phase_uncertain', 'a cancelled class with restart ' + u.phaseKey);
});

check('V03 no phase claims "backed up"; the best phase is offered and carries no code', () => {
  ok(!ALL_PHASES.some((k) => /backed|done|complete|success/.test(k)), 'phase names');
  const v = view({ result: res('OFFERED', 'none') });
  ok(v.phaseKey === 'backup_phase_offered' && v.resultCode === '' && v.adviceKey === '', JSON.stringify(v));
});

check('V04 a demanded restart disables every action and comes before any result', () => {
  const v = view({ restartRequired: true, result: res('OFFERED', 'none'), knownCount: 3 });
  ok(v.phaseKey === 'backup_phase_restart' && !v.canStart && !v.canChoose && !v.canForgetKnown && !v.canForgetCurrent && !v.canCancel && !v.offerManagement,
    JSON.stringify(v));
  for (const code of ['GRANT_UNCERTAIN', 'GRANT_RECORD_UNCERTAIN', 'GRANT_OWNERSHIP_UNCERTAIN']) {
    const f = view({ folderCode: code, knownCount: 2 });
    ok(f.folderKey === 'folder_uncertain' && !f.canStart && !f.canChoose && !f.canForgetKnown && !f.canForgetCurrent, code + ' ' + JSON.stringify(f));
  }
});

check('V05 switch off: no start, the screen says sending is off; choosing and managing grants stay available', () => {
  const v = view({ enabled: false, knownCount: 1 });
  ok(!v.canStart && v.sendingDisabled && v.canChoose && v.canForgetKnown && v.canForgetCurrent, JSON.stringify(v));
  const on = view({});
  ok(on.canStart && !on.sendingDisabled, JSON.stringify(on));
});

check('V06 a start needs exactly a selected folder and nothing pending', () => {
  for (const code of ['FOLDER_NOT_SELECTED', 'GRANT_REVOKED', 'GRANT_RECORD_CORRUPT', '', 'SOMETHING']) ok(!view({ folderCode: code }).canStart, code);
  ok(!view({ grantBusy: true }).canStart && !view({ grantBusy: true }).canChoose && !view({ grantBusy: true }).canForgetKnown, 'grant busy');
  ok(!view({ running: true }).canStart && !view({ running: true }).canForgetKnown, 'running');
});

check('V07 G2 a full history offers management instead of a new choice; G1/G3 only where there is something to forget', () => {
  const v = view({ historyFull: true, knownCount: 16 });
  ok(v.offerManagement && !v.canChoose && v.canForgetKnown, JSON.stringify(v));
  ok(!view({ knownCount: 0 }).canForgetKnown, 'nothing known');
  ok(!view({ folderCode: 'FOLDER_NOT_SELECTED' }).canForgetCurrent, 'no current');
  ok(view({ folderCode: 'GRANT_REVOKED' }).canForgetCurrent, 'a revoked current can be forgotten');
  ok(!view({}).offerManagement, 'not full');
});

check('V08 failures carry their stable code and the right advice; busy is separate', () => {
  const a = view({ result: res('PEER_UNREACHABLE', 'transient', true) });
  ok(a.phaseKey === 'backup_phase_failed' && a.adviceKey === 'advice_retry' && a.resultCode === 'PEER_UNREACHABLE', JSON.stringify(a));
  const full = view({ result: res('GENERATION_HISTORY_FULL', 'permanent', false) });
  ok(full.phaseKey === 'backup_phase_failed' && full.adviceKey === 'advice_generation_full' &&
    full.resultCode === 'GENERATION_HISTORY_FULL', JSON.stringify(full));
  const b = view({ result: res('FOLDER_IS_LINK', 'permanent', false) });
  ok(b.phaseKey === 'backup_phase_failed' && b.adviceKey === 'advice_fix', JSON.stringify(b));
  const c = view({ result: res('BACKUP_DISABLED', 'permanent', false) });
  ok(c.phaseKey === 'backup_phase_failed' && c.resultCode === 'BACKUP_DISABLED', JSON.stringify(c));
  ok(view({ result: res('ALREADY_RUNNING', 'busy', true) }).phaseKey === 'backup_phase_busy', 'busy');
  ok(view({ result: res('X', 'uncertain', false, false) }).phaseKey === 'backup_phase_uncertain', 'uncertain class alone');
});

check('V09 folder keys: every status code maps to a fixed key; unknown codes are unknown, never selected', () => {
  const m = { FOLDER_SELECTED: 'folder_selected', FOLDER_NOT_SELECTED: 'folder_none', GRANT_REVOKED: 'folder_revoked',
    GRANT_RECORD_CORRUPT: 'folder_record_bad', GRANT_RECORD_UNREADABLE: 'folder_record_bad', '': 'value_unknown', 'FOLDER_SELECTED ': 'value_unknown' };
  for (const [k, v] of Object.entries(m)) ok(V.folderKeyOf(k) === v, JSON.stringify(k) + ' -> ' + V.folderKeyOf(k));
});

check('C2 uncertain result blocks actions with a stale healthy snapshot (V12)', () => {
  for (const result of [res('UNKNOWN','uncertain'),res('UNKNOWN','permanent',false,true)]) {
    const v=view({result,knownCount:2});ok(!v.canChoose&&!v.canStart&&!v.canForgetKnown&&!v.canForgetCurrent,'uncertain result admitted action');
  }
});
check('C2 five owner states gate backup actions', () => {
  for(const ownerState of ['READY','CHECKING','BUSY','CLOSING','QUARANTINED']) {
    const v=view({ownerState,knownCount:2});ok(v.canStart===(ownerState==='READY'),'owner state '+ownerState);
    if(ownerState!=='READY')ok(!v.canChoose&&!v.canForgetKnown&&!v.canForgetCurrent,'mutation admitted '+ownerState);
  }
});
const failed = results.filter((r) => !r.ok).length;
console.log('\nP6 backup view (host): passed=' + (results.length - failed) + ' failed=' + failed);
process.exit(failed ? 1 : 0);
