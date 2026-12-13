/**
 * View model of the Backup screen (H013.2 P6). Pure ArkTS: no imports, no ArkUI, no I/O, so the host test runs it unchanged
 * (experiments/P6/test_backup_view.mjs).
 *
 * Rules the screen must never break:
 * 1. A cancellation REQUEST is shown as "cancelling" until the start has really ended (P51-M05). Only a finished start whose class
 *    is 'cancelled' is shown as cancelled; CANCEL_UNCERTAIN and GENERATION_DISCARD_UNCERTAIN are uncertain (restart).
 * 2. No phase means "backed up". The best phase is 'offered': the result text then comes from the P3 model (four claims).
 * 3. A demanded restart disables every action and is shown before anything else.
 * 4. With the production switch off, a backup cannot be started (BACKUP_DISABLED); the folder can still be chosen and its grants
 *    managed (G1-G3), which sends nothing.
 * 5. Grants are revoked only through an explicit action the user confirmed (the screen asks); a full history offers that management
 *    instead of a new choice (G2).
 * The model returns stable resource keys and codes only, never a URI or a path.
 */

/** The last finished start, as BackupStartResult reports it (codes and classes only). */
export interface BackupResultView {
  code: string;
  errorClass: string;
  manualRetry: boolean;
  restartRequired: boolean;
}

export interface BackupViewInput {
  ownerState?: string;
  /** The production ports exist (PRODUCTION_BACKUP_ENABLED). */
  enabled: boolean;
  /** FolderStatus.code; '' while unknown. */
  folderCode: string;
  knownCount: number;
  historyFull: boolean;
  /** A start is pending (its promise has not settled). */
  running: boolean;
  /** The adapter accepted a cancellation of the pending start. */
  cancelRequested: boolean;
  /** A folder operation (choose, forget) is pending. */
  grantBusy: boolean;
  /** The adapter demands a restart (snapshot) or the folder status is uncertain. */
  restartRequired: boolean;
  result: BackupResultView | undefined;
}

export interface BackupView {
  phaseKey: string;
  folderKey: string;
  adviceKey: string;
  /** The stable code shown next to a failed or refused result; '' when there is none. */
  resultCode: string;
  canChoose: boolean;
  canStart: boolean;
  canCancel: boolean;
  canForgetKnown: boolean;
  canForgetCurrent: boolean;
  /** G2: the history of grants is full; the screen offers grant management instead of a new choice. */
  offerManagement: boolean;
  /** The production switch is off: the screen says so instead of a start button that does nothing. */
  sendingDisabled: boolean;
}

export function folderKeyOf(code: string): string {
  switch (code) {
    case 'FOLDER_SELECTED':
      return 'folder_selected';
    case 'FOLDER_NOT_SELECTED':
      return 'folder_none';
    case 'GRANT_REVOKED':
      return 'folder_revoked';
    case 'GRANT_UNCERTAIN':
    case 'GRANT_RECORD_UNCERTAIN':
    case 'GRANT_OWNERSHIP_UNCERTAIN':
      return 'folder_uncertain';
    case 'GRANT_RECORD_CORRUPT':
    case 'GRANT_RECORD_UNREADABLE':
      return 'folder_record_bad';
    default:
      return 'value_unknown';
  }
}

export function phaseKeyOf(i: BackupViewInput): string {
  if (i.running) {
    // a request is not a result: until the start has ended, the cancellation is only requested
    return i.cancelRequested ? 'backup_phase_cancelling' : 'backup_phase_running';
  }
  if (i.restartRequired) {
    return 'backup_phase_restart';
  }
  if (i.result === undefined) {
    return 'backup_phase_idle';
  }
  if (i.result.restartRequired || i.result.errorClass === 'uncertain') {
    return 'backup_phase_uncertain';
  }
  switch (i.result.errorClass) {
    case 'none':
      return 'backup_phase_offered';
    case 'cancelled':
      return 'backup_phase_cancelled';
    case 'busy':
      return 'backup_phase_busy';
    default:
      return 'backup_phase_failed';
  }
}

function adviceKeyOf(i: BackupViewInput): string {
  if (i.running || i.result === undefined) {
    return '';
  }
  if (i.restartRequired || i.result.restartRequired || i.result.errorClass === 'uncertain') {
    return 'advice_restart';
  }
  if (i.result.errorClass === 'none') {
    return '';
  }
  if (i.result.code === 'GENERATION_HISTORY_FULL') {
    return 'advice_generation_full';
  }
  return i.result.manualRetry ? 'advice_retry' : 'advice_fix';
}

export function backupViewOf(i: BackupViewInput): BackupView {
  const resultUncertain: boolean = i.result !== undefined && (i.result.restartRequired || i.result.errorClass === 'uncertain');
  const idle: boolean = !i.running && !i.grantBusy && !i.restartRequired && !resultUncertain && (i.ownerState === undefined || i.ownerState === 'READY');
  const folderUncertain: boolean = folderKeyOf(i.folderCode) === 'folder_uncertain';
  const settledIdle: boolean = idle && !folderUncertain;
  const view: BackupView = {
    phaseKey: phaseKeyOf(i),
    folderKey: folderKeyOf(i.folderCode),
    adviceKey: adviceKeyOf(i),
    resultCode: !i.running && i.result !== undefined && i.result.errorClass !== 'none' ? i.result.code : '',
    canChoose: settledIdle && !i.historyFull,
    canStart: settledIdle && i.enabled && i.folderCode === 'FOLDER_SELECTED',
    canCancel: i.running && !i.cancelRequested,
    canForgetKnown: settledIdle && i.knownCount > 0,
    canForgetCurrent: settledIdle && (i.folderCode === 'FOLDER_SELECTED' || i.folderCode === 'GRANT_REVOKED'),
    offerManagement: settledIdle && i.historyFull,
    sendingDisabled: !i.enabled
  };
  return view;
}
