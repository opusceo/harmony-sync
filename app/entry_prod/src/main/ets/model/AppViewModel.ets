/**
 * View model of the Harmony Sync production UI.
 *
 * Pure ArkTS: no ArkUI, no platform imports, no side effects.
 * Every rule that the UI shows is derived here so that it can be unit tested
 * outside the device (see experiments/H011-A2-ownership/A08/f2-b3-evidence).
 *
 * The adapter is the only source of truth: every field below is a projection
 * of DiagnosticSnapshot. Nothing is invented, no device, no statistic and no
 * successful backup is ever derived from anything else.
 *
 * Two rules are deliberately defensive:
 *
 * 1. A required restart or an uncertain catalog must never be shown as a
 *    healthy state, whatever the adapter state says. The adapter can report
 *    state READY together with restartRequired (for example when a filesystem
 *    budget expired after the catalog was opened), so the readiness chip is
 *    derived from the flags first and from the state second.
 * 2. Without a snapshot the UI shows an unknown state. It never falls back to
 *    normal values and never derives a time from the epoch.
 *
 * The model never returns display text for diagnostic values. It returns
 * stable resource keys, and the screens map those keys onto system resources,
 * so the Czech and English texts live in the resource tables only.
 */

import { DiagnosticSnapshot } from '@harmonysync/core';

/** The four main screens of the product UI, in navigation order. */
export type ScreenId = 'overview' | 'devices' | 'backup' | 'settings';

export interface ScreenDef {
  id: ScreenId;
  order: number;
  titleKey: string;
}

export const SCREENS: ScreenDef[] = [
  { id: 'overview', order: 0, titleKey: 'nav_overview' },
  { id: 'devices', order: 1, titleKey: 'nav_devices' },
  { id: 'backup', order: 2, titleKey: 'nav_backup' },
  { id: 'settings', order: 3, titleKey: 'nav_settings' }
];

export function screenCount(): number {
  return SCREENS.length;
}

export function screenAt(index: number): ScreenDef {
  if (!Number.isInteger(index) || index < 0 || index >= SCREENS.length) {
    return SCREENS[0];
  }
  return SCREENS[index];
}

export function screenIndexOf(id: ScreenId): number {
  for (let i = 0; i < SCREENS.length; i++) {
    if (SCREENS[i].id === id) {
      return i;
    }
  }
  return 0;
}

export function nextScreenIndex(index: number, delta: number): number {
  const raw: number = index + delta;
  if (!Number.isInteger(raw) || raw < 0) {
    return 0;
  }
  if (raw >= SCREENS.length) {
    return SCREENS.length - 1;
  }
  return raw;
}

/** Readiness of the app as shown on the overview screen. */
export type ReadinessLevel = 'unknown' | 'initializing' | 'ready' | 'busy' | 'degraded' | 'failed' | 'closed';

/**
 * Connection state.
 *
 * 'none'     no peer has been paired yet.
 * 'error'    a real network or TLS failure.
 * 'catalog'  a local catalog failure; the connection is not the cause.
 * 'local'    another local failure; the connection state cannot be determined.
 * 'degraded' uncertain state, restart required.
 * 'unknown'  no snapshot, or the adapter cannot report the connection yet.
 */
export type ConnectionLevel = 'none' | 'busy' | 'error' | 'catalog' | 'local' | 'degraded' | 'unknown';

/** Catalog state as shown to the user. */
export type CatalogLevel = 'ready' | 'not_ready' | 'uncertain' | 'unknown';

/** Result of the last terminal operation reported by the adapter. */
export type OperationKind = 'none' | 'scanned' | 'failed' | 'cancelled' | 'unknown';

/** Resource key used for every value that cannot be determined. */
export const UNKNOWN_KEY: string = 'value_unknown';

/** Codes that describe a real failure of the connection to a peer. */
export function isNetworkCode(code: string): boolean {
  return code === 'NETWORK_FAILED' || code === 'TLS_REJECTED' || code === 'CLUSTER_REFUSED';
}

/** Codes that describe a local catalog failure, never a network failure. */
export function isCatalogCode(code: string): boolean {
  return code === 'CATALOG_OPEN_FAILED' || code === 'CATALOG_UNCERTAIN';
}

/**
 * True when the adapter demands a restart or reports an uncertain catalog.
 * Such a snapshot must never be presented as a healthy state.
 */
export function restartDemanded(snap: DiagnosticSnapshot | undefined): boolean {
  if (snap === undefined) {
    return false;
  }
  return snap.restartRequired || snap.catalog.uncertain;
}

function baseReadinessOf(state: string): ReadinessLevel {
  switch (state) {
    case 'INITIALIZING':
      return 'initializing';
    case 'READY':
      return 'ready';
    case 'SCANNING':
    case 'TRANSFERRING':
    case 'CANCELLING':
      return 'busy';
    case 'DEGRADED_QUARANTINE':
      return 'degraded';
    case 'FAILED':
      return 'failed';
    case 'CLOSING':
    case 'CLOSED':
      return 'closed';
    default:
      return 'unknown';
  }
}

/**
 * Readiness shown to the user.
 *
 * A demanded restart or an uncertain catalog wins over every state that would
 * otherwise look healthy or in progress: no green readiness while a restart is
 * required. States that already carry their own severity (failed, closed,
 * quarantined, not initialized) keep it, so no information is hidden.
 */
export function readinessOf(snap: DiagnosticSnapshot | undefined): ReadinessLevel {
  if (snap === undefined) {
    return 'unknown';
  }
  const base: ReadinessLevel = baseReadinessOf(snap.state);
  if (restartDemanded(snap) && (base === 'ready' || base === 'initializing' || base === 'busy')) {
    return 'degraded';
  }
  return base;
}

export function connectionOf(snap: DiagnosticSnapshot | undefined): ConnectionLevel {
  if (snap === undefined) {
    return 'unknown';
  }
  if (isNetworkCode(snap.issueCode)) {
    return 'error';
  }
  if (isCatalogCode(snap.issueCode)) {
    return 'catalog';
  }
  const readiness: ReadinessLevel = readinessOf(snap);
  if (readiness === 'busy') {
    return 'busy';
  }
  if (readiness === 'degraded') {
    return 'degraded';
  }
  if (readiness === 'failed') {
    return 'local';
  }
  if (readiness === 'ready') {
    return 'none';
  }
  return 'unknown';
}

export function lastOperationOf(snap: DiagnosticSnapshot | undefined): OperationKind {
  if (snap === undefined) {
    return 'unknown';
  }
  switch (snap.lastTerminalOutcome) {
    case 'scanned':
      return 'scanned';
    case 'cancelled':
      return 'cancelled';
    case 'failed':
      return 'failed';
    case 'none':
      return 'none';
    default:
      return 'unknown';
  }
}

/**
 * Availability of every action of the product UI.
 *
 * 'scan' and 'scheduleBackup' stay unavailable: the send-only role (H013) is
 * not implemented and a scan is not started from the UI yet. They are shown as
 * unavailable instead of being hidden or faked. Pairing (H017) is not a rule of
 * the adapter snapshot: the Devices screen works from the identity and peer
 * stores.
 */
export interface ActionAvailability {
  checkReadiness: boolean;
  cancelOperation: boolean;
  refresh: boolean;
  scan: boolean;
  scheduleBackup: boolean;
}

export function actionAvailability(snap: DiagnosticSnapshot | undefined): ActionAvailability {
  if (snap === undefined) {
    return {
      checkReadiness: false,
      cancelOperation: false,
      refresh: false,
      scan: false,
      scheduleBackup: false
    };
  }
  const busy: boolean = snap.busy;
  const closed: boolean = snap.state === 'CLOSING' || snap.state === 'CLOSED';
  const restart: boolean = restartDemanded(snap);
  return {
    checkReadiness: !busy && !closed && !restart,
    cancelOperation: snap.state === 'SCANNING' || snap.state === 'TRANSFERRING',
    refresh: !busy,
    scan: false,
    scheduleBackup: false
  };
}

/** A product feature that is explicitly marked as not available yet. */
export interface FeatureAvailability {
  id: string;
  labelKey: string;
  available: boolean;
  reasonKey: string;
}

export function unavailableFeatures(): FeatureAvailability[] {
  return [
    { id: 'scan', labelKey: 'feature_scan', available: false, reasonKey: 'feature_scan_reason' },
    { id: 'backup', labelKey: 'feature_backup', available: false, reasonKey: 'feature_backup_reason' }
  ];
}

/** Stable resource key of an adapter state. */
export function stateLabelKey(state: string): string {
  switch (state) {
    case 'UNINITIALIZED':
      return 'state_uninitialized';
    case 'INITIALIZING':
      return 'state_initializing';
    case 'READY':
      return 'state_ready';
    case 'SCANNING':
      return 'state_scanning';
    case 'TRANSFERRING':
      return 'state_transferring';
    case 'CANCELLING':
      return 'state_cancelling';
    case 'CLOSING':
      return 'state_closing';
    case 'CLOSED':
      return 'state_closed';
    case 'DEGRADED_QUARANTINE':
      return 'state_degraded_quarantine';
    case 'FAILED':
      return 'state_failed';
    default:
      return UNKNOWN_KEY;
  }
}

/** Stable resource key of a diagnostic issue code. */
export function issueLabelKey(code: string): string {
  switch (code) {
    case 'NONE':
      return 'issue_none';
    case 'NOT_INITIALIZED':
      return 'issue_not_initialized';
    case 'ALREADY_RUNNING':
      return 'issue_already_running';
    case 'ADAPTER_CLOSED':
      return 'issue_adapter_closed';
    case 'CATALOG_OPEN_FAILED':
      return 'issue_catalog_open_failed';
    case 'CATALOG_UNCERTAIN':
      return 'issue_catalog_uncertain';
    case 'LEASE_BUSY':
      return 'issue_lease_busy';
    case 'LEASE_UNCERTAIN':
      return 'issue_lease_uncertain';
    case 'FS_TIMEOUT_QUARANTINE':
      return 'issue_fs_timeout_quarantine';
    case 'FS_UNCERTAIN':
      return 'issue_fs_uncertain';
    case 'CONFIG_MISSING':
      return 'issue_config_missing';
    case 'CONFIG_INVALID':
      return 'issue_config_invalid';
    case 'NETWORK_FAILED':
      return 'issue_network_failed';
    case 'TLS_REJECTED':
      return 'issue_tls_rejected';
    case 'CLUSTER_REFUSED':
      return 'issue_cluster_refused';
    case 'CANCELLED':
      return 'issue_cancelled';
    case 'RESTART_REQUIRED':
      return 'issue_restart_required';
    case 'INTERNAL_ERROR':
      return 'issue_internal_error';
    default:
      return UNKNOWN_KEY;
  }
}

/**
 * Stable resource key of the safe summary of a snapshot.
 *
 * The core builds its summary from the same (code, state) pair, so the UI
 * localizes it from the stable codes instead of showing the English text.
 */
export function summaryLabelKey(code: string, state: string): string {
  if (code === 'NONE') {
    switch (state) {
      case 'UNINITIALIZED':
        return 'summary_uninitialized';
      case 'INITIALIZING':
        return 'summary_initializing';
      case 'SCANNING':
        return 'summary_scanning';
      case 'TRANSFERRING':
        return 'summary_transferring';
      case 'CLOSING':
        return 'summary_closing';
      case 'CLOSED':
        return 'summary_closed';
      case 'READY':
        return 'summary_ready';
      default:
        return UNKNOWN_KEY;
    }
  }
  switch (code) {
    case 'NOT_INITIALIZED':
      return 'summary_not_initialized';
    case 'ALREADY_RUNNING':
      return 'summary_already_running';
    case 'ADAPTER_CLOSED':
      return 'summary_adapter_closed';
    case 'CATALOG_OPEN_FAILED':
      return 'summary_catalog_open_failed';
    case 'CATALOG_UNCERTAIN':
      return 'summary_catalog_uncertain';
    case 'LEASE_BUSY':
      return 'summary_lease_busy';
    case 'LEASE_UNCERTAIN':
      return 'summary_lease_uncertain';
    case 'FS_TIMEOUT_QUARANTINE':
      return 'summary_fs_timeout_quarantine';
    case 'FS_UNCERTAIN':
      return 'summary_fs_uncertain';
    case 'CONFIG_MISSING':
      return 'summary_config_missing';
    case 'CONFIG_INVALID':
      return 'summary_config_invalid';
    case 'NETWORK_FAILED':
      return 'summary_network_failed';
    case 'TLS_REJECTED':
      return 'summary_tls_rejected';
    case 'CLUSTER_REFUSED':
      return 'summary_cluster_refused';
    case 'CANCELLED':
      return 'summary_cancelled';
    case 'RESTART_REQUIRED':
      return 'summary_restart_required';
    case 'INTERNAL_ERROR':
      return 'summary_internal_error';
    default:
      return UNKNOWN_KEY;
  }
}

/** Stable resource key of the last terminal outcome. */
export function outcomeLabelKey(outcome: string): string {
  switch (outcome) {
    case 'none':
      return 'operation_none';
    case 'scanned':
      return 'operation_scanned';
    case 'failed':
      return 'operation_failed';
    case 'cancelled':
      return 'operation_cancelled';
    default:
      return UNKNOWN_KEY;
  }
}

export function catalogLevelOf(snap: DiagnosticSnapshot | undefined): CatalogLevel {
  if (snap === undefined) {
    return 'unknown';
  }
  if (snap.catalog.uncertain) {
    return 'uncertain';
  }
  // A demanded restart forbids every further operation, so the catalog must
  // never be presented as ready, whatever the adapter reports for it.
  if (restartDemanded(snap)) {
    return 'not_ready';
  }
  return snap.catalog.ready ? 'ready' : 'not_ready';
}

export function catalogLabelKey(level: string): string {
  switch (level) {
    case 'ready':
      return 'catalog_ready';
    case 'not_ready':
      return 'catalog_not_ready';
    case 'uncertain':
      return 'catalog_uncertain';
    default:
      return UNKNOWN_KEY;
  }
}

/**
 * The two schema versions of the two database files, as "inbound / outbound". A version that was never
 * read is shown as absent, never as a value: the screen must not report a version the catalog does not
 * carry.
 */
export function schemaVersionOf(snap: DiagnosticSnapshot | undefined): string | undefined {
  if (snap === undefined) {
    return undefined;
  }
  const inbound: string = snap.catalog.inboundSchemaVersion;
  const outbound: string = snap.catalog.outboundSchemaVersion;
  if (inbound.length === 0 && outbound.length === 0) {
    return undefined;
  }
  return (inbound.length > 0 ? inbound : '-') + ' / ' + (outbound.length > 0 ? outbound : '-');
}

export function retainedLeasesOf(snap: DiagnosticSnapshot | undefined): number | undefined {
  if (snap === undefined) {
    return undefined;
  }
  return snap.catalog.retainedLeases;
}

export function fsOverdueOf(snap: DiagnosticSnapshot | undefined): boolean | undefined {
  if (snap === undefined) {
    return undefined;
  }
  return snap.catalog.fsOverdue;
}

/**
 * The single restart decision of the UI: undefined without a snapshot,
 * otherwise true when the adapter demands a restart or reports an uncertain
 * catalog. Every screen and every diagnostics row uses this accessor, so the
 * banner, the readiness chip, the catalog row, the summary and the table can
 * never disagree.
 */
export function restartDemandedOf(snap: DiagnosticSnapshot | undefined): boolean | undefined {
  if (snap === undefined) {
    return undefined;
  }
  return restartDemanded(snap);
}

/** Summary keys that describe a healthy or running state. */
const HEALTHY_SUMMARY_KEYS: string[] = [
  'summary_ready',
  'summary_initializing',
  'summary_scanning',
  'summary_transferring'
];

/**
 * Resource key of the localized safe summary.
 *
 * The summary is derived from the stable (code, state) pair, exactly like the
 * summary of the core. When a restart is demanded the pair can still describe
 * a healthy state (READY with code NONE), so the summary is replaced by the
 * restart summary: a healthy sentence must never accompany a degraded chip.
 */
export function summaryKeyOf(snap: DiagnosticSnapshot | undefined): string {
  if (snap === undefined) {
    return UNKNOWN_KEY;
  }
  const key: string = summaryLabelKey(snap.issueCode, snap.state);
  if (restartDemanded(snap) && HEALTHY_SUMMARY_KEYS.indexOf(key) >= 0) {
    return 'summary_restart_required';
  }
  return key;
}

/** The unified restart presentation of a snapshot. */
export interface RestartPresentation {
  /** undefined without a snapshot. */
  demanded: boolean | undefined;
  readiness: ReadinessLevel;
  catalog: CatalogLevel;
  summaryKey: string;
  /** Resource key of the restart value in the diagnostics table. */
  restartValueKey: string;
}

export function restartPresentationOf(snap: DiagnosticSnapshot | undefined): RestartPresentation {
  const demanded: boolean | undefined = restartDemandedOf(snap);
  return {
    demanded: demanded,
    readiness: readinessOf(snap),
    catalog: catalogLevelOf(snap),
    summaryKey: summaryKeyOf(snap),
    restartValueKey: demanded === undefined ? UNKNOWN_KEY : (demanded ? 'value_yes' : 'value_no')
  };
}

/**
 * Stable key of everything the screens show.
 *
 * Two snapshots with the same key render identically, so the periodic refresh
 * can skip the assignment and avoid re-rendering all four screens every
 * second when nothing changed.
 */
export function snapshotKey(snap: DiagnosticSnapshot | undefined): string {
  if (snap === undefined) {
    return 'none';
  }
  return [
    snap.state,
    snap.issueCode,
    snap.restartRequired ? 'r1' : 'r0',
    snap.busy ? 'b1' : 'b0',
    snap.lastTransitionMs.toString(),
    snap.lastTerminalOutcome,
    snap.catalog.ready ? 'c1' : 'c0',
    snap.catalog.uncertain ? 'u1' : 'u0',
    snap.catalog.inboundSchemaVersion + '/' + snap.catalog.outboundSchemaVersion,
    snap.catalog.retainedLeases.toString(),
    snap.catalog.fsOverdue ? 'f1' : 'f0'
  ].join('|');
}

/**
 * Wall clock of the last state change, or undefined when it is unknown.
 * A timestamp of zero (or less) means "never recorded" and must never be
 * rendered as a time derived from the epoch.
 */
export function lastTransitionOf(snap: DiagnosticSnapshot | undefined): number | undefined {
  if (snap === undefined || !(snap.lastTransitionMs > 0)) {
    return undefined;
  }
  return snap.lastTransitionMs;
}

/** How a diagnostic value is rendered by the settings screen. */
export type DiagnosticValueKind = 'resource' | 'text' | 'unknown';

/** One row of the safe diagnostics table. */
export interface DiagnosticRow {
  labelKey: string;
  kind: DiagnosticValueKind;
  /** Resource key of the localized value when kind is 'resource'. */
  valueKey: string;
  /** Literal value when kind is 'text' (schema version, counts, timestamps). */
  value: string;
  /** Stable code behind the row; empty when the value is unknown. */
  code: string;
}

function resourceRow(labelKey: string, valueKey: string, code: string): DiagnosticRow {
  return { labelKey: labelKey, kind: 'resource', valueKey: valueKey, value: '', code: code };
}

function textRow(labelKey: string, value: string, code: string): DiagnosticRow {
  return { labelKey: labelKey, kind: 'text', valueKey: '', value: value, code: code };
}

function unknownRow(labelKey: string): DiagnosticRow {
  return { labelKey: labelKey, kind: 'unknown', valueKey: UNKNOWN_KEY, value: '', code: '' };
}

/**
 * The safe diagnostics table.
 *
 * Without a snapshot the table is empty: the screen then states that no
 * diagnostics are available instead of showing normal values.
 */
export function diagnosticRows(snap: DiagnosticSnapshot | undefined, ownerState: string = 'READY'): DiagnosticRow[] {
  const rows: DiagnosticRow[] = [];
  if (snap === undefined) {
    return rows;
  }
  const presentation: RestartPresentation = restartPresentationOf(snap);
  let visibleState: string = snap.state;
  if (ownerState === 'CHECKING') { visibleState = 'INITIALIZING'; }
  else if (ownerState === 'CLOSING') { visibleState = 'CLOSING'; }
  else if (ownerState === 'QUARANTINED') { visibleState = 'DEGRADED_QUARANTINE'; }
  else if (ownerState === 'BUSY') { visibleState = 'BUSY'; }
  if (ownerState !== 'READY') {
    presentation.catalog = ownerState === 'QUARANTINED' ? 'uncertain' : 'not_ready';
    if (ownerState === 'QUARANTINED') { presentation.demanded = true; presentation.restartValueKey = 'value_yes'; presentation.summaryKey = 'summary_restart_required'; }
    else if (ownerState === 'CHECKING') { presentation.summaryKey = 'summary_initializing'; }
    else if (ownerState === 'CLOSING') { presentation.summaryKey = 'summary_closed'; }
    else if (ownerState === 'BUSY') { presentation.summaryKey = 'summary_already_running'; }
  }
  rows.push(resourceRow('diag_state', ownerState === 'BUSY' ? 'owner_busy' : stateLabelKey(visibleState), visibleState));
  const issue: string = ownerState === 'QUARANTINED' ? 'RESTART_REQUIRED' : snap.issueCode;
  rows.push(resourceRow('diag_issue', issueLabelKey(issue), issue));
  rows.push(resourceRow('diag_summary', presentation.summaryKey, snap.issueCode));
  rows.push(
    resourceRow(
      'diag_restart',
      presentation.restartValueKey,
      presentation.demanded === true ? 'yes' : 'no'
    )
  );
  rows.push(resourceRow('diag_catalog', catalogLabelKey(presentation.catalog), presentation.catalog));
  const schema: string | undefined = schemaVersionOf(snap);
  rows.push(schema === undefined ? unknownRow('diag_schema') : textRow('diag_schema', schema, schema));
  if (ownerState === 'QUARANTINED') { rows.push(unknownRow('diag_leases')); }
  else { rows.push(textRow('diag_leases', snap.catalog.retainedLeases.toString(), snap.catalog.retainedLeases.toString())); }
  rows.push(
    ownerState === 'QUARANTINED' && !snap.catalog.fsOverdue ? unknownRow('diag_fs') :
      resourceRow('diag_fs', snap.catalog.fsOverdue ? 'fs_overdue' : 'fs_ok', snap.catalog.fsOverdue ? 'overdue' : 'ok')
  );
  const transition: number | undefined = lastTransitionOf(snap);
  rows.push(
    transition === undefined
      ? unknownRow('diag_last_transition')
      : textRow('diag_last_transition', formatStamp(transition), transition.toString())
  );
  rows.push(resourceRow('diag_last_outcome', outcomeLabelKey(snap.lastTerminalOutcome), snap.lastTerminalOutcome));
  return rows;
}

function pad2(value: number): string {
  return value < 10 ? '0' + value.toString() : value.toString();
}

/** Wall clock time of a diagnostic timestamp, e.g. 14:03:27. */
export function formatClock(ms: number): string {
  const d: Date = new Date(ms);
  return pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
}

/** Full local timestamp of a diagnostic event, e.g. 2026-12-05 14:03:27. */
export function formatStamp(ms: number): string {
  const d: Date = new Date(ms);
  return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + ' ' + formatClock(ms);
}
