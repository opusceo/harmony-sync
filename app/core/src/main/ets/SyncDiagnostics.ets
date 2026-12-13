export type AppSyncState =
  | 'UNINITIALIZED'
  | 'INITIALIZING'
  | 'READY'
  | 'SCANNING'
  | 'TRANSFERRING'
  | 'CANCELLING'
  | 'CLOSING'
  | 'CLOSED'
  | 'DEGRADED_QUARANTINE'
  | 'FAILED';

export type DiagnosticIssueCode =
  | 'NONE'
  | 'NOT_INITIALIZED'
  | 'ALREADY_RUNNING'
  | 'ADAPTER_CLOSED'
  | 'CATALOG_OPEN_FAILED'
  | 'CATALOG_UNCERTAIN'
  | 'LEASE_BUSY'
  | 'LEASE_UNCERTAIN'
  | 'FS_TIMEOUT_QUARANTINE'
  | 'FS_UNCERTAIN'
  | 'CONFIG_MISSING'
  | 'CONFIG_INVALID'
  | 'NETWORK_FAILED'
  | 'TLS_REJECTED'
  | 'CLUSTER_REFUSED'
  | 'CANCELLED'
  | 'RESTART_REQUIRED'
  | 'INTERNAL_ERROR';

export interface CatalogSummary {
  /**
   * The version the inbound catalog really carries, read from the database when the catalog was opened.
   * An empty string means no catalog is open; a version is never guessed and never hardcoded.
   */
  readonly inboundSchemaVersion: string;
  /**
   * The version of the outbound catalog. It stays empty until the outbound catalog is integrated into the
   * adapter: a version that was never read must not be shown.
   */
  readonly outboundSchemaVersion: string;
  readonly ready: boolean;
  readonly uncertain: boolean;
  readonly retainedLeases: number;
  readonly fsOverdue: boolean;
}

export interface DiagnosticSnapshot {
  readonly state: AppSyncState;
  readonly issueCode: DiagnosticIssueCode;
  readonly summary: string;
  readonly restartRequired: boolean;
  readonly busy: boolean;
  readonly lastTransitionMs: number;
  readonly lastTerminalOutcome: string;
  readonly catalog: CatalogSummary;
}

export interface AdapterTerminal {
  readonly ok: boolean;
  readonly state: AppSyncState;
  readonly issueCode: DiagnosticIssueCode;
  readonly restartRequired: boolean;
  readonly summary: string;
}

/**
 * F3 (audit): the one proof that the peer's certificate or TLS version was rejected is this typed error (or, on the outbound path,
 * a typed PinnedOpenError code mapped by the backup coordinator), never a word found in the text of some error.
 */
export class PeerTlsRejectedError extends Error {
  readonly code: string;
  constructor(code: string) {
    super(code);
    this.code = code;
  }
}

const MAX_SUMMARY_LEN = 160;

/**
 * Returns a fixed, safe, non-sensitive summary string for each stable issue code.
 * Never exposes raw Error.message to production UI.
 */
export function safeSummaryForCode(code: DiagnosticIssueCode, state?: AppSyncState): string {
  if (code === 'NONE') {
    if (state === 'UNINITIALIZED') return 'Not initialized';
    if (state === 'INITIALIZING') return 'Initializing catalog';
    if (state === 'SCANNING') return 'Scan in progress';
    if (state === 'TRANSFERRING') return 'Transfer in progress';
    if (state === 'CLOSING') return 'Shutting down';
    if (state === 'CLOSED') return 'Adapter closed';
    return 'Ready';
  }
  switch (code) {
    case 'NOT_INITIALIZED': return 'Adapter not initialized';
    case 'ALREADY_RUNNING': return 'Operation already in progress';
    case 'ADAPTER_CLOSED': return 'Adapter is closing or closed';
    case 'CATALOG_OPEN_FAILED': return 'Catalog open failed';
    case 'CATALOG_UNCERTAIN': return 'Catalog state uncertain; restart required';
    case 'LEASE_BUSY': return 'Sync lifecycle busy';
    case 'LEASE_UNCERTAIN': return 'Lifecycle lease uncertain; restart required';
    case 'FS_TIMEOUT_QUARANTINE': return 'Filesystem timeout; restart required';
    case 'FS_UNCERTAIN': return 'Filesystem state uncertain; restart required';
    case 'CONFIG_MISSING': return 'Sync configuration missing';
    case 'CONFIG_INVALID': return 'Device identity or paired device record invalid';
    case 'NETWORK_FAILED': return 'Network operation failed';
    case 'TLS_REJECTED': return 'Peer certificate rejected';
    case 'CLUSTER_REFUSED': return 'Peer folder configuration not accepted';
    case 'CANCELLED': return 'Operation cancelled';
    case 'RESTART_REQUIRED': return 'Restart required';
    case 'INTERNAL_ERROR': return 'Internal error';
  }
}

/**
 * Redacts private keys, filesystem paths, IP addresses, SQL statements,
 * and long hex/base64 tokens before exposing diagnostics or logging.
 */
export function redactDiagnosticText(raw: string): string {
  if (!raw) {
    return '';
  }
  let out = raw;
  out = out.replace(/-----BEGIN[\s\S]*?-----END[^-]*-----/g, '[REDACTED_KEY]');
  out = out.replace(/-----BEGIN [A-Z0-9 ]+-----/g, '[REDACTED_KEY]');
  out = out.replace(/\b(?:SELECT|INSERT|UPDATE|DELETE|PRAGMA|CREATE|DROP|ALTER)\b[\s\S]*/gi, '[REDACTED_SQL]');
  out = out.replace(/(?:file:\/\/|\/data\/|\/home\/|\/storage\/|\/mnt\/|[A-Za-z]:\\)[^\s,;)'"]+/g, '[REDACTED_PATH]');
  out = out.replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b/g, '[REDACTED_ADDR]');
  out = out.replace(/\b[0-9a-fA-F]{24,}\b/g, '[REDACTED_TOKEN]');
  out = out.replace(/[\r\n\t]+/g, ' ').trim();
  if (out.length > MAX_SUMMARY_LEN) {
    out = out.substring(0, MAX_SUMMARY_LEN - 3) + '...';
  }
  return out;
}
