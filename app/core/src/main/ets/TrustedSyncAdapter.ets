import { common } from '@kit.AbilityKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { FsBoundary, FsTimeoutError, FsUncertainError } from './FsBoundary';
import { LifecycleLease } from './LifecycleLease';
import { LiveCatalog } from './LiveCatalog';
import { LeaseReleaseError, LeaseUncertainError, SessionRejectedError } from './SessionAdmission';
import {
  AdapterTerminal,
  AppSyncState,
  CatalogSummary,
  DiagnosticIssueCode,
  DiagnosticSnapshot,
  PeerTlsRejectedError,
  safeSummaryForCode
} from './SyncDiagnostics';
import { FetchOutcome, SyncConfig, SyncSession } from './SyncSession';
import { ConfigResult, composeConfigBorrowed } from './ConfigProvider';
import { IdentityStore } from './IdentityStore';
import { PeerStore } from './PeerStore';
import { OperationEnvelope, EnvelopeTicket } from './OperationEnvelope';
import { CatalogUncertainError } from './TransactionBoundary';
import {
  BackupCoordinator,
  BackupRecordStore, BackupRecordCorruptError,
  BackupErrorClass,
  BackupPorts,
  BackupStartResult,
  CODE_BACKUP_DISABLED,
  CODE_SESSION_FAILED,
  manualRetryAllowed
} from './outbound/BackupCoordinator';
import { BackupOutcome, restoreAfterRestart, corruptRecordOutcome } from './outbound/BackupStatus';

/** Responder codes that are a typed TLS rejection (PinnedOpenError), mapped without reading any message text (F3). */
const BACKUP_TLS_CODES: string[] = ['OPEN_PIN_MISMATCH', 'OPEN_TLS_VERSION', 'OPEN_CERT_UNAVAILABLE'];

/** The stable diagnostic code of a backup start (the precise code stays in BackupStartResult and in the outcome). */
export function backupDiagnosticCode(r: BackupStartResult): DiagnosticIssueCode {
  const c: string = r.code;
  if (r.errorClass === 'none') { return 'NONE'; }
  if (BACKUP_TLS_CODES.indexOf(c) >= 0) { return 'TLS_REJECTED'; }
  if (c === 'CONFIG_INVALID' || c === 'OPEN_CONFIG_INVALID') { return 'CONFIG_INVALID'; }
  if (c === 'CONFIG_MISSING') { return 'CONFIG_MISSING'; }
  if (c.startsWith('PEER_') && r.outcome !== null && r.outcome.verdict === 'refused') { return 'CLUSTER_REFUSED'; }
  if (r.errorClass === 'cancelled') { return 'CANCELLED'; }
  if (r.errorClass === 'busy') { return c === 'ALREADY_RUNNING' ? 'ALREADY_RUNNING' : 'LEASE_BUSY'; }
  if (r.errorClass === 'network') { return 'NETWORK_FAILED'; }
  if (r.errorClass === 'uncertain') {
    if (c === 'CATALOG_UNCERTAIN') { return 'CATALOG_UNCERTAIN'; }
    if (c === 'STATUS_UNCERTAIN') { return 'FS_UNCERTAIN'; }
    return 'RESTART_REQUIRED';
  }
  return 'INTERNAL_ERROR';
}

export interface AdapterCatalogHandle {
  isUncertain(): boolean;
  /** The schema version the opened catalog really carries, read from the database. */
  schemaVersion(checkpoint?: () => void): Promise<string>;
  close(): Promise<void>;
}

export interface AdapterScanHandle {
  scan(): Promise<void>;
  cancel(reason: string): boolean;
  diagnosticsRestartRequired(): boolean;
}

export interface AdapterPlatform {
  openCatalog(dbName: string, checkpoint?: () => void): Promise<AdapterCatalogHandle>;
  createScanSession(catalog: AdapterCatalogHandle, config: SyncConfig): AdapterScanHandle;
  hasOverdueFs(): boolean;
  retainedLeaseCount(): number;
  hasRetainedLeases(): boolean;
  isSessionQuarantined(): boolean;
}

class NativeAdapterScanHandle implements AdapterScanHandle {
  private session: SyncSession;
  constructor(session: SyncSession) {
    this.session = session;
  }
  async scan(): Promise<void> {
    await this.session.scan();
  }
  cancel(reason: string): boolean {
    return this.session.cancel(reason);
  }
  diagnosticsRestartRequired(): boolean {
    return this.session.diagnostics().restartRequired;
  }
}

export class NativeAdapterPlatform implements AdapterPlatform {
  private ctx: common.UIAbilityContext;
  constructor(ctx: common.UIAbilityContext) {
    this.ctx = ctx;
  }
  async openCatalog(dbName: string, checkpoint?: () => void): Promise<AdapterCatalogHandle> {
    return await LiveCatalog.open(this.ctx, dbName, checkpoint);
  }
  createScanSession(catalog: AdapterCatalogHandle, config: SyncConfig): AdapterScanHandle {
    const session = new SyncSession(config, catalog as LiveCatalog, false);
    return new NativeAdapterScanHandle(session);
  }
  hasOverdueFs(): boolean {
    return FsBoundary.hasUncertain();
  }
  retainedLeaseCount(): number {
    return LifecycleLease.retainedCount();
  }
  hasRetainedLeases(): boolean {
    return LifecycleLease.hasRetained();
  }
  isSessionQuarantined(): boolean {
    return SyncSession.isQuarantined();
  }
}

/** Supplies the configuration for one scan (H017: composed from the identity and peer stores). Called at every scan. */
export type ConfigSource = () => Promise<ConfigResult>;
export interface AdapterOwnership {
  envelope: OperationEnvelope;
  identities: IdentityStore;
  peers: PeerStore;
  localName: string;
}

export class TrustedSyncAdapter {
  private historyStore: BackupRecordStore | undefined;
  private historyLoaded: boolean = false;
  private history: BackupOutcome | null = null;
  private historyKind: string = 'loading';
  private platform: AdapterPlatform;
  private dbName: string;
  private config: SyncConfig | undefined;
  private configSource: ConfigSource | undefined;
  private resolvingConfig: boolean = false;
  private scanConfigPending: boolean = false;
  private scanCancelPending: boolean = false;
  private ownership: AdapterOwnership | undefined;
  private ownerTicket: EnvelopeTicket | undefined;
  private catalog: AdapterCatalogHandle | undefined = undefined;
  private activeScan: AdapterScanHandle | undefined = undefined;
  private retainedScan: AdapterScanHandle | undefined = undefined;
  private initPromise: Promise<AdapterTerminal> | undefined = undefined;
  private scanPromise: Promise<AdapterTerminal> | undefined = undefined;
  private shutdownPromise: Promise<void> | undefined = undefined;
  private shutdownRequested: boolean = false;
  private state: AppSyncState = 'UNINITIALIZED';
  private issueCode: DiagnosticIssueCode = 'NONE';
  private summary: string = safeSummaryForCode('NONE', 'UNINITIALIZED');
  private restartRequired: boolean = false;
  private lastTransitionMs: number = Date.now();
  private lastTerminalOutcome: string = 'none';
  /** Read from the opened inbound catalog; empty while no catalog is open. Never hardcoded. */
  private inboundSchemaVersion: string = '';
  /** H013.2 P4: the backup session owner; undefined in production (no ports: BACKUP_DISABLED, sending stays off). */
  private backup: BackupCoordinator | undefined = undefined;
  private backupRunning: boolean = false;
  private backupPromise: Promise<BackupStartResult> | undefined = undefined;
  /** P4-M04: a backup is composing its configuration; a cancel or background in that window is remembered, never lost. */
  private backupConfigPending: boolean = false;
  private backupCancelPending: boolean = false;

  constructor(platform: AdapterPlatform, dbName: string = 'harmonysync-prod.db', config?: SyncConfig, configSource?: ConfigSource,
    backup?: BackupPorts, ownership?: AdapterOwnership, history?: BackupRecordStore) {
    this.historyStore = history;
    this.ownership = ownership;
    this.platform = platform;
    this.dbName = dbName;
    this.config = config;
    this.configSource = configSource;
    if (backup !== undefined) {
      this.backup = new BackupCoordinator(backup);
    }
  }

  /**
   * backup (P6): the production ports from NativeBackupPorts.productionBackupPorts, which is undefined while the production switch
   * (ProductionBackup.PRODUCTION_BACKUP_ENABLED) is off. Without ports every backup start is BACKUP_DISABLED before any I/O.
   */
  static forAbility(ctx: common.UIAbilityContext, dbName: string = 'harmonysync-prod.db', config?: SyncConfig,
    configSource?: ConfigSource, backup?: BackupPorts, ownership?: AdapterOwnership, history?: BackupRecordStore): TrustedSyncAdapter {
    return new TrustedSyncAdapter(new NativeAdapterPlatform(ctx), dbName, config, configSource, backup, ownership, history);
  }

  private transition(next: AppSyncState, code: DiagnosticIssueCode): void {
    this.state = next;
    this.issueCode = code;
    this.summary = safeSummaryForCode(code, next);
    this.lastTransitionMs = Date.now();
    hilog.info(
      0x0000,
      'HS_ADAPTER',
      'state=%{public}s code=%{public}s restart=%{public}s',
      this.state,
      this.issueCode,
      this.restartRequired.toString()
    );
  }

  private checkGlobalQuarantine(): boolean {
    return (
      this.restartRequired ||
      this.platform.hasOverdueFs() ||
      this.platform.hasRetainedLeases() ||
      this.platform.isSessionQuarantined() ||
      (this.backup !== undefined && this.backup.requiresRestart()) ||
      (this.catalog !== undefined && this.catalog.isUncertain())
    );
  }

  private classifyError(err: Error): DiagnosticIssueCode {
    if (err instanceof FsTimeoutError) {
      return 'FS_TIMEOUT_QUARANTINE';
    }
    if (err instanceof FsUncertainError) {
      return 'FS_UNCERTAIN';
    }
    if (err instanceof CatalogUncertainError) {
      return 'CATALOG_UNCERTAIN';
    }
    if (err instanceof LeaseUncertainError || err instanceof LeaseReleaseError) {
      return 'LEASE_UNCERTAIN';
    }
    if (err instanceof SessionRejectedError) {
      return err.message.indexOf('restart') >= 0 ? 'RESTART_REQUIRED' : 'LEASE_BUSY';
    }
    // F3: a rejected certificate or TLS version is known only from the typed error, never from words in a message
    if (err instanceof PeerTlsRejectedError) {
      return 'TLS_REJECTED';
    }
    const msg = String(err.message).toLowerCase();
    if (msg.indexOf('cancelled') >= 0) {
      return 'CANCELLED';
    }
    // The peer answered, but its folder setup is not one the session accepts (for instance a folder shared with more than two
    // devices, or an encrypted or paused folder).
    if (msg.indexOf('unexpected cluster configuration') >= 0) {
      return 'CLUSTER_REFUSED';
    }
    if (msg.indexOf('connect') >= 0 || msg.indexOf('socket') >= 0 || msg.indexOf('network') >= 0 || msg.indexOf('timeout') >= 0) {
      return 'NETWORK_FAILED';
    }
    return 'INTERNAL_ERROR';
  }

  private isUncertainCode(code: DiagnosticIssueCode): boolean {
    return (
      code === 'FS_TIMEOUT_QUARANTINE' ||
      code === 'FS_UNCERTAIN' ||
      code === 'CATALOG_UNCERTAIN' ||
      code === 'LEASE_UNCERTAIN' ||
      code === 'RESTART_REQUIRED'
    );
  }

  /** Read again after an await: the state may have changed while the configuration was being composed. */
  private isClosingOrClosed(): boolean {
    return this.shutdownRequested || this.state === 'CLOSING' || this.state === 'CLOSED';
  }

  private isBusy(): boolean {
    return (
      this.state === 'INITIALIZING' ||
      this.state === 'SCANNING' ||
      this.state === 'TRANSFERRING' ||
      this.state === 'CANCELLING' ||
      this.state === 'CLOSING' ||
      this.resolvingConfig ||
      this.backupRunning
    );
  }

  snapshot(): DiagnosticSnapshot {
    const uncertain = this.checkGlobalQuarantine();
    const catSummary: CatalogSummary = {
      inboundSchemaVersion: this.catalog !== undefined ? this.inboundSchemaVersion : '',
      // The outbound catalog is not integrated into this adapter yet: a version that was never read is
      // reported as absent instead of being invented. Integration is a mandatory condition before use.
      outboundSchemaVersion: '',
      ready: this.catalog !== undefined && !uncertain && this.state !== 'CLOSING' && this.state !== 'CLOSED',
      uncertain: uncertain,
      retainedLeases: this.platform.retainedLeaseCount(),
      fsOverdue: this.platform.hasOverdueFs()
    };
    return {
      state: this.state,
      issueCode: this.issueCode,
      summary: this.summary,
      restartRequired: this.restartRequired || uncertain,
      busy: this.isBusy(),
      lastTransitionMs: this.lastTransitionMs,
      lastTerminalOutcome: this.lastTerminalOutcome,
      catalog: catSummary
    };
  }

  private terminal(ok: boolean, overrideCode?: DiagnosticIssueCode): AdapterTerminal {
    const code = overrideCode !== undefined ? overrideCode : this.issueCode;
    return {
      ok: ok,
      state: this.state,
      issueCode: code,
      restartRequired: this.restartRequired,
      summary: overrideCode !== undefined ? safeSummaryForCode(overrideCode, this.state) : this.summary
    };
  }

  async initialize(): Promise<AdapterTerminal> {
    if (this.ownership !== undefined) { return this.terminal(false, 'ALREADY_RUNNING'); }
    if (this.shutdownRequested || this.state === 'CLOSING' || this.state === 'CLOSED') {
      return this.terminal(false, 'ADAPTER_CLOSED');
    }
    if (this.checkGlobalQuarantine()) {
      this.restartRequired = true;
      this.transition('DEGRADED_QUARANTINE', 'RESTART_REQUIRED');
      return this.terminal(false);
    }
    if (this.isBusy()) {
      return this.terminal(false, 'ALREADY_RUNNING');
    }
    // Preserve ownership of existing open catalog even after a non-catalog FAILED state (e.g. CONFIG_MISSING).
    if (this.catalog !== undefined) {
      if (this.state !== 'READY' || this.issueCode !== 'NONE') {
        this.transition('READY', 'NONE');
      }
      return this.terminal(true);
    }
    this.transition('INITIALIZING', 'NONE');
    const p = this.runInitialize();
    this.initPromise = p;
    try {
      return await p;
    } finally {
      if (this.initPromise === p) {
        this.initPromise = undefined;
      }
    }
  }

  async initializeBorrowed(ticket: EnvelopeTicket): Promise<AdapterTerminal> {
    const guard: AdapterOwnership | undefined = this.ownership;
    if (guard === undefined || !guard.envelope.authorizedFor(ticket, 'INITIALIZE', 'OPEN_CATALOG') || this.shutdownRequested || this.isBusy()) {
      return this.terminal(false, 'ALREADY_RUNNING');
    }
    const checkpoint = (): void => { if (!guard.envelope.authorizedFor(ticket, 'INITIALIZE', 'OPEN_CATALOG')) { throw new SessionRejectedError('initialization cancelled'); } };
    const call = guard.envelope.beginNative(ticket, 'OPEN_CATALOG');
    if (call === undefined) { return this.terminal(false, 'ALREADY_RUNNING'); }
    this.transition('INITIALIZING', 'NONE');
    const historyCheckpoint = (): void => { if (!guard.envelope.authorizedFor(ticket, 'INITIALIZE', 'READ_HISTORY')) { throw new SessionRejectedError('initialization cancelled'); } };
    const p = this.runInitialize(checkpoint, historyCheckpoint);
    this.initPromise = p;
    try { return await p; }
    finally {
      if (!guard.envelope.nativeFinished(ticket, call, this.checkGlobalQuarantine() ? 'UNCERTAIN' : 'CERTAIN')) { guard.envelope.quarantine(); }
      if (this.initPromise === p) { this.initPromise = undefined; }
    }
  }

  private async runInitialize(checkpoint?: () => void, historyCheckpoint?: () => void): Promise<AdapterTerminal> {
    try {
      if (checkpoint !== undefined) { checkpoint(); }
      if (!this.historyLoaded && this.historyStore !== undefined) {
        try {
          if (historyCheckpoint !== undefined) { historyCheckpoint(); }
          const text = await this.historyStore.read(historyCheckpoint);
          if (historyCheckpoint !== undefined) { historyCheckpoint(); }
          if (checkpoint !== undefined) { checkpoint(); }
          this.history = restoreAfterRestart(text);
          this.historyKind = text === null ? 'none' : this.history?.code === 'RECORD_CORRUPT' ? 'corrupt' : this.history?.verdict === 'interrupted' ? 'interrupted' : 'restored';
          this.historyLoaded = true;
        } catch (e) {
          if (e instanceof SessionRejectedError) { throw e; }
          if (e instanceof FsUncertainError || this.platform.hasOverdueFs()) { this.historyKind = 'uncertain'; this.restartRequired = true; throw e as Error; }
          this.historyKind = e instanceof BackupRecordCorruptError ? 'corrupt' : 'unreadable';
          this.history = e instanceof BackupRecordCorruptError ? corruptRecordOutcome() : null;
          this.historyLoaded = true;
        }
      }
      if (this.catalog === undefined) { this.catalog = await this.platform.openCatalog(this.dbName, checkpoint); }
      if (checkpoint !== undefined) { checkpoint(); }
      if (this.checkGlobalQuarantine()) {
        this.restartRequired = true;
        this.transition('DEGRADED_QUARANTINE', 'CATALOG_UNCERTAIN');
        return this.terminal(false);
      }
      // The version is read from the database that was just opened; a failure to read it is a failure of
      // the initialization, not a version that is guessed.
      this.inboundSchemaVersion = await this.catalog.schemaVersion(checkpoint);
      if (checkpoint !== undefined) { checkpoint(); }
      // P4: the record of a previous process is read and only shown; a backup is never started from it
      if (this.backup !== undefined) {
        if (historyCheckpoint !== undefined) { historyCheckpoint(); }
        const restored = await this.backup.restore(historyCheckpoint);
        if (historyCheckpoint !== undefined) { historyCheckpoint(); }
        if (restored === 'uncertain') {
          this.restartRequired = true;
          this.transition('DEGRADED_QUARANTINE', 'FS_UNCERTAIN');
          return this.terminal(false);
        }
      }
      if (this.shutdownRequested) {
        return this.terminal(false, 'ADAPTER_CLOSED');
      }
      this.transition('READY', 'NONE');
      return this.terminal(true);
    } catch (e) {
      const err = e as Error;
      const code = this.classifyError(err);
      const uncertain = this.isUncertainCode(code) || this.checkGlobalQuarantine();
      this.lastTerminalOutcome = 'failed';
      if (uncertain) {
        this.restartRequired = true;
        this.transition('DEGRADED_QUARANTINE', code);
      } else {
        const finalCode = code === 'INTERNAL_ERROR' ? 'CATALOG_OPEN_FAILED' : code;
        this.transition('FAILED', finalCode);
      }
      return this.terminal(false);
    }
  }

  startScan(): Promise<AdapterTerminal> {
    if (this.scanPromise !== undefined || this.backupPromise !== undefined || this.isBusy()) { return Promise.resolve(this.terminal(false, 'ALREADY_RUNNING')); }
    let ticket: EnvelopeTicket | undefined;
    if (this.ownership !== undefined) {
      const start = this.ownership.envelope.begin('SCAN', (): void => { this.cancelWork('owner-cancelled'); },
        [this, this.ownership.identities, this.ownership.peers]);
      if (start.ticket === undefined) { return Promise.resolve(this.terminal(false, 'ALREADY_RUNNING')); }
      ticket = start.ticket; this.ownerTicket = ticket;
    }
    this.scanCancelPending = false;
    const p: Promise<AdapterTerminal> = Promise.resolve().then((): Promise<AdapterTerminal> => this.ownedScan(ticket));
    this.scanPromise = p;
    p.finally((): void => { if (this.scanPromise === p) { this.scanPromise = undefined; } }).catch((): void => {});
    return p;
  }
  private async ownedScan(ticket: EnvelopeTicket | undefined): Promise<AdapterTerminal> {
    const guard: AdapterOwnership | undefined = this.ownership;
    let result: AdapterTerminal;
    try { result = await this.startScanWork(ticket); }
    catch (_e) {
      this.restartRequired = true;
      if (guard !== undefined) { guard.envelope.quarantine(); }
      this.transition('DEGRADED_QUARANTINE', 'RESTART_REQUIRED');
      result = this.terminal(false);
    }
    if (guard !== undefined && ticket !== undefined) {
      if (this.restartRequired || this.checkGlobalQuarantine()) { guard.envelope.quarantine(); }
      if (!guard.envelope.finish(ticket, 'CERTAIN')) {
        guard.envelope.quarantine(); this.restartRequired = true;
        this.transition('DEGRADED_QUARANTINE', 'RESTART_REQUIRED'); result = this.terminal(false);
      }
      this.ownerTicket = undefined;
    }
    return result;
  }
  private async startScanWork(ticket: EnvelopeTicket | undefined): Promise<AdapterTerminal> {
    if (this.shutdownRequested || this.state === 'CLOSING' || this.state === 'CLOSED') {
      return this.terminal(false, 'ADAPTER_CLOSED');
    }
    if (this.checkGlobalQuarantine()) {
      this.restartRequired = true;
      this.transition('DEGRADED_QUARANTINE', 'RESTART_REQUIRED');
      return this.terminal(false);
    }
    if (this.isBusy()) {
      return this.terminal(false, 'ALREADY_RUNNING');
    }
    if (this.catalog === undefined || this.state === 'UNINITIALIZED') {
      return this.terminal(false, 'NOT_INITIALIZED');
    }
    if (this.ownership !== undefined && (ticket === undefined || !this.ownership.envelope.authorized(ticket, 'READ_CONFIG'))) { return this.terminal(false, 'CANCELLED'); }
    let config: SyncConfig | undefined = this.ownership === undefined ? this.config : undefined;
    if (this.ownership !== undefined || (config === undefined && this.configSource !== undefined)) {
      // resolvingConfig makes isBusy() true across the await, so a second startScan cannot slip in between.
      this.resolvingConfig = true;
      this.scanConfigPending = true;
      let composed: ConfigResult | undefined = undefined;
      try {
        const guard: AdapterOwnership | undefined = this.ownership;
        composed = guard !== undefined && ticket !== undefined ? await composeConfigBorrowed(guard.identities, guard.peers, guard.localName, guard.envelope, ticket) : await this.configSource!();
      } catch (_e) {
        composed = undefined;
      } finally {
        this.resolvingConfig = false;
        this.scanConfigPending = false;
      }
      if (this.scanCancelPending || (this.ownership !== undefined && (ticket === undefined || !this.ownership.envelope.authorized(ticket, 'CONNECT')))) { return this.terminal(false, 'CANCELLED'); }
      if (this.isClosingOrClosed()) {
        return this.terminal(false, 'ADAPTER_CLOSED');
      }
      if (composed === undefined || composed.config === undefined) {
        const invalid: boolean = composed === undefined || composed.code === 'IDENTITY_CORRUPT' || composed.code === 'PEER_CORRUPT' ||
          composed.code === 'SELF_PAIRING';
        this.lastTerminalOutcome = 'failed';
        this.transition('FAILED', invalid ? 'CONFIG_INVALID' : 'CONFIG_MISSING');
        return this.terminal(false);
      }
      config = composed.config;
    }
    if (config === undefined) {
      this.lastTerminalOutcome = 'failed';
      this.transition('FAILED', 'CONFIG_MISSING');
      return this.terminal(false);
    }
    if (this.scanCancelPending || (this.ownership !== undefined && (ticket === undefined || !this.ownership.envelope.authorized(ticket, 'CONNECT')))) { return this.terminal(false, 'CANCELLED'); }
    this.transition('SCANNING', 'NONE');
    return await this.runScan(this.catalog, config);
  }

  private scanUncertain(session: AdapterScanHandle): boolean {
    try { return session.diagnosticsRestartRequired(); } catch (_e) { return true; }
  }

  private async runScan(catalog: AdapterCatalogHandle, config: SyncConfig): Promise<AdapterTerminal> {
    let session: AdapterScanHandle | undefined = undefined;
    try {
      session = this.platform.createScanSession(catalog, config);
      this.activeScan = session;
      await session.scan();
      this.activeScan = undefined;
      if (this.scanUncertain(session) || this.checkGlobalQuarantine()) {
        this.retainedScan = session;
        this.restartRequired = true;
        this.lastTerminalOutcome = 'scanned';
        this.transition('DEGRADED_QUARANTINE', 'RESTART_REQUIRED');
        return this.terminal(false);
      }
      this.lastTerminalOutcome = 'scanned';
      if (this.scanCancelPending || (this.ownership !== undefined && (this.ownerTicket === undefined || !this.ownership.envelope.authorized(this.ownerTicket, 'CONNECT')))) { return this.terminal(false, 'CANCELLED'); }
      if (this.shutdownRequested) {
        return this.terminal(false, 'ADAPTER_CLOSED');
      }
      this.transition('READY', 'NONE');
      return this.terminal(true);
    } catch (e) {
      this.activeScan = undefined;
      const err = e as Error;
      const code = this.classifyError(err);
      const sessionRestart = session !== undefined && this.scanUncertain(session);
      const uncertain = sessionRestart || this.checkGlobalQuarantine() || this.isUncertainCode(code);
      this.lastTerminalOutcome = code === 'CANCELLED' ? FetchOutcome.Cancelled : FetchOutcome.Failed;
      if (uncertain) {
        this.retainedScan = session;
        this.restartRequired = true;
        this.transition('DEGRADED_QUARANTINE', code);
      } else {
        this.transition('FAILED', code);
      }
      return this.terminal(false);
    }
  }

  /** The last backup outcome: of this process, or the record a previous process left (shown only, never acted on). */
  lastBackup(): BackupOutcome | null {
    return this.backup?.lastOutcome() ?? this.history;
  }
  backupHistoryState(): string { return this.historyKind; }

  private backupRefusal(code: string, c: BackupErrorClass): BackupStartResult {
    const r: BackupStartResult = new BackupStartResult();
    r.code = code;
    r.errorClass = c;
    r.restartRequired = this.restartRequired || this.checkGlobalQuarantine();
    // P4-M05: a restart requirement always excludes a manual retry in this process
    r.manualRetry = manualRetryAllowed(c) && !r.restartRequired;
    return r;
  }

  /**
   * H013.2 P4 (design §5): one manually started backup. Refused without I/O when the adapter is closed, quarantined, busy (one network
   * owner: no scan, no second backup, no queue), not initialized, without backup ports (production: BACKUP_DISABLED) or without a
   * configuration. Never retried automatically.
   */
  startBackup(): Promise<BackupStartResult> {
    if (this.backupPromise !== undefined || this.scanPromise !== undefined || this.isBusy()) { return Promise.resolve(this.backupRefusal('ALREADY_RUNNING', 'busy')); }
    let ticket: EnvelopeTicket | undefined;
    if (this.ownership !== undefined && this.backup !== undefined) {
      const start = this.ownership.envelope.begin('BACKUP', (): void => { this.cancelWork('owner-cancelled'); },
        [this, this.ownership.identities, this.ownership.peers, this.backup]);
      if (start.ticket === undefined) { return Promise.resolve(this.backupRefusal('ALREADY_RUNNING', 'busy')); }
      ticket = start.ticket; this.ownerTicket = ticket;
    }
    const p: Promise<BackupStartResult> = Promise.resolve().then((): Promise<BackupStartResult> => this.ownedBackup(ticket));
    this.backupPromise = p;
    p.finally((): void => { if (this.backupPromise === p) { this.backupPromise = undefined; } }).catch((): void => {});
    return p;
  }
  private async ownedBackup(ticket: EnvelopeTicket | undefined): Promise<BackupStartResult> {
    const guard: AdapterOwnership | undefined = this.ownership;
    let result: BackupStartResult;
    try { result = await this.startBackupWork(ticket); }
    catch (_e) { this.restartRequired = true; if (guard !== undefined) { guard.envelope.quarantine(); } result = this.backupRefusal('RESTART_REQUIRED', 'uncertain'); }
    if (guard !== undefined && ticket !== undefined) {
      if (result.restartRequired || result.errorClass === 'uncertain' || this.checkGlobalQuarantine() ||
        (this.backup !== undefined && this.backup.requiresRestart())) { guard.envelope.quarantine(); }
      if (!guard.envelope.finish(ticket, 'CERTAIN')) {
        guard.envelope.quarantine(); this.restartRequired = true; this.transition('DEGRADED_QUARANTINE', 'RESTART_REQUIRED');
        result.restartRequired = true; result.manualRetry = false; result.errorClass = 'uncertain';
        if (result.code.length === 0) { result.code = 'RESTART_REQUIRED'; }
      }
      this.ownerTicket = undefined;
    }
    return result;
  }
  private async startBackupWork(ticket: EnvelopeTicket | undefined): Promise<BackupStartResult> {
    if (this.isClosingOrClosed()) {
      return this.backupRefusal('ADAPTER_CLOSED', 'permanent');
    }
    if (this.checkGlobalQuarantine()) {
      this.restartRequired = true;
      this.transition('DEGRADED_QUARANTINE', 'RESTART_REQUIRED');
      return this.backupRefusal('RESTART_REQUIRED', 'uncertain');
    }
    if (this.isBusy()) {
      return this.backupRefusal('ALREADY_RUNNING', 'busy');
    }
    if (this.catalog === undefined || this.state === 'UNINITIALIZED') {
      return this.backupRefusal('NOT_INITIALIZED', 'permanent');
    }
    const coordinator: BackupCoordinator | undefined = this.backup;
    if (coordinator === undefined) {
      return this.backupRefusal(CODE_BACKUP_DISABLED, 'permanent');
    }
    if (this.ownership !== undefined && (ticket === undefined || !this.ownership.envelope.authorized(ticket, 'READ_CONFIG'))) { return this.backupRefusal('CANCELLED', 'cancelled'); }
    let config: SyncConfig | undefined = this.ownership === undefined ? this.config : undefined;
    if (this.ownership !== undefined || (config === undefined && this.configSource !== undefined)) {
      this.resolvingConfig = true;
      this.backupConfigPending = true;
      this.backupCancelPending = false;
      let composed: ConfigResult | undefined = undefined;
      try {
        const guard: AdapterOwnership | undefined = this.ownership;
        composed = guard !== undefined && ticket !== undefined ? await composeConfigBorrowed(guard.identities, guard.peers, guard.localName, guard.envelope, ticket) : await this.configSource!();
      } catch (_e) {
        composed = undefined;
      } finally {
        this.resolvingConfig = false;
        this.backupConfigPending = false;
      }
      // P4-M04: the permission of the operation is decided again after the await, before any further effect
      if (this.ownership !== undefined && (ticket === undefined || !this.ownership.envelope.authorized(ticket, 'CONNECT'))) { this.backupCancelPending = true; }
      const recheck: BackupStartResult | undefined = this.backupRecheck();
      if (recheck !== undefined) {
        return recheck;
      }
      if (composed === undefined || composed.config === undefined) {
        const invalid: boolean = composed === undefined || composed.code === 'IDENTITY_CORRUPT' || composed.code === 'PEER_CORRUPT' ||
          composed.code === 'SELF_PAIRING';
        this.lastTerminalOutcome = 'failed';
        this.transition('FAILED', invalid ? 'CONFIG_INVALID' : 'CONFIG_MISSING');
        return this.backupRefusal(invalid ? 'CONFIG_INVALID' : 'CONFIG_MISSING', 'permanent');
      }
      config = composed.config;
    }
    if (config === undefined) {
      this.lastTerminalOutcome = 'failed';
      this.transition('FAILED', 'CONFIG_MISSING');
      return this.backupRefusal('CONFIG_MISSING', 'permanent');
    }
    if (this.ownership !== undefined && (ticket === undefined || !this.ownership.envelope.authorized(ticket, 'CONNECT'))) { this.backupCancelPending = true; }
    const last: BackupStartResult | undefined = this.backupRecheck();
    if (last !== undefined) {
      return last;
    }
    this.transition('TRANSFERRING', 'NONE');
    this.backupRunning = true;
    const p: Promise<BackupStartResult> = coordinator.start(config, ticket);
    let r: BackupStartResult = this.backupRefusal(CODE_SESSION_FAILED, 'uncertain');
    try {
      r = await p;
    } catch (_e) {
      // the coordinator never throws by design; if it does, nothing about the session is known
      this.restartRequired = true;
    } finally {
      this.backupRunning = false;
    }
    this.lastTerminalOutcome = r.outcome !== null ? r.outcome.verdict : 'refused';
    if (r.restartRequired || r.errorClass === 'uncertain' || this.checkGlobalQuarantine()) {
      this.restartRequired = true;
      r.restartRequired = true;
      this.transition('DEGRADED_QUARANTINE', backupDiagnosticCode(r) === 'NONE' ? 'RESTART_REQUIRED' : backupDiagnosticCode(r));
    } else if (this.shutdownRequested) {
      // runShutdown decides the final state
    } else if (r.errorClass === 'none') {
      this.transition('READY', 'NONE');
    } else {
      this.transition('FAILED', backupDiagnosticCode(r));
    }
    if (r.restartRequired) {
      r.manualRetry = false;
    }
    return r;
  }

  /**
   * P4-M04: what may have changed while the configuration was composed: a shutdown, a cancel or background, a quarantine, a lost
   * catalog. Any of them ends the start before the coordinator (and so before any record, lease or network effect).
   */
  private backupRecheck(): BackupStartResult | undefined {
    const cancelled: boolean = this.backupCancelPending;
    this.backupCancelPending = false;
    if (this.isClosingOrClosed()) {
      return this.backupRefusal('ADAPTER_CLOSED', 'permanent');
    }
    if (this.checkGlobalQuarantine()) {
      this.restartRequired = true;
      this.transition('DEGRADED_QUARANTINE', 'RESTART_REQUIRED');
      return this.backupRefusal('RESTART_REQUIRED', 'uncertain');
    }
    if (cancelled) {
      this.lastTerminalOutcome = 'cancelled';
      this.transition('FAILED', 'CANCELLED');
      return this.backupRefusal('CANCELLED', 'cancelled');
    }
    if (this.catalog === undefined) {
      return this.backupRefusal('NOT_INITIALIZED', 'permanent');
    }
    return undefined;
  }

  cancel(reason: string = 'user-cancelled'): boolean {
    if (this.ownership !== undefined && this.ownerTicket !== undefined && this.ownership.envelope.requestCancel(this.ownerTicket)) { return true; }
    return this.cancelWork(reason);
  }
  private cancelWork(reason: string): boolean {
    if (this.scanConfigPending) { this.scanCancelPending = true; return true; }
    if (this.backupConfigPending) {
      // P4-M04: the start has not reached the coordinator yet; it ends as cancelled right after the configuration.
      // P51-M05: until then the state says CANCELLING (requested), never a finished cancellation.
      this.backupCancelPending = true;
      this.transition('CANCELLING', 'CANCELLED');
      return true;
    }
    if (this.backupRunning && this.backup !== undefined) {
      if (this.state !== 'TRANSFERRING') {
        return false;
      }
      const accepted: boolean = this.backup.cancel(reason);
      if (accepted) {
        this.transition('CANCELLING', 'CANCELLED');
      }
      return accepted;
    }
    if ((this.state !== 'SCANNING' && this.state !== 'TRANSFERRING') || this.activeScan === undefined) {
      return false;
    }
    const accepted = this.activeScan.cancel(reason);
    if (accepted) {
      this.scanCancelPending = true;
      this.transition('CANCELLING', 'CANCELLED');
    }
    return accepted;
  }

  onBackground(): void {
    if (this.scanConfigPending || this.backupConfigPending || this.state === 'SCANNING' || this.state === 'TRANSFERRING') {
      this.cancel('app-background');
    }
  }

  async shutdown(): Promise<void> {
    if (this.shutdownPromise !== undefined) {
      return await this.shutdownPromise;
    }
    if (this.state === 'CLOSED') {
      return;
    }
    this.shutdownRequested = true;
    if (this.ownerTicket !== undefined) { this.cancel('app-shutdown'); }
    if (this.scanConfigPending) { this.scanCancelPending = true; }
    if (this.backupConfigPending) { this.backupCancelPending = true; }
    const p = this.runShutdown();
    this.shutdownPromise = p;
    try {
      await p;
    } finally {
      if (this.shutdownPromise === p) {
        this.shutdownPromise = undefined;
      }
    }
  }

  private async runShutdown(): Promise<void> {
    if (!this.restartRequired && !this.checkGlobalQuarantine()) {
      this.transition('CLOSING', 'NONE');
    }
    if (this.initPromise !== undefined) {
      try { await this.initPromise; } catch (_e) { /* handled in runInitialize */ }
    }
    if (this.activeScan !== undefined) {
      this.activeScan.cancel('app-shutdown');
    }
    if (this.scanPromise !== undefined) {
      try { await this.scanPromise; } catch (_e) { /* handled in runScan */ }
    }
    if (this.backupPromise !== undefined) {
      if (this.backup !== undefined) {
        this.backup.cancel('app-shutdown');
      }
      try { await this.backupPromise; } catch (_e) { /* handled in startBackup */ }
    }
    if (this.catalog !== undefined) {
      if (this.restartRequired || this.checkGlobalQuarantine()) {
        this.restartRequired = true;
      } else {
        try {
          await this.catalog.close();
        } catch (_e) {
          this.restartRequired = true;
          this.transition('DEGRADED_QUARANTINE', 'CATALOG_UNCERTAIN');
          return;
        }
      }
      if (!this.restartRequired && !this.checkGlobalQuarantine()) { this.catalog = undefined; this.inboundSchemaVersion = ''; }
    }
    if (this.restartRequired || this.checkGlobalQuarantine()) {
      this.restartRequired = true;
      this.transition('DEGRADED_QUARANTINE', this.issueCode === 'NONE' ? 'RESTART_REQUIRED' : this.issueCode);
    } else {
      this.transition('CLOSED', 'NONE');
    }
  }
}
