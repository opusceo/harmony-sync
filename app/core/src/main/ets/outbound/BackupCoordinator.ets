/**
 * H013.2 P4 (design §5, §6, §7): one manually started backup session, from the refusals that need no I/O to its one terminal outcome.
 *
 *   prepare (outside the session operation: it may assign versions)  ->  the session operation of the catalog (P2-M03: from the
 *   version gate through the Index to the end nothing else runs on the catalog)  ->  an initial record, durable BEFORE any network
 *   effect  ->  the Responder session (its catalog calls run under the held operation)  ->  the facts of the Responder copied field by
 *   field into BackupRun (never derived delivery claims)  ->  the terminal record  ->  ownership released only when certain.
 *
 * Fail-closed: an uncertain end (uncertain verdict, uncertain persistence, an uncertain catalog, a release that does not confirm) keeps
 * the session operation held and demands a restart of this process; nothing is released "probably". There is no automatic retry: one
 * start runs at most one session, whatever its class. A record read after a restart is only shown; it never starts a backup.
 *
 * The ports (generation, session, record store, randomness) come from the caller. The production adapter has none: backup there is
 * refused as BACKUP_DISABLED, and the Responder itself still refuses without labRun (production sending stays off).
 */
import { BackupOutcome, BackupRun, BackupStatusError, SessionFacts, corruptRecordOutcome, restoreAfterRestart } from './BackupStatus';
import { ResponderResult } from './Responder';
import { BLOCK_REFUSED, OutboundBlockedError, SendCatalog, TargetSource } from './SendCatalog';
import { common } from '@kit.AbilityKit';
import { FsUncertainError } from '../FsBoundary';
import { CatalogUncertainError } from '../TransactionBoundary';
import { LeaseReleaseError, LeaseUncertainError, SessionRejectedError } from '../SessionAdmission';
import { EnvelopeTicket } from '../OperationEnvelope';
import { LifecycleLease } from '../LifecycleLease';
import { SyncConfig } from '../SyncSession';

/** How a failed start or a finished session may be repeated (design §5 table). No class is ever repeated automatically. */
export type BackupErrorClass = 'none' | 'permanent' | 'network' | 'uncertain' | 'cancelled' | 'busy';

/** MVP: there is no automatic retry at all (design §5 point 4). A permanent class would always be excluded from one. */
export const AUTOMATIC_RETRY: boolean = false;

export const CODE_BACKUP_DISABLED: string = 'BACKUP_DISABLED';
export const CODE_CATALOG_BUSY: string = 'CATALOG_BUSY';
export const CODE_CATALOG_UNCERTAIN: string = 'CATALOG_UNCERTAIN';
export const CODE_STATUS_UNREADABLE: string = 'STATUS_UNREADABLE';
export const CODE_STATUS_UNCERTAIN: string = 'STATUS_UNCERTAIN';
export const CODE_STATUS_PERSIST_FAILED: string = 'STATUS_PERSIST_FAILED';
export const CODE_PREPARE_FAILED: string = 'PREPARE_FAILED';
export const CODE_SESSION_FAILED: string = 'SESSION_FAILED';
export const CODE_CANCELLED: string = 'CANCELLED';
export const CODE_RESTART_REQUIRED: string = 'RESTART_REQUIRED';
export const CODE_ALREADY_RUNNING: string = 'ALREADY_RUNNING';

/** Failed Responder codes of a transient network failure: only a manual retry by the user. Everything else failed is permanent. */
const NETWORK_CODES: string[] = ['OPEN_CONNECT_FAILED', 'OPEN_CLOSED', 'TIMEOUT', 'PEER_CLOSED', 'PEER_GONE', 'LINK_TIMEOUT',
  'LINK_PEER_GONE', 'LINK_CLOSED', 'LINK_SEND'];

/**
 * The class of a finished session (design §5 table). Unknown codes are permanent: no retry is ever suggested for what is not known.
 * Copies of the table are never handed out; the decision is this function only.
 */
export function classOfOutcome(verdict: string, code: string): BackupErrorClass {
  if (verdict === 'uncertain') { return 'uncertain'; }
  if (verdict === 'offered_parts_handed_over' || verdict === 'offered_nothing_requested') { return 'none'; }
  if (code === 'ABORTED' || code === CODE_CANCELLED) { return 'cancelled'; }
  if (verdict === 'refused') { return 'permanent'; }
  if (NETWORK_CODES.indexOf(code) >= 0) { return 'network'; }
  return 'permanent';
}

/** Whether the USER may start again by hand. Permanent needs a repaired configuration or pairing; uncertain needs a restart first. */
export function manualRetryAllowed(c: BackupErrorClass): boolean {
  return c === 'network' || c === 'cancelled' || c === 'busy';
}

/** A record that exists and cannot be text (oversized, not UTF-8). It is shown as corrupt, never believed. */
export class BackupRecordCorruptError extends Error {
  constructor(why: string) { super('backup record: ' + why); }
}

/**
 * P4-M03: thrown by a record store ONLY when the stored record is certainly unchanged (the failure happened before the rename that
 * replaces it). Every other write failure (the rename itself, the directory fsync after it, an uncertain filesystem, anything
 * unknown) is uncertain: the old record may be gone, the new one may or may not be durable.
 */
export class BackupRecordWriteError extends Error {
  readonly stage: string;
  constructor(stage: string) { super('backup record write failed before the rename: ' + stage); this.stage = stage; }
}

/**
 * P5: a refusal of the preparation with its own stable code (GRANT_REVOKED, LIMIT_FILES, ...), shown as it is. uncertain: the state
 * of the filesystem or the catalog is unknown and the process quarantines. Never retried.
 */
export class BackupRefusedError extends Error {
  readonly code: string;
  readonly uncertain: boolean;
  constructor(code: string, uncertain: boolean) {
    super('backup refused: ' + code);
    this.code = code;
    this.uncertain = uncertain;
  }
}

/** Atomic storage of the one backup record. read(): null only when no record exists; an existing empty record is ''. */
export interface BackupRecordStore {
  read(checkpoint?: () => void): Promise<string | null>;
  write(text: string): Promise<void>;
}

/**
 * One prepared Responder session. run() is called at most once. release() is the real Responder.release(): it hands the session
 * lease back (LifecycleLease.finish) and reports whether it really closed; the coordinator calls it only after the catalog was
 * closed and only when the end was certain (P4-M01).
 */
export interface BackupSession {
  run(): Promise<ResponderResult>;
  abort(reason: string): void;
  release(): Promise<boolean>;
}

/** The ownership of ONE session: a lifecycle lease acquired for it and the outbound catalog opened inside that lease (P4-M01). */
export interface BackupLifecycle {
  lease: LifecycleLease;
  catalog: SendCatalog;
}

/** What the caller supplies. The production adapter has none (BACKUP_DISABLED, sending stays off). */
export interface BackupPorts {
  records: BackupRecordStore;
  /** A new lease and the outbound catalog opened in it, for one session (acquireBackupLifecycle is the core implementation). */
  acquire(config: SyncConfig, checkpoint?: () => void): Promise<BackupLifecycle>;
  /** The published generation to offer (may assign versions: it runs BEFORE the session operation). Returns its id. */
  /** cancelled (P5.1-M04): polled by the preparation between native steps; true once cancel() was called for this start. */
  prepare(lc: BackupLifecycle, config: SyncConfig, cancelled: () => boolean, ticket?: EnvelopeTicket): Promise<string>;
  /** Builds the Responder over lc.lease and lc.catalog with ResponderInput.catalogToken = token. Opens no connection. */
  open(lc: BackupLifecycle, token: number, generationId: string, config: SyncConfig): Promise<BackupSession>;
  /** 32 lowercase hex characters from the platform random source. */
  newSessionId(): Promise<string>;
}

/**
 * The core lifecycle of one session: acquire the lease, open the catalog inside it. A catalog that does not open hands the lease
 * back (retained when the failure is uncertain) before the error is passed on: nothing is left open "probably".
 */
export async function acquireBackupLifecycle(ctx: common.UIAbilityContext, catalogName: string,
  targets?: TargetSource, checkpoint?: () => void): Promise<BackupLifecycle> {
  if (checkpoint !== undefined) { checkpoint(); }
  const lease: LifecycleLease = await LifecycleLease.acquire(ctx.filesDir);
  try {
    if (checkpoint !== undefined) { checkpoint(); }
    const catalog: SendCatalog = await SendCatalog.open(ctx, catalogName, lease, targets, checkpoint);
    const lc: BackupLifecycle = { lease: lease, catalog: catalog };
    return lc;
  } catch (e) {
    const uncertain: boolean = e instanceof CatalogUncertainError || e instanceof FsUncertainError;
    await lease.finish(uncertain);
    if (!uncertain && LifecycleLease.hasRetained()) { throw new LeaseReleaseError(e as Error); }
    throw e as Error;
  }
}

export type RestoreKind = 'none' | 'restored' | 'corrupt' | 'unreadable' | 'uncertain';

/** The typed result of one start (design §5 point 1). started: a network session ran. */
export class BackupStartResult {
  started: boolean = false;
  code: string = '';
  errorClass: BackupErrorClass = 'none';
  manualRetry: boolean = false;
  outcome: BackupOutcome | null = null;
  recordPersisted: boolean = false;
  ownershipReleased: boolean = false;
  restartRequired: boolean = false;
}

function stableCode(text: string): string {
  const c: string = String(text).toUpperCase().replace(/[^A-Z0-9_]/g, '_');
  return c.length > 64 ? c.substring(0, 64) : c;
}

/** Facts that no Responder produces: the outcome is uncertain/STATE_INCONSISTENT and nothing is claimed. */
function unknownFacts(): SessionFacts {
  const f: SessionFacts = {
    outcome: 'unknown', code: CODE_SESSION_FAILED, indexSent: false, indexAttempted: true, requestsServed: 0, bytesServed: 0,
    responsesAttempted: 0, restartRequired: true
  };
  return f;
}

/** Facts for a session that ended before its network was touched (record written, connection never opened). */
function factsBeforeNetwork(outcome: string, code: string): SessionFacts {
  const f: SessionFacts = {
    outcome: outcome, code: code, indexSent: false, indexAttempted: false, requestsServed: 0, bytesServed: 0, responsesAttempted: 0,
    restartRequired: false
  };
  return f;
}

/** The Responder's own facts, copied field by field (ArkTS types are not structural); nothing is derived. */
function factsOf(r: ResponderResult): SessionFacts {
  const f: SessionFacts = {
    outcome: r.outcome, code: r.code, indexSent: r.indexSent, indexAttempted: r.indexAttempted, requestsServed: r.requestsServed,
    bytesServed: r.bytesServed, responsesAttempted: r.responsesAttempted, restartRequired: r.restartRequired
  };
  return f;
}

export class BackupCoordinator {
  private ports: BackupPorts;
  private running: boolean = false;
  private session: BackupSession | null = null;
  private cancelReason: string = '';
  private last: BackupOutcome | null = null;
  private restoredOnce: boolean = false;
  private hasLiveOutcome: boolean = false;
  private unreadable: boolean = false;
  /** The current process must restart (an uncertain end); never set by a record of a previous process (P3-M02). */
  private quarantined: boolean = false;
  /** A session operation kept because its end was uncertain (never released "probably"). */
  private retainedToken: number = 0;
  private retainedLifecycle: BackupLifecycle | null = null;
  private activeLifecycle: BackupLifecycle | null = null;
  private activeCatalogToken: number = 0;
  private retainedSession: BackupSession | null = null;
  private writes: number = 0;

  constructor(ports: BackupPorts) { this.ports = ports; }

  isRunning(): boolean { return this.running; }
  requiresRestart(): boolean { return this.quarantined; }
  retainsCatalog(): boolean { return this.retainedToken !== 0; }
  lastOutcome(): BackupOutcome | null { return this.last; }
  /** Record writes that completed (initial and terminal: two per session that reached its record). */
  recordWrites(): number { return this.writes; }

  /** Reads the record a previous process left. Never starts anything. */
  async restore(checkpoint?: () => void): Promise<RestoreKind> {
    this.restoredOnce = true;
    let text: string | null = null;
    try {
      text = await this.ports.records.read(checkpoint);
    } catch (e) {
      if (e instanceof BackupRecordCorruptError) { if (!this.hasLiveOutcome) { this.last = corruptRecordOutcome(); } this.unreadable = false; return 'corrupt'; }
      if (e instanceof FsUncertainError) { this.quarantined = true; return 'uncertain'; }
      this.unreadable = true;
      return 'unreadable';
    }
    this.unreadable = false;
    const o: BackupOutcome | null = restoreAfterRestart(text);
    if (o === null) { return 'none'; }
    if (!this.hasLiveOutcome) { this.last = o; }
    return o.code === 'RECORD_CORRUPT' ? 'corrupt' : 'restored';
  }

  /** Asks the running session to stop. A session that has not reached the network yet never reaches it. */
  cancel(reason: string): boolean {
    if (!this.running) { return false; }
    if (this.cancelReason === '') { this.cancelReason = String(reason).substring(0, 40); }
    const s: BackupSession | null = this.session;
    if (s !== null) { try { s.abort(this.cancelReason); } catch (e) { this.quarantined = true; } }
    return true;
  }

  /** One manual start. At most one session runs, and it runs at most once (no automatic retry). */
  async start(config: SyncConfig, ticket?: EnvelopeTicket): Promise<BackupStartResult> {
    let r: BackupStartResult = new BackupStartResult();
    if (this.running) { return this.settle(this.refuse(r, CODE_ALREADY_RUNNING, 'busy')); }
    if (this.quarantined) { return this.settle(this.refuse(r, CODE_RESTART_REQUIRED, 'uncertain')); }
    this.running = true;
    this.cancelReason = '';
    try {
      r = await this.runOnce(config, r, ticket);
    } catch (e) {
      // runOnce never throws by design; if it does, nothing about the session or its ownership is known
      this.quarantined = true;
      if (this.activeLifecycle !== null) { await this.retain(this.activeLifecycle, this.activeCatalogToken); }
      r.errorClass = 'uncertain';
      r.code = CODE_SESSION_FAILED;
    } finally {
      this.session = null;
      this.running = false;
    }
    return this.settle(r);
  }

  /** P4-M05: a result that demands a restart never suggests a manual retry in this process. */
  private settle(r: BackupStartResult): BackupStartResult {
    if (this.quarantined) { r.restartRequired = true; }
    if (r.restartRequired) { r.manualRetry = false; }
    return r;
  }

  private refuse(r: BackupStartResult, code: string, c: BackupErrorClass): BackupStartResult {
    r.code = code;
    r.errorClass = c;
    r.manualRetry = manualRetryAllowed(c);
    if (c === 'uncertain') { this.quarantined = true; }
    r.restartRequired = this.quarantined;
    return r;
  }

  private catalogUncertain(catalog: SendCatalog): boolean {
    try { return catalog.isUncertain(); } catch (e) { return true; }
  }

  /** The class of an error before the network: typed, never read from a message. */
  private refuseFrom(r: BackupStartResult, e: Error, catalog: SendCatalog | null): BackupStartResult {
    if (e instanceof BackupRefusedError) {
      const b: BackupRefusedError = e as BackupRefusedError;
      return this.refuse(r, stableCode(b.code), b.uncertain ? 'uncertain' : (b.code === CODE_CANCELLED ? 'cancelled' : 'permanent'));
    }
    if (e instanceof FsUncertainError || e instanceof CatalogUncertainError || e instanceof LeaseUncertainError ||
      e instanceof LeaseReleaseError || (catalog !== null && this.catalogUncertain(catalog))) {
      return this.refuse(r, CODE_CATALOG_UNCERTAIN, 'uncertain');
    }
    if (e instanceof OutboundBlockedError) {
      const b: OutboundBlockedError = e as OutboundBlockedError;
      const what: string = b.reason === BLOCK_REFUSED ? b.detail : b.reason;
      // P2: version_state_lost, version_epoch_exhausted, ... keep their own stable code; never retried
      return this.refuse(r, String(what).startsWith('version_') ? stableCode(what) : stableCode('PREPARE_' + what), 'permanent');
    }
    // a retained lease (an uncertain end anywhere in the process, e.g. a folder choice, P5.1-M03) is a quarantine, never busy
    if (e instanceof SessionRejectedError && LifecycleLease.hasRetained()) { return this.refuse(r, CODE_CATALOG_UNCERTAIN, 'uncertain'); }
    if (e instanceof SessionRejectedError) { return this.refuse(r, CODE_CATALOG_BUSY, 'busy'); }
    return this.refuse(r, CODE_PREPARE_FAILED, 'permanent');
  }

  /** P4-M03: 'failed' only when the store says the record is certainly unchanged; everything else is uncertain. */
  private async writeRecord(run: BackupRun): Promise<'ok' | 'failed' | 'uncertain'> {
    try {
      await this.ports.records.write(run.encode());
      this.writes++;
      return 'ok';
    } catch (e) {
      return e instanceof BackupRecordWriteError ? 'failed' : 'uncertain';
    }
  }

  /** Hands a lease back and reports whether it really closed (no lease retained by it). */
  private async finishLease(lease: LifecycleLease): Promise<boolean> {
    const before: number = LifecycleLease.retainedCount();
    try { await lease.finish(false); } catch (e) { return false; }
    return LifecycleLease.retainedCount() === before;
  }

  /** Uncertain end: nothing is released; the lease is retained (the process quarantine), the session operation stays held. */
  private async retain(lc: BackupLifecycle, token: number): Promise<boolean> {
    this.quarantined = true;
    this.retainedLifecycle = lc;
    this.activeLifecycle = lc;
    this.retainedSession = this.session;
    if (token !== 0) { this.retainedToken = token; }
    try { await lc.lease.finish(true); } catch (e) { }
    return false;
  }

  /**
   * P4-M01/M02: the one end of every lifecycle, with the real APIs, each step confirmed: the session operation, the catalog close,
   * then the lease (through Responder.release() when a session exists). Any step that does not confirm is a quarantine.
   */
  private async endLifecycle(lc: BackupLifecycle, token: number, session: BackupSession | null, certain: boolean): Promise<boolean> {
    if (!certain || this.catalogUncertain(lc.catalog)) { return await this.retain(lc, token); }
    if (token !== 0) {
      let ended: boolean = false;
      try { ended = lc.catalog.endSessionOperation(token); } catch (e) { ended = false; }
      if (!ended) { return await this.retain(lc, token); }
    }
    try { await lc.catalog.close(); } catch (e) { return await this.retain(lc, 0); }
    let released: boolean = false;
    if (session !== null) {
      try { released = await session.release(); } catch (e) { released = false; }
    } else {
      released = await this.finishLease(lc.lease);
    }
    if (!released) { this.quarantined = true; this.retainedLifecycle = lc; this.retainedSession = session; }
    else { this.activeLifecycle = null; this.activeCatalogToken = 0; }
    return released;
  }

  /** A refusal after the lifecycle was acquired: the lifecycle is ended first; an unconfirmed end turns it into a quarantine. */
  private async refuseAndEnd(r: BackupStartResult, lc: BackupLifecycle, token: number, certain: boolean): Promise<BackupStartResult> {
    const ok: boolean = await this.endLifecycle(lc, token, null, certain);
    r.ownershipReleased = ok;
    if (!ok) {
      r.errorClass = 'uncertain';
      r.manualRetry = false;
      this.quarantined = true;
    }
    r.restartRequired = this.quarantined;
    return r;
  }

  private async runOnce(config: SyncConfig, r: BackupStartResult, ticket?: EnvelopeTicket): Promise<BackupStartResult> {
    if (!this.restoredOnce) { await this.restore(); }
    if (this.quarantined) { return this.refuse(r, CODE_STATUS_UNCERTAIN, 'uncertain'); }
    // an unreadable record is evidence that would be overwritten: refused until the owner acts
    if (this.unreadable) { return this.refuse(r, CODE_STATUS_UNREADABLE, 'permanent'); }
    if (this.cancelReason !== '') { return this.refuse(r, CODE_CANCELLED, 'cancelled'); }

    // 0. the ownership of this session: a new lease and the catalog opened in it (P4-M01)
    let lc: BackupLifecycle;
    try { lc = await this.ports.acquire(config, (): void => { if (this.cancelReason !== '') { throw new BackupRefusedError(CODE_CANCELLED, false); } }); } catch (e) { return this.refuseFrom(r, e as Error, null); }
    this.activeLifecycle = lc;
    if (this.catalogUncertain(lc.catalog)) { return await this.refuseAndEnd(this.refuse(r, CODE_CATALOG_UNCERTAIN, 'uncertain'), lc, 0, false); }
    if (this.cancelReason !== '') { return await this.refuseAndEnd(this.refuse(r, CODE_CANCELLED, 'cancelled'), lc, 0, true); }

    // 1. the generation, before the session operation (it may assign versions, which the held operation would refuse)
    let generationId: string = '';
    try {
      generationId = await this.ports.prepare(lc, config, (): boolean => this.cancelReason !== '', ticket);
    } catch (e) {
      this.refuseFrom(r, e as Error, lc.catalog);
      return await this.refuseAndEnd(r, lc, 0, r.errorClass !== 'uncertain');
    }
    if (this.cancelReason !== '') { return await this.refuseAndEnd(this.refuse(r, CODE_CANCELLED, 'cancelled'), lc, 0, true); }

    // 2. the session operation: from here to the end nothing else runs on the catalog (P2-M03)
    let token: number = 0;
    try {
      token = lc.catalog.beginSessionOperation();
      this.activeCatalogToken = token;
    } catch (e) {
      this.refuseFrom(r, e as Error, lc.catalog);
      return await this.refuseAndEnd(r, lc, 0, r.errorClass !== 'uncertain');
    }

    // 3. its own identity, and the initial record, durable before any network effect
    let run: BackupRun;
    try {
      const sessionId: string = await this.ports.newSessionId();
      if (this.cancelReason !== '') { return await this.refuseAndEnd(this.refuse(r, CODE_CANCELLED, 'cancelled'), lc, token, true); }
      run = BackupRun.begin(generationId, sessionId);
    } catch (e) {
      this.refuse(r, e instanceof BackupStatusError ? stableCode('PREPARE_IDENTITY') : CODE_PREPARE_FAILED, 'permanent');
      return await this.refuseAndEnd(r, lc, token, true);
    }
    const first: string = await this.writeRecord(run);
    if (first === 'uncertain') {
      // the record may or may not have been replaced: nothing is sent, nothing is released
      return await this.refuseAndEnd(this.refuse(r, CODE_STATUS_UNCERTAIN, 'uncertain'), lc, token, false);
    }
    if (first === 'failed') {
      return await this.refuseAndEnd(this.refuse(r, CODE_STATUS_PERSIST_FAILED, 'permanent'), lc, token, true);
    }

    // 4. the session (no connection is opened by open())
    let session: BackupSession | null = null;
    let sessionRunStarted: boolean = false;
    let facts: SessionFacts = unknownFacts();
    if (this.cancelReason !== '') {
      facts = factsBeforeNetwork('failed', CODE_CANCELLED);
    } else {
      let opened: boolean = false;
      try {
        session = await this.ports.open(lc, token, generationId, config);
        opened = session !== null && session !== undefined;
      } catch (e) {
        const pre: BackupStartResult = this.refuseFrom(new BackupStartResult(), e as Error, lc.catalog);
        facts = factsBeforeNetwork(pre.errorClass === 'uncertain' ? 'uncertain' : 'refused', pre.code);
      }
      if (!opened) {
        session = null;
      } else if (session !== null) {
        this.session = session;
        if (this.cancelReason !== '') { try { session.abort(this.cancelReason); } catch (e) { this.quarantined = true; } }
        if (!this.quarantined) {
          try {
            sessionRunStarted = true;
            facts = factsOf(await session.run());
          } catch (e) {
            facts = unknownFacts();
          }
        }
      }
    }

    // 5. the one terminal outcome, then its record
    const outcome: BackupOutcome = run.finish(facts);
    this.last = outcome;
    this.hasLiveOutcome = true;
    r.started = sessionRunStarted;
    r.outcome = outcome;
    r.code = outcome.code;
    r.errorClass = classOfOutcome(outcome.verdict, outcome.code);
    r.manualRetry = manualRetryAllowed(r.errorClass);
    const second: string = await this.writeRecord(run);
    r.recordPersisted = second === 'ok';
    // a terminal record that certainly failed leaves the initial one: a restart reads "interrupted", never more; an uncertain
    // write (P4-M03) claims nothing about which record the disk holds and quarantines

    // 6. ownership: released only when everything about the end is certain, every step confirmed
    const certain: boolean = second !== 'uncertain' && outcome.verdict !== 'uncertain' && !outcome.restartRequired && !this.quarantined;
    r.ownershipReleased = await this.endLifecycle(lc, token, session, certain);
    if (!r.ownershipReleased) {
      this.quarantined = true;
      if (r.errorClass !== 'uncertain') { r.errorClass = 'uncertain'; }
      r.manualRetry = false;
    }
    r.restartRequired = this.quarantined;
    return r;
  }
}
