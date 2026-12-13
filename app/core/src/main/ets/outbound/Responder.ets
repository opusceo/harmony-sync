/**
 * H013.2 E-D: Responder - the phone offers one immutable published generation, the peer (Syncthing) downloads it.
 *
 * Contract: docs/H013-2-DESIGN.md section 5.5 (D1-D9, D9a/b/c) and R-D1..R-D10. LABORATORY ONLY: no production caller exists, and
 * run() refuses before any I/O unless the caller sets ResponderConfig.labRun (the production flag is off; tests/ guard it).
 *
 * One owner. The Responder owns the PinnedTlsTransport (and through it the PeerLink) for the whole session; nobody else touches the
 * socket. It holds no second budget, no second Index and no second decoder:
 *  - preconditions (before the network is touched): the lease is valid, the manifest IS the published generation, its index is
 *    complete, non-empty (R09), every entry transferable() (AC-ENC, R08), sequences 1..N, one Index message fits INDEX_MAX (R21), the
 *    source descriptors are exactly the bound items of the generation with their bound grant, GenerationGuard.verifyState holds for
 *    every item (D4), and the ONE request budget of the session is created (D2, D5: a block above 1 MiB is refused there);
 *  - network: pinned open, Hello, ClusterConfig (send_only, exactly two devices, F12 checked on the peer's ClusterConfig), verifyState
 *    again, then exactly ONE Index with the whole manifest (never IndexUpdate, never split, never empty);
 *  - serving, strictly one request at a time: authorizeBlock (exact block) -> verifyState of the item (D4) -> readGrantedBlock from
 *    the verified staging copy (D1, SHA-256 checked, D3) -> grant still active (D8) -> Response; any refusal is an error Response
 *    without data, more than maxInvalid invalid requests end the session; a request limit, an invalid generation or an uncertain
 *    state end it at once. Idle (no Request; a Ping is not activity) for idleMs ends it with a clean Close (T6);
 *  - terminal: one typed result; the budget is aborted before the handover (D2.2); the transport is closed by its owner only, never
 *    under an unsettled native call; ownership (lease, connection) is releasable only when D7 holds, else quarantine.
 * Deadlines follow D9a (Deadline, monotonic clock, completion checked against the clock first); checkDeadlines() is the supplementary
 * wake of D9b. The live source is never read: only its metadata (verifyState) and the staging copy (readGrantedBlock).
 */
import { BepFrame, Hello, ClusterVerdict, checkCluster, hex } from '../BepCodec';
import { Writer, FileIndex, FileInfo, encodeIndex, transferable } from '../IndexCodec';
import { BlockRequest, decodeRequest, encodeResponse } from '../BlockCodec';
import { CoreLog } from '../CoreLog';
import { LifecycleLease } from '../LifecycleLease';
import { FsBoundary } from '../FsBoundary';
import { INDEX_MAX } from './FrameRules';
import { Manifest, ManifestFile } from './ManifestBuilder';
import { SourceDescriptor } from './SourceScanner';
import { SandboxAuthorization } from './SandboxAuthorization';
import { GenerationGuard } from './GenerationGuard';
import {
  VerifiedStaging, BlockGrant, BlockReadError, READ_UNCERTAIN, READ_ENDED, READ_GRANT_INACTIVE, READ_HASH_MISMATCH, READ_SIZE_MISMATCH,
  READ_SHORT, READ_NOT_REGULAR
} from './VerifiedStaging';
import {
  SendCatalog, PublishedGeneration, RequestBudget, RequestLimitError, OutboundBlockedError, BoundItem, BLOCK_REFUSED, STAGING_STATE_STALE
} from './SendCatalog';
import { PeerLink, PeerLinkError, PeerClosedError } from './PeerLink';
import { PinnedTlsTransport, PinnedOpenError, CloseOutcome } from './PinnedTlsTransport';
import { MonoClock, Deadline, DeadlineTimer } from './Deadline';
import { monotonicClock } from './MonoTime';

export type ResponderOutcome = 'served' | 'partial_aborted' | 'refused' | 'failed' | 'uncertain';

/** T6: no Request for this long after publication ends the session with a clean Close. */
export const RESPONDER_IDLE_MS: number = 120000;
/** Section 5.3: more than this many invalid Requests end the session. */
export const RESPONDER_MAX_INVALID: number = 3;
/** D7: how long the teardown waits for a block step that is still in flight before ownership stays retained. */
const DRAIN_MS: number = 3000;

/** BEP message types this module writes or reads. */
const MSG_CLUSTER: number = 0;
const MSG_INDEX: number = 1;
const MSG_INDEX_UPDATE: number = 2;
const MSG_REQUEST: number = 3;
const MSG_RESPONSE: number = 4;
const MSG_DOWNLOAD_PROGRESS: number = 8;
/** BEP Response codes. */
const CODE_GENERIC: number = 1;
const CODE_NO_SUCH_FILE: number = 2;
const CODE_INVALID_FILE: number = 3;

export interface ResponderConfig {
  /** The production flag: false refuses before any I/O. Only laboratory callers set it. */
  labRun: boolean;
  address: string; port: number; connectMs: number;
  /** SHA-256 of our certificate DER and of the pinned peer certificate DER (the BEP device IDs). */
  localDevice: Uint8Array; remoteDevice: Uint8Array;
  folderLabel: string; localName: string; peerName: string;
  hello: Hello;
  idleMs: number; helloMs: number; sendMs: number; closeMs: number;
  /** D9a: one deadline for authorize + verifyState + read of one block (the filesystem budget is part of it). */
  blockMs: number;
  maxInvalid: number;
}

export interface ResponderInput {
  /** The session lease (SessionAdmission); the catalog borrows the same lease. The Responder releases it only through release(). */
  lease: LifecycleLease; leaseRoot: string;
  catalog: SendCatalog; staging: VerifiedStaging; guard: GenerationGuard; authorization: SandboxAuthorization;
  manifest: Manifest; published: PublishedGeneration;
  /** The descriptors the generation was built from (identity ino/size/mtime and grant), never a new scan (D4). */
  sources: SourceDescriptor[];
  /**
   * H013.2 P4 (P2-M03): the catalog operation the caller holds for the whole session (SendCatalog.beginSessionOperation). Every
   * catalog call of the session runs under it, so nothing else (versions, generations, recovery, close) runs in between.
   */
  catalogToken?: number;
}

/** The one typed result of a session (N02). 'served' means the Responses were written to the socket, never a confirmed backup. */
export class ResponderResult {
  outcome: ResponderOutcome = 'failed';
  code: string = '';
  restartRequired: boolean = false;
  /** (1) manifest published: the Index was written. */
  indexSent: boolean = false;
  /** P3-M03: the Index write was started (it may have reached the peer even when indexSent stayed false). */
  indexAttempted: boolean = false;
  /** (2) blocks served: Responses with data written, and their bytes. */
  requestsServed: number = 0;
  bytesServed: number = 0;
  /** P3-M03: Responses with data whose write was started (>= requestsServed: a started write may not have settled). */
  responsesAttempted: number = 0;
  errorResponses: number = 0;
  invalidRequests: number = 0;
  generationInvalid: boolean = false;
  verifyStateCalls: number = 0;
  closeOutcome: string = '';
  ownershipReleasable: boolean = false;
  lateCompletions: number = 0;
  lateNativeCompletions: number = 0;
  unsettledWrites: number = 0;
  pendingNativeOps: number = 0;
  readsInFlight: number = 0;
  /** E-D.1 ED-M02: block steps (authorize, verifyState, read) not finished at the end of the session. */
  stepsInFlight: number = 0;
  /** E-D.1 ED-M04 (D3): the corrupted staging copy was marked stale and its generation discarded in the catalog. */
  stagingMarked: boolean = false;
}

/** A copy for the caller: the Responder never decides from an object it handed out (ED-M01). */
function copyResult(r: ResponderResult): ResponderResult {
  const c: ResponderResult = new ResponderResult();
  c.outcome = r.outcome; c.code = r.code; c.restartRequired = r.restartRequired; c.indexSent = r.indexSent; c.indexAttempted = r.indexAttempted;
  c.responsesAttempted = r.responsesAttempted;
  c.requestsServed = r.requestsServed; c.bytesServed = r.bytesServed; c.errorResponses = r.errorResponses;
  c.invalidRequests = r.invalidRequests; c.generationInvalid = r.generationInvalid; c.verifyStateCalls = r.verifyStateCalls;
  c.closeOutcome = r.closeOutcome; c.ownershipReleasable = r.ownershipReleasable; c.lateCompletions = r.lateCompletions;
  c.lateNativeCompletions = r.lateNativeCompletions; c.unsettledWrites = r.unsettledWrites; c.pendingNativeOps = r.pendingNativeOps;
  c.readsInFlight = r.readsInFlight; c.stepsInFlight = r.stepsInFlight; c.stagingMarked = r.stagingMarked;
  return c;
}

/** One finished (or not finished) block step. */
class StepOutcome {
  kind: string = '';          // 'bytes' | 'reject' | 'stop' | 'expired' | 'aborted'
  bytes: Uint8Array | null = null;
  grant: BlockGrant | null = null;
  responseCode: number = 0;
  outcome: ResponderOutcome = 'failed';
  code: string = '';
  /** D3: the item whose staging copy does not hold the published block ('' otherwise) and the read code that proved it. */
  corruptItem: string = '';
  corruptCode: string = '';
}

function stepOf(kind: string): StepOutcome { const s: StepOutcome = new StepOutcome(); s.kind = kind; return s; }
function stopOf(outcome: ResponderOutcome, code: string): StepOutcome {
  const s: StepOutcome = stepOf('stop'); s.outcome = outcome; s.code = code; return s;
}

function plainText(s: string, max: number): boolean {
  return typeof s === 'string' && s.length > 0 && s.length <= max && s.indexOf('\u0000') < 0;
}

/** The ClusterConfig of the responder: one folder, send_only (field 3 = 1), exactly our device and the pinned peer (F12). */
export function responderClusterBody(local: Uint8Array, remote: Uint8Array, folderId: string, label: string, localName: string,
  peerName: string, indexId: string, maxSequence: string): Uint8Array {
  if (local.length !== 32 || remote.length !== 32 || hex(local) === hex(remote)) { throw new Error('bad device IDs'); }
  const own: Writer = new Writer();
  own.bytes(1, local); own.text(2, localName); own.number(4, 1); own.integer(6, maxSequence, true); own.integer(8, indexId);
  const peer: Writer = new Writer();
  peer.bytes(1, remote); peer.text(2, peerName); peer.number(4, 1);
  const folder: Writer = new Writer();
  folder.text(1, folderId); folder.text(2, label); folder.number(3, 1);
  folder.bytes(16, own.finish()); folder.bytes(16, peer.finish());
  const cluster: Writer = new Writer();
  cluster.bytes(1, folder.finish());
  return cluster.finish();
}

/**
 * The index identity of a published generation (E-D.1 ED-M05): the first 52 bits of its manifestId. The manifestId is the SHA-256 of the
 * canonical manifest, which carries generationId and epoch, so: a reconnect of the same generation sends the same identity (with the same
 * complete Index), and every new generation - the only place where the sequences restart at 1 - gets a different identity, even with
 * identical content. Derived instead of random (design 5.2 said random): nothing to persist, no reuse after a restart; two generations
 * collide with probability 2^-52. A positive safe integer, never 0 (BEP: 0 means no index).
 */
export function indexIdOf(manifestId: string): string {
  if (typeof manifestId !== 'string' || !/^[0-9a-f]{64}$/.test(manifestId)) { throw new Error('invalid manifest id'); }
  const v: number = parseInt(manifestId.substring(0, 13), 16);
  if (!(v > 0)) { throw new Error('zero index id'); }
  return v.toString();
}

export class Responder {
  private config: ResponderConfig;
  private input: ResponderInput;
  private transport: PinnedTlsTransport;
  private clock: MonoClock;
  private started: boolean = false;
  private finished: boolean = false;
  private released: boolean = false;
  private decided: boolean = false;
  private res: ResponderResult = new ResponderResult();
  private link: PeerLink | undefined = undefined;
  private budget: RequestBudget | undefined = undefined;
  private budgetAborted: boolean = false;
  private descriptors: Map<string, SourceDescriptor> = new Map<string, SourceDescriptor>();
  private indexBody: Uint8Array = new Uint8Array(0);
  private clusterBody: Uint8Array = new Uint8Array(0);
  private blockWake: DeadlineTimer | null = null;
  private pendingStep: Promise<StepOutcome> | null = null;
  private abortWaiters: Array<() => void> = [];
  private abortCode: string = '';
  /** ED-M02: block steps started and not yet settled (whatever stage they are in). */
  private stepsInFlight: number = 0;
  /** ED-M01: the terminal decision of release(), fixed at the end of run(), never handed out. */
  private terminalReleasable: boolean = false;
  private terminalRestart: boolean = true;

  constructor(config: ResponderConfig, input: ResponderInput, transport: PinnedTlsTransport, clock?: MonoClock) {
    this.config = config;
    this.input = input;
    this.transport = transport;
    this.clock = clock === undefined ? monotonicClock() : clock;
  }

  /** D9b: a supplementary wake (e.g. a Worker tick): every pending deadline decides from the clock now. Never starts I/O. */
  checkDeadlines(): void {
    try {
      this.transport.checkDeadlines();
      const w: DeadlineTimer | null = this.blockWake;
      if (w !== null) { w.poke(); }
    } catch (e) { }
  }

  /** The owner interrupts the session (e.g. the user cancels). The budget is aborted at once, so no grant acts any more (D8). */
  abort(reason: string): void {
    if (this.finished) { return; }
    if (this.abortCode === '') { this.abortCode = 'ABORTED'; }
    // ED-M03: the abort is a decision of its own: the first cause, whatever a step still in flight reports later.
    if (this.started) { this.decide('partial_aborted', this.abortCode); }
    this.abortBudget();
    const list: Array<() => void> = this.abortWaiters; this.abortWaiters = [];
    for (let i = 0; i < list.length; i++) { try { list[i](); } catch (e) { } }
    CoreLog.info('H0132_RESPONDER_ABORT reason=' + String(reason).substring(0, 40));
  }

  /** Runs the session once. Never throws: every end is a typed result. */
  async run(): Promise<ResponderResult> {
    if (this.started) { throw new Error('a responder runs once'); }
    this.started = true;
    try {
      await this.session();
    } catch (e) {
      this.decide('failed', 'INTERNAL');
    }
    if (!this.decided) { this.decide('failed', 'INTERNAL'); }
    try { await this.teardown(); } catch (e) { this.res.outcome = 'uncertain'; this.res.ownershipReleasable = false; }
    this.finished = true;
    const r: ResponderResult = this.res;
    r.restartRequired = r.outcome === 'uncertain' || !r.ownershipReleasable || FsBoundary.hasUncertain() ||
      LifecycleLease.hasRetained() || this.catalogUncertain();
    this.terminalReleasable = r.ownershipReleasable && r.outcome !== 'uncertain';
    this.terminalRestart = r.restartRequired;
    CoreLog.info('H0132_RESPONDER_END outcome=' + r.outcome + ' code=' + r.code + ' served=' + r.requestsServed.toString() +
      ' close=' + r.closeOutcome + ' restart=' + (r.restartRequired ? '1' : '0'));
    return copyResult(r);
  }

  /** The terminal result again, as a fresh copy (ED-M01: a copy the caller changes never feeds back into release()). */
  result(): ResponderResult { return copyResult(this.res); }

  private catalogUncertain(): boolean {
    try { return this.input.catalog.isUncertain(); } catch (e) { return true; }
  }

  /**
   * D7: the owner releases the session lease after run() (and after closing the catalog that borrowed it). It is released only when
   * ownership is releasable; otherwise it is retained (LifecycleLease quarantine) until restart. Returns true when released.
   */
  async release(): Promise<boolean> {
    if (!this.finished) { throw new Error('the session has not finished'); }
    if (this.released) { throw new Error('the session lease was already handed back'); }
    this.released = true;
    // ED-M01: decided from the private terminal state and the process quarantine as it is NOW, never from a handed-out result.
    const releasable: boolean = this.terminalReleasable && !this.terminalRestart && !FsBoundary.hasUncertain() &&
      !LifecycleLease.hasRetained() && !this.catalogUncertain();
    if (!releasable) {
      try { await this.input.lease.finish(true); } catch (e) { }
      return false;
    }
    // Released only when the lease really closed: a lease that retained itself (an FS budget expired meanwhile) or whose close
    // failed (LeaseReleaseError, retained too) is reported as not released.
    const before: number = LifecycleLease.retainedCount();
    try { await this.input.lease.finish(false); } catch (e) { return false; }
    return LifecycleLease.retainedCount() === before;
  }

  // ---------------------------------------------------------------------------------------------------------------- session

  /** The first decision wins; later causes never replace it (L4). */
  private decide(outcome: ResponderOutcome, code: string): void {
    if (this.decided) { return; }
    this.decided = true;
    this.res.outcome = outcome;
    this.res.code = code;
  }

  private stopped(): boolean { return this.decided || this.abortCode !== ''; }

  /** ED-M03: no further ordinary network step once the session is decided (an abort is a decision). */
  private halted(): boolean { return this.stopped(); }

  private async session(): Promise<void> {
    if (this.config === undefined || this.config === null || this.config.labRun !== true) {
      this.decide('refused', 'PUBLICATION_DISABLED');
      return;
    }
    if (!(await this.preconditions())) { return; }
    if (this.abortCode !== '') { this.decide('partial_aborted', this.abortCode); return; }
    const cfg: ResponderConfig = this.config;
    let link: PeerLink;
    try {
      link = await this.transport.open(cfg.address, cfg.port, cfg.connectMs, undefined, (): boolean => !this.stopped());
    } catch (e) {
      this.decide('failed', (e instanceof PinnedOpenError) ? 'OPEN_' + (e as PinnedOpenError).code : 'OPEN_FAILED');
      return;
    }
    this.link = link;
    if (this.halted()) { return; }
    try {
      await link.handshake(cfg.hello, cfg.helloMs);
      if (this.halted()) { return; }
      await link.send(MSG_CLUSTER, this.clusterBody, cfg.sendMs);
      if (this.halted()) { return; }
      const peer: BepFrame = await link.next(cfg.helloMs);
      if (this.halted()) { return; }
      if (peer.messageType !== MSG_CLUSTER) { this.decide('failed', 'PROTOCOL'); return; }
      const verdict: ClusterVerdict = checkCluster(peer.body, cfg.localDevice, cfg.remoteDevice, this.input.published.folderId);
      if (!verdict.ok) { this.decide('refused', 'PEER_' + verdict.category.toUpperCase()); return; }
      // D4: the generation is verified again right before it is published (time passed during the handshake).
      if (!(await this.verifyAll('publish'))) { return; }
      if (this.halted()) { return; }
      link.markPublishing();
      // N01/R21: exactly one Index with the whole manifest, built and checked before the network was touched.
      this.res.indexAttempted = true;
      await link.send(MSG_INDEX, this.indexBody, cfg.sendMs);
      this.res.indexSent = true;
      link.markServing();
      await this.serve(link);
    } catch (e) {
      this.decideFromLink(e as Error);
    }
  }

  private decideFromLink(e: Error): void {
    const published: boolean = this.res.indexSent;
    if (this.abortCode !== '') { this.decide('partial_aborted', this.abortCode); return; }
    if (e instanceof PeerClosedError) { this.decide(published ? 'served' : 'failed', 'PEER_CLOSED'); return; }
    if (e instanceof PeerLinkError) {
      const c: string = (e as PeerLinkError).category;
      if (c === 'uncertain') { this.decide('uncertain', 'LINK_UNCERTAIN'); return; }
      if (c === 'peer_gone') { this.decide(published ? 'partial_aborted' : 'failed', 'PEER_GONE'); return; }
      if (c === 'timeout') { this.decide('failed', 'TIMEOUT'); return; }
      this.decide('failed', 'LINK_' + c.toUpperCase());
      return;
    }
    this.decide('failed', 'LINK');
  }

  /** Everything that can be decided without the network. Returns false when the session is decided (refused/uncertain). */
  private async preconditions(): Promise<boolean> {
    const cfg: ResponderConfig = this.config;
    const inp: ResponderInput = this.input;
    if (!(cfg.localDevice instanceof Uint8Array) || cfg.localDevice.length !== 32 || !(cfg.remoteDevice instanceof Uint8Array) ||
      cfg.remoteDevice.length !== 32 || hex(cfg.localDevice) === hex(cfg.remoteDevice) || !plainText(cfg.folderLabel, 256) ||
      !plainText(cfg.localName, 256) || !plainText(cfg.peerName, 256) || !(cfg.idleMs > 0) || !(cfg.helloMs > 0) ||
      !(cfg.sendMs > 0) || !(cfg.closeMs > 0) || !(cfg.blockMs > 0) || !Number.isSafeInteger(cfg.maxInvalid) || cfg.maxInvalid < 0) {
      this.decide('refused', 'CONFIG_INVALID'); return false;
    }
    if (inp.lease === undefined || inp.lease === null || !inp.lease.validFor(inp.leaseRoot)) {
      this.decide('refused', 'LEASE_INVALID'); return false;
    }
    const m: Manifest = inp.manifest;
    const g: PublishedGeneration = inp.published;
    if (m === undefined || m === null || g === undefined || g === null || m.manifestId !== g.manifestId ||
      m.generationId !== g.generationId || m.epoch !== g.epoch || m.folderId !== g.folderId || m.serveMode !== 'staging') {
      this.decide('refused', 'GENERATION_MISMATCH'); return false;
    }
    let index: FileIndex;
    let files: ManifestFile[];
    try { index = m.toFileIndex(); files = m.files; } catch (e) { this.decide('refused', 'MANIFEST_INVALID'); return false; }
    if (index.folder !== g.folderId) { this.decide('refused', 'GENERATION_MISMATCH'); return false; }
    // R09: an empty Index would delete the peer's view of this device; it is never sent.
    if (index.files.length === 0 || files.length !== index.files.length) { this.decide('refused', 'EMPTY_INDEX'); return false; }
    // R08 / AC-ENC: one encrypted entry anywhere refuses the whole publication (the single predicate is transferable()).
    for (let i = 0; i < index.files.length; i++) {
      if (!transferable(index.files[i])) { this.decide('refused', 'ENCRYPTED_ITEM'); return false; }
    }
    // Sequences 1..N within the generation; max_sequence of the ClusterConfig is N.
    const seen: Set<number> = new Set<number>();
    for (let i = 0; i < index.files.length; i++) {
      const s: number = Number(index.files[i].sequence);
      if (!Number.isSafeInteger(s) || s < 1 || s > index.files.length || seen.has(s)) {
        this.decide('refused', 'SEQUENCE_INVALID'); return false;
      }
      seen.add(s);
    }
    // R21: one Index message holds the whole manifest, or nothing is sent.
    try { this.indexBody = encodeIndex(index); } catch (e) {
      this.decide('refused', ((e as Error).message === 'index byte limit') ? 'MANIFEST_TOO_LARGE' : 'MANIFEST_INVALID'); return false;
    }
    if (this.indexBody.length > INDEX_MAX) { this.decide('refused', 'MANIFEST_TOO_LARGE'); return false; }
    // D4: the descriptors are exactly the items of the generation, each with the grant and location it was bound to.
    if (!Array.isArray(inp.sources) || inp.sources.length !== files.length) { this.decide('refused', 'SOURCES_MISMATCH'); return false; }
    for (let i = 0; i < inp.sources.length; i++) {
      const d: SourceDescriptor = inp.sources[i];
      if (d === undefined || d === null || this.descriptors.has(d.itemKey)) { this.decide('refused', 'SOURCES_MISMATCH'); return false; }
      this.descriptors.set(d.itemKey, d);
    }
    for (let i = 0; i < files.length; i++) {
      if (!this.descriptors.has(files[i].itemKey)) { this.decide('refused', 'SOURCES_MISMATCH'); return false; }
    }
    let bound: BoundItem[];
    try { bound = await inp.catalog.boundItems(g.generationId, inp.catalogToken); } catch (e) { this.decide('uncertain', 'CATALOG_UNCERTAIN'); return false; }
    for (let i = 0; i < files.length; i++) {
      const d: SourceDescriptor | undefined = this.descriptors.get(files[i].itemKey);
      let match: boolean = false;
      for (let j = 0; j < bound.length; j++) {
        const b: BoundItem = bound[j];
        if (d !== undefined && b.itemKey === d.itemKey && b.folderId === g.folderId && b.grantId === d.grant.grantId &&
          b.currentGrantId === b.grantId && b.sourceUri === d.sourceUri && b.grantId === files[i].grantId) { match = true; }
      }
      if (!match) { this.res.generationInvalid = true; this.decide('refused', 'GENERATION_INVALID'); return false; }
    }
    if (!(await this.verifyAll('publish'))) { return false; }
    if (this.halted()) { return false; }
    // D2: the one request budget of this session, created before the Index (D5: a block above 1 MiB is refused here).
    try {
      // H013.2 P2: the budget also proves the versions of the generation (versionGate) for OUR device identity
      this.budget = await inp.catalog.requestBudget(g, inp.catalogToken, this.config.localDevice, (): void => { if (this.halted()) { throw new Error('session ended'); } });
    } catch (e) {
      if (this.halted()) { return false; }
      if (e instanceof OutboundBlockedError) {
        const b: OutboundBlockedError = e as OutboundBlockedError;
        const what: string = b.reason === BLOCK_REFUSED ? b.detail : b.reason;
        // a version refusal keeps its own stable code (VERSION_STATE_LOST, VERSION_SUPERSEDED, ...); every other one is BUDGET_*
        this.decide('refused', (what.startsWith('version_') ? what : 'BUDGET_' + what).toUpperCase());
      } else {
        this.decide('uncertain', 'CATALOG_UNCERTAIN');
      }
      return false;
    }
    if (this.halted()) { return false; }
    try {
      this.clusterBody = responderClusterBody(cfg.localDevice, cfg.remoteDevice, g.folderId, cfg.folderLabel, cfg.localName,
        cfg.peerName, indexIdOf(g.manifestId), index.files.length.toString());
    } catch (e) {
      this.decide('refused', 'CONFIG_INVALID'); return false;
    }
    return true;
  }

  /** D4: verifyState for every item of the generation; any failure invalidates it (refused, GENERATION_INVALID). */
  private async verifyAll(stage: string): Promise<boolean> {
    const keys: string[] = Array.from(this.descriptors.keys()).sort();
    for (let i = 0; i < keys.length; i++) {
      const d: SourceDescriptor | undefined = this.descriptors.get(keys[i]);
      if (d === undefined) { this.decide('refused', 'GENERATION_INVALID'); return false; }
      this.res.verifyStateCalls++;
      try { await this.input.guard.verifyState(d, stage, (): void => { if (this.halted()) { throw new Error('session ended'); } }); } catch (e) {
        if (this.halted()) { return false; }
        this.res.generationInvalid = true;
        this.decide('refused', 'GENERATION_INVALID');
        return false;
      }
      if (this.halted()) { return false; }
    }
    return true;
  }

  // ---------------------------------------------------------------------------------------------------------------- serving

  private async serve(link: PeerLink): Promise<void> {
    const cfg: ResponderConfig = this.config;
    let idle: Deadline = new Deadline(this.clock, cfg.idleMs);
    while (!this.stopped()) {
      const left: number = idle.remaining();
      if (left <= 0) { this.endIdle(idle); return; }
      let f: BepFrame | null;
      let abortWake: (() => void) | null = null;
      const aborted: Promise<null> = new Promise<null>((resolve): void => {
        abortWake = (): void => { resolve(null); };
        if (this.abortCode !== '') { resolve(null); } else { this.abortWaiters.push(abortWake); }
      });
      try {
        f = await Promise.race<BepFrame | null>([link.next(left), aborted]);
      } catch (e) {
        // the wait of next() is the idle deadline: its timeout is the T6 end, every other failure is the link's
        if (e instanceof PeerLinkError && (e as PeerLinkError).category === 'timeout' && link.status() !== 'failed') {
          this.endIdle(idle);
          return;
        }
        throw e as Error;
      } finally {
        const at: number = abortWake === null ? -1 : this.abortWaiters.indexOf(abortWake);
        if (at >= 0) { this.abortWaiters.splice(at, 1); }
      }
      if (f === null || this.stopped()) { return; }
      if (idle.expired()) { this.endIdle(idle); return; }
      if (f.messageType === MSG_REQUEST) {
        await this.request(link, f.body);
        idle = new Deadline(this.clock, cfg.idleMs);
        continue;
      }
      // The peer's own index and download progress are not ours to receive (one-way backup): they are read and dropped.
      if (f.messageType === MSG_INDEX || f.messageType === MSG_INDEX_UPDATE || f.messageType === MSG_DOWNLOAD_PROGRESS) { continue; }
      this.decide('failed', 'UNEXPECTED_MESSAGE');
      return;
    }
    if (this.abortCode !== '') { this.decide('partial_aborted', this.abortCode); }
  }

  private endIdle(idle: Deadline): void {
    const why: string = idle.why();
    if (why === 'clock_invalid' || why === 'clock_regressed') { this.decide('uncertain', 'CLOCK_FAULT'); return; }
    this.decide('served', 'IDLE');
  }

  private invalidRequest(): void {
    this.res.invalidRequests++;
    if (this.res.invalidRequests > this.config.maxInvalid) { this.decide('refused', 'INVALID_REQUESTS'); }
  }

  /** One Request, start to end. Exactly one Response for a decodable request unless the session ends first. */
  private async request(link: PeerLink, body: Uint8Array): Promise<void> {
    let q: BlockRequest;
    try { q = decodeRequest(body, this.input.published.folderId); } catch (e) { this.invalidRequest(); return; }
    const until: Deadline = new Deadline(this.clock, this.config.blockMs);
    const step: Promise<StepOutcome> = this.counted(this.serveStep(q));
    const r: StepOutcome = await this.bounded(step, until);
    if (r.kind === 'expired' || r.kind === 'aborted') {
      // The wait ended, the native step did not: it stays owned until it completes (D7); its grant dies with the budget (D8).
      this.pendingStep = step;
      if (r.kind === 'expired') { this.decide('uncertain', 'BLOCK_DEADLINE'); } else { this.decide('partial_aborted', this.abortCode); }
      this.abortBudget();
      return;
    }
    const grant: BlockGrant | null = r.grant;
    try {
      if (r.kind === 'stop') {
        if (r.code === 'GENERATION_INVALID') { this.res.generationInvalid = true; }
        if (r.corruptItem !== '' && !this.stopped()) { await this.markCorrupt(r.corruptItem, r.corruptCode); }
        this.decide(r.outcome, r.code);
        return;
      }
      if (r.kind === 'reject') {
        this.res.errorResponses++;
        await link.send(MSG_RESPONSE, encodeResponse({ id: q.id, data: new Uint8Array(0), code: r.responseCode }), this.config.sendMs);
        this.invalidRequest();
        return;
      }
      const bytes: Uint8Array | null = r.bytes;
      if (bytes === null || grant === null) { this.decide('failed', 'INTERNAL'); return; }
      // D8: an ended session or a grant that is no longer active never acts: the bytes are dropped, nothing is written.
      if (this.stopped() || !grant.active() || link.status() !== 'serving') {
        bytes.fill(0);
        if (this.abortCode !== '') { this.decide('partial_aborted', this.abortCode); }
        return;
      }
      this.res.responsesAttempted++;
      await link.send(MSG_RESPONSE, encodeResponse({ id: q.id, data: bytes, code: 0 }), this.config.sendMs);
      this.res.requestsServed++;
      this.res.bytesServed += bytes.length;
    } finally {
      if (grant !== null) { grant.release(); }
    }
  }

  /** ED-M02: a block step counts as in flight from its start to its settlement, whatever stage it is in (D7). */
  private counted(step: Promise<StepOutcome>): Promise<StepOutcome> {
    this.stepsInFlight++;
    return step.then((s: StepOutcome): StepOutcome => { this.stepsInFlight--; return s; },
      (e: Error): StepOutcome => { this.stepsInFlight--; return stopOf('uncertain', 'INTERNAL'); });
  }

  /**
   * ED-M04 / D3: the staging copy does not hold the published block. Its record is marked stale (the existing catalog state of a copy
   * that verifyCopy found not matching; recovery removes it) and the generation is discarded, so it is never served again. The file is
   * never repaired in place. A catalog that cannot record it leaves the session uncertain.
   */
  private async markCorrupt(itemKey: string, code: string): Promise<void> {
    const g: PublishedGeneration = this.input.published;
    try {
      await this.input.catalog.recordStagingState(g.generationId, itemKey, STAGING_STATE_STALE, 'responder: ' + code,
        this.input.catalogToken);
      await this.input.catalog.discardGeneration(g.generationId, 'responder: staging copy mismatch', this.input.catalogToken);
      this.res.stagingMarked = true;
    } catch (e) {
      this.decide('uncertain', 'CATALOG_UNCERTAIN');
    }
  }

  /** authorizeBlock -> verifyState -> readGrantedBlock. Never throws; the grant (if any) is returned or released here. */
  private async serveStep(q: BlockRequest): Promise<StepOutcome> {
    const inp: ResponderInput = this.input;
    const budget: RequestBudget | undefined = this.budget;
    if (budget === undefined) { return stopOf('failed', 'INTERNAL'); }
    let grant: BlockGrant;
    try {
      grant = await inp.catalog.authorizeBlock(inp.published, q, inp.authorization, budget, inp.catalogToken, (): void => { if (this.halted()) { throw new Error('session ended'); } });
    } catch (e) {
      if (this.halted()) { return stopOf('partial_aborted', 'SESSION_ENDED'); }
      if (e instanceof RequestLimitError) { return stopOf('refused', 'LIMIT_' + (e as RequestLimitError).code.toUpperCase()); }
      if (e instanceof OutboundBlockedError) {
        const b: OutboundBlockedError = e as OutboundBlockedError;
        const why: string = b.reason === BLOCK_REFUSED ? b.detail : b.reason;
        const s: StepOutcome = stepOf('reject');
        s.responseCode = (why === 'no_such_block' || why === 'not_servable') ? CODE_NO_SUCH_FILE :
          ((why === 'hash_mismatch' || why === 'metadata_invalid') ? CODE_INVALID_FILE : CODE_GENERIC);
        return s;
      }
      return stopOf('uncertain', 'CATALOG_UNCERTAIN');
    }
    let handedOut: boolean = false;
    try {
      // ED-M02: a step that completes its authorization after the session ended starts nothing more.
      if (this.stopped()) { return stopOf('partial_aborted', 'SESSION_ENDED'); }
      const d: SourceDescriptor | undefined = this.descriptors.get(grant.itemKey);
      if (d === undefined) { return stopOf('refused', 'GENERATION_INVALID'); }
      // D4: the generation is still valid for this item (metadata of the source and its grant; its content is never read).
      this.res.verifyStateCalls++;
      try { await inp.guard.verifyState(d, 'serve', (): void => { if (this.halted()) { throw new Error('session ended'); } }); } catch (e) { return this.halted() ? stopOf('partial_aborted', 'SESSION_ENDED') : stopOf('refused', 'GENERATION_INVALID'); }
      if (this.stopped()) { return stopOf('partial_aborted', 'SESSION_ENDED'); }
      let bytes: Uint8Array;
      try {
        bytes = await inp.staging.readGrantedBlock(grant);
      } catch (e) {
        const code: string = (e instanceof BlockReadError) ? (e as BlockReadError).code : READ_UNCERTAIN;
        if (code === READ_UNCERTAIN) { return stopOf('uncertain', 'STAGING_UNCERTAIN'); }
        if (code === READ_ENDED || code === READ_GRANT_INACTIVE) { return stopOf('partial_aborted', 'SESSION_ENDED'); }
        // D3: the staged copy is not the published block: the generation is invalid, nothing is sent, nothing is repaired.
        const s: StepOutcome = stopOf('refused', 'GENERATION_INVALID');
        if (code === READ_HASH_MISMATCH || code === READ_SIZE_MISMATCH || code === READ_SHORT || code === READ_NOT_REGULAR) {
          s.corruptItem = grant.itemKey; s.corruptCode = code;
        }
        return s;
      }
      const s: StepOutcome = stepOf('bytes');
      s.bytes = bytes;
      s.grant = grant;
      handedOut = true;
      return s;
    } finally {
      if (!handedOut) { grant.release(); }
    }
  }

  /**
   * D9a: waits for one block step until its deadline (decided by the clock) or an owner abort. The step itself cannot be cancelled;
   * a step that completes at or after the deadline is late: its grant is released, its bytes dropped, the session is uncertain.
   */
  private async bounded(step: Promise<StepOutcome>, until: Deadline): Promise<StepOutcome> {
    let wake: (() => void) | null = null;
    const expiry: Promise<StepOutcome> = new Promise<StepOutcome>((resolve): void => { wake = (): void => { resolve(stepOf('expired')); }; });
    const source: DeadlineTimer = new DeadlineTimer(until, (): void => {
      const w: (() => void) | null = wake;
      if (w !== null) { w(); }
    });
    let abortFn: (() => void) | null = null;
    const aborted: Promise<StepOutcome> = new Promise<StepOutcome>((resolve): void => {
      abortFn = (): void => { resolve(stepOf('aborted')); };
      if (this.abortCode !== '') { resolve(stepOf('aborted')); return; }
      this.abortWaiters.push(abortFn);
    });
    this.blockWake = source;
    source.start();
    let r: StepOutcome;
    try {
      r = await Promise.race<StepOutcome>([step, expiry, aborted]);
    } finally {
      source.cancel();
      this.blockWake = null;
      const at: number = abortFn === null ? -1 : this.abortWaiters.indexOf(abortFn);
      if (at >= 0) { this.abortWaiters.splice(at, 1); }
    }
    if (r.kind !== 'expired' && r.kind !== 'aborted' && until.expired()) {
      // the clock first: the step completed, but too late
      if (r.bytes !== null) { r.bytes.fill(0); }
      if (r.grant !== null) { r.grant.release(); }
      return stepOf('expired');
    }
    return r;
  }

  // ---------------------------------------------------------------------------------------------------------------- teardown

  private abortBudget(): void {
    const b: RequestBudget | undefined = this.budget;
    if (b !== undefined) { b.abort(); }
    this.budgetAborted = true;
  }

  private async teardown(): Promise<void> {
    const r: ResponderResult = this.res;
    // D2.2: the budget is aborted at every terminal state, before the handover: no grant acts any more (D8).
    this.abortBudget();
    const link: PeerLink | undefined = this.link;
    // A clean end says goodbye with Close (T6); an uncertain one writes nothing more.
    if (link !== undefined && r.outcome !== 'uncertain' && r.outcome !== 'failed' && link.status() !== 'failed' &&
      link.status() !== 'closed' && link.status() !== 'new') {
      try { await link.close(r.code.toLowerCase(), this.config.closeMs); } catch (e) { }
    }
    // D7: a block step still in flight is waited for (bounded, by the clock); if it does not finish, ownership stays retained.
    const pending: Promise<StepOutcome> | null = this.pendingStep;
    if (pending !== null) { await this.drain(pending); }
    // The owner closes the transport (it never closes the socket under an unsettled native call: uncertain_skipped).
    let outcome: CloseOutcome = 'rejected';
    try { outcome = await this.transport.close(); } catch (e) { outcome = 'rejected'; }
    if (link !== undefined) { link.handover(); }
    r.closeOutcome = outcome;
    r.lateNativeCompletions = this.transport.lateNativeCompletions();
    r.pendingNativeOps = this.transport.pendingNativeOps();
    r.readsInFlight = this.input.staging.readsInFlight();
    r.stepsInFlight = this.stepsInFlight;
    if (link !== undefined) { r.lateCompletions = link.lateCompletions(); r.unsettledWrites = link.unsettledWrites(); }
    r.ownershipReleasable = (outcome === 'confirmed' || outcome === 'not_opened') && r.pendingNativeOps === 0 &&
      r.readsInFlight === 0 && r.stepsInFlight === 0 && this.budgetAborted;
    // D6: a close that is not confirmed, or ownership that cannot be released, is an uncertain native state.
    if (!r.ownershipReleasable) { r.outcome = 'uncertain'; }
  }

  private async drain(pending: Promise<StepOutcome>): Promise<void> {
    const until: Deadline = new Deadline(this.clock, DRAIN_MS);
    let wake: (() => void) | null = null;
    const expiry: Promise<StepOutcome> = new Promise<StepOutcome>((resolve): void => { wake = (): void => { resolve(stepOf('expired')); }; });
    const source: DeadlineTimer = new DeadlineTimer(until, (): void => {
      const w: (() => void) | null = wake;
      if (w !== null) { w(); }
    });
    this.blockWake = source;
    source.start();
    try {
      const done: StepOutcome = await Promise.race<StepOutcome>([pending, expiry]);
      // a late step never acts: its grant is released (already inactive: the budget is aborted) and its bytes dropped
      if (done.bytes !== null) { done.bytes.fill(0); }
      if (done.grant !== null) { done.grant.release(); }
    } finally {
      source.cancel();
      this.blockWake = null;
    }
    // a step that finishes even later releases its own grant through the inactive budget; its read is counted by readsInFlight
    pending.then((s: StepOutcome): void => {
      if (s.bytes !== null) { s.bytes.fill(0); }
      if (s.grant !== null) { s.grant.release(); }
    }, (e: Error): void => { });
  }
}
