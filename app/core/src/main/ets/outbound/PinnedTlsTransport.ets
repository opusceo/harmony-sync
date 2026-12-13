import { PeerLink, PeerLinkLimits, LinkTransport } from './PeerLink';
import { CoreLog } from '../CoreLog';
import { hex } from '../BepCodec';
import { MonoClock, Deadline, DeadlineTimer } from './Deadline';
import { monotonicClock } from './MonoTime';

/**
 * H013.2 E-B: the authenticated transport of the future outbound session (contract T1-T6).
 *
 * It owns one TLS connection and the PeerLink on top of it. The platform is reached only through TlsPort, so the
 * rules below are checked on the host with a fake port and on the emulator with NativeTlsPort:
 *  - T1: nothing is written and nothing the peer sent is interpreted before the peer certificate fingerprint
 *        (SHA-256 of the DER) equals the pinned one; a mismatch, a missing certificate or a configuration that is not
 *        complete ends in a typed, redacted PinnedOpenError and the connection is closed.
 *  - T2: the socket close/error events of the platform are forwarded to PeerLink.transportClosed (first cause wins).
 *  - T3: exactly one frame per sendFrame, every write is counted; after a close or an uncertain outcome no write starts.
 *  - one owner: the creator of this object closes it (close()), nobody else touches the socket (L7, L11).
 *  - callbacks that the platform calls never throw, and they never read an event field without String().
 *  - E-B.1: the pin is an immutable snapshot taken in the constructor; close() during open() ends the open at once (CLOSED) and a late
 *    native completion never revives it; every native operation is counted until it really completes (pendingNativeOps) whichever way the
 *    wait ended, the socket is never closed underneath an outstanding call, and close() reports a typed outcome (confirmed / rejected /
 *    timeout / uncertain_skipped / not_opened): only 'confirmed' means the resource is known released, everything else is a quarantine signal.
 *  - E-C gate (EB-M07..M09): a write the platform accepted is a native operation too (pendingNativeOps), so close() never closes the socket
 *    under an unsettled write; one mechanism, two views: PeerLink.unsettledWrites/lateCompletions say what the LINK stopped waiting for,
 *    pendingNativeOps/lateNativeCompletions say what the SOCKET still owes (late = completed after the owner began to close). A native
 *    error event of any shape reaches the link as one cause of a closed set (nativeErrorKind; anything else is 'malformed'), and the close
 *    outcome is the closed type CloseOutcome.
 * It is not wired into any production path yet (E-B only); the receive path (SyncSession) is unchanged.
 */

export interface TlsPort {
  connect(address: string, port: number, timeoutMs: number, authorized?: () => boolean): Promise<void>;
  protocol(): Promise<string>;
  /** The DER bytes of the peer certificate (bytes, never a platform object: F11). */
  remoteCertificateDer(authorized?: () => boolean): Promise<Uint8Array>;
  /** Rejects with an Error whose message is already redacted (a numeric platform code at most). */
  send(bytes: Uint8Array): Promise<void>;
  close(): Promise<void>;
  /** onError receives one of the closed set of nativeErrorKind / EVENT_* (EB-M08); the transport checks it again. */
  setHandlers(onMessage: (bytes: Uint8Array) => void, onError: (code: string) => void, onClose: () => void): void;
  clearHandlers(): void;
}

/**
 * EB-M09: the five outcomes of close(), a closed type checked by the ArkTS compiler (a sixth value does not compile).
 * Only 'confirmed' and 'not_opened' mean the resource is known released; the other three are a quarantine signal.
 */
export type CloseOutcome = 'confirmed' | 'rejected' | 'timeout' | 'uncertain_skipped' | 'not_opened';
/** The same five values at run time, for checks and diagnostics (read-only for the compiler; ArkTS forbids Object.freeze). */
export const CLOSE_OUTCOMES: ReadonlyArray<CloseOutcome> = ['confirmed', 'rejected', 'timeout', 'uncertain_skipped', 'not_opened'];

/**
 * EB-M08: the closed set of causes a TlsPort may report for a native error event. Nothing else of the event (message, address, path)
 * leaves the port: 'code=<n>' (a numeric platform code), 'no_code' (the event had no code), 'no_event' (the platform delivered no
 * event object at all), 'malformed' (any other shape, or reading the event threw).
 */
export const EVENT_NO_EVENT: string = 'no_event';
export const EVENT_NO_CODE: string = 'no_code';
export const EVENT_MALFORMED: string = 'malformed';
const EVENT_CODE: RegExp = new RegExp('^code=-?[0-9]{1,10}$');

/** Classifies the code field of a native error event (the caller has already ruled out a missing event object). Never throws. */
export function nativeErrorKind(code: Object | null | undefined): string {
  try {
    if (code === undefined || code === null) { return EVENT_NO_CODE; }
    if (typeof code !== 'number') { return EVENT_MALFORMED; }
    const n: number = code as number;
    if (!Number.isInteger(n) || n < -2147483648 || n > 4294967295) { return EVENT_MALFORMED; }
    return 'code=' + n.toString();
  } catch (e) {
    return EVENT_MALFORMED;
  }
}

/** What the transport accepts from its port as an error cause: one of the closed set, anything else becomes 'malformed'. */
function checkedKind(kind: string): string {
  try {
    const k: string = String(kind);
    if (k === EVENT_NO_EVENT || k === EVENT_NO_CODE || k === EVENT_MALFORMED || EVENT_CODE.test(k)) { return k; }
  } catch (e) { }
  return EVENT_MALFORMED;
}

export type Sha256Fn = (der: Uint8Array, authorized?: () => boolean) => Promise<Uint8Array>;

/** Stable, redacted failure codes. The message of the error is the code and nothing else. */
export class PinnedOpenError extends Error {
  readonly code: string;
  constructor(code: string) { super(code); this.code = code; }
}

const EARLY_DATA_MAX: number = 1048576;      // bytes the peer may send before its certificate is verified (buffered, never interpreted)
const EARLY_CHUNKS_MAX: number = 256;        // and at most this many parts
const CLOSE_DEADLINE_MS: number = 3000;
const NATIVE_GUARD_MS: number = 2000;        // slack after the platform's own connect timeout before we stop waiting

export class PinnedTlsTransport implements LinkTransport {
  private readonly port: TlsPort;
  private readonly pin: Uint8Array;          // an immutable snapshot: later changes of the caller's buffer change nothing
  private readonly pinHex: string;
  private readonly sha256: Sha256Fn;
  private state: string = 'new';             // new -> connecting -> verified -> closed
  private touched: boolean = false;          // the platform port was used (handlers set)
  private pending: Uint8Array[] = [];
  private pendingBytes: number = 0;
  private link: PeerLink | undefined = undefined;
  private firstEvent: string = '';           // the first socket event seen before the link existed
  private abort: ((why: string) => void) | undefined = undefined;
  private dead: boolean = false;             // no write may start any more
  private uncertainClose: boolean = false;   // the resource is not confirmed released: the owner quarantines
  private writeAttempts: number = 0;
  private closing: Promise<CloseOutcome> | undefined = undefined;
  private outcome: CloseOutcome | undefined = undefined;
  private nativePending: number = 0;         // native operations that have not completed (whatever ended the wait)
  private nativeLate: number = 0;            // native operations that completed after the wait for them had ended
  private idleWaiters: Array<() => void> = [];
  private clock: MonoClock;
  private wakes: DeadlineTimer[] = [];         // D9a: the pending deadlines of this transport (open steps, idle wait, platform close)

  constructor(port: TlsPort, peerDigest: Uint8Array, sha256: Sha256Fn, clock?: MonoClock) {
    this.port = port;
    this.pin = (peerDigest instanceof Uint8Array) ? peerDigest.slice() : new Uint8Array(0);
    this.pinHex = hex(this.pin);
    this.sha256 = sha256;
    this.clock = clock === undefined ? monotonicClock() : clock;
  }

  /**
   * D9a/D9b: a supplementary wake source asks every pending deadline of the transport and of its link to decide from the clock now.
   * It never starts I/O, never closes the socket and never changes a decided outcome. Never throws.
   */
  checkDeadlines(): void {
    try {
      const list: DeadlineTimer[] = this.wakes.slice();
      for (let i = 0; i < list.length; i++) { list[i].poke(); }
      const l: PeerLink | undefined = this.link;
      if (l !== undefined) { l.checkDeadlines(); }
    } catch (e) { }
  }

  private track(source: DeadlineTimer): void { this.wakes.push(source); }

  private untrack(source: DeadlineTimer): void {
    source.cancel();
    const at: number = this.wakes.indexOf(source);
    if (at >= 0) { this.wakes.splice(at, 1); }
  }

  /** Connects, verifies the pin, and only then hands out the link. One-shot: a second call is refused. */
  async open(address: string, portNumber: number, timeoutMs: number, limits?: PeerLinkLimits, authorized?: () => boolean): Promise<PeerLink> {
    const checkpoint = (): void => { if (authorized !== undefined && !authorized()) { throw new PinnedOpenError('DISPOSED'); } };
    if (this.state !== 'new') { throw new PinnedOpenError('DISPOSED'); }
    // T1: an incomplete configuration never reaches the network.
    if (this.pin.length !== 32 || address.length === 0 || address.length > 253 ||
      !Number.isInteger(portNumber) || portNumber < 1 || portNumber > 65535 || !(timeoutMs > 0)) {
      this.state = 'closed'; this.dead = true;
      throw new PinnedOpenError('CONFIG_INVALID');
    }
    this.state = 'connecting';
    try {
      checkpoint();
      this.touched = true;
      this.port.setHandlers(
        (bytes: Uint8Array): void => { this.onMessage(bytes); },
        (kind: string): void => { this.onEvent('socket error ' + checkedKind(kind)); },
        (): void => { this.onEvent('socket closed'); });
      await this.guard(this.port.connect(address, portNumber, timeoutMs, authorized), timeoutMs + NATIVE_GUARD_MS, 'CONNECT_FAILED', true);
      this.alive(); checkpoint();
      let version: string = '';
      try { version = await this.guard(this.port.protocol(), 3000, 'TLS_VERSION', true); } catch (e) { throw this.typed(e, 'TLS_VERSION'); }
      this.alive(); checkpoint();
      if (version !== 'TLSv1.3') { throw new PinnedOpenError('TLS_VERSION'); }
      let der: Uint8Array;
      try { der = await this.guard(this.port.remoteCertificateDer(authorized), 3000, 'CERT_UNAVAILABLE', true); } catch (e) { throw this.typed(e, 'CERT_UNAVAILABLE'); }
      this.alive(); checkpoint();
      if (der.length === 0) { throw new PinnedOpenError('CERT_UNAVAILABLE'); }
      let digest: Uint8Array;
      try { digest = await this.guard(this.sha256(der, authorized), 3000, 'CERT_UNAVAILABLE', true); } catch (e) { throw this.typed(e, 'CERT_UNAVAILABLE'); }
      this.alive(); checkpoint();
      if (hex(digest) !== this.pinHex) { throw new PinnedOpenError('PIN_MISMATCH'); }
    } catch (e) {
      const code: string = (e instanceof PinnedOpenError) ? (e as PinnedOpenError).code : 'CONNECT_FAILED';
      this.dropEarly();
      CoreLog.error('H013B_OPEN_REFUSED code=' + code);
      // The caller learns the failure now; the owner's close (bounded, it never rejects) continues in the background and its typed outcome
      // stays available through close() / closeOutcome().
      this.close();
      throw new PinnedOpenError(code);
    }
    // Verified (and nothing closed us meanwhile: alive() above ran after the last await). Only now does the peer's early data reach the link.
    this.state = 'verified';
    const created: PeerLink = new PeerLink(this, limits, this.clock);
    this.link = created;
    const early: Uint8Array[] = this.pending; this.dropEarly();
    for (let i = 0; i < early.length; i++) { created.push(early[i]); }
    return created;
  }

  /** LinkTransport: exactly one whole frame; refused (no platform call) unless verified and alive. */
  sendFrame(bytes: Uint8Array): Promise<void> {
    if (this.state !== 'verified' || this.dead) { return Promise.reject(new Error('transport not writable')); }
    this.writeAttempts++;
    const copy: Uint8Array = bytes.slice();
    let result: Promise<void>;
    try { result = this.port.send(copy); } catch (e) { return Promise.reject(new Error('send failed')); }
    // EB-M07: a write the platform accepted is a native operation like connect: it is counted until it really settles, so close()
    // never closes the socket underneath it. The link's deadline may end the WAIT for it (PeerLink.unsettledWrites/lateCompletions);
    // it cannot end the operation. A completion after the owner began to close is late (counted, never applied).
    this.nativePending++;
    return result.then((): void => { this.opDone(this.closing !== undefined); }, (e: Error): void => {
      this.opDone(this.closing !== undefined);
      throw new Error(('send failed ' + PinnedTlsTransport.redact(e)).trim());
    });
  }

  /**
   * The owner closes the connection. Idempotent; never throws; bounded. Resolves with a typed outcome:
   * 'confirmed' (the platform closed the socket), 'rejected' (the platform refused or threw: resource state unknown),
   * 'timeout' (no answer in time), 'uncertain_skipped' (a native call was still outstanding, so the socket was not closed
   * underneath it), 'not_opened' (the platform was never used). Everything except confirmed/not_opened is a quarantine signal.
   */
  close(): Promise<CloseOutcome> {
    if (this.closing !== undefined) { return this.closing; }
    this.dead = true;
    this.state = 'closed';
    this.dropEarly();
    const a: ((why: string) => void) | undefined = this.abort;
    if (a !== undefined) { try { a('CLOSED'); } catch (e) { } }       // a pending open ends now, with this cause unless an earlier one exists
    const l: PeerLink | undefined = this.link;
    if (l !== undefined) { try { l.transportClosed('owner closed'); } catch (e) { } }   // a no-op when the link is already terminal; close() never throws
    this.closing = this.shutdown();
    return this.closing;
  }

  /** True when the resource is not confirmed released (rejected/timeout/skipped close): the owner quarantines. */
  isUncertain(): boolean { return this.uncertainClose; }
  /** The typed outcome once close() has finished; undefined before. */
  closeOutcome(): CloseOutcome | undefined { return this.outcome; }
  writes(): number { return this.writeAttempts; }
  isVerified(): boolean { return this.state === 'verified'; }
  /** Native operations whose completion has not been observed, even if nobody waits for them any more. */
  pendingNativeOps(): number { return this.nativePending; }
  /** Native operations that completed after the wait for them had ended (observed, never applied). */
  lateNativeCompletions(): number { return this.nativeLate; }
  heldEarlyBytes(): number { return this.pendingBytes; }
  heldEarlyChunks(): number { return this.pending.length; }

  private async shutdown(): Promise<CloseOutcome> {
    try { this.port.clearHandlers(); } catch (e) { }
    if (!this.touched) { this.outcome = 'not_opened'; return 'not_opened'; }
    // Never close the socket underneath a native call that has not completed: wait (bounded) for it, else retain the socket.
    if (this.nativePending > 0) {
      const idle: boolean = await this.waitIdle(CLOSE_DEADLINE_MS);
      if (!idle) {
        this.uncertainClose = true; this.outcome = 'uncertain_skipped';
        CoreLog.error('H013B_CLOSE_UNCERTAIN reason=outstanding');
        return 'uncertain_skipped';
      }
    }
    let p: Promise<void>;
    try { p = this.port.close(); } catch (e) {
      this.uncertainClose = true; this.outcome = 'rejected';
      CoreLog.error('H013B_CLOSE_UNCERTAIN reason=rejected');
      return 'rejected';
    }
    this.nativePending++;
    const until: Deadline = new Deadline(this.clock, CLOSE_DEADLINE_MS);
    let waitEnded: boolean = false;
    let result: CloseOutcome = 'rejected';
    let fireExpiry: (() => void) | null = null;
    const source: DeadlineTimer = new DeadlineTimer(until, (): void => {
      const f: (() => void) | null = fireExpiry;
      if (f !== null) { f(); }
    });
    this.track(source);
    try {
      const expiry: Promise<CloseOutcome> = new Promise<CloseOutcome>((resolve): void => { fireExpiry = (): void => { resolve('timeout'); }; });
      const done: Promise<CloseOutcome> = p.then((): CloseOutcome => 'confirmed', (e: Error): CloseOutcome => 'rejected');
      // D9a: a completion is judged by the clock at the moment it is observed; one at or after the deadline is late.
      done.then((): void => { this.opDone(waitEnded || until.expired()); }, (): void => { this.opDone(waitEnded || until.expired()); });
      source.start();
      result = await Promise.race<CloseOutcome>([done, expiry]);
      // D9a: the clock first. A close confirmed at or after the deadline (its timer lost) is a timeout, never 'confirmed'.
      if (result !== 'timeout' && until.expired()) { result = 'timeout'; }
      if (result === 'timeout') { waitEnded = true; }
    } catch (e) {
      result = 'rejected';
    } finally {
      this.untrack(source);
    }
    this.outcome = result;
    if (result !== 'confirmed') { this.uncertainClose = true; CoreLog.error('H013B_CLOSE_UNCERTAIN reason=' + result); }
    return result;
  }

  private opDone(waitEnded: boolean): void {
    this.nativePending--;
    if (waitEnded) { this.nativeLate++; }
    if (this.nativePending === 0) {
      const w: Array<() => void> = this.idleWaiters; this.idleWaiters = [];
      for (let i = 0; i < w.length; i++) { try { w[i](); } catch (e) { } }
    }
  }

  /** D9a: true only when every native operation completed BEFORE the deadline (decided by the clock, not by a timer). */
  private waitIdle(ms: number): Promise<boolean> {
    const until: Deadline = new Deadline(this.clock, ms);
    return new Promise<boolean>((resolve): void => {
      if (this.nativePending === 0) { resolve(!until.expired()); return; }
      let done: boolean = false;
      const source: DeadlineTimer = new DeadlineTimer(until, (): void => {
        if (!done) { done = true; this.untrack(source); resolve(false); }
      });
      this.track(source);
      this.idleWaiters.push((): void => {
        if (!done) { done = true; this.untrack(source); resolve(!until.expired()); }
      });
      source.start();
    });
  }

  private dropEarly(): void { this.pending = []; this.pendingBytes = 0; }

  private onMessage(bytes: Uint8Array): void {
    this.checkDeadlines();
    try {
      if (this.state === 'closed') { return; }
      if (this.state === 'verified' && this.link !== undefined) { this.link.push(bytes.slice()); return; }
      if (this.firstEvent !== '') { return; }                         // the open is already ending: hold nothing more
      // Before the certificate is verified the data is only held (bounded, checked BEFORE it is copied), never read or answered.
      const n: number = bytes.length;
      if (!(n >= 0)) { throw new Error('bad message'); }
      if (this.pendingBytes + n > EARLY_DATA_MAX || this.pending.length >= EARLY_CHUNKS_MAX) {
        this.dropEarly(); this.onEvent('early data limit'); return;
      }
      this.pending.push(bytes.slice());
      this.pendingBytes += n;
    } catch (e) {
      this.onEvent('callback fault');
    }
  }

  private onEvent(reason: string): void {
    try {
      if (this.state === 'closed' && this.link === undefined) { return; }
      if (this.link === undefined) {
        if (this.firstEvent === '') { this.firstEvent = reason; }
        this.dropEarly();
        const a: ((why: string) => void) | undefined = this.abort;
        if (a !== undefined) { a('CONNECT_FAILED'); }
        return;
      }
      this.dead = true;
      this.link.transportClosed(reason);
    } catch (e) {
      this.dead = true;
    }
  }

  /** The first cause wins: a socket event, else the owner's close. Called after every await of open(). */
  private alive(): void {
    if (this.firstEvent !== '') { throw new PinnedOpenError('CONNECT_FAILED'); }
    if (this.state !== 'connecting') { throw new PinnedOpenError('CLOSED'); }
  }

  private typed(e: Object, fallback: string): PinnedOpenError {
    if (e instanceof PinnedOpenError) { return e as PinnedOpenError; }
    return new PinnedOpenError(fallback);
  }

  /**
   * Waits for a native step, but also ends at once when the socket reports an error/close or the owner closes, and after a bounded
   * time. A native step is counted until it REALLY completes: ending the wait (event, close, timer) never hides an outstanding call.
   */
  private guard<T>(step: Promise<T>, ms: number, code: string, native: boolean): Promise<T> {
    const until: Deadline = new Deadline(this.clock, ms);
    const timeoutCode: string = code === 'CONNECT_FAILED' ? 'CONNECT_TIMEOUT' : code;
    return new Promise<T>((resolve, reject): void => {
      let settled: boolean = false;
      let source: DeadlineTimer | null = null;
      const finish = (): void => {
        settled = true; this.abort = undefined;
        const s: DeadlineTimer | null = source;
        if (s !== null) { this.untrack(s); }
      };
      if (native) { this.nativePending++; }
      this.abort = (why: string): void => { if (!settled) { finish(); reject(new PinnedOpenError(why)); } };
      const created: DeadlineTimer = new DeadlineTimer(until, (): void => {
        if (settled) { return; }
        finish();
        reject(new PinnedOpenError(timeoutCode));
      });
      source = created;
      this.track(created);
      step.then((v: T): void => {
        // D9a: the clock first. A step that completes at or after its deadline (its timer lost) is late: a timeout, never a success.
        if (!settled && until.expired()) { finish(); reject(new PinnedOpenError(timeoutCode)); }
        if (native) { this.opDone(settled); }
        if (!settled) { finish(); resolve(v); }
      }, (e: Error): void => {
        if (!settled && until.expired()) { finish(); reject(new PinnedOpenError(timeoutCode)); }
        if (native) { this.opDone(settled); }
        if (!settled) { finish(); reject(new PinnedOpenError(code)); }
      });
      if (!settled && this.firstEvent !== '') { finish(); reject(new PinnedOpenError('CONNECT_FAILED')); }
      else if (!settled && this.state === 'closed') { finish(); reject(new PinnedOpenError('CLOSED')); }
      if (!settled) { created.start(); }
    });
  }

  /** Only a numeric platform code survives; any other text of a platform error (paths, addresses, names) is dropped. */
  private static redact(e: Error | undefined): string {
    let m: string = '';
    try { m = String(e === undefined ? '' : e.message); } catch (x) { m = ''; }
    const found: RegExpMatchArray | null = m.match(/code=(-?[0-9]{1,10})/);
    return found === null ? '' : 'code=' + found[1];
  }
}
