/**
 * PeerLink: the outbound side of one authenticated BEP session (H013.1b, architecture C7 and 4.5).
 *
 * It owns the I/O rules, never the transport: TLS, the socket and the certificate check stay where they
 * are today, so this class adds no second TLS layer, no second framing and no second decoder. It
 * reuses BepCodec (Hello, framing, Stream) and the frame decoder of FrameRules.
 *
 * Lifecycle invariants (A01, experiments/H013-1B/PEERLINK-LIFECYCLE.md):
 *  L1 terminal states are final: 'failed' and 'closed' never change again;
 *  L2 one deadline per operation covers the whole operation, the local write included;
 *  L3 'closed' only after the transport reported our Close, every other end is 'failed';
 *  L4 the first cause is never replaced, not by a later deadline and not by a late rejection;
 *  L5 a late completion is observed, never applied, and never becomes an unhandled rejection;
 *  L6 our own expiry is not the end of native I/O: after an uncertain outcome nothing is written, the
 *     transport goes back to its owner and the unsettled writes are reported;
 *  L7 the transport belongs to the link while it lives and is handed over once the link is terminal;
 *  L8 no second TLS stack;
 *  L9 a cancellation reason describes the moment it was taken ('closing', not 'closed');
 *  L10 the lifecycle is one-way: no phase ever goes backwards and an operation only advances the phase it
 *     started in (a concurrent close or failure wins over a handshake);
 *  L11 the transport is handed over exactly once and no new I/O starts after the handover;
 *  L12 a handover is not a statement about native I/O: writes already in flight may still settle.
 *
 * Ownership (T01):
 *  - one writer: every frame goes through one chain of writes, so two concurrent sends never interleave
 *    on the wire; the first failure terminates that chain, so nothing queued behind it is written and
 *    nothing new is accepted;
 *  - one reader: one next() or handshake() may be pending at a time; a second one is refused instead of
 *    taking over the wait of the first;
 *  - no await holds a lock: the reader never waits for the writer, not even when it answers a Ping;
 *  - backpressure: a full queue refuses the message instead of blocking the reader;
 *  - cancellation: closing or failing the link cancels every pending read at once, and the read reports
 *    the first cause of the failure, never a later one and never a deadline;
 *  - an uncertain result is never a success: a write that rejects, or a transport that reports no result
 *    at all, fails the link with the category 'uncertain' and rejects the caller.
 *
 * Deadlines (H013.2 E-D, contract D9a): every deadline is an absolute instant of a monotonic clock (Deadline), never Date.now() and
 * never "a timer". A timer is one wake source; input, a native completion and checkDeadlines() are others. A completion is compared
 * with the clock first, so a write or an input observed at or after its deadline is late (counted, never a success) even when the
 * timer was lost (TIMING-01); a timer that fires early is re-armed; a clock that is invalid or goes backwards ends the operation.
 */
import { Stream, BepFrame, Hello, FrameError, frame, helloFrame, closeBody, readClose } from '../BepCodec';
import { CoreLog } from '../CoreLog';
import { MonoClock, Deadline, DeadlineTimer, DEADLINE_PASSED } from './Deadline';
import { monotonicClock } from './MonoTime';

/**
 * The transport owns TLS and the socket; it writes exactly one complete frame per call.
 * PeerLink cannot cancel a write: the promise may settle long after we stopped waiting for it, so the
 * link never treats its own deadline as the end of the native operation (L6).
 */
export interface LinkTransport {
  sendFrame(bytes: Uint8Array): Promise<void>;
}

export interface PeerLinkLimits {
  maxQueuedFrames: number;
  maxQueuedBytes: number;
}

const DEFAULT_LIMITS: PeerLinkLimits = { maxQueuedFrames: 64, maxQueuedBytes: 4194304 };
const HELLO_TIMEOUT_MS: number = 15000;
const SEND_TIMEOUT_MS: number = 15000;
const CLOSE_TIMEOUT_MS: number = 15000;

export class PeerLinkError extends Error {
  readonly category: string;
  constructor(category: string, reason: string) { super(reason); this.category = category; }
}

export class PeerClosedError extends Error {
  readonly reason: string;
  constructor(reason: string) { super('peer close ' + reason); this.reason = reason; }
}

/** The reason of an ended deadline: the operation's own text, plus the clock fault when the clock (not time) ended it. */
function deadlineReason(reason: string, d: Deadline): string {
  const why: string = d.why();
  return (why === '' || why === DEADLINE_PASSED) ? reason : reason + ' (' + why + ')';
}

/** One pending read: it is woken by input, cancelled by the link, or it expires (decided by the clock, D9a). */
class Waiter {
  private settled: boolean = false;
  private deadline: Deadline;
  private source: DeadlineTimer;
  private resolveFn: () => void;
  private rejectFn: (e: PeerLinkError) => void;
  private removeFn: () => void;

  constructor(resolveFn: () => void, rejectFn: (e: PeerLinkError) => void, removeFn: () => void, deadline: Deadline) {
    this.resolveFn = resolveFn;
    this.rejectFn = rejectFn;
    this.removeFn = removeFn;
    this.deadline = deadline;
    this.source = new DeadlineTimer(deadline, (): void => { this.expire(); });
  }

  start(): void { this.source.start(); }

  /** Any event other than input: decide from the clock now. */
  poke(): void { this.source.poke(); }

  wake(): void {
    if (this.settled) { return; }
    // D9a: input observed at or after the deadline is late; the read ends with its deadline, never with that input.
    if (this.deadline.expired()) { this.expire(); return; }
    this.settled = true;
    this.source.cancel();
    this.removeFn();
    this.resolveFn();
  }

  cancel(e: PeerLinkError): void {
    if (this.settled) { return; }
    this.settled = true;
    this.source.cancel();
    this.removeFn();
    this.rejectFn(e);
  }

  private expire(): void { this.cancel(new PeerLinkError('timeout', deadlineReason('receive deadline', this.deadline))); }
}

/** One write of the chain. The link may stop waiting for it; it cannot stop the transport (L5, L6). */
class WriteRecord {
  abandoned: boolean = false;
  settled: boolean = false;
}

export class PeerLink {
  private transport: LinkTransport;
  private limits: PeerLinkLimits;
  private stream: Stream = new Stream();
  private state: string = 'new';
  private tail: Promise<void> = Promise.resolve();
  private queuedFrames: number = 0;
  private queuedBytes: number = 0;
  private waiters: Waiter[] = [];
  private writes: WriteRecord[] = [];
  private failSignals: Array<() => void> = [];
  private lateWrites: number = 0;
  private readerBusy: boolean = false;
  private queueStopped: boolean = false;
  private transportDead: boolean = false;
  private closeSent: boolean = false;
  private handedOver: boolean = false;
  private lastCategory: string = '';
  private lastError: string = '';
  private clock: MonoClock;
  private writeWakes: DeadlineTimer[] = [];

  constructor(transport: LinkTransport, limits?: PeerLinkLimits, clock?: MonoClock) {
    if (transport === undefined) { throw new Error('a transport is required'); }
    this.transport = transport;
    this.limits = limits === undefined ? DEFAULT_LIMITS : limits;
    this.clock = clock === undefined ? monotonicClock() : clock;
  }

  status(): string { return this.state; }
  skippedFrames(): number { return this.stream.skippedFrames(); }
  skippedBytes(): number { return this.stream.skippedBytes(); }

  /** L6: writes whose transport promise has not settled yet; native I/O may still be in flight. */
  unsettledWrites(): number { return this.writes.length; }

  /** L5: writes that settled after the link had stopped waiting for them. */
  lateCompletions(): number { return this.lateWrites; }

  /**
   * L7/L11: once the link is terminal the owner takes the transport back and closes it. While the link
   * lives the transport is still ours and this returns null. The handover happens exactly once: every
   * later call returns null, so the same object never ends up with two owners. Handing the transport
   * over is not a statement about native I/O (L12): writes already in flight may still settle.
   */
  handover(): LinkTransport | null {
    if (!this.terminal() || this.handedOver) { return null; }
    this.handedOver = true;
    return this.transport;
  }

  private terminal(): boolean { return this.state === 'failed' || this.state === 'closed'; }

  /** L10: the rank of a phase. 'publishing' and 'serving' are one established phase and may alternate. */
  private static rank(state: string): number {
    if (state === 'new') { return 0; }
    if (state === 'hello') { return 1; }
    if (state === 'cluster') { return 2; }
    if (state === 'publishing' || state === 'serving') { return 3; }
    if (state === 'closing') { return 4; }
    if (state === 'closed') { return 5; }
    if (state === 'failed') { return 6; }
    return -1;
  }

  /** L1/L10: a terminal state is final and no phase ever goes backwards. False means the move was refused. */
  private enter(next: string): boolean {
    if (this.terminal()) { return false; }
    const from: number = PeerLink.rank(this.state);
    const to: number = PeerLink.rank(next);
    if (to < 0 || to < from) { return false; }
    this.state = next;
    return true;
  }

  /** The link left the phase this operation started in: the reason of that moment is reported, never a new one. */
  private notOurs(): PeerLinkError {
    if (this.state === 'closing') { return new PeerLinkError('closing', 'the link is closing'); }
    if (this.state === 'closed') { return new PeerLinkError('closed', 'the link is closed'); }
    return this.refused();
  }

  /** Bytes of the peer, in arrival order. A stream error fails the link instead of throwing into the socket callback. */
  push(bytes: Uint8Array): void {
    if (this.state === 'failed' || this.state === 'closed') { return; }
    try {
      this.stream.push(bytes);
    } catch (e) {
      const message: string = (e as Error).message;
      this.fail(message === 'queue limit' ? 'client_limit' : 'protocol_error', message);
      return;
    }
    this.pokeWrites();
    this.wake();
  }

  /**
   * D9a/D9b: a supplementary wake source (a Worker tick, a UI event, any native completion of the owner) asks every pending deadline of
   * this link to decide from the clock now. It never starts I/O and never changes a terminal state; an overdue wait ends exactly as if
   * its own timer had fired. Never throws.
   */
  checkDeadlines(): void {
    try {
      const reads: Waiter[] = this.waiters.slice();
      for (let i = 0; i < reads.length; i++) { reads[i].poke(); }
      this.pokeWrites();
    } catch (e) { }
  }

  private pokeWrites(): void {
    const writes: DeadlineTimer[] = this.writeWakes.slice();
    for (let i = 0; i < writes.length; i++) { writes[i].poke(); }
  }

  /** Wakes every pending read. The link itself cancels them when it fails or closes. */
  wake(): void {
    const list: Waiter[] = this.waiters;
    this.waiters = [];
    for (let i = 0; i < list.length; i++) { list[i].wake(); }
  }

  /** Writes our Hello and reads the Hello of the peer. The link is usable from the cluster state on. */
  async handshake(hello: Hello, timeoutMs: number = HELLO_TIMEOUT_MS): Promise<Hello> {
    // The start phase is read into a string-typed local on purpose: a comparison on the field itself would
    // narrow its type for the rest of this method, and the phase checks of L10 below would not compile.
    const start: string = this.state;
    if (start !== 'new') { throw new Error('the link is already started'); }
    if (this.readerBusy) { throw new PeerLinkError('client_limit', 'one reader at a time'); }
    // L2: one deadline for the whole handshake, the local write of our Hello included.
    const until: Deadline = new Deadline(this.clock, timeoutMs);
    this.enter('hello');
    this.readerBusy = true;
    try {
      await this.writeBounded(helloFrame(hello), until, 'hello deadline', false);
      let remote: Hello | null = null;
      while (remote === null) {
        // L10: the handshake owns the link only while it is still in 'hello'.
        if (this.state !== 'hello') { throw this.notOurs(); }
        try {
          remote = this.stream.nextHello();
        } catch (e) {
          const message: string = (e as Error).message;
          this.fail('protocol_error', message);
          throw new PeerLinkError('protocol_error', message);
        }
        if (remote === null) {
          try {
            await this.waitInput(until);
          } catch (e) {
            // A Hello that never arrives is an unknown state, never a silent half-open link. A wait that
            // the link itself cancelled is not our deadline: the first cause of that moment is reported.
            if (this.state === 'hello') { this.fail('uncertain', 'hello deadline'); }
            throw this.notOurs();
          }
        }
      }
      // L10: a concurrent close or failure wins; the stream is not authorized and the link is not resurrected.
      if (this.state !== 'hello') { throw this.notOurs(); }
      this.stream.authorize();
      this.enter('cluster');
      return remote;
    } finally {
      this.readerBusy = false;
    }
  }

  markPublishing(): void {
    if (this.state !== 'cluster' && this.state !== 'serving') { throw new Error('publishing needs an established link'); }
    this.enter('publishing');
  }

  markServing(): void {
    if (this.state !== 'publishing') { throw new Error('serving needs a publishing link'); }
    this.enter('serving');
  }

  /** The bound of the Response we are waiting for: the size of the outstanding request plus the frame overhead. */
  expectResponse(max: number): void { this.stream.expectResponse(max); }
  expectNoResponse(): void { this.stream.expectNoResponse(); }

  /** L2: the write is bounded by the deadline of this call; an unsettled transport never hangs the caller. */
  async send(type: number, body: Uint8Array, deadlineMs: number = SEND_TIMEOUT_MS): Promise<void> {
    if (this.state === 'new') { throw new Error('the link is not established'); }
    await this.writeBounded(frame(type, body), new Deadline(this.clock, deadlineMs), 'send deadline', false);
  }

  /** The next frame the caller must handle: ClusterConfig, Index, IndexUpdate, Request and Response. */
  async next(deadlineMs: number): Promise<BepFrame> {
    if (this.state === 'new') { throw new Error('the link is not established'); }
    if (this.state === 'closing' || this.state === 'closed') { throw new Error('the link is closed'); }
    if (this.readerBusy) { throw new PeerLinkError('client_limit', 'one reader at a time'); }
    this.readerBusy = true;
    try {
      return await this.readNext(deadlineMs);
    } finally {
      this.readerBusy = false;
    }
  }

  /**
   * L2/L3: the Close is bounded. 'closed' is reached only when the transport reported the write of our
   * Close; when we stop waiting first the link is failed with 'uncertain' and nothing else is written.
   */
  async close(reason: string, deadlineMs: number = CLOSE_TIMEOUT_MS): Promise<void> {
    if (this.state === 'closed' || this.state === 'closing' || this.state === 'failed') { return; }
    if (this.state === 'new') {
      this.enter('closed');
      this.cancelWaiters(new PeerLinkError('closed', 'the link is closed'));
      return;
    }
    const until: Deadline = new Deadline(this.clock, deadlineMs);
    this.enter('closing');
    // L9: the readers learn that the link is closing; our Close is not on the wire yet.
    this.cancelWaiters(new PeerLinkError('closing', 'the link is closing'));
    try {
      this.closeSent = true;
      await this.writeBounded(frame(7, closeBody(reason.substring(0, 120))), until, 'close deadline', true);
      if (this.state === 'closing') { this.enter('closed'); }
    } catch (e) {
      if (!this.terminal()) { this.fail('uncertain', (e as Error).message); }
      throw e as Error;
    }
  }

  private async readNext(deadlineMs: number): Promise<BepFrame> {
    const until: Deadline = new Deadline(this.clock, deadlineMs);
    while (true) {
      if (this.state === 'failed') { throw new PeerLinkError(this.lastCategory, this.lastError); }
      let f: BepFrame | null = null;
      try {
        f = this.stream.nextFrame();
      } catch (e) {
        const category: string = (e instanceof FrameError) ? (e as FrameError).category : 'protocol_error';
        const reason: string = (e as Error).message;
        this.fail(category, reason);
        this.closeAfterFailure(reason);
        throw new PeerLinkError(category, reason);
      }
      if (f === null) { await this.waitInput(until); continue; }
      if (f.messageType === 6) { this.answerPing(); continue; }
      if (f.messageType === 5) { continue; }
      if (f.messageType === 7) {
        // L1: a terminal state is final; a peer Close on a failed link changes nothing.
        if (!this.terminal()) { this.enter('closed'); }
        this.cancelWaiters(new PeerLinkError('closed', 'the link is closed'));
        throw new PeerClosedError(readClose(f.body));
      }
      return f;
    }
  }

  /** The answer is queued, never awaited: a slow writer must not stop the reader. */
  private answerPing(): void {
    this.enqueue(frame(6, new Uint8Array(0))).catch((e: Error): void => {
      // A full queue or a failed write must never stop the reader; the peer repeats a Ping it did not get answered.
    });
  }

  private async enqueue(bytes: Uint8Array): Promise<void> {
    if (this.queueStopped || this.state === 'failed' || this.state === 'closing' || this.state === 'closed') {
      throw this.refused();
    }
    if (this.queuedFrames + 1 > this.limits.maxQueuedFrames || this.queuedBytes + bytes.length > this.limits.maxQueuedBytes) {
      throw new PeerLinkError('client_limit', 'outbound queue full');
    }
    await this.append(bytes, false);
  }

  /**
   * Appends one whole frame to the single writer chain. The returned promise carries the write failure.
   * A frame that was queued behind a failed write is never written and never reports a success.
   */
  private append(bytes: Uint8Array, bypass: boolean): Promise<void> {
    // L6/L7/L11: after an uncertain outcome, a confirmed close or a handover the transport is not ours.
    if (this.transportDead || this.handedOver || this.state === 'closed') { throw this.refused(); }
    this.queuedFrames++;
    this.queuedBytes += bytes.length;
    const record: WriteRecord = new WriteRecord();
    this.writes.push(record);
    let transportCalled: boolean = false;
    const write: Promise<void> = this.tail.then((): Promise<void> => {
      // The chain may have been abandoned, or the transport handed over, while this frame waited for its turn.
      if (this.transportDead || this.handedOver || this.state === 'closed') { throw this.refused(); }
      if (this.queueStopped && !bypass) { throw this.refused(); }
      transportCalled = true;
      const result: Promise<void> | undefined = this.transport.sendFrame(bytes);
      if (result === undefined || typeof result.then !== 'function') {
        throw new PeerLinkError('uncertain', 'the transport did not report a write result');
      }
      return result.then((): void => { }, (e: Error): Promise<void> => {
        throw new PeerLinkError('uncertain', e.message);
      });
    });
    this.tail = write.then((): void => {
      this.settle(record);
      this.queuedFrames--;
      this.queuedBytes -= bytes.length;
    }, (e: Error): void => {
      this.settle(record);
      this.queuedFrames--;
      this.queuedBytes -= bytes.length;
      if (transportCalled) { this.transportDead = true; }
      this.queueStopped = true;
      this.fail('uncertain', e.message);
    });
    return write;
  }

  /**
   * L2/L5/L6: one bounded write. When the deadline wins we stop waiting, mark every unsettled write as
   * abandoned, never touch the transport again and report the first cause. A write that settles after
   * that is counted as a late completion and changes nothing.
   * D9a: the deadline is decided by the clock, not by the timer. After the race the clock is read first: a write that completed at or
   * after its deadline (its timer lost or late) is late, counted, and the link fails exactly as if the timer had fired.
   */
  private async writeBounded(bytes: Uint8Array, until: Deadline, reason: string, bypass: boolean): Promise<void> {
    if (until.expired()) {
      this.abandon(deadlineReason(reason, until));
      throw new PeerLinkError(this.lastCategory, this.lastError);
    }
    let expired: boolean = false;
    let completed: boolean = false;
    let fireExpiry: (() => void) | null = null;
    const expiry: Promise<PeerLinkError | null> = new Promise<PeerLinkError | null>((resolve): void => {
      fireExpiry = (): void => { resolve(null); };
    });
    const wake: DeadlineTimer = new DeadlineTimer(until, (): void => {
      expired = true;
      const f: (() => void) | null = fireExpiry;
      if (f !== null) { f(); }
    });
    this.writeWakes.push(wake);
    try {
      const started: Promise<void> = bypass ? this.append(bytes, true) : this.enqueue(bytes);
      let signal: (() => void) | null = null;
      const broken: Promise<PeerLinkError | null> = new Promise<PeerLinkError | null>((resolve): void => {
        signal = (): void => { resolve(this.refused()); };
        this.failSignals.push(signal);
      });
      wake.start();
      let result: PeerLinkError | null = null;
      try {
        result = await Promise.race<PeerLinkError | null>([
          started.then((): PeerLinkError | null => { completed = true; return null; },
            (e: Error): PeerLinkError | null => { completed = true; return e as PeerLinkError; }),
          expiry,
          broken,
        ]);
      } finally {
        const at: number = signal === null ? -1 : this.failSignals.indexOf(signal);
        if (at >= 0) { this.failSignals.splice(at, 1); }
      }
      // D9a: the clock first. A completion observed at or after the deadline is late (success or error alike), never on time.
      if (expired || until.expired()) {
        if (!expired && completed) { this.lateWrites++; }
        this.abandon(deadlineReason(reason, until));
        throw new PeerLinkError(this.lastCategory, this.lastError);
      }
      if (result !== null) { throw result; }
      // The transport reported the write, but it only counts while the link still owns it.
      if (this.terminal()) { throw this.notOurs(); }
    } finally {
      wake.cancel();
      const at: number = this.writeWakes.indexOf(wake);
      if (at >= 0) { this.writeWakes.splice(at, 1); }
    }
  }

  /** L6: we stop waiting. The transport may still be writing, so nothing is written any more. */
  private abandon(reason: string): void {
    this.transportDead = true;
    this.queueStopped = true;
    this.abandonWrites();
    this.fail('uncertain', reason);
  }

  private abandonWrites(): void {
    for (let i = 0; i < this.writes.length; i++) { this.writes[i].abandoned = true; }
  }

  private settle(record: WriteRecord): void {
    if (record.settled) { return; }
    record.settled = true;
    const at: number = this.writes.indexOf(record);
    if (at >= 0) { this.writes.splice(at, 1); }
    // L5: a write that ends after we stopped waiting is observed, never applied.
    if (record.abandoned) { this.lateWrites++; }
  }

  /**
   * O-1 / E-A: the owner of the transport reports that the socket closed or failed (any number of close/error events, in any order).
   * Every waiting operation is released at once with the first cause. A write that had not settled makes the outcome 'uncertain' (the
   * bytes may or may not have reached the peer); otherwise the peer is simply gone. Nothing is written afterwards, not even a Close, a
   * confirmed close is never invented, and an earlier terminal state or first cause is never replaced (L1, L4). The event never throws:
   * it is called from a native callback.
   */
  transportClosed(reason: string): void {
    try {
      // Even a link that is already terminal must not write any more: a Close that was queued behind a slow write is still waiting
      // for its turn and would be written onto a dead connection.
      this.transportDead = true;
      if (this.terminal()) { return; }
      const text: string = String(reason).substring(0, 120);
      if (this.writes.length > 0) {
        this.fail('uncertain', 'transport closed during a write: ' + text);
      } else {
        this.fail('peer_gone', text);
      }
    } catch (e) {
      // a native callback must never see an exception; the link is already unusable if fail() could not run
      this.transportDead = true;
      this.queueStopped = true;
    }
  }

  /** The one Close of a failed link, and only while the transport can still carry it. */
  private closeAfterFailure(reason: string): void {
    if (this.closeSent || this.transportDead || this.handedOver || this.state === 'closed') { return; }
    this.closeSent = true;
    this.append(frame(7, closeBody(reason.substring(0, 120))), true).catch((e: Error): void => {
      // The link is already failed and the cause is already recorded; nothing is written after this.
    });
  }

  private refused(): PeerLinkError {
    const category: string = this.lastCategory === '' ? 'failed' : this.lastCategory;
    const reason: string = this.lastError === '' ? 'the link no longer accepts messages' : this.lastError;
    return new PeerLinkError(category, reason);
  }

  /** The first cause wins: a later failure never replaces it and every waiter is cancelled with it. */
  private fail(category: string, reason: string): void {
    // L1/L10: a terminal state is final, no phase goes backwards and the first cause is never replaced.
    if (!this.enter('failed')) { return; }
    this.lastCategory = category;
    this.lastError = reason;
    this.queueStopped = true;
    this.abandonWrites();
    CoreLog.error('H0131B_LINK_FAILED category=' + category + ' reason=' + reason);
    this.cancelWaiters(new PeerLinkError(category, reason));
    // E-A: a bounded write that is still waiting for its transport is released too, with this first cause (the write itself stays unsettled)
    const signals: Array<() => void> = this.failSignals;
    this.failSignals = [];
    for (let i = 0; i < signals.length; i++) { signals[i](); }
  }

  private cancelWaiters(e: PeerLinkError): void {
    const list: Waiter[] = this.waiters;
    this.waiters = [];
    for (let i = 0; i < list.length; i++) { list[i].cancel(e); }
  }

  private waitInput(until: Deadline): Promise<void> {
    if (until.expired()) { return Promise.reject(new PeerLinkError('timeout', deadlineReason('receive deadline', until))); }
    return new Promise<void>((resolve, reject): void => {
      let waiter: Waiter | null = null;
      const remove = (): void => {
        if (waiter === null) { return; }
        const at: number = this.waiters.indexOf(waiter);
        if (at >= 0) { this.waiters.splice(at, 1); }
      };
      const created: Waiter = new Waiter(
        (): void => { resolve(); },
        (e: PeerLinkError): void => { reject(e); },
        remove,
        until);
      waiter = created;
      this.waiters.push(created);
      created.start();
    });
  }
}
