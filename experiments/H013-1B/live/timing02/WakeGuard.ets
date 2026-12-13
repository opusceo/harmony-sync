// H013.2-TIMING-02 lab model of a fail-closed deadline (NOT production). The deadline is absolute in a monotonic clock injected by the
// caller; the model never reads the wall clock. Any event may call check(): a timer, an independent wake source, a native completion.
// Terminal states never change; the first cause wins; a completion at or after the deadline is late, never on time.

export interface MonoClock { now(): number; }
export type GuardState = 'armed' | 'completed' | 'expired' | 'failed';
export type CompleteResult = 'on_time' | 'late';
export type ExpireHandler = (cause: string, by: string) => void;

export class DeadlineGuard {
  readonly armedAt: number;
  readonly deadlineAt: number;
  state: GuardState = 'armed';
  firstCause: string = '';
  expiredBy: string = '';
  decidedAt: number = -1;
  lateCompletions: number = 0;
  private clock: MonoClock;
  private onExpire: ExpireHandler;
  private lastSeen: number;

  constructor(clock: MonoClock, ms: number, onExpire: ExpireHandler) {
    if (!(ms > 0) || !Number.isFinite(ms)) { throw new Error('deadline must be a positive finite duration'); }
    this.clock = clock;
    this.onExpire = onExpire;
    this.armedAt = clock.now();
    if (!Number.isFinite(this.armedAt)) { throw new Error('clock value is not finite'); }
    this.deadlineAt = this.armedAt + ms;
    this.lastSeen = this.armedAt;
  }

  terminal(): boolean { return this.state !== 'armed'; }

  /** Decide from the clock alone. Returns the state after the check. */
  check(source: string): GuardState {
    if (this.state !== 'armed') { return this.state; }
    const now: number = this.clock.now();
    if (!Number.isFinite(now)) { this.expire('clock_invalid', source, this.lastSeen); return this.state; }
    if (now < this.lastSeen) { this.expire('clock_regressed', source, this.lastSeen); return this.state; }
    this.lastSeen = now;
    if (now >= this.deadlineAt) { this.expire('deadline', source, now); }
    return this.state;
  }

  /** The guarded operation finished. The clock is consulted first: a lost timer cannot turn a late completion into success. */
  complete(source: string): CompleteResult {
    if (this.check(source) !== 'armed') { this.lateCompletions++; return 'late'; }
    this.state = 'completed';
    this.decidedAt = this.lastSeen;
    return 'on_time';
  }

  /** The guarded operation failed (e.g. peer gone). The first cause wins. */
  fail(cause: string): GuardState {
    if (this.state !== 'armed') { return this.state; }
    this.state = 'failed';
    this.firstCause = cause;
    const now: number = this.clock.now();
    this.decidedAt = Number.isFinite(now) ? now : this.lastSeen;
    return this.state;
  }

  /** New I/O under this guard may start only while it is armed and the deadline has not passed. */
  allowsIo(): boolean { return this.check('io') === 'armed'; }

  decisionLatenessMs(): number { return this.decidedAt < 0 ? -1 : this.decidedAt - this.deadlineAt; }

  private expire(cause: string, by: string, at: number): void {
    this.state = 'expired';
    this.firstCause = cause;
    this.expiredBy = by;
    this.decidedAt = at;
    try { this.onExpire(cause, by); } catch (e) { }
  }
}
