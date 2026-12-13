/**
 * H013.2 E-D, contract D9a: one deadline is an absolute instant of a monotonic clock, never a wall-clock time and never "a timer".
 *
 *  - The clock is injected (MonoTime.ets reads systemDateTime.getUptime(STARTUP); host tests use a fake). Date.now() decides nothing.
 *  - Any event may decide: a timer, a native completion, input, or a supplementary wake (DeadlineTimer.poke). The timer is only one
 *    wake source among them (TIMING-01: a due JS timer may not be delivered).
 *  - A completion is compared with the clock first: a completion observed at or after the deadline is late, never on time.
 *  - A timer that fires before the deadline (TIMING-02: up to 3.3 ms early on the emulator) is re-armed for the remainder.
 *  - A clock value that is not finite or that goes backwards ends the deadline at once (fail-closed): the operation is refused.
 *  - Once expired a deadline never becomes live again.
 * Pure module (no platform import): the host harnesses load it as it is.
 */
export interface MonoClock {
  /** Milliseconds of a monotonic clock. Any value that is not finite, or smaller than an earlier one, is a clock fault. */
  now(): number;
}

export const DEADLINE_OK: string = '';
export const DEADLINE_PASSED: string = 'deadline';
export const DEADLINE_CLOCK_INVALID: string = 'clock_invalid';
export const DEADLINE_CLOCK_REGRESSED: string = 'clock_regressed';
export const DEADLINE_DURATION_INVALID: string = 'duration_invalid';

/** The longest wait one deadline may describe (one day); anything longer is a configuration error, refused. */
export const DEADLINE_MAX_MS: number = 86400000;

export class Deadline {
  private readonly clock: MonoClock;
  private readonly at: number;
  private last: number;
  private cause: string = DEADLINE_OK;

  constructor(clock: MonoClock, ms: number) {
    this.clock = clock;
    let start: number = NaN;
    try { start = clock.now(); } catch (e) { start = NaN; }
    this.last = start;
    if (typeof ms !== 'number' || !(ms > 0) || ms > DEADLINE_MAX_MS) {
      this.cause = DEADLINE_DURATION_INVALID;
      this.at = 0;
    } else if (typeof start !== 'number' || !Number.isFinite(start)) {
      this.cause = DEADLINE_CLOCK_INVALID;
      this.at = 0;
    } else {
      this.at = start + ms;
    }
  }

  /** Milliseconds left at this moment; 0 once the deadline passed or the clock failed. Reads the clock every time. */
  remaining(): number {
    if (this.cause !== DEADLINE_OK) { return 0; }
    let now: number = NaN;
    try { now = this.clock.now(); } catch (e) { now = NaN; }
    if (typeof now !== 'number' || !Number.isFinite(now)) { this.cause = DEADLINE_CLOCK_INVALID; return 0; }
    if (now < this.last) { this.cause = DEADLINE_CLOCK_REGRESSED; return 0; }
    this.last = now;
    if (now >= this.at) { this.cause = DEADLINE_PASSED; return 0; }
    return this.at - now;
  }

  /** True once the deadline passed or the clock failed (decided from the clock, now). Final. */
  expired(): boolean { return this.remaining() <= 0; }

  /** Why the deadline ended ('' while it is live): deadline, clock_invalid, clock_regressed or duration_invalid. */
  why(): string { return this.cause; }
}

/**
 * One wake source of one deadline: a JS timer that re-arms itself while the clock says the deadline has not passed, plus poke() for
 * any other event. onExpired runs at most once and never after cancel(). It never throws into the caller.
 */
export class DeadlineTimer {
  private readonly deadline: Deadline;
  private readonly onExpired: () => void;
  private done: boolean = false;
  private timer: number = -1;
  private early: number = 0;

  constructor(deadline: Deadline, onExpired: () => void) {
    this.deadline = deadline;
    this.onExpired = onExpired;
  }

  /** Starts the timer (separate from the constructor, so the owner is fully set up before an already passed deadline fires). */
  start(): void { this.arm(); }

  /** Any event: decide from the clock now. */
  poke(): void {
    if (this.done) { return; }
    if (this.deadline.expired()) { this.fire(); }
  }

  cancel(): void {
    this.done = true;
    if (this.timer !== -1) { clearTimeout(this.timer); this.timer = -1; }
  }

  isDone(): boolean { return this.done; }

  /** Timer wakes that came before the deadline and were re-armed (diagnostics). */
  earlyWakes(): number { return this.early; }

  private arm(): void {
    if (this.done) { return; }
    const left: number = this.deadline.remaining();
    if (left <= 0) { this.fire(); return; }
    this.timer = setTimeout((): void => {
      this.timer = -1;
      if (this.done) { return; }
      if (!this.deadline.expired()) { this.early++; }
      this.arm();
    }, Math.ceil(left));
  }

  private fire(): void {
    if (this.done) { return; }
    this.done = true;
    if (this.timer !== -1) { clearTimeout(this.timer); this.timer = -1; }
    try { this.onExpired(); } catch (e) { }
  }
}
