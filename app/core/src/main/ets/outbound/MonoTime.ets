import { systemDateTime } from '@kit.BasicServicesKit';
import { MonoClock } from './Deadline';

/**
 * H013.2 E-D, D9a: the monotonic clock of the deadlines. systemDateTime.getUptime(STARTUP) counts from boot and includes deep sleep
 * (TIMING-02 used the same source on the emulator). Nanoseconds are read and converted to milliseconds. A failed read is reported as
 * NaN, which every Deadline treats as a clock fault (the operation is refused, never assumed on time).
 */
export class UptimeClock implements MonoClock {
  now(): number {
    try {
      return systemDateTime.getUptime(systemDateTime.TimeType.STARTUP, true) / 1000000;
    } catch (e) {
      return NaN;
    }
  }
}

const SHARED: UptimeClock = new UptimeClock();

export function monotonicClock(): MonoClock { return SHARED; }
