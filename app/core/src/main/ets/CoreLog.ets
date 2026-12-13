/**
 * Logging seam of the sync core.
 *
 * The core never writes to the console on its own. Every diagnostic line goes
 * through this seam, and the seam stays silent until a sink is installed.
 *
 * The production target (app/entry_prod) never installs a sink, so no
 * filesystem path, file name, content hash, peer identifier, transaction name
 * or raw Error.message of the core can reach a production log. The laboratory
 * target (app/entry) installs a sink that prints exactly the lines the core
 * produced before, so the recorded laboratory evidence and the harnesses that
 * parse its markers keep working unchanged.
 *
 * Only the destination of the lines changes here, never their content and
 * never a decision of the core.
 */

export type CoreLogLevel = 'info' | 'warn' | 'error';

export type CoreLogSink = (level: CoreLogLevel, line: string) => void;

export class CoreLog {
  private static sink: CoreLogSink | undefined = undefined;

  /** Installs a sink, or removes the current one when called with undefined. */
  static install(sink: CoreLogSink | undefined): void {
    CoreLog.sink = sink;
  }

  /** True when a sink is installed. The production target never installs one. */
  static installed(): boolean {
    return CoreLog.sink !== undefined;
  }

  static info(line: string): void {
    CoreLog.write('info', line);
  }

  static warn(line: string): void {
    CoreLog.write('warn', line);
  }

  static error(line: string): void {
    CoreLog.write('error', line);
  }

  private static write(level: CoreLogLevel, line: string): void {
    const sink: CoreLogSink | undefined = CoreLog.sink;
    if (sink === undefined) {
      return;
    }
    sink(level, line);
  }
}
