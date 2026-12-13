/**
 * H013.2 P4 (design §6): the one backup status record, stored atomically through FsBoundary (D9a budgets, fail-closed) like the
 * version anchor: a temporary file, fsync, rename, fsync of the directory. A crash leaves the old record or the new one, never a mix.
 *
 * P4-M03: a failure BEFORE the rename (temporary file: open, write, fsync, close) leaves the stored record certainly unchanged and is
 * reported as BackupRecordWriteError. The rename itself and the directory fsync after it are not: the rename may have happened, and
 * a renamed record may not be durable yet; those failures pass on as they are and the caller treats them as uncertain. Nothing here
 * claims that the previous record certainly survived such a failure.
 *
 * read(): null ONLY when no record exists; an existing empty record is '' (P3-M01: restoreAfterRestart shows it as corrupt); a record
 * that cannot be text (oversized, not UTF-8) throws BackupRecordCorruptError; an uncertain filesystem throws FsUncertainError.
 * The record holds identities, verdicts and counts only: no path, key or address.
 */
import { fileIo } from '@kit.CoreFileKit';
import { util } from '@kit.ArkTS';
import { FsBoundary, FsTimeoutError } from '../FsBoundary';
import { BackupRecordCorruptError, BackupRecordStore, BackupRecordWriteError } from './BackupCoordinator';

export const BACKUP_RECORD_NAME: string = 'backup-status.record';
/** The largest record (UTF-8 bytes) read() accepts; write() never produces a larger, an empty or a not well-formed one (P51-M01). */
export const BACKUP_RECORD_MAX_BYTES: number = 65536;
const RECORD_MAX: number = BACKUP_RECORD_MAX_BYTES;

/**
 * The UTF-8 size of text, or -1 when text is not well-formed UTF-16 (a lone surrogate would be replaced by U+FFFD on encoding, so
 * the stored record would differ from the text the caller meant). Pure: no platform encoder, the same rule on host and device.
 */
export function utf8Length(text: string): number {
  let n: number = 0;
  for (let i = 0; i < text.length; i++) {
    const c: number = text.charCodeAt(i);
    if (c < 0x80) { n += 1; }
    else if (c < 0x800) { n += 2; }
    else if (c >= 0xD800 && c <= 0xDBFF) {
      const d: number = i + 1 < text.length ? text.charCodeAt(i + 1) : 0;
      if (d < 0xDC00 || d > 0xDFFF) { return -1; }
      n += 4; i++;
    }
    else if (c >= 0xDC00 && c <= 0xDFFF) { return -1; }
    else { n += 3; }
  }
  return n;
}

export class BackupRecordFile implements BackupRecordStore {
  private dir: string;
  private path: string;
  private temp: string;
  private io: FsBoundary = new FsBoundary();

  constructor(dir: string, name?: string) {
    this.dir = dir;
    this.path = dir + '/' + (name === undefined ? BACKUP_RECORD_NAME : name);
    this.temp = this.path + '.tmp';
  }

  async read(checkpoint?: () => void): Promise<string | null> {
    if (checkpoint !== undefined) { checkpoint(); }
    const exists: boolean = await this.io.access(this.path);
    if (checkpoint !== undefined) { checkpoint(); }
    if (!exists) { return null; }
    const st: fileIo.Stat = await this.io.statPath(this.path);
    if (checkpoint !== undefined) { checkpoint(); }
    if (st.size === 0) { return ''; }
    if (!(st.size > 0) || st.size > RECORD_MAX) { throw new BackupRecordCorruptError('size'); }
    const buf: ArrayBuffer = new ArrayBuffer(st.size);
    const file: fileIo.File = await this.io.open(this.path, fileIo.OpenMode.READ_ONLY);
    let n: number = 0;
    let primary: Error | undefined = undefined;
    try { if (checkpoint !== undefined) { checkpoint(); } n = await this.io.read(file.fd, buf, 0); if (checkpoint !== undefined) { checkpoint(); } }
    catch (e) { primary = e as Error; throw e as Error; }
    finally { await this.io.closeAfter(file, primary); }
    if (n !== st.size) { throw new BackupRecordCorruptError('short read'); }
    try {
      return util.TextDecoder.create('utf-8', { fatal: true, ignoreBOM: true }).decodeToString(new Uint8Array(buf));
    } catch (e) {
      throw new BackupRecordCorruptError('encoding');
    }
  }

  async write(text: string): Promise<void> {
    // P51-M01: what read() would refuse is never written; nothing is touched (certain, before the temporary file)
    const size: number = typeof text === 'string' ? utf8Length(text) : -1;
    if (size < 0) { throw new BackupRecordWriteError('encoding'); }
    if (size === 0 || size > RECORD_MAX) { throw new BackupRecordWriteError('size'); }
    try {
      await this.writeTemp(text);
    } catch (e) {
      // Before rename the target record is unchanged, but retained handles or an expired budget independently make teardown uncertain.
      // A native temporary-file error with confirmed close is a certain write failure.
      if (e instanceof FsTimeoutError || FsBoundary.hasUncertain()) { throw e as Error; }
      throw new BackupRecordWriteError('temporary');
    }
    await this.io.rename(this.temp, this.path);
    await this.io.syncDirectory(this.dir);
  }

  private async writeTemp(text: string): Promise<void> {
    const bytes: Uint8Array = new util.TextEncoder().encodeInto(text);
    const file: fileIo.File = await this.io.open(this.temp, fileIo.OpenMode.CREATE | fileIo.OpenMode.TRUNC | fileIo.OpenMode.READ_WRITE);
    let primary: Error | undefined = undefined;
    try { await this.io.write(file.fd, bytes, 0); await this.io.sync(file.fd); }
    catch (e) { primary = e as Error; throw e as Error; }
    finally { await this.io.closeAfter(file, primary); }
  }
}
