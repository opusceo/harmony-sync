import { cryptoFramework } from '@kit.CryptoArchitectureKit';

/**
 * H013.2 P1 (F-EE0-1): the one identity of this process run ("boot id").
 *
 * It is drawn once per process from the platform random generator (16 bytes, 32 lowercase hex characters) and never changes while
 * the process lives: every catalog that is opened, closed and opened again in this process sees the same value, and a restarted
 * process draws a new one. A generation is bound to the boot id of the process that created it (SendCatalog, table
 * generation_boot), so a generation of an earlier process is never served, whoever the caller is.
 *
 * Fail-closed: when the random generator fails, the boot id of this process is '' for the rest of its life (no second attempt that
 * could yield a second identity in the same process). The catalog then begins no generation and serves none.
 *
 * Scope: the value lives in the module state of the runtime that loaded this module. The outbound stack runs on the main thread
 * only (D9c forbids Worker and taskpool in outbound/*), so this is one value per application process. A worker that loaded this
 * module would draw its own value and could therefore never serve a generation of the main thread.
 */
const BOOT_ID_BYTES: number = 16;
let shared: Promise<string> | null = null;

function hexOf(bytes: Uint8Array): string {
  let out: string = '';
  for (let i = 0; i < bytes.length; i++) { out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16); }
  return out;
}

async function draw(): Promise<string> {
  try {
    const data: Uint8Array = (await cryptoFramework.createRandom().generateRandom(BOOT_ID_BYTES)).data;
    if (!(data instanceof Uint8Array) || data.length !== BOOT_ID_BYTES) { return ''; }
    let zero: boolean = true;
    for (let i = 0; i < data.length; i++) { if (data[i] !== 0) { zero = false; } }
    return zero ? '' : hexOf(data);
  } catch (e) {
    return '';
  }
}

/** The boot id of this process: drawn on the first call, the same value on every later call ('' when the draw failed). */
export function processBootId(): Promise<string> {
  if (shared === null) { shared = draw(); }
  return shared;
}

/** True for a value of the shape processBootId() returns on success. */
export function isBootId(value: string): boolean {
  return typeof value === 'string' && /^[0-9a-f]{32}$/.test(value);
}
