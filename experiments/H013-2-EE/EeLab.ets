/**
 * H013.2 E-E0: the shared LABORATORY executor of E-E (NOT production, never part of app/).
 *
 * The same file runs on the host (test_ee_lab.mjs, ee_host_interop.mjs flatten it with the core sources) and on the emulator: run_ee.py
 * copies it into the SCRATCH copy of the core HAR (core/src/main/ets/lab/EeLab.ets) and exports it from the scratch Index.ets only.
 * The relative imports below are written for that place.
 *
 * What it does, and nothing more:
 *  - synthetic files: content is a pure function of (seed, position), so the host computes the expected SHA-256 independently;
 *  - the BEP short device ID of OUR device (first 8 bytes of the device ID, big-endian uint64) as an exact decimal string, never a Number;
 *  - the laboratory version vector (owner decision 10. 12. 2026, lab only): one counter {id: our short ID, value: the epoch of the
 *    generation in which the file content last changed}; a changed file gets the new epoch (strictly higher), an unchanged file keeps
 *    its version, a reconnect of the same generation reuses the same manifest. Production versioning stays OPEN;
 *  - a plan of steps (gen, serve, pause, after-restart) executed with the production modules (SourceScanner, BlockHasher, SendCatalog,
 *    VerifiedStaging, ManifestBuilder, GenerationGuard, PinnedTlsTransport, Responder with labRun: true). The platform (port, pin, clock
 *    of the journal) is injected by the caller.
 * Fail-closed: a session that is not releasable stops the plan (QUARANTINE); nothing is retried here.
 */
import { fileIo } from '@kit.CoreFileKit';
import { common } from '@kit.AbilityKit';
import { Hello, Stream, BepFrame } from '../BepCodec';
import { BlockInfo } from '../IndexCodec';
import { LifecycleLease } from '../LifecycleLease';
import { FsBoundary } from '../FsBoundary';
import { ManifestBuilder, Manifest, ManifestFile } from '../outbound/ManifestBuilder';
import { SourceScanner, SourceCandidate, SourceDescriptor } from '../outbound/SourceScanner';
import { ContentReader, SourceHandle } from '../outbound/ContentReader';
import { BlockHasher, HashPassResult } from '../outbound/BlockHasher';
import { monotonicClock } from '../outbound/MonoTime';
import { processBootId, isBootId } from '../outbound/ProcessBoot';
import { GenerationGuard } from '../outbound/GenerationGuard';
import { SandboxAuthorization } from '../outbound/SandboxAuthorization';
import { VerifiedStaging, StagingRecord } from '../outbound/VerifiedStaging';
import {
  SendCatalog, PublishedGeneration, VersionAssignment, TargetSource, OutboundTarget, GenerationState, SendRecoveryReport
} from '../outbound/SendCatalog';
import { PinnedTlsTransport, TlsPort } from '../outbound/PinnedTlsTransport';
import { Responder, ResponderConfig, ResponderInput, ResponderResult, indexIdOf, RESPONDER_MAX_INVALID } from '../outbound/Responder';

export const EE_CATALOG_NAME: string = 'ee-outbound.db';
export const EE_BLOCK_SIZES: number[] = [131072, 262144, 524288, 1048576];

// ------------------------------------------------------------------------------------------------------------- synthetic content

/** One byte of a synthetic file: a 32-bit integer mix of (seed, position). Mirrored in run_ee.py (synth_bytes) for the host hash. */
export function synthByte(seed: number, i: number): number {
  let x: number = (Math.imul(i | 0, 0x9E3779B1) ^ Math.imul(seed | 0, 0x85EBCA77)) >>> 0;
  x = (x ^ (x >>> 15)) >>> 0;
  x = Math.imul(x, 0x2C1B3C6D) >>> 0;
  x = (x ^ (x >>> 12)) >>> 0;
  x = Math.imul(x, 0x297A2D39) >>> 0;
  x = (x ^ (x >>> 15)) >>> 0;
  return x & 0xFF;
}

export function synthChunk(seed: number, offset: number, length: number): Uint8Array {
  const out: Uint8Array = new Uint8Array(length);
  for (let k = 0; k < length; k++) { out[k] = synthByte(seed, offset + k); }
  return out;
}

// --------------------------------------------------------------------------------------------------- exact uint64 decimal helpers

function decimalCompare(a: string, b: string): number {
  if (a.length !== b.length) { return a.length - b.length; }
  return a < b ? -1 : (a > b ? 1 : 0);
}

function isUint64(s: string): boolean {
  return /^(0|[1-9][0-9]{0,19})$/.test(s) && decimalCompare(s, '18446744073709551615') <= 0;
}

/** Big-endian bytes as an exact decimal string (repeated division by 10 over the byte array; no Number holds the value). */
export function decimalOfBytes(bytes: Uint8Array): string {
  const work: number[] = [];
  for (let i = 0; i < bytes.length; i++) { work.push(bytes[i]); }
  let digits: string = '';
  let nonzero: boolean = work.some((b: number): boolean => b !== 0);
  while (nonzero) {
    let rem: number = 0;
    nonzero = false;
    for (let i = 0; i < work.length; i++) {
      const cur: number = rem * 256 + work[i];
      work[i] = Math.floor(cur / 10);
      rem = cur % 10;
      if (work[i] !== 0) { nonzero = true; }
    }
    digits = rem.toString() + digits;
  }
  return digits.length === 0 ? '0' : digits;
}

/** BEP: the short ID of a device is the first 64 bits of its 32-byte device ID (SHA-256 of the certificate DER), big-endian. */
export function shortIdOf(deviceId: Uint8Array): string {
  if (deviceId.length !== 32) { throw new Error('device id length'); }
  return decimalOfBytes(deviceId.subarray(0, 8));
}

// ------------------------------------------------------------------------------------------------------- lab version vector

class LedgerEntry {
  contentKey: string = '';
  value: string = '';
}

/** The laboratory version vector of E-E (see the header). One ledger per process; it is never persisted. */
export class VersionLedger {
  private shortId: string;
  private entries: Map<string, LedgerEntry> = new Map<string, LedgerEntry>();
  private lastEpoch: string = '0';
  constructor(localDevice: Uint8Array) { this.shortId = shortIdOf(localDevice); }

  /** A new generation: its epoch must be strictly higher than every earlier one of this ledger. */
  beginEpoch(epoch: string): void {
    if (!isUint64(epoch) || decimalCompare(epoch, this.lastEpoch) <= 0) { throw new Error('epoch not increasing'); }
    this.lastEpoch = epoch;
  }

  /** The versionJson of one file of the current epoch. */
  versionOf(name: string, contentKey: string): string {
    const prev: LedgerEntry | undefined = this.entries.get(name);
    if (prev !== undefined && prev.contentKey === contentKey) { return this.json(prev.value); }
    if (prev !== undefined && decimalCompare(this.lastEpoch, prev.value) <= 0) { throw new Error('version not increasing'); }
    const e: LedgerEntry = new LedgerEntry();
    e.contentKey = contentKey; e.value = this.lastEpoch;
    this.entries.set(name, e);
    return this.json(e.value);
  }

  short(): string { return this.shortId; }

  private json(value: string): string { return '[{"id":"' + this.shortId + '","value":"' + value + '"}]'; }
}

// ------------------------------------------------------------------------------------------------------------------- plan

export interface EeFileSpec { name: string; size: number; seed: number; }

export class EeStep {
  op: string = '';
  label: string = '';
  epoch: number = 0;
  blockSize: number = 0;
  files: EeFileSpec[] = [];
  target: string = 'peer';
  hook: string = '';
  hookName: string = '';
  idleMs: number = 15000;
  ms: number = 0;
  /** E-E5 R17: a fault of the configuration of this session (pin of the transport or our own device identity). */
  fault: string = '';
  /** E-E5 R14: after the session is decided, the native layer is watched this long (late completions, no further I/O). */
  observeMs: number = 0;
  /** P1.1: gen keep=1 persists what a caller needs to hand this generation to a later process (descriptors and manifest input). */
  keep: boolean = false;
  /** P1.1: after-restart policy=none: the lab caller adds NO refusal of its own (the core alone decides). */
  policy: string = 'refuse';
}

export const EE_FAULTS: string[] = ['pin-wrong', 'pin-corrupt', 'pin-missing', 'identity-missing', 'identity-corrupt'];

/**
 * One step per line, '#' starts a comment:
 *   gen <label> epoch=<n> bs=<bytes> <name>:<size>:<seed> ...
 *   serve <label> [target=peer|relay|synthetic] [idle=<ms>] [hook=change-source:<name>|corrupt-staging:<name>] [fault=<EE_FAULTS>]
 *         [observe=<ms>]
 *   pause <label> ms=<ms>
 *   after-restart <label> epoch=<n> [policy=refuse|none]
 *   serve-kept <label> epoch=<n> [idle=<ms>]    (P1.1: hands a generation persisted by an EARLIER process (gen keep=1) to the Responder)
 */
export function parsePlan(text: string): EeStep[] {
  const steps: EeStep[] = [];
  const lines: string[] = text.split('\n');
  for (let n = 0; n < lines.length; n++) {
    const line: string = lines[n].split('#')[0].trim();
    if (line.length === 0) { continue; }
    const t: string[] = line.split(/\s+/);
    const s: EeStep = new EeStep();
    s.op = t[0]; s.label = t.length > 1 ? t[1] : '';
    if (['gen', 'serve', 'pause', 'after-restart', 'serve-kept'].indexOf(s.op) < 0 || !/^[a-z0-9-]{1,32}$/.test(s.label)) {
      throw new Error('plan line ' + (n + 1).toString() + ': bad step');
    }
    for (let k = 2; k < t.length; k++) {
      const eq: number = t[k].indexOf('=');
      if (eq > 0) {
        const key: string = t[k].substring(0, eq); const val: string = t[k].substring(eq + 1);
        if (key === 'epoch') { s.epoch = Number(val); }
        else if (key === 'bs') { s.blockSize = Number(val); }
        else if (key === 'target') { s.target = val; }
        else if (key === 'idle') { s.idleMs = Number(val); }
        else if (key === 'ms') { s.ms = Number(val); }
        else if (key === 'fault') { s.fault = val; }
        else if (key === 'observe') { s.observeMs = Number(val); }
        else if (key === 'keep') { s.keep = val === '1'; }
        else if (key === 'policy') { s.policy = val; }
        else if (key === 'hook') { const c: number = val.indexOf(':'); s.hook = c > 0 ? val.substring(0, c) : val; s.hookName = c > 0 ? val.substring(c + 1) : ''; }
        else { throw new Error('plan line ' + (n + 1).toString() + ': unknown key ' + key); }
      } else {
        const f: string[] = t[k].split(':');
        if (f.length !== 3 || !/^[a-z0-9._-]{1,64}$/.test(f[0])) { throw new Error('plan line ' + (n + 1).toString() + ': bad file'); }
        const spec: EeFileSpec = { name: f[0], size: Number(f[1]), seed: Number(f[2]) };
        if (!Number.isSafeInteger(spec.size) || spec.size < 0 || !Number.isSafeInteger(spec.seed)) {
          throw new Error('plan line ' + (n + 1).toString() + ': bad file size or seed');
        }
        s.files.push(spec);
      }
    }
    if (s.op === 'gen' && (!(s.epoch > 0) || EE_BLOCK_SIZES.indexOf(s.blockSize) < 0 || s.files.length === 0)) {
      throw new Error('plan line ' + (n + 1).toString() + ': gen needs epoch, bs in 128 KiB..1 MiB and files');
    }
    if ((s.op === 'after-restart' || s.op === 'serve-kept') && !(s.epoch > 0)) { throw new Error('plan line ' + (n + 1).toString() + ': ' + s.op + ' needs epoch'); }
    if (s.policy !== 'refuse' && s.policy !== 'none') { throw new Error('plan line ' + (n + 1).toString() + ': bad policy'); }
    if (['peer', 'relay', 'synthetic'].indexOf(s.target) < 0) { throw new Error('plan line ' + (n + 1).toString() + ': bad target'); }
    if (s.hook !== '' && s.hook !== 'change-source' && s.hook !== 'corrupt-staging') {
      throw new Error('plan line ' + (n + 1).toString() + ': bad hook');
    }
    if (s.fault !== '' && EE_FAULTS.indexOf(s.fault) < 0) { throw new Error('plan line ' + (n + 1).toString() + ': bad fault'); }
    if (!Number.isSafeInteger(s.observeMs) || s.observeMs < 0 || s.observeMs > 60000) {
      throw new Error('plan line ' + (n + 1).toString() + ': bad observe');
    }
    steps.push(s);
  }
  return steps;
}

export function generationIdOf(label: string, epoch: number): string { return 'ee-' + label + '-e' + epoch.toString(); }

// ------------------------------------------------------------------------------------------------------------ the platform

/** What the caller (probe or host) provides. Nothing here decides a deadline: the Responder keeps its own (D9a). */
export interface EePlatform {
  ctx: common.UIAbilityContext;
  /** A fresh port for one session to the named target ('peer' = Syncthing, 'relay' = host TCP relay to it, 'synthetic' = host BEP peer). */
  portFor(target: string): TlsPort;
  addressOf(target: string): string;
  portOf(target: string): number;
  /** SHA-256 of the pinned certificate DER of the target (its BEP device ID). */
  pinOf(target: string): Uint8Array;
  sha256(data: Uint8Array): Promise<Uint8Array>;
  localDevice: Uint8Array;
  folderId: string;
  out(line: string): void;
  /** Lab only: waits ms (spacing between steps; never a deadline decision). */
  sleep(ms: number): Promise<void>;
}

class EeGeneration {
  label: string = '';
  gid: string = '';
  epoch: number = 0;
  manifest: Manifest | undefined = undefined;
  published: PublishedGeneration | undefined = undefined;
  guard: GenerationGuard | undefined = undefined;
  descriptors: SourceDescriptor[] = [];
  staged: Map<string, string> = new Map<string, string>();
}

class EeTargets implements TargetSource {
  private t: OutboundTarget;
  constructor(t: OutboundTarget) { this.t = t; }
  async readTargets(): Promise<OutboundTarget[]> { return [this.t]; }
}

function hexOf(b: Uint8Array): string {
  let s: string = '';
  for (let i = 0; i < b.length; i++) { s += (b[i] < 16 ? '0' : '') + b[i].toString(16); }
  return s;
}

function bytesOfHex(h: string): Uint8Array {
  if (!/^([0-9a-f]{2})*$/.test(h)) { throw new Error('bad hex'); }
  const out: Uint8Array = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) { out[i] = parseInt(h.substring(2 * i, 2 * i + 2), 16); }
  return out;
}

/** P1.1 kept generation: lab text (ASCII only, one record per line, tab separated). */
function asciiBytes(t: string): Uint8Array {
  const out: Uint8Array = new Uint8Array(t.length);
  for (let i = 0; i < t.length; i++) { const c: number = t.charCodeAt(i); if (c > 126) { throw new Error('non-ascii'); } out[i] = c; }
  return out;
}

function asciiText(b: Uint8Array): string {
  let t: string = '';
  for (let i = 0; i < b.length; i++) { t += String.fromCharCode(b[i]); }   // a few kilobytes: a plain loop is enough
  return t;
}

/**
 * Lab hook (R13, staging corruption): holds the peer's bytes from its first Request on, applies the action, then delivers them in
 * order. So the change lands exactly between publication (our Index was written before any Request can exist) and the first Request.
 * It wraps the port below TLS-plaintext; it observes, delays and never alters a byte.
 */
/**
 * Measurement only (E-E2): times each TlsPort.send (one native write of the TLS socket) from the call until it settles. Settling is
 * what the native layer reports; nothing here decides a deadline (PeerLink/Deadline do that) or changes the bytes.
 */
class TimingPort implements TlsPort {
  private inner: TlsPort;
  private sizes: number[] = [];
  private ms: number[] = [];
  private failed: number = 0;
  private pending: number = 0;
  // E-E4: the order of the native events of the session (first cause): a rejected write, an error, the close; at most 8 kept
  private events: string[] = [];
  private t0: number = monotonicClock().now();
  private connects: number = 0;
  private decidedAt: number = -1;
  private sendsAfterDecision: number = 0;
  private settledAfterDecision: number = 0;
  private unsettledAtDecision: number = 0;
  private oldestAtDecision: number = -1;
  private starts: number[] = [];       // start time of every send (ms since the session began), settled or not
  private pendingSince: number[] = []; // start times of the sends that have not settled yet
  constructor(inner: TlsPort) { this.inner = inner; }
  private note(e: string): void { if (this.events.length < 16) { this.events.push(e + '@' + (monotonicClock().now() - this.t0).toFixed(0)); } }
  connect(address: string, port: number, timeoutMs: number): Promise<void> {
    this.connects++; this.note('connect');
    return this.inner.connect(address, port, timeoutMs);
  }
  protocol(): Promise<string> { return this.inner.protocol(); }
  remoteCertificateDer(): Promise<Uint8Array> { return this.inner.remoteCertificateDer(); }
  close(): Promise<void> { this.note('close_called'); return this.inner.close(); }
  clearHandlers(): void { this.inner.clearHandlers(); }
  /** The Responder's run() has returned: from now on nothing may be written (R14 "no further I/O"). */
  markDecided(): void {
    this.decidedAt = monotonicClock().now() - this.t0;
    this.unsettledAtDecision = this.pendingSince.length;
    this.oldestAtDecision = this.pendingSince.length > 0 ? this.pendingSince[0] : -1;
  }
  setHandlers(onMessage: (bytes: Uint8Array) => void, onError: (code: string) => void, onClose: () => void): void {
    this.inner.setHandlers(onMessage, (code: string): void => { this.note('error:' + String(code)); onError(code); },
      (): void => { this.note('close'); onClose(); });
  }
  send(bytes: Uint8Array): Promise<void> {
    const t0: number = monotonicClock().now();
    const len: number = bytes.byteLength;
    const at: number = t0 - this.t0;
    if (this.decidedAt >= 0) { this.sendsAfterDecision++; this.note('send_after_decision:' + len.toString()); }
    this.pending++; this.starts.push(at); this.pendingSince.push(at);
    const done = (): void => {
      const i: number = this.pendingSince.indexOf(at); if (i >= 0) { this.pendingSince.splice(i, 1); }
      if (this.decidedAt >= 0) { this.settledAfterDecision++; }
    };
    return this.inner.send(bytes).then((): void => {
      this.pending--; done(); this.sizes.push(len); this.ms.push(monotonicClock().now() - t0);
      if (this.decidedAt >= 0) { this.note('late_settle:' + len.toString() + ':' + (monotonicClock().now() - t0).toFixed(0)); }
    }, (e: Error): void => {
      this.pending--; done(); this.failed++;
      this.note('write_rejected:' + len.toString() + ':' + (monotonicClock().now() - t0).toFixed(0)); throw e;
    });
  }
  /** count, bytes, failed, still pending, and every write of at least 64 KiB as bytes:ms (the Responses with block data). */
  summary(): string {
    let total: number = 0; let maxMs: number = 0; let big: string = '';
    for (let i = 0; i < this.sizes.length; i++) {
      total += this.sizes[i]; if (this.ms[i] > maxMs) { maxMs = this.ms[i]; }
      if (this.sizes[i] >= 65536) { big += (big.length > 0 ? ',' : '') + this.sizes[i].toString() + ':' + this.ms[i].toFixed(1); }
    }
    return 'writes=' + this.sizes.length.toString() + ' bytes=' + total.toString() + ' failed=' + this.failed.toString() +
      ' unsettled=' + this.pending.toString() + ' maxMs=' + maxMs.toFixed(1) + ' big=' + (big.length > 0 ? big : '-') +
      ' connects=' + this.connects.toString() + ' decidedAt=' + this.decidedAt.toFixed(0) +
      ' unsettledAtDecision=' + this.unsettledAtDecision.toString() +
      ' oldestUnsettledAtDecision=' + this.oldestAtDecision.toFixed(0) + ' sendsAfterDecision=' + this.sendsAfterDecision.toString() + ' settledAfterDecision=' + this.settledAfterDecision.toString() +
      ' oldestUnsettledStart=' + (this.pendingSince.length > 0 ? this.pendingSince[0].toFixed(0) : '-') +
      ' lastSendStart=' + (this.starts.length > 0 ? this.starts[this.starts.length - 1].toFixed(0) : '-') +
      ' events=' + (this.events.length > 0 ? this.events.join(',') : '-');
  }
}

class HoldingPort implements TlsPort {
  private inner: TlsPort;
  private action: () => Promise<string>;
  private stream: Stream = new Stream();
  private helloSeen: boolean = false;
  private fired: boolean = false;
  private parseBroken: boolean = false;
  private holding: boolean = false;
  private held: Uint8Array[] = [];
  private onMsg: ((bytes: Uint8Array) => void) | undefined = undefined;
  result: string = 'not_fired';
  heldMax: number = 0; // frames held back while the action ran (pipelined peers send several Requests at once)
  constructor(inner: TlsPort, action: () => Promise<string>) { this.inner = inner; this.action = action; }
  connect(address: string, port: number, timeoutMs: number): Promise<void> { return this.inner.connect(address, port, timeoutMs); }
  protocol(): Promise<string> { return this.inner.protocol(); }
  remoteCertificateDer(): Promise<Uint8Array> { return this.inner.remoteCertificateDer(); }
  send(bytes: Uint8Array): Promise<void> { return this.inner.send(bytes); }
  close(): Promise<void> { return this.inner.close(); }
  clearHandlers(): void { this.inner.clearHandlers(); }
  setHandlers(onMessage: (bytes: Uint8Array) => void, onError: (code: string) => void, onClose: () => void): void {
    this.onMsg = onMessage;
    this.inner.setHandlers((bytes: Uint8Array): void => { this.incoming(bytes); }, onError, onClose);
  }
  private sawRequest(bytes: Uint8Array): boolean {
    if (this.parseBroken) { return false; }
    try {
      this.stream.push(bytes);
      if (!this.helloSeen) {
        if (this.stream.nextHello() === null) { return false; }
        this.helloSeen = true; this.stream.authorize();
      }
      let f: BepFrame | null = this.stream.nextFrame();
      let found: boolean = false;
      while (f !== null) { if (f.messageType === 3) { found = true; } f = this.stream.nextFrame(); }
      return found;
    } catch (e) { this.parseBroken = true; this.result = 'parse_failed'; return false; }
  }
  private incoming(bytes: Uint8Array): void {
    const copy: Uint8Array = new Uint8Array(bytes.byteLength);
    copy.set(new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength));
    if (this.holding) { this.held.push(copy); this.heldMax = Math.max(this.heldMax, this.held.length); return; }
    if (!this.fired && this.sawRequest(copy)) {
      this.fired = true; this.holding = true; this.held.push(copy); this.heldMax = 1;
      this.action().then((r: string): void => { this.result = r; this.release(); },
        (e: Error): void => { this.result = 'action_failed'; this.release(); });
      return;
    }
    if (this.onMsg !== undefined) { this.onMsg(copy); }
  }
  private release(): void {
    this.holding = false;
    const q: Uint8Array[] = this.held; this.held = [];
    for (let i = 0; i < q.length; i++) { if (this.onMsg !== undefined) { this.onMsg(q[i]); } }
  }
}

// ------------------------------------------------------------------------------------------------------------- executor

export class EeSessionSummary {
  label: string = '';
  n: number = 0;
  result: ResponderResult | undefined = undefined;
  released: boolean = false;
  hook: string = '';
}

export class EeExecutor {
  private p: EePlatform;
  private ledger: VersionLedger;
  private lease: LifecycleLease | undefined = undefined;
  private catalog: SendCatalog | undefined = undefined;
  private authorization: SandboxAuthorization | undefined = undefined;
  private reader: ContentReader | undefined = undefined;
  private staging: VerifiedStaging | undefined = undefined;
  private io: FsBoundary = new FsBoundary();
  private gens: Map<string, EeGeneration> = new Map<string, EeGeneration>();
  private onDisk: Map<string, string> = new Map<string, string>();
  private shaOnDisk: Map<string, string> = new Map<string, string>();
  private sessions: number = 0;
  private stopped: boolean = false;
  summaries: EeSessionSummary[] = [];
  /** Host tests only: the generations built in this process (the probe journals them instead). */
  manifestOf(label: string): Manifest | undefined { const g: EeGeneration | undefined = this.gens.get(label); return g === undefined ? undefined : g.manifest; }
  descriptorsOf(label: string): SourceDescriptor[] { const g: EeGeneration | undefined = this.gens.get(label); return g === undefined ? [] : g.descriptors; }

  constructor(platform: EePlatform) {
    this.p = platform;
    this.ledger = new VersionLedger(platform.localDevice);
  }

  private root(): string { return this.p.ctx.filesDir + '/ee'; }
  private sourcesDir(): string { return this.root() + '/sources'; }

  private async ensureDir(path: string): Promise<void> {
    if (!(await this.io.access(path))) { await this.io.mkdir(path); }
  }

  private async open(): Promise<void> {
    await this.ensureDir(this.root());
    await this.ensureDir(this.sourcesDir());
    await this.ensureDir(this.root() + '/staging');
    this.lease = await LifecycleLease.acquire(this.p.ctx.filesDir);
    this.authorization = new SandboxAuthorization([this.p.ctx.filesDir]);
    this.reader = new ContentReader(this.authorization);
    this.staging = new VerifiedStaging(this.authorization, this.root() + '/staging', this.reader);
    const remote: Uint8Array = this.p.pinOf('peer');
    const target: OutboundTarget = { deviceId: remote, shortId: shortIdOf(remote), certSha256: remote, folderId: this.p.folderId,
      label: 'ee-lab', localRoot: '.' };
    this.catalog = await SendCatalog.open(this.p.ctx, EE_CATALOG_NAME, this.lease, new EeTargets(target));
    // P1.1: the boot id of this process as the core drew it (the same call the catalog made; a prefix only, for comparison)
    const boot: string = await processBootId();
    this.p.out('BOOT prefix=' + boot.substring(0, 12) + ' valid=' + (isBootId(boot) ? '1' : '0'));
  }

  /** Runs the plan; returns false when a step failed or a session was not releasable (the plan stops there: fail-closed). */
  async run(steps: EeStep[]): Promise<boolean> {
    this.p.out('EE_PLAN steps=' + steps.length.toString() + ' short=' + this.ledger.short());
    try { await this.open(); } catch (e) { this.p.out('EE_OPEN_FAILED ' + this.errName(e as Object)); return false; }
    for (let i = 0; i < steps.length && !this.stopped; i++) {
      const s: EeStep = steps[i];
      try {
        if (s.op === 'gen') { await this.gen(s); }
        else if (s.op === 'serve') { await this.serve(s); }
        else if (s.op === 'pause') { await this.p.sleep(s.ms); this.p.out('PAUSE label=' + s.label + ' ms=' + s.ms.toString()); }
        else if (s.op === 'after-restart') { await this.afterRestart(s); }
        else if (s.op === 'serve-kept') { await this.loadKept(s); await this.serve(s); }
      } catch (e) {
        this.p.out('STEP_FAILED op=' + s.op + ' label=' + s.label + ' err=' + this.errName(e as Object));
        this.stopped = true;
      }
    }
    if (!this.stopped) {
      try { if (this.catalog !== undefined) { await this.catalog.close(); } } catch (e) { this.p.out('EE_CLOSE_FAILED'); this.stopped = true; }
      try { if (this.lease !== undefined) { await this.lease.finish(this.stopped); } } catch (e) { this.p.out('EE_LEASE_FAILED'); this.stopped = true; }
    }
    // P1.1: scope of FsBoundary on D9a in this process (every file operation of the lab and the core went through it)
    this.p.out('FSB overdue=' + (FsBoundary.hasOverdue() ? '1' : '0') + ' timeouts=' + FsBoundary.timeouts().length.toString() +
      ' retained=' + FsBoundary.retainedCount().toString());
    this.p.out('EE_END ok=' + (this.stopped ? '0' : '1'));
    return !this.stopped;
  }

  private errName(e: Object): string {
    const m: string = (e instanceof Error) ? (e as Error).message : 'non-error';
    return m.replace(/[^A-Za-z0-9 _.:=-]/g, '?').substring(0, 120);
  }

  /**
   * Writes the synthetic source in 256 KiB pieces and returns the SHA-256 of its content, computed over the same pieces (assembled in
   * one buffer, digested once). E-E4 run ee4a-emu-1.27.2-20261210T161234: generating a 40 MiB file again in ONE synchronous call for
   * its hash held the main thread past 6 s and the platform killed the app (THREAD_BLOCK_6S); every piece is now separated by an await.
   */
  private async writeSource(spec: EeFileSpec): Promise<string> {
    const key: string = spec.size.toString() + ':' + spec.seed.toString();
    const path: string = this.sourcesDir() + '/' + spec.name;
    const known: string | undefined = this.shaOnDisk.get(spec.name);
    if (this.onDisk.get(spec.name) === key && known !== undefined) { return known; }   // unchanged content keeps its inode, size, mtime
    // P2: after a process restart the maps are empty; a file on disk that already holds exactly this content is kept as well (same
    // mtime), so an unchanged file of a new process is the same index entry and keeps its version
    if (!this.onDisk.has(spec.name) && (await this.io.access(path))) {
      const st: fileIo.Stat = await this.io.statPath(path);
      if (st.size === spec.size) {
        const want: Uint8Array = synthChunk(spec.seed, 0, spec.size);
        const have: Uint8Array = new Uint8Array(spec.size);
        const rf: fileIo.File = await this.io.open(path, fileIo.OpenMode.READ_ONLY);
        let n: number = 0;
        try {
          while (n < spec.size) {
            const part: ArrayBuffer = new ArrayBuffer(Math.min(262144, spec.size - n));
            const got: number = await this.io.read(rf.fd, part, n);
            if (got <= 0) { break; }
            have.set(new Uint8Array(part, 0, got), n); n += got;
          }
        } finally { await this.io.close(rf); }
        let same: boolean = n === spec.size;
        for (let k = 0; same && k < spec.size; k++) { if (have[k] !== want[k]) { same = false; } }
        if (same) {
          const kept: string = hexOf(await this.p.sha256(have));
          this.onDisk.set(spec.name, key); this.shaOnDisk.set(spec.name, kept);
          this.p.out('SOURCE_KEPT name=' + spec.name + ' mtimeMs=' + st.mtime.toString());
          return kept;
        }
      }
    }
    const all: Uint8Array = new Uint8Array(spec.size);
    const f: fileIo.File = await this.io.open(path, fileIo.OpenMode.CREATE | fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.TRUNC);
    try {
      const CH: number = 262144;
      for (let off = 0; off < spec.size; off += CH) {
        const piece: Uint8Array = synthChunk(spec.seed, off, Math.min(CH, spec.size - off));
        all.set(piece, off);
        await this.io.write(f.fd, piece, off);
      }
      await this.io.sync(f.fd);
    } finally { await this.io.close(f); }
    const sha: string = hexOf(await this.p.sha256(all));
    this.onDisk.set(spec.name, key); this.shaOnDisk.set(spec.name, sha);
    return sha;
  }

  private async gen(s: EeStep): Promise<void> {
    const catalog: SendCatalog = this.catalog as SendCatalog;
    const staging: VerifiedStaging = this.staging as VerifiedStaging;
    const reader: ContentReader = this.reader as ContentReader;
    const g: EeGeneration = new EeGeneration();
    g.label = s.label; g.epoch = s.epoch; g.gid = generationIdOf(s.label, s.epoch);
    this.ledger.beginEpoch(s.epoch.toString());
    const candidates: SourceCandidate[] = [];
    const contentSha: string[] = [];
    for (let i = 0; i < s.files.length; i++) {
      const f: EeFileSpec = s.files[i];
      contentSha.push(await this.writeSource(f));
      candidates.push({ itemKey: 'item-' + f.name, name: f.name, kind: 'file', sourceUri: this.sourcesDir() + '/' + f.name,
        // H013.2 P2: the version is assigned by the catalog after the generation is closed (assignVersions), never by this lab
        grant: { grantId: 'grant-' + f.name, kind: 'sandbox' }, versionJson: '[]',
        sequence: (i + 1).toString() });
    }
    const descriptors: SourceDescriptor[] = await new SourceScanner(this.authorization as SandboxAuthorization).scan(candidates, s.blockSize);
    const blocksOf: BlockInfo[][] = [];
    for (let i = 0; i < descriptors.length; i++) {
      const h: SourceHandle = await reader.open(descriptors[i], 'ee-first-pass');
      let r: HashPassResult;
      const t0: number = monotonicClock().now();
      try { r = await new BlockHasher(s.blockSize).hashPass(h, descriptors[i].size); } finally { await h.close(undefined); }
      const hashMs: number = monotonicClock().now() - t0;
      blocksOf.push(r.blocks);
      // measurement only (E-E2): the real block sizes of the first pass and the time of the hash pass on this device
      let sizes: string = '';
      for (let k = 0; k < r.blocks.length; k++) { sizes += (k > 0 ? ',' : '') + r.blocks[k].size.toString(); }
      this.p.out('HASH label=' + s.label + ' name=' + descriptors[i].name + ' bytes=' + descriptors[i].size + ' bs=' + s.blockSize.toString() +
        ' blocks=' + r.blocks.length.toString() + ' sizes=' + sizes + ' readCalls=' + r.readCalls.toString() + ' hashMs=' + hashMs.toFixed(1));
    }
    let snap: string = '{';
    for (let i = 0; i < descriptors.length; i++) {
      snap += (i > 0 ? ',' : '') + '"' + descriptors[i].itemKey + '":"' + descriptors[i].grant.grantId + '"';
    }
    snap += '}';
    await catalog.beginGeneration({ generationId: g.gid, epoch: s.epoch, folderId: this.p.folderId, root: this.sourcesDir(),
      grantSnapshot: snap, itemCount: descriptors.length });
    const records: StagingRecord[] = [];
    for (let i = 0; i < descriptors.length; i++) {
      const t1: number = monotonicClock().now();
      const rec: StagingRecord = await catalog.stageItem(g.gid, descriptors[i], blocksOf[i], staging);
      this.p.out('STAGE label=' + s.label + ' name=' + descriptors[i].name + ' stageMs=' + (monotonicClock().now() - t1).toFixed(1));
      records.push(rec); g.staged.set(descriptors[i].name, rec.stagedPath);
    }
    await catalog.closeGeneration(g.gid);
    const mfiles: ManifestFile[] = [];
    for (let i = 0; i < records.length; i++) {
      const rec: StagingRecord = records[i];
      mfiles.push({ itemKey: descriptors[i].itemKey, name: descriptors[i].name, kind: 'file', size: rec.size, blockSize: rec.blockSize,
        blocks: rec.blocks, mtimeMs: descriptors[i].mtimeMs, versionJson: descriptors[i].versionJson, sequence: (i + 1).toString(),
        deleted: false, origin: 'staging', stagedSha256: rec.stagedSha256, grantId: rec.grantId });
    }
    const assigned: VersionAssignment[] = await catalog.assignVersions(g.gid, this.p.localDevice, mfiles);
    for (const a of assigned) {
      for (const f of mfiles) { if (f.name === a.name) { f.versionJson = a.versionJson; } }
      this.p.out('VERSION label=' + s.label + ' name=' + a.name + ' value=' + a.value + ' reused=' + (a.reused ? '1' : '0'));
    }
    const manifest: Manifest = await new ManifestBuilder().build({ generationId: g.gid, epoch: s.epoch, folderId: this.p.folderId,
      state: 'closed', serveMode: 'staging', files: mfiles });
    await catalog.recordManifest(manifest);
    g.manifest = manifest;
    g.published = { generationId: g.gid, epoch: s.epoch, manifestId: manifest.manifestId, folderId: this.p.folderId };
    g.guard = new GenerationGuard(g.gid, this.io, reader);
    g.descriptors = descriptors;
    this.gens.set(s.label, g);
    let files: string = '';
    for (let i = 0; i < mfiles.length; i++) {
      files += (i > 0 ? ';' : '') + mfiles[i].name + ':' + mfiles[i].size + ':' + mfiles[i].blocks.length.toString() + ':' + contentSha[i] +
        ':v=' + mfiles[i].versionJson.replace(/"/g, '');
    }
    let seqs: string = '';
    for (let i = 0; i < mfiles.length; i++) { seqs += (i > 0 ? ',' : '') + mfiles[i].name + ':' + mfiles[i].sequence; }
    this.p.out('GEN label=' + s.label + ' gid=' + g.gid + ' epoch=' + s.epoch.toString() + ' bs=' + s.blockSize.toString() +
      ' manifest=' + manifest.manifestId + ' indexId=' + indexIdOf(manifest.manifestId) + ' seq=' + seqs + ' files=' + files);
    if (s.keep) { await this.keep(g, mfiles); }
  }

  private hookAction(g: EeGeneration, s: EeStep): () => Promise<string> {
    return async (): Promise<string> => {
      // keep holding for a moment: pipelined Requests that arrive meanwhile must queue behind the first one (on the host the file
      // operations finish within microtasks, before the next frame is delivered; the journal's hookHeld shows how many were held)
      await this.p.sleep(50);
      if (s.hook === 'change-source') {
        // a size change (append one byte) is what the source identity can see; a same-size, same-second rewrite is not (design 5.4)
        const path: string = this.sourcesDir() + '/' + s.hookName;
        const st: fileIo.Stat = await this.io.statPath(path);
        const f: fileIo.File = await this.io.open(path, fileIo.OpenMode.READ_WRITE);
        try { await this.io.write(f.fd, new Uint8Array([0x5A]), st.size); await this.io.sync(f.fd); } finally { await this.io.close(f); }
        this.onDisk.set(s.hookName, 'changed');
        return 'source_appended';
      }
      const staged: string | undefined = g.staged.get(s.hookName);
      if (staged === undefined) { return 'no_staged_copy'; }
      const f: fileIo.File = await this.io.open(staged, fileIo.OpenMode.READ_WRITE);
      try {
        const one: ArrayBuffer = new ArrayBuffer(1);
        await this.io.read(f.fd, one, 10);
        const b: Uint8Array = new Uint8Array(one);
        await this.io.write(f.fd, new Uint8Array([b[0] ^ 0xFF]), 10);
        await this.io.sync(f.fd);
      } finally { await this.io.close(f); }
      return 'staging_byte_flipped';
    };
  }

  private async serve(s: EeStep): Promise<void> {
    const g: EeGeneration | undefined = this.gens.get(s.label);
    if (g === undefined) { throw new Error('serve of an unknown generation'); }
    this.sessions++;
    const n: number = this.sessions;
    const timing: TimingPort = new TimingPort(this.p.portFor(s.target));
    let port: TlsPort = timing;
    let holding: HoldingPort | undefined = undefined;
    if (s.hook !== '') { holding = new HoldingPort(port, this.hookAction(g, s)); port = holding; }
    // E-E5 R17: configuration faults. A pin fault reaches only the transport (the Responder's remoteDevice stays valid, so the transport's
    // own check is what refuses); an identity fault reaches our device ID in the Responder configuration.
    const goodPin: Uint8Array = this.p.pinOf(s.target);
    let pin: Uint8Array = goodPin;
    let local: Uint8Array = this.p.localDevice;
    if (s.fault === 'pin-wrong') { pin = this.p.pinOf(s.target === 'synthetic' ? 'peer' : 'synthetic'); }   // a real, different certificate
    else if (s.fault === 'pin-corrupt') { pin = goodPin.slice(0, 31); }
    else if (s.fault === 'pin-missing') { pin = new Uint8Array(0); }
    else if (s.fault === 'identity-missing') { local = new Uint8Array(0); }
    else if (s.fault === 'identity-corrupt') { local = this.p.localDevice.slice(0, 31); }
    const transport: PinnedTlsTransport = new PinnedTlsTransport(port, pin,
      (d: Uint8Array): Promise<Uint8Array> => this.p.sha256(d));
    const hello: Hello = { deviceName: 'harmony-sync-ee', clientName: 'harmony-sync', clientVersion: '0.0.1-lab' };
    const cfg: ResponderConfig = { labRun: true, address: this.p.addressOf(s.target), port: this.p.portOf(s.target), connectMs: 5000,
      localDevice: local, remoteDevice: goodPin, folderLabel: 'ee-lab', localName: 'harmony-sync-ee',
      peerName: 'syncthing', hello: hello, idleMs: s.idleMs, helloMs: 5000, sendMs: 5000, closeMs: 3000, blockMs: 10000,
      maxInvalid: RESPONDER_MAX_INVALID };
    const input: ResponderInput = { lease: this.lease as LifecycleLease, leaseRoot: this.p.ctx.filesDir, catalog: this.catalog as SendCatalog,
      staging: this.staging as VerifiedStaging, guard: g.guard as GenerationGuard, authorization: this.authorization as SandboxAuthorization,
      manifest: g.manifest as Manifest, published: g.published as PublishedGeneration, sources: g.descriptors };
    const served: Manifest = g.manifest as Manifest;
    this.p.out('SERVE_START label=' + s.label + ' n=' + n.toString() + ' target=' + s.target + ' hook=' + s.hook + ':' + s.hookName + ' fault=' + (s.fault === '' ? '-' : s.fault) +
      ' manifest=' + served.manifestId + ' indexId=' + indexIdOf(served.manifestId));
    const r: Responder = new Responder(cfg, input, transport);
    const res: ResponderResult = await r.run();
    timing.markDecided();
    if (s.observeMs > 0) {
      // R14: the session is decided; the native layer is watched (a stuck write may settle late when the peer reads again) while the
      // ownership is still held. Lab waiting only, it decides nothing.
      this.p.out('OBSERVE label=' + s.label + ' n=' + n.toString() + ' ms=' + s.observeMs.toString() + ' outcome=' + res.outcome + ' code=' + res.code);
      await this.p.sleep(s.observeMs);
    }
    // D7: the catalog that borrowed the lease is closed first, then the lease is handed back through the Responder only.
    let released: boolean = false;
    try { await (this.catalog as SendCatalog).close(); } catch (e) { this.p.out('CATALOG_CLOSE_FAILED n=' + n.toString()); }
    try { released = await r.release(); } catch (e) { released = false; }
    this.catalog = undefined; this.lease = undefined;
    const sum: EeSessionSummary = new EeSessionSummary();
    this.p.out('WRITES label=' + s.label + ' n=' + n.toString() + ' ' + timing.summary());
    sum.label = s.label; sum.n = n; sum.result = res; sum.released = released; sum.hook = holding === undefined ? '' : holding.result;
    this.summaries.push(sum);
    this.p.out('SESSION label=' + s.label + ' n=' + n.toString() + ' outcome=' + res.outcome + ' code=' + res.code +
      ' indexSent=' + (res.indexSent ? '1' : '0') + ' served=' + res.requestsServed.toString() + ' bytes=' + res.bytesServed.toString() +
      ' errResp=' + res.errorResponses.toString() + ' invalid=' + res.invalidRequests.toString() +
      ' genInvalid=' + (res.generationInvalid ? '1' : '0') + ' stagingMarked=' + (res.stagingMarked ? '1' : '0') +
      ' close=' + res.closeOutcome + ' releasable=' + (res.ownershipReleasable ? '1' : '0') + ' restart=' + (res.restartRequired ? '1' : '0') +
      ' released=' + (released ? '1' : '0') + ' pendingNative=' + res.pendingNativeOps.toString() + ' unsettledWrites=' + res.unsettledWrites.toString() +
      ' late=' + res.lateCompletions.toString() + ' lateNative=' + res.lateNativeCompletions.toString() + ' hook=' + sum.hook + ' hookHeld=' + (holding === undefined ? '0' : holding.heldMax.toString()));
    if (!released) {
      // fail-closed: a session whose ownership is not releasable ends the plan; nothing reconnects in this process
      this.p.out('QUARANTINE n=' + n.toString() + ' restart_required');
      this.stopped = true;
      return;
    }
    await this.reopen();
  }

  private async reopen(): Promise<void> {
    this.lease = await LifecycleLease.acquire(this.p.ctx.filesDir);
    const remote: Uint8Array = this.p.pinOf('peer');
    const target: OutboundTarget = { deviceId: remote, shortId: shortIdOf(remote), certSha256: remote, folderId: this.p.folderId,
      label: 'ee-lab', localRoot: '.' };
    this.catalog = await SendCatalog.open(this.p.ctx, EE_CATALOG_NAME, this.lease, new EeTargets(target));
  }

  /**
   * E-E4B: a new process after a forced stop. The source identity of the old generation was never persisted, so this process has no
   * descriptors of it and does NOT serve it (no rescan: a rescan would be a new identity, not the frozen one). Recovery runs and is
   * journalled; the network is not touched.
   */
  private async afterRestart(s: EeStep): Promise<void> {
    const catalog: SendCatalog = this.catalog as SendCatalog;
    const gid: string = generationIdOf(s.label, s.epoch);
    let before: string = 'absent';
    try { const st: GenerationState = await catalog.generationOf(gid); before = st.state; } catch (e) { before = 'absent'; }
    const rep: SendRecoveryReport = await catalog.recover(this.staging as VerifiedStaging, this.authorization as SandboxAuthorization);
    let after: string = 'absent';
    try { const st: GenerationState = await catalog.generationOf(gid); after = st.state; } catch (e) { after = 'absent'; }
    this.p.out('RECOVER label=' + s.label + ' gid=' + gid + ' before=' + before + ' after=' + after + ' discarded=' +
      rep.discardedGenerations.length.toString() + ' verified=' + rep.verified.toString() + ' removed=' + rep.removed.toString() +
      ' missing=' + rep.missing.toString() + ' stale=' + rep.stale.toString() + ' uncertain=' + rep.uncertain.toString() +
      ' unrecorded=' + rep.unrecorded.length.toString());
    if (s.policy === 'none') {
      // P1.1: no protection in the lab caller; a later serve-kept step hands the old generation to the Responder as it is
      this.p.out('RESTART_POLICY label=' + s.label + ' action=none lab_guard=off');
      return;
    }
    this.p.out('RESTART_POLICY label=' + s.label + ' action=refused reason=NO_PERSISTED_SOURCE_IDENTITY network=untouched');
  }

  private keptPath(label: string): string { return this.root() + '/kept-' + label + '.txt'; }

  /** P1.1: what a caller with a persisted source identity keeps of a generation: its descriptors and the manifest input, nothing else. */
  private async keep(g: EeGeneration, mfiles: ManifestFile[]): Promise<void> {
    let t: string = 'G\t' + g.gid + '\t' + g.epoch.toString() + '\n';
    for (const d of g.descriptors) {
      t += ['D', d.itemKey, d.name, d.kind, d.sourceUri, d.location, d.grant.grantId, d.grant.kind, d.versionJson, d.sequence, d.size,
        d.mtimeMs.toString(), d.identity.ino, d.identity.size, d.identity.mtimeS.toString(), d.blockSize.toString(), d.blockCount.toString()].join('\t') + '\n';
    }
    for (const f of mfiles) {
      t += ['F', f.itemKey, f.name, f.kind, f.size, f.blockSize.toString(), f.mtimeMs.toString(), f.versionJson, f.sequence, f.origin,
        f.stagedSha256, f.grantId].join('\t') + '\n';
      for (const b of f.blocks) { t += ['B', b.offset, b.size.toString(), hexOf(b.hash)].join('\t') + '\n'; }
    }
    const bytes: Uint8Array = asciiBytes(t);
    const file: fileIo.File = await this.io.open(this.keptPath(g.label), fileIo.OpenMode.CREATE | fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.TRUNC);
    try { await this.io.write(file.fd, bytes, 0); await this.io.sync(file.fd); } finally { await this.io.close(file); }
    await this.io.syncDirectory(this.root());
    this.p.out('KEPT_WRITE label=' + g.label + ' gid=' + g.gid + ' bytes=' + bytes.length.toString());
  }

  /** P1.1: rebuilds the generation an earlier process kept, exactly as that process published it (no rescan, no new identity). */
  private async loadKept(s: EeStep): Promise<void> {
    const path: string = this.keptPath(s.label);
    const st: fileIo.Stat = await this.io.statPath(path);
    const file: fileIo.File = await this.io.open(path, fileIo.OpenMode.READ_ONLY);
    const buf: ArrayBuffer = new ArrayBuffer(st.size);
    try { const n: number = await this.io.read(file.fd, buf, 0); if (n !== st.size) { throw new Error('short read of the kept generation'); } }
    finally { await this.io.close(file); }
    const g: EeGeneration = new EeGeneration();
    g.label = s.label;
    const mfiles: ManifestFile[] = [];
    for (const line of asciiText(new Uint8Array(buf)).split('\n')) {
      if (line.length === 0) { continue; }
      const c: string[] = line.split('\t');
      if (c[0] === 'G' && c.length === 3) { g.gid = c[1]; g.epoch = Number(c[2]); }
      else if (c[0] === 'D' && c.length === 17) {
        g.descriptors.push({ itemKey: c[1], name: c[2], kind: c[3], sourceUri: c[4], location: c[5], grant: { grantId: c[6], kind: c[7] },
          versionJson: c[8], sequence: c[9], size: c[10], mtimeMs: Number(c[11]), identity: { ino: c[12], size: c[13], mtimeS: Number(c[14]) },
          blockSize: Number(c[15]), blockCount: Number(c[16]) });
      } else if (c[0] === 'F' && c.length === 12) {
        mfiles.push({ itemKey: c[1], name: c[2], kind: c[3], size: c[4], blockSize: Number(c[5]), blocks: [], mtimeMs: Number(c[6]),
          versionJson: c[7], sequence: c[8], deleted: false, origin: c[9], stagedSha256: c[10], grantId: c[11] });
      } else if (c[0] === 'B' && c.length === 4 && mfiles.length > 0) {
        mfiles[mfiles.length - 1].blocks.push({ offset: c[1], size: Number(c[2]), hash: bytesOfHex(c[3]) });
      } else { throw new Error('bad kept line'); }
    }
    if (g.gid !== generationIdOf(s.label, s.epoch) || g.epoch !== s.epoch) { throw new Error('kept generation does not match the step'); }
    const manifest: Manifest = await new ManifestBuilder().build({ generationId: g.gid, epoch: g.epoch, folderId: this.p.folderId,
      state: 'closed', serveMode: 'staging', files: mfiles });
    g.manifest = manifest;
    g.published = { generationId: g.gid, epoch: g.epoch, manifestId: manifest.manifestId, folderId: this.p.folderId };
    g.guard = new GenerationGuard(g.gid, this.io, this.reader as ContentReader);
    this.gens.set(s.label, g);
    let blocks: number = 0;
    for (const f of mfiles) { blocks += f.blocks.length; }
    this.p.out('KEPT_LOAD label=' + s.label + ' gid=' + g.gid + ' manifest=' + manifest.manifestId + ' indexId=' + indexIdOf(manifest.manifestId) +
      ' files=' + mfiles.length.toString() + ' blocks=' + blocks.toString() + ' descriptors=' + g.descriptors.length.toString());
  }
}
