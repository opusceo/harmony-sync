import { formatDeviceId } from './DeviceId';
import { SerialQueue } from './SerialQueue';
import { OperationEnvelope, EnvelopeTicket, NativeTicket } from './OperationEnvelope';
import { EffectKind, OwnerOperation } from './ProcessOwner';

// H017: this device's own identity (EC P-256 key and its self-signed certificate). Created once, on the first request, and
// never replaced: a record that does not verify is CORRUPT and stays CORRUPT until the user explicitly clears it, because a
// silently new identity would make every paired peer reject this device and would hide the loss of the old key.
// Creation of the key and certificate is a platform seam (cryptoFramework, X509Builder); the store owns the decisions.

export interface IdentityRecord {
  certPem: string;
  keyPem: string;
}

export interface Identity {
  certPem: string;
  keyPem: string;
  digest: Uint8Array;     // SHA-256 of the certificate DER = localDigest of SyncConfig
  deviceId: string;       // what the user reads out to the peer
}

export type IdentityState = 'EMPTY' | 'READY' | 'CORRUPT';

export interface IdentityLoad {
  state: IdentityState;
  identity: Identity | undefined;
  reason: string;         // stable code
}

/** Creates a new key and certificate. Platform seam; must not persist anything itself. */
export type IdentityCheckpoint = () => void;
export type IdentityGenerator = (checkpoint?: IdentityCheckpoint) => Promise<IdentityRecord>;

/**
 * Judges a record: '' when the certificate parses, is currently valid, and belongs to the key; otherwise a stable code
 * (IDENTITY_INVALID, IDENTITY_EXPIRED, IDENTITY_KEY_MISMATCH). Platform seam.
 */
export type IdentityCheck = (record: IdentityRecord, checkpoint?: IdentityCheckpoint) => Promise<string>;
export type IdentityDigest = (certPem: string, checkpoint?: IdentityCheckpoint) => Promise<Uint8Array>;
export interface IdentityTextFile { read(checkpoint?: IdentityCheckpoint): Promise<string | undefined>; write(text: string, checkpoint?: IdentityCheckpoint): Promise<void>; remove(checkpoint?: IdentityCheckpoint): Promise<void>; }

/** Platform adapters must report completion certainty independently of success or rejection. */
export interface IdentityEffectResult<T> { certain: boolean; ok: boolean; value: T | undefined; error: Error | undefined; }
export interface IdentityEffectRunner {
  run<T>(effect: EffectKind, work: () => Promise<T>): Promise<IdentityEffectResult<T>>;
}
/** Concrete identity operations; no caller-provided work callback can be certified by this interface. */
export interface IdentityConcretePort {
  owns(envelope: OperationEnvelope): boolean;
  readIdentity(ticket: EnvelopeTicket): Promise<IdentityEffectResult<string | undefined>>;
  writeIdentity(ticket: EnvelopeTicket, text: string): Promise<IdentityEffectResult<void>>;
  removeIdentity(ticket: EnvelopeTicket): Promise<IdentityEffectResult<void>>;
  generateIdentity(ticket: EnvelopeTicket): Promise<IdentityEffectResult<IdentityRecord>>;
  digestIdentity(ticket: EnvelopeTicket, certPem: string): Promise<IdentityEffectResult<Uint8Array>>;
  verifyIdentity(ticket: EnvelopeTicket, record: IdentityRecord): Promise<IdentityEffectResult<string>>;
}
export interface IdentityGuard { envelope: OperationEnvelope; runner: IdentityEffectRunner; port?: IdentityConcretePort; }
export class IdentityUncertainError extends Error { constructor(){super('IDENTITY_UNCERTAIN');} }
export class IdentityAdmissionError extends Error { constructor(code:string){super(code);} }

const PEM_MAX: number = 4096;

function looksLikePem(s: string, label: string): boolean {
  return s.length > 0 && s.length <= PEM_MAX && s.startsWith('-----BEGIN ' + label + '-----') &&
    s.trimEnd().endsWith('-----END ' + label + '-----');
}

export class IdentityStore {
  private file: IdentityTextFile;
  private digestOf: IdentityDigest;
  private check: IdentityCheck;
  private generate: IdentityGenerator;
  private queue: SerialQueue = new SerialQueue();
  private guard: IdentityGuard | undefined;
  private pendingEnsure: Promise<IdentityLoad> | undefined;
  private pendingEnsureTicket: EnvelopeTicket | undefined;

  constructor(file: IdentityTextFile, digestOf: IdentityDigest, check: IdentityCheck, generate: IdentityGenerator, guard?: IdentityGuard) {
    this.file = file;
    this.digestOf = digestOf;
    this.check = check;
    this.generate = generate;
    this.guard = guard;
  }

  /** Legacy unguarded construction remains temporarily compatible; it is a production blocker until migration. */
  private enter(kind: OwnerOperation): EnvelopeTicket | undefined {
    if (this.guard === undefined) { return undefined; }
    const result = this.guard.envelope.begin(kind, (): void => {}, [this]);
    if (result.ticket === undefined) { throw new IdentityAdmissionError(result.code); }
    return result.ticket;
  }

  private checkpoint(ticket: EnvelopeTicket | undefined, kind: EffectKind): IdentityCheckpoint | undefined {
    const guard: IdentityGuard | undefined = this.guard;
    if (guard === undefined) { return undefined; }
    return (): void => {
      if (ticket === undefined || !guard.envelope.authorized(ticket, kind)) { throw new IdentityAdmissionError('OWNER_CANCELLED'); }
    };
  }

  private async effect<T>(ticket: EnvelopeTicket | undefined, kind: EffectKind, work: () => Promise<T>, argument?: Object): Promise<T> {
    const guard: IdentityGuard | undefined = this.guard;
    if (guard === undefined) { return await work(); }
    if (ticket === undefined) { throw new IdentityAdmissionError('OWNER_REQUIRED'); }
    if (guard.port !== undefined) {
      const port: IdentityConcretePort = guard.port;
      if (!port.owns(guard.envelope)) { throw new IdentityAdmissionError('OWNER_REQUIRED'); }
      let result: IdentityEffectResult<T>;
      try {
      switch (kind) {
        case 'READ_IDENTITY': result = await port.readIdentity(ticket) as IdentityEffectResult<T>; break;
        case 'WRITE_IDENTITY': result = await port.writeIdentity(ticket, argument as string) as IdentityEffectResult<T>; break;
        case 'DELETE_IDENTITY': result = await port.removeIdentity(ticket) as IdentityEffectResult<T>; break;
        case 'GENERATE_IDENTITY': result = await port.generateIdentity(ticket) as IdentityEffectResult<T>; break;
        case 'DIGEST_IDENTITY': result = await port.digestIdentity(ticket, argument as string) as IdentityEffectResult<T>; break;
        case 'VERIFY_IDENTITY': result = await port.verifyIdentity(ticket, argument as IdentityRecord) as IdentityEffectResult<T>; break;
        default: throw new IdentityAdmissionError('IDENTITY_EFFECT_UNSUPPORTED');
      }
      } catch (_e) { guard.envelope.quarantine(); throw new IdentityUncertainError(); }
      if (result === undefined || result.certain !== true || result.error instanceof IdentityUncertainError) { guard.envelope.quarantine(); throw new IdentityUncertainError(); }
      if (!guard.envelope.authorized(ticket, kind)) { throw new IdentityAdmissionError('OWNER_CANCELLED'); }
      if (!result.ok) { throw result.error === undefined ? new Error('identity effect failed') : result.error; }
      return result.value as T;
    }
    const native: NativeTicket | undefined = guard.envelope.beginNative(ticket, kind);
    if (native === undefined) { throw new IdentityAdmissionError('OWNER_CANCELLED'); }
    let outcome: IdentityEffectResult<T>;
    let started: boolean = false;
    let workOpen: boolean = true;
    try { outcome = await guard.runner.run<T>(kind, (): Promise<T> => {
      if (!workOpen) { throw new IdentityAdmissionError('EFFECT_CLOSED'); }
      if (started) { throw new IdentityAdmissionError('EFFECT_ALREADY_STARTED'); }
      if (!guard.envelope.authorized(ticket, kind)) { throw new IdentityAdmissionError('OWNER_CANCELLED'); }
      started = true;
      return work();
    }); }
    catch (_e) { guard.envelope.nativeFinished(ticket, native, 'UNCERTAIN'); throw new IdentityUncertainError(); }
    finally { workOpen = false; }
    if (outcome === undefined || outcome.certain !== true || (outcome.ok === true && !started) || outcome.error instanceof IdentityUncertainError) {
      guard.envelope.nativeFinished(ticket, native, 'UNCERTAIN'); throw new IdentityUncertainError();
    }
    if (!guard.envelope.nativeFinished(ticket, native, 'CERTAIN')) { throw new IdentityUncertainError(); }
    if (!guard.envelope.authorized(ticket, kind)) { throw new IdentityAdmissionError('OWNER_CANCELLED'); }
    if (outcome.ok !== true) { throw outcome.error === undefined ? new Error('identity effect failed') : outcome.error; }
    return outcome.value as T;
  }

  private finish(ticket: EnvelopeTicket | undefined): void {
    if (this.guard !== undefined && ticket !== undefined && !this.guard.envelope.finish(ticket, 'CERTAIN')) {
      this.guard.envelope.quarantine();
      throw new IdentityUncertainError();
    }
  }

  load(): Promise<IdentityLoad> {
    let ticket: EnvelopeTicket | undefined;
    try { ticket = this.enter('IDENTITY_READ'); } catch (e) { return Promise.reject(e as Error); }
    return this.loadWith(ticket).finally((): void => { this.finish(ticket); });
  }

  /** Reads under a caller-owned ticket; the caller retains responsibility for ending the operation. */
  loadBorrowed(ticket: EnvelopeTicket): Promise<IdentityLoad> {
    if (this.guard === undefined || !this.guard.envelope.authorized(ticket, 'READ_IDENTITY')) {
      return Promise.reject(new IdentityAdmissionError('OWNER_REQUIRED'));
    }
    return this.loadWith(ticket);
  }

  private async loadWith(ticket: EnvelopeTicket | undefined): Promise<IdentityLoad> {
    let text: string | undefined = undefined;
    try { text = await this.effect<string | undefined>(ticket, 'READ_IDENTITY', (): Promise<string | undefined> => this.file.read(this.checkpoint(ticket, 'READ_IDENTITY'))); }
    catch (e) { if (e instanceof IdentityUncertainError || e instanceof IdentityAdmissionError) { throw e as Error; } return corrupt('IDENTITY_READ_FAILED'); }
    if (text === undefined) { return { state: 'EMPTY', identity: undefined, reason: '' }; }
    const rec: IdentityRecord | undefined = parseRecord(text);
    if (rec === undefined) { return corrupt('IDENTITY_RECORD_INVALID'); }
    return await this.verify(rec, ticket);
  }

  private async verify(rec: IdentityRecord, ticket: EnvelopeTicket | undefined): Promise<IdentityLoad> {
    let verdict: string = '';
    try { verdict = await this.effect<string>(ticket, 'VERIFY_IDENTITY', (): Promise<string> => this.check(rec, this.checkpoint(ticket, 'VERIFY_IDENTITY')), rec); }
    catch (e) { if (e instanceof IdentityUncertainError || e instanceof IdentityAdmissionError) { throw e as Error; } return corrupt('IDENTITY_INVALID'); }
    if (verdict !== '') { return corrupt(verdict); }
    let digest: Uint8Array;
    try { digest = await this.effect<Uint8Array>(ticket, 'DIGEST_IDENTITY', (): Promise<Uint8Array> => this.digestOf(rec.certPem, this.checkpoint(ticket, 'DIGEST_IDENTITY')), rec.certPem); }
    catch (e) { if (e instanceof IdentityUncertainError || e instanceof IdentityAdmissionError) { throw e as Error; } return corrupt('IDENTITY_INVALID'); }
    if (digest.length !== 32) { return corrupt('IDENTITY_INVALID'); }
    return { state: 'READY', identity: { certPem: rec.certPem, keyPem: rec.keyPem, digest: digest, deviceId: formatDeviceId(digest) }, reason: '' };
  }

  /** A corrupt identity is never replaced automatically. Reserve before entering SerialQueue. */
  ensure(): Promise<IdentityLoad> {
    // Coalesce identical concurrent requests: one reservation and one generation, never a retry.
    if (this.guard !== undefined && this.pendingEnsure !== undefined) {
      if (this.pendingEnsureTicket === undefined || !this.guard.envelope.authorized(this.pendingEnsureTicket, 'READ_IDENTITY')) {
        return Promise.reject(new IdentityAdmissionError('OWNER_CANCELLED'));
      }
      return this.pendingEnsure;
    }
    let ticket: EnvelopeTicket | undefined;
    try { ticket = this.enter('IDENTITY_WRITE'); } catch (e) { return Promise.reject(e as Error); }
    const pending: Promise<IdentityLoad> = this.queue.run((): Promise<IdentityLoad> => this.ensureNow(ticket)).finally((): void => {
      this.pendingEnsure = undefined;
      this.pendingEnsureTicket = undefined;
      this.finish(ticket);
    });
    if (this.guard !== undefined) { this.pendingEnsure = pending; this.pendingEnsureTicket = ticket; }
    return pending;
  }

  private async ensureNow(ticket: EnvelopeTicket | undefined): Promise<IdentityLoad> {
    const current: IdentityLoad = await this.loadWith(ticket);
    if (current.state !== 'EMPTY') { return current; }
    let rec: IdentityRecord;
    try { rec = await this.effect<IdentityRecord>(ticket, 'GENERATE_IDENTITY', (): Promise<IdentityRecord> => this.generate(this.checkpoint(ticket, 'GENERATE_IDENTITY'))); }
    catch (e) { if (e instanceof IdentityUncertainError || e instanceof IdentityAdmissionError) { throw e as Error; } return corrupt('IDENTITY_GENERATE_FAILED'); }
    if (!looksLikePem(rec.certPem, 'CERTIFICATE') || rec.keyPem.length === 0 || rec.keyPem.length > PEM_MAX) { return corrupt('IDENTITY_GENERATE_FAILED'); }
    const checked: IdentityLoad = await this.verify(rec, ticket);
    if (checked.state !== 'READY') { return corrupt('IDENTITY_GENERATE_FAILED'); }
    const text: string = JSON.stringify({ v: 1, certPem: rec.certPem, keyPem: rec.keyPem });
    await this.effect<void>(ticket, 'WRITE_IDENTITY', (): Promise<void> => this.file.write(text, this.checkpoint(ticket, 'WRITE_IDENTITY')), text);
    return checked;
  }

  /** Explicit user decision only. Reserve before entering SerialQueue. */
  clear(): Promise<void> {
    let ticket: EnvelopeTicket | undefined;
    try { ticket = this.enter('IDENTITY_WRITE'); } catch (e) { return Promise.reject(e as Error); }
    return this.queue.run(async (): Promise<void> => {
      await this.effect<void>(ticket, 'DELETE_IDENTITY', (): Promise<void> => this.file.remove(this.checkpoint(ticket, 'DELETE_IDENTITY')));
    }).finally((): void => { this.finish(ticket); });
  }

}

function corrupt(reason: string): IdentityLoad {
  return { state: 'CORRUPT', identity: undefined, reason: reason };
}

function parseRecord(text: string): IdentityRecord | undefined {
  let raw: Object;
  try {
    raw = JSON.parse(text) as Object;
  } catch (e) {
    return undefined;
  }
  if (raw === null || typeof raw !== 'object') {
    return undefined;
  }
  const o: Record<string, Object> = raw as Record<string, Object>;
  const keys: string[] = Object.keys(o).sort();
  if (keys.length !== 3 || keys[0] !== 'certPem' || keys[1] !== 'keyPem' || keys[2] !== 'v') {
    return undefined;
  }
  if (o['v'] !== 1 || typeof o['certPem'] !== 'string' || typeof o['keyPem'] !== 'string') {
    return undefined;
  }
  const certPem: string = o['certPem'] as string;
  const keyPem: string = o['keyPem'] as string;
  if (!looksLikePem(certPem, 'CERTIFICATE') || keyPem.length === 0 || keyPem.length > PEM_MAX) {
    return undefined;
  }
  return { certPem: certPem, keyPem: keyPem };
}
