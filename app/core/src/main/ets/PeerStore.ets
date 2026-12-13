import { parseDeviceId, formatDeviceId } from './DeviceId';
import { SerialQueue } from './SerialQueue';
import { OperationEnvelope, EnvelopeTicket } from './OperationEnvelope';
import { IdentityEffectResult, IdentityAdmissionError, IdentityUncertainError } from './IdentityStore';
import { OwnerOperation, EffectKind } from './ProcessOwner';

// H017: the one paired peer. The device ID the user typed is the root of trust; the certificate that the TLS layer needs
// as a trust anchor is stored next to it and is accepted only when its SHA-256 equals that ID. The record is re-verified on
// every load. A record that does not verify is CORRUPT and is never repaired or replaced here: only an explicit clear()
// by the user ends that state (fail-closed, no silent identity replacement).

export interface PeerRecord {
  deviceId: string;     // canonical text form
  address: string;
  port: number;
  folder: string;
  name: string;
  certPem: string;      // '' until the first contact has fetched the certificate
}

export type PeerState = 'EMPTY' | 'READY' | 'CORRUPT';

export interface PeerLoad {
  state: PeerState;
  peer: PeerRecord | undefined;
  reason: string;       // stable code, never a path or a raw error
}

/** Atomic text file: write() either replaces the whole content or leaves the old one; it never leaves a partial file. */
export interface TextFile {
  read(): Promise<string | undefined>;
  write(text: string): Promise<void>;
  remove(): Promise<void>;
}

/** SHA-256 of the DER of a PEM certificate. Platform seam (cryptoFramework); the host test supplies Node's. */
export type CertDigest = (certPem: string) => Promise<Uint8Array>;

export class PeerRejected extends Error {
  readonly code: string;
  constructor(code: string) {
    super(code);
    this.code = code;
  }
}

const HOST_MAX: number = 253;
const FOLDER_MAX: number = 128;
const NAME_MAX: number = 64;
const CERT_MAX: number = 4096;

function printable(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c: number = s.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) {
      return false;
    }
  }
  return true;
}

function validAddress(a: string): boolean {
  if (a.length === 0 || a.length > HOST_MAX) {
    return false;
  }
  for (let i = 0; i < a.length; i++) {
    const c: string = a.charAt(i);
    const ok: boolean = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c === '.' || c === '-';
    if (!ok) {
      return false;                      // no scheme, port, path, whitespace or IPv6 literal in the MVP
    }
  }
  return a.charAt(0) !== '.' && a.charAt(0) !== '-' && a.charAt(a.length - 1) !== '.' && a.charAt(a.length - 1) !== '-';
}

/** Validates the user-typed part of a record. Throws PeerRejected with a stable code. */
export function validateInput(deviceId: string, address: string, port: number, folder: string, name: string): PeerRecord {
  let canonical: string = '';
  try {
    canonical = formatDeviceId(parseDeviceId(deviceId));
  } catch (e) {
    throw new PeerRejected('DEVICE_ID_INVALID');
  }
  if (!validAddress(address)) {
    throw new PeerRejected('ADDRESS_INVALID');
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new PeerRejected('PORT_INVALID');
  }
  if (folder.length === 0 || folder.length > FOLDER_MAX || !printable(folder)) {
    throw new PeerRejected('FOLDER_INVALID');
  }
  if (name.length === 0 || name.length > NAME_MAX || !printable(name)) {
    throw new PeerRejected('NAME_INVALID');
  }
  return { deviceId: canonical, address: address, port: port, folder: folder, name: name, certPem: '' };
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff: number = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export interface PeerConcretePort {
  owns(envelope: OperationEnvelope): boolean;
  readPeer(ticket: EnvelopeTicket): Promise<IdentityEffectResult<string | undefined>>;
  writePeer(ticket: EnvelopeTicket, text: string): Promise<IdentityEffectResult<void>>;
  removePeer(ticket: EnvelopeTicket): Promise<IdentityEffectResult<void>>;
  digestPeer(ticket: EnvelopeTicket, pem: string): Promise<IdentityEffectResult<Uint8Array>>;
}
export interface PeerGuard { envelope: OperationEnvelope; port: PeerConcretePort; }

export class PeerStore {
  private file: TextFile;
  private digestOf: CertDigest;
  private queue: SerialQueue = new SerialQueue();
  private guard: PeerGuard | undefined;

  constructor(file: TextFile, digestOf: CertDigest, guard?: PeerGuard) {
    this.file = file;
    this.digestOf = digestOf;
    this.guard = guard;
  }

  private enter(kind: OwnerOperation): EnvelopeTicket | undefined {
    if (this.guard === undefined) { return undefined; }
    const r = this.guard.envelope.begin(kind, (): void => {}, [this]);
    if (r.ticket === undefined) { throw new IdentityAdmissionError(r.code); }
    return r.ticket;
  }
  private finish(ticket: EnvelopeTicket | undefined): void {
    if (this.guard !== undefined && ticket !== undefined && !this.guard.envelope.finish(ticket, 'CERTAIN')) {
      this.guard.envelope.quarantine(); throw new IdentityUncertainError();
    }
  }
  private async effect<T>(ticket: EnvelopeTicket | undefined, kind: EffectKind, action: string, value?: string): Promise<T> {
    const guard: PeerGuard | undefined = this.guard;
    if (guard === undefined) {
      if (action === 'read') { return await this.file.read() as T; }
      if (action === 'write') { return await this.file.write(value as string) as T; }
      if (action === 'remove') { return await this.file.remove() as T; }
      return await this.digestOf(value as string) as T;
    }
    if (ticket === undefined || !guard.port.owns(guard.envelope) || !guard.envelope.authorized(ticket, kind)) {
      throw new IdentityAdmissionError('OWNER_CANCELLED');
    }
    let r: IdentityEffectResult<T>;
    try {
      if (action === 'read') { r = await guard.port.readPeer(ticket) as IdentityEffectResult<T>; }
      else if (action === 'write') { r = await guard.port.writePeer(ticket, value as string) as IdentityEffectResult<T>; }
      else if (action === 'remove') { r = await guard.port.removePeer(ticket) as IdentityEffectResult<T>; }
      else { r = await guard.port.digestPeer(ticket, value as string) as IdentityEffectResult<T>; }
    } catch (_e) { guard.envelope.quarantine(); throw new IdentityUncertainError(); }
    if (r === undefined || !r.certain || r.error instanceof IdentityUncertainError) { guard.envelope.quarantine(); throw new IdentityUncertainError(); }
    if (!guard.envelope.authorized(ticket, kind)) { throw new IdentityAdmissionError('OWNER_CANCELLED'); }
    if (!r.ok) { throw r.error === undefined ? new Error('peer effect failed') : r.error; }
    return r.value as T;
  }
  load(): Promise<PeerLoad> {
    let ticket: EnvelopeTicket | undefined;
    try { ticket = this.enter('PEER_READ'); } catch (e) { return Promise.reject(e as Error); }
    return this.loadWith(ticket).finally((): void => { this.finish(ticket); });
  }
  loadBorrowed(ticket: EnvelopeTicket): Promise<PeerLoad> {
    if (this.guard === undefined || !this.guard.envelope.authorized(ticket, 'READ_CONFIG')) { return Promise.reject(new IdentityAdmissionError('OWNER_REQUIRED')); }
    return this.loadWith(ticket);
  }
  private async loadWith(ticket: EnvelopeTicket | undefined): Promise<PeerLoad> {

    let text: string | undefined = undefined;
    try {
      text = await this.effect<string | undefined>(ticket, 'READ_CONFIG', 'read');
    } catch (e) {
      if (e instanceof IdentityAdmissionError || e instanceof IdentityUncertainError) { throw e as Error; }
      return { state: 'CORRUPT', peer: undefined, reason: 'PEER_READ_FAILED' };
    }
    if (text === undefined) {
      return { state: 'EMPTY', peer: undefined, reason: '' };
    }
    const parsed: PeerRecord | undefined = parseRecord(text);
    if (parsed === undefined) {
      return { state: 'CORRUPT', peer: undefined, reason: 'PEER_RECORD_INVALID' };
    }
    try {
      validateInput(parsed.deviceId, parsed.address, parsed.port, parsed.folder, parsed.name);
    } catch (e) {
      return { state: 'CORRUPT', peer: undefined, reason: 'PEER_RECORD_INVALID' };
    }
    if (parsed.certPem.length > 0) {
      let digest: Uint8Array | undefined = undefined;
      try {
        digest = await this.effect<Uint8Array>(ticket, 'DIGEST_IDENTITY', 'digest', parsed.certPem);
      } catch (e) {
        if (e instanceof IdentityAdmissionError || e instanceof IdentityUncertainError) { throw e as Error; }
        return { state: 'CORRUPT', peer: undefined, reason: 'PEER_CERT_INVALID' };
      }
      if (!sameBytes(digest, parseDeviceId(parsed.deviceId))) {
        return { state: 'CORRUPT', peer: undefined, reason: 'PEER_CERT_MISMATCH' };
      }
    }
    return { state: 'READY', peer: parsed, reason: '' };
  }

  /**
   * Pairs a peer. Refuses when a record exists (even a corrupt one): replacing a peer is an explicit clear() followed by
   * a new pairing, never a side effect.
   */
  pair(peer: PeerRecord): Promise<void> {
    let ticket: EnvelopeTicket | undefined;
    try { ticket = this.enter('PAIR'); } catch (e) { return Promise.reject(e as Error); }
    return this.queue.run((): Promise<void> => this.pairNow(peer, ticket)).finally((): void => { this.finish(ticket); });
  }

  pairBorrowed(peer: PeerRecord, ticket: EnvelopeTicket): Promise<void> {
    if (this.guard === undefined || !this.guard.envelope.authorized(ticket, 'WRITE_PEER')) { return Promise.reject(new IdentityAdmissionError('OWNER_REQUIRED')); }
    return this.queue.run((): Promise<void> => this.pairNow(peer, ticket));
  }
  private async pairNow(peer: PeerRecord, ticket: EnvelopeTicket | undefined): Promise<void> {
    const current: PeerLoad = await this.loadWith(ticket);
    if (current.state !== 'EMPTY') {
      throw new PeerRejected('PEER_EXISTS');
    }
    const canonical: PeerRecord = validateInput(peer.deviceId, peer.address, peer.port, peer.folder, peer.name);
    if (peer.certPem.length > 0) {
      throw new PeerRejected('CERT_NOT_ALLOWED_ON_PAIR');
    }
    await this.effect<void>(ticket, 'WRITE_PEER', 'write', serialize(canonical));      // the canonical device ID is what is stored, never the typed spelling
  }

  /**
   * Stores the certificate fetched at first contact. Accepted only when its SHA-256 equals the device ID the user typed and
   * only when no certificate is stored yet: a certificate is never replaced.
   */
  storeCertificate(certPem: string): Promise<void> {
    let ticket: EnvelopeTicket | undefined;
    try { ticket = this.enter('ENROLL'); } catch (e) { return Promise.reject(e as Error); }
    return this.queue.run((): Promise<void> => this.storeCertificateNow(certPem, ticket)).finally((): void => { this.finish(ticket); });
  }

  storeCertificateBorrowed(certPem: string, ticket: EnvelopeTicket): Promise<void> {
    if (this.guard === undefined || !this.guard.envelope.authorized(ticket, 'WRITE_PEER')) { return Promise.reject(new IdentityAdmissionError('OWNER_REQUIRED')); }
    return this.queue.run((): Promise<void> => this.storeCertificateNow(certPem, ticket));
  }
  private async storeCertificateNow(certPem: string, ticket: EnvelopeTicket | undefined): Promise<void> {
    const current: PeerLoad = await this.loadWith(ticket);
    if (current.state !== 'READY' || current.peer === undefined) {
      throw new PeerRejected('PEER_NOT_READY');
    }
    if (current.peer.certPem.length > 0) {
      throw new PeerRejected('CERT_ALREADY_STORED');
    }
    if (certPem.length === 0 || certPem.length > CERT_MAX) {
      throw new PeerRejected('CERT_INVALID');
    }
    let digest: Uint8Array | undefined = undefined;
    try {
      digest = await this.effect<Uint8Array>(ticket, 'DIGEST_IDENTITY', 'digest', certPem);
    } catch (e) {
      if (e instanceof IdentityAdmissionError || e instanceof IdentityUncertainError) { throw e as Error; }
      throw new PeerRejected('CERT_INVALID');
    }
    if (!sameBytes(digest, parseDeviceId(current.peer.deviceId))) {
      throw new PeerRejected('CERT_MISMATCH');
    }
    const next: PeerRecord = {
      deviceId: current.peer.deviceId, address: current.peer.address, port: current.peer.port,
      folder: current.peer.folder, name: current.peer.name, certPem: certPem
    };
    await this.effect<void>(ticket, 'WRITE_PEER', 'write', serialize(next));
  }

  /** The only way out of EMPTY-after-CORRUPT and the only way to change the peer. Called by an explicit user action. */
  clear(): Promise<void> {
    let ticket: EnvelopeTicket | undefined;
    try { ticket = this.enter('REMOVE_PEER'); } catch (e) { return Promise.reject(e as Error); }
    return this.queue.run((): Promise<void> => this.effect<void>(ticket, 'DELETE_PEER', 'remove')).finally((): void => { this.finish(ticket); });
  }
}

function serialize(p: PeerRecord): string {
  return JSON.stringify({
    v: 1, deviceId: p.deviceId, address: p.address, port: p.port, folder: p.folder, name: p.name, certPem: p.certPem
  });
}

function parseRecord(text: string): PeerRecord | undefined {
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
  const want: string[] = ['address', 'certPem', 'deviceId', 'folder', 'name', 'port', 'v'];
  if (keys.length !== want.length) {
    return undefined;
  }
  for (let i = 0; i < want.length; i++) {
    if (keys[i] !== want[i]) {
      return undefined;                  // unknown or missing field: not a record this version wrote
    }
  }
  if (o['v'] !== 1 || typeof o['deviceId'] !== 'string' || typeof o['address'] !== 'string' || typeof o['port'] !== 'number' ||
    typeof o['folder'] !== 'string' || typeof o['name'] !== 'string' || typeof o['certPem'] !== 'string') {
    return undefined;
  }
  return {
    deviceId: o['deviceId'] as string, address: o['address'] as string, port: o['port'] as number,
    folder: o['folder'] as string, name: o['name'] as string, certPem: o['certPem'] as string
  };
}
