import { SyncConfig } from './SyncSession';
import { parseDeviceId } from './DeviceId';
import { IdentityStore, IdentityLoad } from './IdentityStore';
import { PeerStore, PeerLoad, PeerRecord, PeerRejected, validateInput } from './PeerStore';
import { OperationEnvelope, EnvelopeTicket } from './OperationEnvelope';
import { IdentityAdmissionError, IdentityUncertainError } from './IdentityStore';
import { fetchPeerCertificateBorrowed } from './NativeEnroll';

// H017: composes the SyncConfig for one scan from the two stores. Anything incomplete or inconsistent yields a stable code and
// no config (the adapter reports CONFIG_MISSING); nothing is guessed, defaulted or repaired. Reading never creates an identity:
// creating one is an explicit step of the Devices screen, so a scan on a fresh install cannot silently mint a device ID.

export type ConfigCode =
  | ''
  | 'IDENTITY_MISSING'
  | 'IDENTITY_CORRUPT'
  | 'PEER_MISSING'
  | 'PEER_CORRUPT'
  | 'PEER_NOT_ENROLLED'
  | 'SELF_PAIRING';

export interface ConfigResult {
  config: SyncConfig | undefined;
  code: ConfigCode;
  detail: string;          // the store's stable reason when it was CORRUPT, else ''
}

/** Keeps digest bytes private; each access receives a copy. */
class ConfigSnapshot implements SyncConfig {
  private a: string; private p: number; private f: string; private ln: string; private pn: string;
  private caValue: string; private cert: string; private key: string;
  private ld: Uint8Array; private pd: Uint8Array;
  constructor(c: SyncConfig) {
    this.a = c.address; this.p = c.port; this.f = c.folder; this.ln = c.localName; this.pn = c.peerName;
    this.caValue = c.ca; this.cert = c.clientCert; this.key = c.clientKey;
    this.ld = c.localDigest.slice(); this.pd = c.peerDigest.slice();
  }
  get address(): string { return this.a; } get port(): number { return this.p; } get folder(): string { return this.f; }
  get localName(): string { return this.ln; } get peerName(): string { return this.pn; } get ca(): string { return this.caValue; }
  get clientCert(): string { return this.cert; } get clientKey(): string { return this.key; }
  get localDigest(): Uint8Array { return this.ld.slice(); } get peerDigest(): Uint8Array { return this.pd.slice(); }
}

function none(code: ConfigCode, detail: string): ConfigResult {
  return { config: undefined, code: code, detail: detail };
}

export async function composeConfig(identities: IdentityStore, peers: PeerStore, localName: string,
  envelope?: OperationEnvelope): Promise<ConfigResult> {
  if (envelope === undefined) { return composeConfigWith(identities, peers, localName); }
  const start = envelope.begin('SCAN', (): void => {}, [identities, peers]);
  if (start.ticket === undefined) { throw new IdentityAdmissionError(start.code); }
  const ticket: EnvelopeTicket = start.ticket;
  try { return await composeConfigWith(identities, peers, localName, ticket); }
  finally {
    if (!envelope.finish(ticket, 'CERTAIN')) { envelope.quarantine(); throw new IdentityUncertainError(); }
  }
}

/** The caller retains the operation ticket for the remainder of its session. */
export function composeConfigBorrowed(identities: IdentityStore, peers: PeerStore, localName: string,
  envelope: OperationEnvelope, ticket: EnvelopeTicket): Promise<ConfigResult> {
  if (!envelope.authorized(ticket, 'READ_CONFIG')) { return Promise.reject(new IdentityAdmissionError('OWNER_REQUIRED')); }
  return composeConfigWith(identities, peers, localName, ticket);
}

async function composeConfigWith(identities: IdentityStore, peers: PeerStore, localName: string,
  ticket?: EnvelopeTicket): Promise<ConfigResult> {
  const id: IdentityLoad = ticket === undefined ? await identities.load() : await identities.loadBorrowed(ticket);
  if (id.state === 'EMPTY') {
    return none('IDENTITY_MISSING', '');
  }
  if (id.state !== 'READY' || id.identity === undefined) {
    return none('IDENTITY_CORRUPT', id.reason);
  }
  const peer: PeerLoad = ticket === undefined ? await peers.load() : await peers.loadBorrowed(ticket);
  if (peer.state === 'EMPTY') {
    return none('PEER_MISSING', '');
  }
  if (peer.state !== 'READY' || peer.peer === undefined) {
    return none('PEER_CORRUPT', peer.reason);
  }
  if (peer.peer.certPem.length === 0) {
    return none('PEER_NOT_ENROLLED', '');      // the first contact has not fetched and verified the certificate yet
  }
  const peerDigest: Uint8Array = parseDeviceId(peer.peer.deviceId);
  if (sameBytes(peerDigest, id.identity.digest)) {
    return none('SELF_PAIRING', '');
  }
  const config: SyncConfig = {
    address: peer.peer.address, port: peer.peer.port, folder: peer.peer.folder, localName: localName, peerName: peer.peer.name,
    ca: peer.peer.certPem, clientCert: id.identity.certPem, clientKey: id.identity.keyPem,
    localDigest: id.identity.digest.slice(), peerDigest: peerDigest
  };
  return { config: new ConfigSnapshot(config), code: '', detail: '' };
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

// Pairing: the user types a device ID, an address, a port, a folder and a name. Nothing is written before the input and the
// identity are valid and the peer is not this device. The certificate is then fetched from the address and accepted only when
// its SHA-256 equals the typed device ID (PeerStore.storeCertificate). A failed fetch leaves a paired but not enrolled peer that
// the user can retry or remove; a failed comparison never stores anything.

export type PairCode =
  | ''
  | 'IDENTITY_MISSING'
  | 'IDENTITY_CORRUPT'
  | 'DEVICE_ID_INVALID'
  | 'ADDRESS_INVALID'
  | 'PORT_INVALID'
  | 'FOLDER_INVALID'
  | 'NAME_INVALID'
  | 'SELF_PAIRING'
  | 'PEER_EXISTS'
  | 'PEER_CORRUPT'
  | 'PEER_NOT_READY'
  | 'FETCH_FAILED'
  | 'CERT_MISMATCH'
  | 'CERT_INVALID'
  | 'STORE_FAILED';

export interface PairResult {
  code: PairCode;
  enrolled: boolean;        // the peer record carries a verified certificate
}

/** Fetches the certificate the peer presents at address:port, as PEM. Platform seam (NativeEnroll); never trusted by itself. */
export type CertFetch = (address: string, port: number, clientCertPem: string, clientKeyPem: string) => Promise<string>;

function pairCodeOf(e: Error): PairCode {
  if (e instanceof PeerRejected) {
    switch (e.code) {
      case 'DEVICE_ID_INVALID': return 'DEVICE_ID_INVALID';
      case 'ADDRESS_INVALID': return 'ADDRESS_INVALID';
      case 'PORT_INVALID': return 'PORT_INVALID';
      case 'FOLDER_INVALID': return 'FOLDER_INVALID';
      case 'NAME_INVALID': return 'NAME_INVALID';
      case 'PEER_EXISTS': return 'PEER_EXISTS';
      case 'PEER_NOT_READY': return 'PEER_NOT_READY';
      case 'CERT_MISMATCH': return 'CERT_MISMATCH';
      case 'CERT_INVALID': return 'CERT_INVALID';
      case 'CERT_ALREADY_STORED': return 'STORE_FAILED';
      default: return 'STORE_FAILED';
    }
  }
  return 'STORE_FAILED';
}

/** Validates, refuses self pairing, writes the peer record, then enrolls it. Reading the identity never creates one. */
export async function pairPeer(identities: IdentityStore, peers: PeerStore, fetchCert: CertFetch, deviceId: string, address: string,
  port: number, folder: string, name: string, envelope?: OperationEnvelope): Promise<PairResult> {
  if (envelope === undefined) { return pairPeerWith(identities, peers, fetchCert, deviceId, address, port, folder, name); }
  const start = envelope.begin('PAIR', (): void => {}, [identities, peers]);
  if (start.ticket === undefined) { throw new IdentityAdmissionError(start.code); }
  const ticket: EnvelopeTicket = start.ticket;
  try { return await pairPeerWith(identities, peers, fetchCert, deviceId, address, port, folder, name, envelope, ticket); }
  finally { if (!envelope.finish(ticket, 'CERTAIN')) { envelope.quarantine(); throw new IdentityUncertainError(); } }
}
async function pairPeerWith(identities: IdentityStore, peers: PeerStore, fetchCert: CertFetch, deviceId: string, address: string,
  port: number, folder: string, name: string, envelope?: OperationEnvelope, ticket?: EnvelopeTicket): Promise<PairResult> {
  let record: PeerRecord;
  try {
    record = validateInput(deviceId, address, port, folder, name);
  } catch (e) {
    return { code: pairCodeOf(e as Error), enrolled: false };
  }
  const id: IdentityLoad = ticket === undefined ? await identities.load() : await identities.loadBorrowed(ticket);
  if (id.state === 'EMPTY') {
    return { code: 'IDENTITY_MISSING', enrolled: false };
  }
  if (id.state !== 'READY' || id.identity === undefined) {
    return { code: 'IDENTITY_CORRUPT', enrolled: false };
  }
  if (sameBytes(parseDeviceId(record.deviceId), id.identity.digest)) {
    return { code: 'SELF_PAIRING', enrolled: false };
  }
  try {
    if (ticket === undefined) { await peers.pair(record); } else { await peers.pairBorrowed(record, ticket); }
  } catch (e) {
    if (e instanceof IdentityAdmissionError || e instanceof IdentityUncertainError) { throw e as Error; }
    return { code: pairCodeOf(e as Error), enrolled: false };
  }
  return await enrollPeerWith(identities, peers, fetchCert, envelope, ticket);
}

/** Fetches and verifies the certificate of an already paired peer that has none yet (first contact, or a retry). */
export async function enrollPeer(identities: IdentityStore, peers: PeerStore, fetchCert: CertFetch,
  envelope?: OperationEnvelope): Promise<PairResult> {
  if (envelope === undefined) { return enrollPeerWith(identities, peers, fetchCert); }
  const start = envelope.begin('ENROLL', (): void => {}, [identities, peers]);
  if (start.ticket === undefined) { throw new IdentityAdmissionError(start.code); }
  const ticket: EnvelopeTicket = start.ticket;
  try { return await enrollPeerWith(identities, peers, fetchCert, envelope, ticket); }
  finally { if (!envelope.finish(ticket, 'CERTAIN')) { envelope.quarantine(); throw new IdentityUncertainError(); } }
}
async function enrollPeerWith(identities: IdentityStore, peers: PeerStore, fetchCert: CertFetch,
  envelope?: OperationEnvelope, ticket?: EnvelopeTicket): Promise<PairResult> {
  const peer: PeerLoad = ticket === undefined ? await peers.load() : await peers.loadBorrowed(ticket);
  if (peer.state === 'EMPTY') {
    return { code: 'PEER_NOT_READY', enrolled: false };
  }
  if (peer.state !== 'READY' || peer.peer === undefined) {
    return { code: 'PEER_CORRUPT', enrolled: false };
  }
  const id: IdentityLoad = ticket === undefined ? await identities.load() : await identities.loadBorrowed(ticket);
  if (id.state === 'EMPTY') {
    return { code: 'IDENTITY_MISSING', enrolled: false };
  }
  if (id.state !== 'READY' || id.identity === undefined) {
    return { code: 'IDENTITY_CORRUPT', enrolled: false };
  }
  if (sameBytes(parseDeviceId(peer.peer.deviceId), id.identity.digest)) { return { code: 'SELF_PAIRING', enrolled: false }; }
  if (peer.peer.certPem.length > 0) { return { code: '', enrolled: true }; }
  let certPem: string = '';
  try {
    certPem = envelope === undefined || ticket === undefined ? await fetchCert(peer.peer.address, peer.peer.port, id.identity.certPem, id.identity.keyPem) :
      await fetchPeerCertificateBorrowed(envelope, ticket, peer.peer.address, peer.peer.port, id.identity.certPem, id.identity.keyPem);
  } catch (e) {
    if (e instanceof IdentityAdmissionError || e instanceof IdentityUncertainError) { throw e as Error; }
    return { code: 'FETCH_FAILED', enrolled: false };        // the platform's text is dropped: it can carry addresses
  }
  try {
    if (ticket === undefined) { await peers.storeCertificate(certPem); } else { await peers.storeCertificateBorrowed(certPem, ticket); }
  } catch (e) {
    if (e instanceof IdentityAdmissionError || e instanceof IdentityUncertainError) { throw e as Error; }
    return { code: pairCodeOf(e as Error), enrolled: false };
  }
  return { code: '', enrolled: true };
}

/**
 * What the Devices screen shows, derived only from the two stores' loads (undefined = not read yet). The order matters: an unreadable
 * or damaged record is reported as such and never as "empty", so a damaged identity is never offered for silent re-creation.
 */
export type DevicesStage = 'loading' | 'no_identity' | 'identity_corrupt' | 'no_peer' | 'peer_corrupt' | 'peer_not_enrolled' | 'peer_ready';

export function devicesStageOf(identity: IdentityLoad | undefined, peer: PeerLoad | undefined): DevicesStage {
  if (identity === undefined) {
    return 'loading';
  }
  if (identity.state === 'EMPTY') {
    return 'no_identity';
  }
  if (identity.state !== 'READY') {
    return 'identity_corrupt';
  }
  if (peer === undefined) {
    return 'loading';
  }
  if (peer.state === 'EMPTY') {
    return 'no_peer';
  }
  if (peer.state !== 'READY' || peer.peer === undefined) {
    return 'peer_corrupt';
  }
  return peer.peer.certPem.length === 0 ? 'peer_not_enrolled' : 'peer_ready';
}
