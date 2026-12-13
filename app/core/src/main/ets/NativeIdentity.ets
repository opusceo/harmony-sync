import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { cert } from '@kit.DeviceCertificateKit';
import { fileIo } from '@kit.CoreFileKit';
import { util } from '@kit.ArkTS';
import { buildCertificate, pem, CertSpec } from './X509Builder';
import { validityCode } from './CertTime';
import { subjectPublicKeyInfo } from './CertDer';
import { IdentityRecord, IdentityCheckpoint, IdentityAdmissionError, IdentityUncertainError, IdentityEffectRunner, IdentityEffectResult, IdentityConcretePort, IdentityStore, IdentityGuard, IdentityTextFile } from './IdentityStore';
import { TextFile, PeerStore, PeerConcretePort, PeerGuard } from './PeerStore';
import { EffectKind } from './ProcessOwner';
import { OperationEnvelope, EnvelopeTicket, NativeTicket } from './OperationEnvelope';

// H017: the platform side of the identity and peer stores. Everything here needs the device runtime, so host tests cannot
// prove it; the lab bundle runs it on the emulator (experiments/H017-1, X7). No function here logs, and no error text
// leaves it: the stores turn every failure into a stable code.

const CERT_YEARS: number = 20;

/** Generic work cannot establish which native operation ran; recognized callbacks stay uncertain until bound proof exists. */
export class NativeIdentityEffectRunner implements IdentityEffectRunner {
  async run<T>(effect: EffectKind, work: () => Promise<T>): Promise<IdentityEffectResult<T>> {
    const supported: boolean = effect === 'READ_IDENTITY' || effect === 'WRITE_IDENTITY' || effect === 'DELETE_IDENTITY' ||
      effect === 'VERIFY_IDENTITY' || effect === 'DIGEST_IDENTITY' || effect === 'GENERATE_IDENTITY';
    if (!supported) { return { certain: true, ok: false, value: undefined, error: new Error('IDENTITY_EFFECT_UNSUPPORTED') }; }
    try { return { certain: false, ok: true, value: await work(), error: undefined }; }
    catch (e) { return { certain: false, ok: false, value: undefined, error: e as Error }; }
  }
}

/** Strict PEM to DER: exactly one CERTIFICATE block, standard base64, nothing before or after it. */
export function pemToDer(text: string): Uint8Array {
  const begin: string = '-----BEGIN CERTIFICATE-----';
  const end: string = '-----END CERTIFICATE-----';
  const s: string = text.trim();
  if (!s.startsWith(begin) || !s.endsWith(end) || s.indexOf(begin, begin.length) >= 0) {
    throw new Error('pem');
  }
  const body: string = s.substring(begin.length, s.length - end.length).replace(/\s+/g, '');
  if (body.length === 0 || body.length % 4 !== 0) {
    throw new Error('pem');
  }
  for (let i = 0; i < body.length; i++) {
    const c: string = body.charAt(i);
    const ok: boolean = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c === '+' || c === '/' || c === '=';
    if (!ok) {
      throw new Error('pem');
    }
  }
  const der: Uint8Array = new util.Base64Helper().decodeSync(body);
  if (der.length < 64 || der[0] !== 0x30) {
    throw new Error('pem');
  }
  return der;
}

function identityCheckpoint(checkpoint?: IdentityCheckpoint): void { if (checkpoint !== undefined) { checkpoint(); } }
/** Guarded asynchronous platform errors have no independently proven native completion. */
function platformFailure(e: Error, checkpoint?: IdentityCheckpoint): void {
  if (e instanceof IdentityAdmissionError || e instanceof IdentityUncertainError) { throw e as Error; }
  if (checkpoint !== undefined) { throw new IdentityUncertainError(); }
}

/** SHA-256 of the DER of a PEM certificate: the device ID digest. */
export async function nativeCertDigest(certPem: string, checkpoint?: IdentityCheckpoint): Promise<Uint8Array> {
  identityCheckpoint(checkpoint);
  const md: cryptoFramework.Md = cryptoFramework.createMd('SHA256');
  try {
    const data: Uint8Array = pemToDer(certPem);
    identityCheckpoint(checkpoint);
    if (checkpoint !== undefined) { md.updateSync({ data: data }); } else { await md.update({ data: data }); }
    identityCheckpoint(checkpoint);
    const result = checkpoint !== undefined ? md.digestSync() : await md.digest();
    identityCheckpoint(checkpoint);
    return result.data;
  } catch (e) { platformFailure(e as Error, checkpoint); throw e as Error; }
}

/** A new EC P-256 key and a self-signed, Syncthing-shaped certificate (CN and SAN "syncthing"). Persists nothing. */
export async function nativeGenerateIdentity(checkpoint?: IdentityCheckpoint): Promise<IdentityRecord> {
  identityCheckpoint(checkpoint);
  try {
  const gen: cryptoFramework.AsyKeyGenerator = cryptoFramework.createAsyKeyGenerator('ECC256');
  const pair: cryptoFramework.KeyPair = checkpoint !== undefined ? gen.generateKeyPairSync() : await gen.generateKeyPair();
  identityCheckpoint(checkpoint);
  const spki: Uint8Array = pair.pubKey.getEncoded().data;
  identityCheckpoint(checkpoint);
  const keyDer: Uint8Array = pair.priKey.getEncoded().data;
  identityCheckpoint(checkpoint);
  const random: cryptoFramework.Random = cryptoFramework.createRandom();
  const serial: Uint8Array = (checkpoint !== undefined ? random.generateRandomSync(16) : await random.generateRandom(16)).data;
  identityCheckpoint(checkpoint);
  const now: number = Date.now();
  const spec: CertSpec = {
    name: 'syncthing', spki: spki, serial: serial, notBeforeMs: now - 86400000, notAfterMs: now + CERT_YEARS * 365 * 86400000
  };
  const der: Uint8Array = await buildCertificate(spec, async (tbs: Uint8Array): Promise<Uint8Array> => {
    identityCheckpoint(checkpoint);
    const signer: cryptoFramework.Sign = cryptoFramework.createSign('ECC256|SHA256');
    if (checkpoint !== undefined) { signer.initSync(pair.priKey); } else { await signer.init(pair.priKey); }
    identityCheckpoint(checkpoint);
    const signed = checkpoint !== undefined ? signer.signSync({ data: tbs }) : await signer.sign({ data: tbs });
    identityCheckpoint(checkpoint);
    return signed.data;
  });
  identityCheckpoint(checkpoint);
  // The platform documents PKCS#8 but returns a SEC1 ECPrivateKey (INTEGER 1 first, measured in X2): the label follows the structure.
  const sec1: boolean = keyDer.length > 6 && keyDer[0] === 0x30 && keyDer[2] === 0x02 && keyDer[3] === 0x01 && keyDer[4] === 0x01;
  return { certPem: pem('CERTIFICATE', der), keyPem: pem(sec1 ? 'EC PRIVATE KEY' : 'PRIVATE KEY', keyDer) };
  } catch (e) { platformFailure(e as Error, checkpoint); throw e as Error; }
}

/**
 * '' when the certificate parses, is inside its validity window, and the private key signs what the certificate's public key
 * verifies. A platform failure on any step is IDENTITY_INVALID: an identity that cannot be checked is not used.
 */
export async function nativeCheckIdentity(rec: IdentityRecord, checkpoint?: IdentityCheckpoint): Promise<string> {
  identityCheckpoint(checkpoint);
  let parsed: cert.X509Cert | undefined = undefined;
  try {
    const data: Uint8Array = new util.TextEncoder().encodeInto(rec.certPem);
    parsed = await cert.createX509Cert({ data: data, encodingFormat: cert.EncodingFormat.FORMAT_PEM });
    identityCheckpoint(checkpoint);
  } catch (e) {
    platformFailure(e as Error, checkpoint);
    return 'IDENTITY_INVALID';
  }
  if (parsed === undefined) {
    return 'IDENTITY_INVALID';
  }
  const x: cert.X509Cert = parsed;
  identityCheckpoint(checkpoint);
  const notBefore: string = x.getNotBeforeTime();
  identityCheckpoint(checkpoint);
  const notAfter: string = x.getNotAfterTime();
  const window: string = validityCode(notBefore, notAfter, Date.now());
  if (window !== '') {
    return window;
  }
  try {
    // The certificate's public key crosses to the crypto framework as bytes. Passing the public-key object of the
    // certificate kit into Verify.init aborts the whole process (SIGABRT in a CFI check, measured in H017 X7); that cannot be caught.
    const spki: Uint8Array = subjectPublicKeyInfo(pemToDer(rec.certPem));
    identityCheckpoint(checkpoint);
    const gen: cryptoFramework.AsyKeyGenerator = cryptoFramework.createAsyKeyGenerator('ECC256');
    identityCheckpoint(checkpoint);
    const keys: cryptoFramework.KeyPair = checkpoint !== undefined ? gen.convertPemKeySync(null, rec.keyPem) : await gen.convertPemKey(null, rec.keyPem);
    identityCheckpoint(checkpoint);
    const certKey: cryptoFramework.KeyPair = checkpoint !== undefined ? gen.convertKeySync({ data: spki }, null) : await gen.convertKey({ data: spki }, null);
    identityCheckpoint(checkpoint);
    const random: cryptoFramework.Random = cryptoFramework.createRandom();
    const challenge: Uint8Array = (checkpoint !== undefined ? random.generateRandomSync(32) : await random.generateRandom(32)).data;
    identityCheckpoint(checkpoint);
    const signer: cryptoFramework.Sign = cryptoFramework.createSign('ECC256|SHA256');
    identityCheckpoint(checkpoint);
    if (checkpoint !== undefined) { signer.initSync(keys.priKey); } else { await signer.init(keys.priKey); }
    identityCheckpoint(checkpoint);
    const signature: cryptoFramework.DataBlob = checkpoint !== undefined ? signer.signSync({ data: challenge }) : await signer.sign({ data: challenge });
    identityCheckpoint(checkpoint);
    const verifier: cryptoFramework.Verify = cryptoFramework.createVerify('ECC256|SHA256');
    identityCheckpoint(checkpoint);
    if (checkpoint !== undefined) { verifier.initSync(certKey.pubKey); } else { await verifier.init(certKey.pubKey); }
    identityCheckpoint(checkpoint);
    const matches: boolean = checkpoint !== undefined ? verifier.verifySync({ data: challenge }, signature) : await verifier.verify({ data: challenge }, signature);
    identityCheckpoint(checkpoint);
    return matches ? '' : 'IDENTITY_KEY_MISMATCH';
  } catch (e) {
    platformFailure(e as Error, checkpoint);
    return 'IDENTITY_INVALID';
  }
}

/**
 * A file in the application's own directory. write() goes through a temporary file, fsync and rename, so a crash leaves the old
 * content or the new one, never half of either. read() returns undefined only when the file does not exist; every other
 * failure throws and the stores report it as CORRUPT.
 */
export class NativeTextFile implements TextFile, IdentityTextFile {
  private path: string;
  private temp: string;

  constructor(dir: string, name: string) {
    this.path = dir + '/' + name;
    this.temp = dir + '/' + name + '.tmp';
  }

  async read(checkpoint?: IdentityCheckpoint): Promise<string | undefined> {
    identityCheckpoint(checkpoint);
    if (!fileIo.accessSync(this.path)) {
      return undefined;
    }
    identityCheckpoint(checkpoint);
    return fileIo.readTextSync(this.path);
  }

  async write(text: string, checkpoint?: IdentityCheckpoint): Promise<void> {
    const bytes: Uint8Array = new util.TextEncoder().encodeInto(text);
    let started: boolean = false;
    try {
      identityCheckpoint(checkpoint);
      started = true;
      const file: fileIo.File = fileIo.openSync(this.temp, fileIo.OpenMode.CREATE | fileIo.OpenMode.TRUNC | fileIo.OpenMode.WRITE_ONLY);
      try {
        identityCheckpoint(checkpoint);
        const written: number = fileIo.writeSync(file.fd, bytes.buffer);
        if (written !== bytes.length) { throw new Error('short write'); }
        identityCheckpoint(checkpoint);
        fileIo.fsyncSync(file.fd);
      } finally {
        // Closing an already-open handle is teardown, even if authorization was revoked.
        fileIo.closeSync(file);
      }
      identityCheckpoint(checkpoint);
      fileIo.renameSync(this.temp, this.path);
    } catch (e) {
      if (started && checkpoint !== undefined) { throw new IdentityUncertainError(); }
      throw e as Error;
    }
  }

  async remove(checkpoint?: IdentityCheckpoint): Promise<void> {
    let started: boolean = false;
    try {
      identityCheckpoint(checkpoint);
      if (fileIo.accessSync(this.temp)) { identityCheckpoint(checkpoint); started = true; fileIo.unlinkSync(this.temp); }
      identityCheckpoint(checkpoint);
      if (fileIo.accessSync(this.path)) { identityCheckpoint(checkpoint); started = true; fileIo.unlinkSync(this.path); }
    } catch (e) {
      if (started && checkpoint !== undefined) { throw new IdentityUncertainError(); }
      throw e as Error;
    }
  }

}


/**
 * Fixed production identity operations. No public method accepts a work callback. The asynchronous certificate parser in verify
 * records a successful returned certificate operation as complete; errors without a proven terminal result remain uncertain.
 * A success for synchronous file operations confirms
 * only that these calls returned, not that data survives power loss. Unknown failures are uncertain.
 */
function concreteResult<T>(certain: boolean, ok: boolean, value: T | undefined, error: Error | undefined): IdentityEffectResult<T> {
  const result: IdentityEffectResult<T> = { certain: certain, ok: ok, value: value, error: error };
  return result;
}
export class NativeIdentityPort implements IdentityConcretePort {
  private envelope: OperationEnvelope;
  private file: NativeTextFile;
  constructor(envelope: OperationEnvelope, identityDirectory: string) {
    this.envelope = envelope;
    this.file = new NativeTextFile(identityDirectory, 'identity.json');
  }
  owns(envelope: OperationEnvelope): boolean { return this.envelope === envelope; }
  private async invoke<T>(ticket: EnvelopeTicket, effect: EffectKind,
    action: (checkpoint: IdentityCheckpoint) => Promise<T>): Promise<IdentityEffectResult<T>> {
    const call: NativeTicket | undefined = this.envelope.beginNative(ticket, effect);
    if (call === undefined) { return concreteResult<T>(true, false, undefined, new Error('OWNER_CANCELLED')); }
    const checkpoint: IdentityCheckpoint = (): void => {
      if (!this.envelope.authorized(ticket, effect)) { throw new IdentityAdmissionError('OWNER_CANCELLED'); }
    };
    try {
      checkpoint();
      const value: T = await action(checkpoint);
      if (!this.envelope.nativeFinished(ticket, call, 'CERTAIN')) {
        this.envelope.quarantine();
        return concreteResult<T>(false, false, undefined, new Error('IDENTITY_UNCERTAIN'));
      }
      return concreteResult<T>(true, true, value, undefined);
    } catch (e) {
      const error: Error = e as Error;
      // A read-only synchronous file failure has no outstanding asynchronous platform call; all other errors fail closed.
      const certain: boolean = (effect === 'READ_IDENTITY' && !(error instanceof IdentityUncertainError)) ||
        (effect === 'VERIFY_IDENTITY' && error instanceof IdentityAdmissionError);
      if (!this.envelope.nativeFinished(ticket, call, certain ? 'CERTAIN' : 'UNCERTAIN')) {
        this.envelope.quarantine();
        return concreteResult<T>(false, false, undefined, new Error('IDENTITY_UNCERTAIN'));
      }
      return concreteResult<T>(certain, false, undefined, error);
    }
  }
  readIdentity(ticket: EnvelopeTicket): Promise<IdentityEffectResult<string | undefined>> {
    return this.invoke<string | undefined>(ticket, 'READ_IDENTITY', (checkpoint: IdentityCheckpoint): Promise<string | undefined> => this.file.read(checkpoint));
  }
  writeIdentity(ticket: EnvelopeTicket, text: string): Promise<IdentityEffectResult<void>> {
    return this.invoke<void>(ticket, 'WRITE_IDENTITY', (checkpoint: IdentityCheckpoint): Promise<void> => this.file.write(text, checkpoint));
  }
  removeIdentity(ticket: EnvelopeTicket): Promise<IdentityEffectResult<void>> {
    return this.invoke<void>(ticket, 'DELETE_IDENTITY', (checkpoint: IdentityCheckpoint): Promise<void> => this.file.remove(checkpoint));
  }
  generateIdentity(ticket: EnvelopeTicket): Promise<IdentityEffectResult<IdentityRecord>> {
    return this.invoke<IdentityRecord>(ticket, 'GENERATE_IDENTITY', (checkpoint: IdentityCheckpoint): Promise<IdentityRecord> => nativeGenerateIdentity(checkpoint));
  }
  digestIdentity(ticket: EnvelopeTicket, certPem: string): Promise<IdentityEffectResult<Uint8Array>> {
    return this.invoke<Uint8Array>(ticket, 'DIGEST_IDENTITY', (checkpoint: IdentityCheckpoint): Promise<Uint8Array> => nativeCertDigest(certPem, checkpoint));
  }
  verifyIdentity(ticket: EnvelopeTicket, record: IdentityRecord): Promise<IdentityEffectResult<string>> {
    return this.invoke<string>(ticket, 'VERIFY_IDENTITY', (checkpoint: IdentityCheckpoint): Promise<string> => nativeCheckIdentity(record, checkpoint));
  }
}

/** Controlled native construction. Legacy store constructors remain only until their callers are migrated. */
export function createNativeIdentityStore(envelope: OperationEnvelope, identityDirectory: string): IdentityStore {
  const file: NativeTextFile = new NativeTextFile(identityDirectory, 'identity.json');
  const port: NativeIdentityPort = new NativeIdentityPort(envelope, identityDirectory);
  const guard: IdentityGuard = { envelope: envelope, runner: new NativeIdentityEffectRunner(), port: port };
  return new IdentityStore(file, nativeCertDigest, nativeCheckIdentity, nativeGenerateIdentity, guard);
}

/** Native peer operations are fixed to the peer record and never accept caller work. */
export class NativePeerPort implements PeerConcretePort {
  private envelope: OperationEnvelope;
  private file: NativeTextFile;
  constructor(envelope: OperationEnvelope, directory: string) {
    this.envelope = envelope; this.file = new NativeTextFile(directory, 'peer.json');
  }
  owns(envelope: OperationEnvelope): boolean { return this.envelope === envelope; }
  private async invoke<T>(ticket: EnvelopeTicket, effect: EffectKind,
    action: (checkpoint: IdentityCheckpoint) => Promise<T>): Promise<IdentityEffectResult<T>> {
    const call: NativeTicket | undefined = this.envelope.beginNative(ticket, effect);
    if (call === undefined) { return concreteResult<T>(true, false, undefined, new Error('OWNER_CANCELLED')); }
    const checkpoint: IdentityCheckpoint = (): void => {
      if (!this.envelope.authorized(ticket, effect)) { throw new IdentityAdmissionError('OWNER_CANCELLED'); }
    };
    try {
      checkpoint();
      const value: T = await action(checkpoint);
      if (!this.envelope.nativeFinished(ticket, call, 'CERTAIN')) { this.envelope.quarantine(); return concreteResult<T>(false, false, undefined, new Error('IDENTITY_UNCERTAIN')); }
      return concreteResult<T>(true, true, value, undefined);
    } catch (e) {
      const error: Error = e as Error;
      const certain: boolean = effect === 'READ_CONFIG' && !(error instanceof IdentityUncertainError);
      if (!this.envelope.nativeFinished(ticket, call, certain ? 'CERTAIN' : 'UNCERTAIN')) { this.envelope.quarantine(); return concreteResult<T>(false, false, undefined, new Error('IDENTITY_UNCERTAIN')); }
      return concreteResult<T>(certain, false, undefined, error);
    }
  }
  readPeer(ticket: EnvelopeTicket): Promise<IdentityEffectResult<string | undefined>> {
    return this.invoke<string | undefined>(ticket, 'READ_CONFIG', (c: IdentityCheckpoint): Promise<string | undefined> => this.file.read(c));
  }
  writePeer(ticket: EnvelopeTicket, text: string): Promise<IdentityEffectResult<void>> {
    return this.invoke<void>(ticket, 'WRITE_PEER', (c: IdentityCheckpoint): Promise<void> => this.file.write(text, c));
  }
  removePeer(ticket: EnvelopeTicket): Promise<IdentityEffectResult<void>> {
    return this.invoke<void>(ticket, 'DELETE_PEER', (c: IdentityCheckpoint): Promise<void> => this.file.remove(c));
  }
  digestPeer(ticket: EnvelopeTicket, pemText: string): Promise<IdentityEffectResult<Uint8Array>> {
    return this.invoke<Uint8Array>(ticket, 'DIGEST_IDENTITY', (c: IdentityCheckpoint): Promise<Uint8Array> => nativeCertDigest(pemText, c));
  }
}
export function createNativePeerStore(envelope: OperationEnvelope, directory: string): PeerStore {
  const file: NativeTextFile = new NativeTextFile(directory, 'peer.json');
  const guard: PeerGuard = { envelope: envelope, port: new NativePeerPort(envelope, directory) };
  return new PeerStore(file, nativeCertDigest, guard);
}
