import { socket } from '@kit.NetworkKit';
import { cert } from '@kit.DeviceCertificateKit';
import { pem } from './X509Builder';
import { Deadline, DeadlineTimer } from './outbound/Deadline';
import { monotonicClock } from './outbound/MonoTime';
import { OperationEnvelope, EnvelopeTicket, NativeTicket } from './OperationEnvelope';
import { IdentityAdmissionError, IdentityUncertainError } from './IdentityStore';

// H017 first contact: fetch the certificate a peer presents, so that the TLS layer can later use it as trust anchor.
// The connection here is deliberately NOT validated (there is nothing to validate against yet) and carries no BEP traffic:
// nothing is ever sent on it. The returned certificate is untrusted text until PeerStore.storeCertificate() has compared its
// SHA-256 with the device ID the user typed; that comparison is the only gate, and nothing from this function may be used
// before it. The whole operation is bounded twice: by the native connect timeout and by a monotonic deadline around everything,
// and the certificate size is capped before it is turned into text.

const CONNECT_TIMEOUT_MS: number = 5000;
const TOTAL_TIMEOUT_MS: number = 8000;
const DER_MIN: number = 64;
const DER_MAX: number = 4096;

async function fetchOnce(tls: socket.TLSSocket, address: string, port: number, clientCertPem: string, clientKeyPem: string, checkpoint?: () => void): Promise<string> {
  if (checkpoint !== undefined) { checkpoint(); }
  await tls.bind({ address: '0.0.0.0', port: 0, family: 1 });
  if (checkpoint !== undefined) { checkpoint(); }
  const options: socket.TLSSecureOptions = {
    protocols: [socket.Protocol.TLSv13], isBidirectionalAuthentication: true, cert: clientCertPem, key: clientKeyPem
  };
  await tls.connect({
    address: { address: address, port: port, family: 1 }, secureOptions: options,
    ALPNProtocols: ['bep/1.0'], skipRemoteValidation: true, timeout: CONNECT_TIMEOUT_MS
  });
  if (checkpoint !== undefined) { checkpoint(); }
  const blob: cert.EncodingBlob = await tls.getRemoteCertificate();
  if (checkpoint !== undefined) { checkpoint(); }
  const x: cert.X509Cert = await cert.createX509Cert(blob);
  if (checkpoint !== undefined) { checkpoint(); }
  const der: Uint8Array = (await x.getEncoded()).data;
  if (checkpoint !== undefined) { checkpoint(); }
  if (der.length < DER_MIN || der.length > DER_MAX) {
    throw new Error('certificate size');
  }
  return pem('CERTIFICATE', der);
}

export async function fetchPeerCertificatePem(address: string, port: number, clientCertPem: string, clientKeyPem: string): Promise<string> {
  const tls: socket.TLSSocket = socket.constructTLSSocketInstance();
  const deadline: Deadline = new Deadline(monotonicClock(), TOTAL_TIMEOUT_MS);
  let timer: DeadlineTimer;
  const guard: Promise<string> = new Promise<string>((_resolve: (v: string) => void, reject: (e: Error) => void): void => {
    timer = new DeadlineTimer(deadline, (): void => { reject(new Error('enroll timeout')); });
  });
  timer!.start();
  const work: Promise<string> = fetchOnce(tls, address, port, clientCertPem, clientKeyPem).then((value: string): string => {
    timer!.poke();
    if (deadline.expired()) { throw new Error('enroll timeout'); }
    return value;
  }, (e: Error): string => {
    timer!.poke();
    if (deadline.expired()) { throw new Error('enroll timeout'); }
    throw e;
  });
  work.catch((): void => {});                       // the loser of the race must not surface as an unhandled rejection
  try {
    return await Promise.race<string>([work, guard]);
  } finally {
    timer!.cancel();
    try {
      await tls.close();
    } catch (e) {
      // the socket is discarded either way
    }
  }
}

/** The native call and its socket remain owned until both work and close have a certain terminal result. */
export async function fetchPeerCertificateBorrowed(envelope: OperationEnvelope, ticket: EnvelopeTicket, address: string,
  port: number, clientCertPem: string, clientKeyPem: string): Promise<string> {
  const call: NativeTicket | undefined = envelope.beginNative(ticket, 'CONNECT');
  if (call === undefined) { throw new IdentityAdmissionError('OWNER_CANCELLED'); }
  let tls: socket.TLSSocket;
  try { tls = socket.constructTLSSocketInstance(); }
  catch (_e) { envelope.nativeFinished(ticket, call, 'UNCERTAIN'); throw new IdentityUncertainError(); }
  if (!envelope.retain(ticket, tls)) { envelope.nativeFinished(ticket, call, 'UNCERTAIN'); throw new IdentityUncertainError(); }
  const deadline: Deadline = new Deadline(monotonicClock(), TOTAL_TIMEOUT_MS);
  let stopped: boolean = false;
  let timer: DeadlineTimer;
  const guard: Promise<string> = new Promise<string>((_resolve: (v: string) => void, reject: (e: Error) => void): void => {
    timer = new DeadlineTimer(deadline, (): void => { stopped = true; reject(new Error('enroll timeout')); });
  });
  const checkpoint = (): void => {
    timer!.poke();
    if (stopped || deadline.expired() || !envelope.authorized(ticket, 'CONNECT')) { stopped = true; throw new IdentityAdmissionError('OWNER_CANCELLED'); }
  };
  timer!.start();
  const work: Promise<string> = fetchOnce(tls, address, port, clientCertPem, clientKeyPem, checkpoint);
  work.catch((): void => {});
  let value: string = '';
  let success: boolean = false;
  try {
    value = await Promise.race<string>([work, guard]);
    checkpoint();
    success = true;
  } catch (_e) { stopped = true; }
  if (!success) { envelope.nativeFinished(ticket, call, 'UNCERTAIN'); envelope.quarantine(); }
  try { await Promise.race<void>([tls.close(), guard.then((): void => {})]); } catch (_e) { success = false; }
  finally { timer!.cancel(); }
  if (!success || !envelope.nativeFinished(ticket, call, 'CERTAIN')) {
    envelope.nativeFinished(ticket, call, 'UNCERTAIN'); envelope.quarantine(); throw new IdentityUncertainError();
  }
  if (deadline.expired()) { throw new IdentityAdmissionError('ENROLL_TIMEOUT'); }
  if (!envelope.authorized(ticket, 'CONNECT')) { throw new IdentityAdmissionError('OWNER_CANCELLED'); }
  return value;
}
