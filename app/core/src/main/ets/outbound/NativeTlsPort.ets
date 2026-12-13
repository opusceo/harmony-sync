import { BusinessError } from '@kit.BasicServicesKit';
import { socket } from '@kit.NetworkKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { cert } from '@kit.DeviceCertificateKit';
import { TlsPort, EVENT_MALFORMED, EVENT_NO_EVENT, nativeErrorKind } from './PinnedTlsTransport';

/**
 * The platform side of PinnedTlsTransport (H013.2 E-B). It carries no decisions: TLS 1.3 with mutual authentication, the
 * platform's own validation switched ON, ALPN bep/1.0, and bytes in, bytes out. Everything that decides (the pin, the order,
 * the ownership) is in PinnedTlsTransport. Errors leave this class redacted: a numeric platform code at most, never a message
 * with an address, path or key. Event fields are read through String() because the platform delivers some errors without a
 * numeric code (F10); objects are never passed between kits, the certificate travels as bytes (F11).
 */
export class NativeTlsPort implements TlsPort {
  private readonly sock: socket.TLSSocket;
  private readonly opts: socket.TLSSecureOptions;
  private onMessage: ((bytes: Uint8Array) => void) | undefined = undefined;
  private onError: ((code: string) => void) | undefined = undefined;
  private onClose: (() => void) | undefined = undefined;
  private registered: boolean = false;
  private errorEvents: number = 0;          // diagnostics only (no content): how many native error events, and how many carried no numeric code (F10)
  private errorEventsNoCode: number = 0;
  constructor(ca: string, clientCert: string, clientKey: string) {
    this.opts = { ca: ca, cert: clientCert, key: clientKey, protocols: [socket.Protocol.TLSv13], isBidirectionalAuthentication: true };
    this.sock = socket.constructTLSSocketInstance();
  }
  private checkpoint(authorized?: () => boolean): void { if (authorized !== undefined && !authorized()) { throw new Error('operation cancelled'); } }
  async connect(address: string, port: number, timeoutMs: number, authorized?: () => boolean): Promise<void> {
    this.checkpoint(authorized);
    await this.sock.bind({ address: '0.0.0.0', port: 0, family: 1 });
    this.checkpoint(authorized);
    this.register();   // the platform delivers events only for listeners registered after bind (measured: E-B first live run)
    this.checkpoint(authorized);
    await this.sock.connect({ address: { address: address, port: port, family: 1 }, secureOptions: this.opts, ALPNProtocols: ['bep/1.0'], skipRemoteValidation: false, timeout: timeoutMs });
  }
  async protocol(): Promise<string> { return await this.sock.getProtocol(); }
  async remoteCertificateDer(authorized?: () => boolean): Promise<Uint8Array> {
    this.checkpoint(authorized);
    const blob: cert.EncodingBlob = await this.sock.getRemoteCertificate();
    this.checkpoint(authorized);
    const x: cert.X509Cert = await cert.createX509Cert(blob);
    this.checkpoint(authorized);
    const der: cert.EncodingBlob = await x.getEncoded();
    this.checkpoint(authorized);
    return new Uint8Array(der.data);
  }
  send(bytes: Uint8Array): Promise<void> {
    const copy: ArrayBuffer = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
    return this.sock.send(copy).then((): void => { }, (e: BusinessError): void => { throw new Error('code=' + String(e.code)); });
  }
  async close(): Promise<void> { await this.sock.close(); }
  setHandlers(onMessage: (bytes: Uint8Array) => void, onError: (code: string) => void, onClose: () => void): void {
    this.onMessage = onMessage; this.onError = onError; this.onClose = onClose;
  }
  private register(): void {
    if (this.registered) { return; }
    this.registered = true;
    this.sock.on('message', (m: socket.SocketMessageInfo): void => {
      // EB-M08: a message event without its data is never dropped silently (the byte stream would be silently corrupt): it is a
      // malformed native event and ends the connection like an error. The data is recognised by its shape (a numeric byteLength), NOT by
      // `instanceof ArrayBuffer`: the platform's buffer is not an instance of this context's ArrayBuffer (measured: E-C native run
      // live-emu-eb-1.27.2-20261208T210317, every message was refused).
      let bytes: Uint8Array | undefined = undefined;
      try {
        if (m !== undefined && m !== null && m.message !== undefined && m.message !== null && typeof m.message.byteLength === 'number') {
          bytes = new Uint8Array(m.message);
        }
      } catch (e) { bytes = undefined; }
      if (bytes === undefined) { this.reportError(EVENT_MALFORMED); return; }
      try { const f: ((bytes: Uint8Array) => void) | undefined = this.onMessage; if (f !== undefined) { f(bytes); } } catch (e) { }
    });
    this.sock.on('error', (e: BusinessError): void => {
      // EB-M08 (F10): the event may come without a code, without an object at all, or in another shape. Whatever arrives, the owner
      // learns of it as one redacted typed cause; reading the event can never prevent the report.
      let kind: string = EVENT_MALFORMED;
      try { kind = (e === undefined || e === null) ? EVENT_NO_EVENT : nativeErrorKind(e.code); } catch (x) { kind = EVENT_MALFORMED; }
      try { this.errorEvents++; if (kind.indexOf('code=') !== 0) { this.errorEventsNoCode++; } } catch (x) { }
      this.reportError(kind);
    });
    this.sock.on('close', (): void => {
      try { const f: (() => void) | undefined = this.onClose; if (f !== undefined) { f(); } } catch (x) { }
    });
  }
  private reportError(kind: string): void {
    try { const f: ((code: string) => void) | undefined = this.onError; if (f !== undefined) { f(kind); } } catch (x) { }
  }
  /** Counts only: 'events=<n> nocode=<n>'. No code values, no messages. */
  errorStats(): string { return 'events=' + this.errorEvents.toString() + ' nocode=' + this.errorEventsNoCode.toString(); }
  clearHandlers(): void {
    this.onMessage = undefined; this.onError = undefined; this.onClose = undefined;
    if (!this.registered) { return; }
    try { this.sock.off('message'); this.sock.off('error'); this.sock.off('close'); } catch (e) { }
  }
}

/** SHA-256 over bytes with the platform crypto (the digest the pin is compared with). */
export async function nativeSha256(data: Uint8Array, authorized?: () => boolean): Promise<Uint8Array> {
  if (authorized !== undefined && !authorized()) { throw new Error('operation cancelled'); }
  const md: cryptoFramework.Md = cryptoFramework.createMd('SHA256');
  await md.update({ data: data });
  if (authorized !== undefined && !authorized()) { throw new Error('operation cancelled'); }
  const d: cryptoFramework.DataBlob = await md.digest();
  if (authorized !== undefined && !authorized()) { throw new Error('operation cancelled'); }
  return new Uint8Array(d.data);
}
