import { hilog } from '@kit.PerformanceAnalysisKit';
import { common } from '@kit.AbilityKit';
import { fileIo } from '@kit.CoreFileKit';
import { socket } from '@kit.NetworkKit';
import { cert } from '@kit.DeviceCertificateKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import {
  PeerLink, PeerLinkError, PeerClosedError, LinkTransport, Hello, hex, unhex, PinnedTlsTransport, PinnedOpenError, NativeTlsPort, nativeSha256,
  IdentityStore, IdentityLoad, NativeTextFile, nativeCertDigest, nativeGenerateIdentity, nativeCheckIdentity
} from '@harmonysync/core';

// H013.2-TIMING-01 lab probe (NOT production). One launch runs one block of the plan (rawfile h0131b/plan.txt, line n = launch n).
// Independent channels, written every second into a journal file in the sandbox (read by the host as root, independent of hilog) and into
// hilog: interval timer (hb), timeout chain (to), microtasks (pr), native async completions (na), the state of the current transport.
// Scenarios V1..V6: see experiments/H013-1B/TIMING-01.md section 4 (pre-registered).
const TAG: string = 'H013T1';
let journalFd: number = -1;
let seq: number = 0;
function stamp(s: string): string { seq++; return 'q=' + seq.toString() + ' t=' + Date.now().toString() + ' ' + s; }
function out(s: string): void {
  const line: string = stamp(s);
  hilog.info(0x0131, TAG, '%{public}s', line);
  if (journalFd >= 0) { try { fileIo.writeSync(journalFd, line + '\n'); } catch (e) { } }
}

class LabTransport implements LinkTransport {
  sock: socket.TLSSocket;
  calls: number = 0;
  settledOk: number = 0;
  settledErr: number = 0;
  constructor(sock: socket.TLSSocket) { this.sock = sock; }
  sendFrame(bytes: Uint8Array): Promise<void> {
    this.calls++;
    const copy: ArrayBuffer = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
    return this.sock.send(copy).then((): void => { this.settledOk++; }, (e: Error): void => { this.settledErr++; throw new Error(String((e as BusinessError).code) + ' ' + String((e as BusinessError).message)); });
  }
}

class LabConn {
  link: PeerLink | undefined = undefined;
  transport: LabTransport | undefined = undefined;
  pending: Uint8Array[] = [];
  closeAt: number = 0;
}

@Component
export struct T1Probe {
  @State status: string = 'T1: ready';
  private dir: string = '';
  private hb: number = 0;
  private to: number = 0;
  private pr: number = 0;
  private na: number = 0;
  private naStarted: number = 0;
  private timer: number = -1;
  private stopped: boolean = false;
  private scenario: string = '-';
  private tls: () => string = (): string => '-';

  private async raw(name: string): Promise<string> {
    const ctx = this.getUIContext().getHostContext() as common.UIAbilityContext;
    const bytes: Uint8Array = await ctx.resourceManager.getRawFileContent('h0131b/' + name);
    let s: string = '';
    for (let i = 0; i < bytes.length; i++) { s += String.fromCharCode(bytes[i]); }
    return s.trim();
  }
  private sleep(ms: number): Promise<void> { return new Promise<void>((resolve): void => { setTimeout((): void => { resolve(); }, ms); }); }
  private hello(): Hello { return { deviceName: 'h013-t1', clientName: 'harmony-sync-native', clientVersion: '0.0.1' }; }
  private codeOf(e: Object): string {
    if (e instanceof PinnedOpenError) { return (e as PinnedOpenError).code; }
    if (e instanceof PeerLinkError) { return (e as PeerLinkError).category + ':' + (e as PeerLinkError).message; }
    if (e instanceof PeerClosedError) { return 'peer_closed:' + (e as PeerClosedError).reason; }
    return 'other:' + String((e as Error).message).substring(0, 60);
  }

  private beat(): void {
    this.hb++;
    const p: Promise<number> = Promise.resolve(1);
    p.then((): void => { this.pr++; });
    this.naStarted++;
    fileIo.stat(this.dir).then((): void => { this.na++; }, (): void => { this.na++; });
    out('HB hb=' + this.hb.toString() + ' to=' + this.to.toString() + ' pr=' + this.pr.toString() + ' na=' + this.na.toString() + '/' + this.naStarted.toString() +
      ' sc=' + this.scenario + ' tls=' + this.tls());
  }
  private chain(): void {
    setTimeout((): void => { if (this.stopped) { return; } this.to++; this.chain(); }, 1000);
  }

  private pinned(ca: string, certPem: string, keyPem: string, pin: Uint8Array): PinnedTlsTransport {
    const t: PinnedTlsTransport = new PinnedTlsTransport(new NativeTlsPort(ca, certPem, keyPem), pin, nativeSha256);
    this.tls = (): string => 'p' + t.pendingNativeOps().toString() + '/l' + t.lateNativeCompletions().toString() + '/w' + t.writes().toString() + '/o' + String(t.closeOutcome());
    return t;
  }

  /** Lab transport, as E4Probe (EA_C): pinned TLS 1.3, the pin checked after the handshake. */
  private async labOpen(c: LabConn, port: number, ca: string, certPem: string, keyPem: string, pin: Uint8Array): Promise<socket.TLSSocket> {
    const opts: socket.TLSSecureOptions = { ca: ca, cert: certPem, key: keyPem, protocols: [socket.Protocol.TLSv13], isBidirectionalAuthentication: true };
    const s: socket.TLSSocket = socket.constructTLSSocketInstance();
    await s.bind({ address: '0.0.0.0', port: 0, family: 1 });
    s.on('message', (m: socket.SocketMessageInfo): void => {
      const bytes: Uint8Array = new Uint8Array(m.message);
      if (c.link === undefined) { c.pending.push(bytes); } else { c.link.push(bytes); }
    });
    s.on('error', (e: BusinessError): void => {
      if (c.closeAt === 0) { c.closeAt = Date.now(); }
      if (c.link !== undefined) { c.link.transportClosed('socket error'); }
    });
    s.on('close', (): void => {
      if (c.closeAt === 0) { c.closeAt = Date.now(); }
      if (c.link !== undefined) { c.link.transportClosed('socket closed'); }
    });
    await s.connect({ address: { address: '10.0.2.2', port: port, family: 1 }, secureOptions: opts, ALPNProtocols: ['bep/1.0'], skipRemoteValidation: false, timeout: 5000 });
    const x = await cert.createX509Cert(await s.getRemoteCertificate());
    const der = await x.getEncoded();
    const md = cryptoFramework.createMd('SHA256');
    await md.update({ data: der.data });
    const d = await md.digest();
    if (hex(d.data) !== hex(pin)) { throw new Error('server certificate rejected'); }
    const t: LabTransport = new LabTransport(s);
    c.transport = t;
    c.link = new PeerLink(t);
    for (let i = 0; i < c.pending.length; i++) { c.link.push(c.pending[i]); }
    c.pending = [];
    return s;
  }

  private async v1(): Promise<string> { await this.sleep(20000); return 'slept=20000'; }

  private async v2(port: number, ca: string, certPem: string, keyPem: string, pin: Uint8Array): Promise<string> {
    const t: PinnedTlsTransport = this.pinned(ca, certPem, keyPem, pin);
    let res: string = 'ok';
    try {
      const link: PeerLink = await t.open('10.0.2.2', port, 5000);
      out('SC phase=opened');
      await link.handshake(this.hello(), 8000);
      for (let i = 0; i < 3; i++) { await link.send(1, new Uint8Array(1024), 5000); }
      out('SC phase=sent');
    } catch (e) { res = this.codeOf(e as Object); }
    const co: string = await t.close();
    return 'res=' + res + ' close=' + co + ' pending=' + t.pendingNativeOps().toString() + ' late=' + t.lateNativeCompletions().toString() + ' writes=' + t.writes().toString();
  }

  /** EA_C replica (lab transport against STALLCLOSE). */
  private async v3(port: number, ca: string, certPem: string, keyPem: string, pin: Uint8Array): Promise<string> {
    const c: LabConn = new LabConn();
    const sock: socket.TLSSocket = await this.labOpen(c, port, ca, certPem, keyPem, pin);
    const link: PeerLink = c.link as PeerLink; const t: LabTransport = c.transport as LabTransport;
    this.tls = (): string => 'c' + t.calls.toString() + '/ok' + t.settledOk.toString() + '/err' + t.settledErr.toString() + '/' + link.status();
    out('SC phase=opened');
    let hs: string = 'ok';
    try { await link.handshake(this.hello(), 8000); } catch (e) { hs = this.codeOf(e as Object); }
    let blocked: Promise<string> | undefined = undefined; let blockedAt: number = -1;
    const body: Uint8Array = new Uint8Array(262144);
    for (let i = 0; i < 400 && blocked === undefined && hs === 'ok'; i++) {
      const p: Promise<string> = link.send(1, body, 60000).then((): string => 'sent', (e: Object): string => this.codeOf(e));
      const first: string = await Promise.race([p, this.sleep(1200).then((): string => 'blocked')]);
      if (first === 'blocked') { blocked = p; blockedAt = i; }
    }
    out('SC phase=blocked at=' + blockedAt.toString());
    let res: string = 'no_block';
    if (blocked !== undefined) { res = await Promise.race([blocked, this.sleep(40000).then((): string => 'still_pending')]); }
    out('SC phase=resolved res=' + res);
    await this.sleep(8000);
    const r: string = 'hs=' + hs + ' blocked_at=' + blockedAt.toString() + ' res=' + res + ' state=' + link.status() + ' close_event=' + (c.closeAt > 0).toString() +
      ' calls=' + t.calls.toString() + ' ok=' + t.settledOk.toString() + ' err=' + t.settledErr.toString() + ' late=' + link.lateCompletions().toString() + ' unsettled=' + link.unsettledWrites().toString();
    await sock.close();
    out('SC phase=socket_closed');
    return r;
  }

  /** EB_H replica (V4: close at once) and V5 (no close until the write completed); V6: EB_H against STALLCLOSE. */
  private async stuck(port: number, ca: string, certPem: string, keyPem: string, pin: Uint8Array, closeAtOnce: boolean): Promise<string> {
    const t: PinnedTlsTransport = this.pinned(ca, certPem, keyPem, pin);
    let hs: string = 'ok'; let stallAt: number = -1; let err: string = 'none'; let co: string = 'none'; let closeMs: number = -1;
    try {
      const link: PeerLink = await t.open('10.0.2.2', port, 5000);
      out('SC phase=opened');
      try { await link.handshake(this.hello(), 8000); } catch (e) { hs = this.codeOf(e as Object); }
      const body: Uint8Array = new Uint8Array(262144);
      if (hs === 'ok') {
        for (let i = 0; i < 400 && stallAt < 0; i++) {
          try { await link.send(1, body, 1500); } catch (e) { stallAt = i; err = this.codeOf(e as Object); }
        }
      }
      out('SC phase=stalled at=' + stallAt.toString() + ' pending=' + t.pendingNativeOps().toString());
      if (closeAtOnce) {
        const tc: number = Date.now(); co = await t.close(); closeMs = Date.now() - tc;
        out('SC phase=close_returned close=' + co + ' ms=' + closeMs.toString());
      }
    } catch (e) { hs = 'open:' + this.codeOf(e as Object); }
    let waited: number = 0;
    while (t.pendingNativeOps() > 0 && waited < 40000) { await this.sleep(500); waited += 500; }
    out('SC phase=wait_end pending=' + t.pendingNativeOps().toString() + ' waited=' + waited.toString());
    if (!closeAtOnce) { const tc: number = Date.now(); co = await t.close(); closeMs = Date.now() - tc; }
    return 'hs=' + hs + ' stall_at=' + stallAt.toString() + ' err=' + err + ' close=' + co + ' close_ms=' + closeMs.toString() + ' uncertain=' + t.isUncertain().toString() +
      ' pending=' + t.pendingNativeOps().toString() + ' late=' + t.lateNativeCompletions().toString() + ' writes=' + t.writes().toString() + ' waited=' + waited.toString();
  }

  private async run(): Promise<void> {
    const ctx = this.getUIContext().getHostContext() as common.UIAbilityContext;
    this.dir = ctx.filesDir + '/t1';
    if (!fileIo.accessSync(this.dir)) { fileIo.mkdirSync(this.dir); }
    const counter: NativeTextFile = new NativeTextFile(this.dir, 'runs.txt');
    const prev: string | undefined = await counter.read();
    const n: number = (prev === undefined ? 0 : Number(prev)) + 1;
    await counter.write(n.toString());
    const jf = fileIo.openSync(this.dir + '/journal-' + n.toString() + '.txt', fileIo.OpenMode.CREATE | fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.APPEND);
    journalFd = jf.fd;
    out('START run=' + n.toString());
    this.timer = setInterval((): void => { this.beat(); }, 1000);
    this.chain();
    const plan: string[] = (await this.raw('plan.txt')).split('\n');
    const block: string = n <= plan.length ? plan[n - 1].trim() : '';
    out('BLOCK run=' + n.toString() + ' plan=' + block);
    const ids: IdentityStore = new IdentityStore(new NativeTextFile(this.dir, 'identity.json'), nativeCertDigest, nativeCheckIdentity, nativeGenerateIdentity);
    const me: IdentityLoad = await ids.ensure();
    if (me.identity === undefined) { out('FATAL identity ' + me.state); return; }
    const certPem: string = me.identity.certPem; const keyPem: string = me.identity.keyPem;
    const ca: string = await this.raw('srv.pem');
    const pin: Uint8Array = unhex(await this.raw('srv.sha256'));
    const drain: number = Number(await this.raw('portDRAIN.txt'));
    const stall: number = Number(await this.raw('portSTALL.txt'));
    const stallClose: number = Number(await this.raw('portSTALLCLOSE.txt'));
    const items: string[] = block.length === 0 ? [] : block.split(',');
    for (const item of items) {
      const parts: string[] = item.trim().split('x');
      const v: string = parts[0]; const reps: number = Number(parts[1]);
      for (let r = 1; r <= reps; r++) {
        this.scenario = v + '.' + r.toString(); this.tls = (): string => '-';
        out('SC begin v=' + v + ' rep=' + r.toString());
        const t0: number = Date.now();
        let res: string = 'unknown';
        try {
          if (v === 'V1') { res = await this.v1(); }
          else if (v === 'V2') { res = await this.v2(drain, ca, certPem, keyPem, pin); }
          else if (v === 'V3') { res = await this.v3(stallClose, ca, certPem, keyPem, pin); }
          else if (v === 'V4') { res = await this.stuck(stall, ca, certPem, keyPem, pin, true); }
          else if (v === 'V5') { res = await this.stuck(stall, ca, certPem, keyPem, pin, false); }
          else if (v === 'V6') { res = await this.stuck(stallClose, ca, certPem, keyPem, pin, true); }
          else { res = 'unknown_variant'; }
        } catch (e) { res = 'exception:' + String((e as Error).message).substring(0, 80); }
        out('SC end v=' + v + ' rep=' + r.toString() + ' ms=' + (Date.now() - t0).toString() + ' ' + res);
        this.scenario = '-'; this.tls = (): string => '-';
        await this.sleep(2500);
      }
    }
    await this.sleep(3000);
    out('DONE run=' + n.toString());
    this.stopped = true;
    clearInterval(this.timer);
    try { fileIo.closeSync(journalFd); } catch (e) { }
    journalFd = -1;
    this.status = 'T1 run ' + n.toString() + ' done';
  }
  aboutToAppear(): void { this.run().catch((e: Error) => { out('FATAL ' + String(e.message).substring(0, 120)); }); }
  // TIMING-01 K (exploratory): a host tap logs POKE from the ArkUI callback and starts one native async operation whose completion is
  // logged too, so a silence can be split into "ArkUI callbacks run / native completions run / only timers stopped".
  private pokes: number = 0;
  build() {
    Text(this.status).fontSize(16).width('100%').height('100%').onClick((): void => {
      this.pokes++;
      const k: number = this.pokes;
      out('POKE k=' + k.toString() + ' hb=' + this.hb.toString() + ' to=' + this.to.toString());
      fileIo.stat(this.dir).then((): void => { out('POKE_NA k=' + k.toString()); }, (): void => { out('POKE_NA k=' + k.toString() + ' err'); });
      Promise.resolve(1).then((): void => { out('POKE_PR k=' + k.toString()); });
      setTimeout((): void => { out('POKE_TO k=' + k.toString()); }, 10);
    })
  }
}
