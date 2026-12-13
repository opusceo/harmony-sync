import { common } from '@kit.AbilityKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { SyncSession, SyncConfig, FileIndex, unhex, hex } from '@harmonysync/core';
import { socket } from '@kit.NetworkKit';
import { cert } from '@kit.DeviceCertificateKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { util } from '@kit.ArkTS';

// H017 X5 (and X3 when run against 2.1.2): the PRODUCTION SyncSession.scan() is pointed at a real Syncthing with a
// pinned peer identity, and every case that must be refused is run next to a positive control. Nothing here
// re-implements the pin; the decision under test is the one in SyncSession.connect().
const TAG: string = 'H017X5';
function out(s: string): void { hilog.info(0x0017, TAG, '%{public}s', s); }

interface Case {
  id: string; why: string; port: string; ca: string; pin: string; client: boolean; expect: string;
}

@Component
export struct X5Probe {
  @State status: string = 'X5: ready';

  private async text(name: string): Promise<string> {
    const ctx = this.getUIContext().getHostContext() as common.UIAbilityContext;
    const bytes: Uint8Array = await ctx.resourceManager.getRawFileContent('h017-x5/' + name);
    let s: string = '';
    for (let i = 0; i < bytes.length; i++) { s += String.fromCharCode(bytes[i]); }
    return s;
  }
  private async oneCase(c: Case): Promise<string> {
    const port: number = Number((await this.text(c.port)).trim());
    const cfg: SyncConfig = {
      address: '10.0.2.2', port: port, folder: 'x5', localName: 'h017-x5-lab', peerName: 'syncthing',
      ca: await this.text(c.ca),
      clientCert: c.client ? await this.text('client.pem') : '',
      clientKey: c.client ? await this.text('client.key') : '',
      localDigest: unhex((await this.text('local.hex')).trim()),
      peerDigest: unhex((await this.text(c.pin)).trim())
    };
    const session: SyncSession = new SyncSession(cfg);
    let verdict: string = '';
    try {
      const index: FileIndex = await session.scan();
      verdict = 'SCAN_OK files=' + index.files.length.toString();
    } catch (e) {
      verdict = 'SCAN_FAILED phase=' + session.failedPhase() + ' msg=' + (e as Error).message.substring(0, 120);
    }
    return verdict;
  }
  // X6 enrollment: the user supplies only a device ID (= SHA-256 of the peer certificate). The TLS stack needs the
  // certificate itself as trust anchor, so the first contact fetches it without validation, accepts it only if its
  // digest equals the device ID, and the pinned scan then runs with it as `ca`.
  private async enroll(portFile: string, pinFile: string): Promise<string> {
    const port: number = Number((await this.text(portFile)).trim());
    const wanted: string = (await this.text(pinFile)).trim();
    const tls: socket.TLSSocket = socket.constructTLSSocketInstance();
    let pemText: string = '';
    let digest: string = '';
    try {
      await tls.bind({ address: '0.0.0.0', port: 0, family: 1 });
      const opts: socket.TLSSecureOptions = {
        protocols: [socket.Protocol.TLSv13], isBidirectionalAuthentication: true,
        cert: await this.text('client.pem'), key: await this.text('client.key')
      };
      await tls.connect({ address: { address: '10.0.2.2', port: port, family: 1 }, secureOptions: opts,
        ALPNProtocols: ['bep/1.0'], skipRemoteValidation: true, timeout: 5000 });
      const blob: cert.EncodingBlob = await tls.getRemoteCertificate();
      const x = await cert.createX509Cert(blob);
      const der: Uint8Array = (await x.getEncoded()).data;
      const md = cryptoFramework.createMd('SHA256');
      await md.update({ data: der });
      digest = hex((await md.digest()).data);
      const b64: string = new util.Base64Helper().encodeToStringSync(der, util.Type.BASIC);
      pemText = '-----BEGIN CERTIFICATE-----\n';
      for (let i = 0; i < b64.length; i += 64) { pemText += b64.substring(i, i + 64) + '\n'; }
      pemText += '-----END CERTIFICATE-----\n';
    } finally {
      try { await tls.close(); } catch (e) { /* decided */ }
    }
    const match: boolean = digest === wanted;
    let scan: string = 'not-run';
    if (match) {
      const port2: number = port;
      const cfg: SyncConfig = {
        address: '10.0.2.2', port: port2, folder: 'x5', localName: 'h017-x5-lab', peerName: 'syncthing', ca: pemText,
        clientCert: await this.text('client.pem'), clientKey: await this.text('client.key'),
        localDigest: unhex((await this.text('local.hex')).trim()), peerDigest: unhex(digest)
      };
      const session: SyncSession = new SyncSession(cfg);
      try { const idx: FileIndex = await session.scan(); scan = 'SCAN_OK files=' + idx.files.length.toString(); }
      catch (e) { scan = 'SCAN_FAILED phase=' + session.failedPhase() + ' msg=' + (e as Error).message.substring(0, 100); }
    }
    return 'ENROLL fetched_digest_matches_device_id=' + match.toString() + ' pem_len=' + pemText.length.toString() + ' scan_with_fetched_cert=' + scan;
  }
  private async run(): Promise<void> {
    out('START');
    const cases: Case[] = [
      { id: 'P', why: 'positive control: pinned peer A, own client identity', port: 'portA.txt', ca: 'caA.pem', pin: 'pinA.hex', client: true, expect: 'ok' },
      { id: 'N1', why: 'TLS passes (ca=A) but the pin is the digest of another certificate', port: 'portA.txt', ca: 'caA.pem', pin: 'pinB.hex', client: true, expect: 'pin' },
      { id: 'N2', why: 'peer certificate changed (server B), client still trusts and pins A', port: 'portB.txt', ca: 'caA.pem', pin: 'pinA.hex', client: true, expect: 'tls' },
      { id: 'N3', why: 'changed peer certificate AND the trust anchor also follows it (ca=B), pin still A', port: 'portB.txt', ca: 'caB.pem', pin: 'pinA.hex', client: true, expect: 'pin' },
      { id: 'N4', why: 'foreign trust anchor (neither A nor B), pin A', port: 'portA.txt', ca: 'wrong.pem', pin: 'pinA.hex', client: true, expect: 'tls' },
      { id: 'N5', why: 'no client certificate, otherwise correct pin', port: 'portA.txt', ca: 'caA.pem', pin: 'pinA.hex', client: false, expect: 'refused' },
      { id: 'P2', why: 'positive control again after the refusals (no state left behind)', port: 'portA.txt', ca: 'caA.pem', pin: 'pinA.hex', client: true, expect: 'ok' }
    ];
    // The changed-certificate case repeated: an earlier run crashed the process in one of about three runs.
    for (let r = 1; r <= 20; r++) {
      cases.push({ id: 'R' + (r < 10 ? '0' : '') + r.toString(), why: 'repeat of N2 (changed peer certificate)', port: 'portB.txt', ca: 'caA.pem', pin: 'pinA.hex', client: true, expect: 'tls' });
    }
    for (let i = 0; i < cases.length; i++) {
      const c: Case = cases[i];
      out('CASE ' + c.id + ' begin expect=' + c.expect + ' why=' + c.why);
      let verdict: string = '';
      try { verdict = await this.oneCase(c); } catch (e) { verdict = 'CASE_ERROR ' + (e as Error).message.substring(0, 120); }
      out('CASE ' + c.id + ' end ' + verdict);
    }
    const enrolls: string[][] = [['E1', 'portA.txt', 'pinA.hex'], ['E2', 'portB.txt', 'pinB.hex'], ['E3', 'portB.txt', 'pinA.hex']];
    for (let i = 0; i < enrolls.length; i++) {
      let verdict: string = '';
      try { verdict = await this.enroll(enrolls[i][1], enrolls[i][2]); } catch (e) { verdict = 'ENROLL_ERROR ' + (e as Error).message.substring(0, 120); }
      out('CASE ' + enrolls[i][0] + ' end ' + verdict);
    }
    out('DONE');
    this.status = 'X5: done';
  }
  aboutToAppear(): void { this.run().catch((e: Error) => { out('FATAL ' + e.message); }); }
  build() { Text(this.status).fontSize(16) }
}
