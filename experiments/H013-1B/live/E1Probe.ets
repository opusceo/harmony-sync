import { hilog } from '@kit.PerformanceAnalysisKit';
import { common } from '@kit.AbilityKit';
import { fileIo } from '@kit.CoreFileKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import {
  SyncSession, SyncConfig, FileIndex, SyncResult, SessionDiagnostics, FetchOutcome, IdentityStore, IdentityLoad, PeerStore,
  composeConfig, ConfigResult, NativeTextFile, nativeCertDigest, nativeGenerateIdentity, nativeCheckIdentity, fetchPeerCertificatePem, hex
} from '@harmonysync/core';

// H013.1b live probe E1 / E2 / E3: the PRODUCTION SyncSession (identity and pin from the production stores) against a real Syncthing in its
// default configuration (our device has no compression attribute). Launch 1 creates the identity; the host teaches Syncthing the device ID.
// Launch 2 pairs, scans, fetches two files (hash read back from disk), and tries a file that is not in the index.
// The same page runs against the unmodified core (E1, E2) and against a temporary overlay that sends one empty Index (E3, positive control).
const TAG: string = 'H0131bE1';
function out(s: string): void { hilog.info(0x0131, TAG, '%{public}s', s); }

@Component
export struct E1Probe {
  @State status: string = 'E1: ready';
  private dir: string = '';
  private fails: number = 0;

  private check(name: string, cond: boolean, detail: string = ''): void {
    if (!cond) { this.fails++; }
    out('CHECK ' + name + ' ' + (cond ? 'ok' : 'FAIL ' + detail));
  }
  private async raw(name: string): Promise<string> {
    const ctx = this.getUIContext().getHostContext() as common.UIAbilityContext;
    const bytes: Uint8Array = await ctx.resourceManager.getRawFileContent('h0131b/' + name);
    let s: string = '';
    for (let i = 0; i < bytes.length; i++) { s += String.fromCharCode(bytes[i]); }
    return s.trim();
  }
  private async readback(r: SyncResult): Promise<string> {
    const fd = await fileIo.open(r.path, fileIo.OpenMode.READ_ONLY | fileIo.OpenMode.NOFOLLOW);
    try {
      const st = await fileIo.stat(fd.fd);
      if (!st.isFile() || st.size.toString() !== r.size) { throw new Error('readback size'); }
      const md = cryptoFramework.createMd('SHA256');
      let pos: number = 0;
      while (pos < st.size) {
        const buf: ArrayBuffer = new ArrayBuffer(Math.min(65536, st.size - pos));
        const n: number = await fileIo.read(fd.fd, buf, { offset: pos });
        if (n <= 0 || n > buf.byteLength) { throw new Error('readback short'); }
        await md.update({ data: new Uint8Array(buf, 0, n) });
        pos += n;
      }
      const d = await md.digest();
      return hex(d.data);
    } finally { await fileIo.close(fd); }
  }
  private diag(s: SyncSession): string {
    const d: SessionDiagnostics = s.diagnostics();
    return 'unsupported=' + d.unsupportedEntries.toString() + ' viewComplete=' + d.viewComplete.toString() + ' restart=' + d.restartRequired.toString() + ' issues=' + d.issues.length.toString();
  }

  private async launch1(): Promise<void> {
    const ids: IdentityStore = new IdentityStore(new NativeTextFile(this.dir, 'identity.json'), nativeCertDigest, nativeCheckIdentity, nativeGenerateIdentity);
    const a: IdentityLoad = await ids.ensure();
    this.check('l1_identity_ready', a.state === 'READY' && a.identity !== undefined, a.reason);
    if (a.identity !== undefined) { out('IDENTITY deviceId=' + a.identity.deviceId); }
  }

  private async launch2(): Promise<void> {
    const ids: IdentityStore = new IdentityStore(new NativeTextFile(this.dir, 'identity.json'), nativeCertDigest, nativeCheckIdentity, nativeGenerateIdentity);
    const peers: PeerStore = new PeerStore(new NativeTextFile(this.dir, 'peer.json'), nativeCertDigest);
    const me: IdentityLoad = await ids.load();
    this.check('l2_identity_persisted', me.state === 'READY' && me.identity !== undefined, me.state);
    if (me.identity === undefined) { return; }
    const idA: string = await this.raw('idA.txt');
    const portA: number = Number(await this.raw('portA.txt'));
    await peers.pair({ deviceId: idA, address: '10.0.2.2', port: portA, folder: 'x5', name: 'syncthing-a', certPem: '' });
    const certA: string = await fetchPeerCertificatePem('10.0.2.2', portA, me.identity.certPem, me.identity.keyPem);
    await peers.storeCertificate(certA);
    const c: ConfigResult = await composeConfig(ids, peers, 'h0131b-phone');
    this.check('l2_config_ok', c.config !== undefined && c.code === '', c.code);
    if (c.config === undefined) { return; }
    const cfg: SyncConfig = c.config;

    // E1.a / M02: scan twice on two connections; names and sequences must be identical and complete
    for (let round = 1; round <= 2; round++) {
      const scanner: SyncSession = new SyncSession(cfg);
      try {
        const idx: FileIndex = await scanner.scan();
        const items: string[] = [];
        for (let i = 0; i < idx.files.length; i++) { items.push(idx.files[i].name + ':' + idx.files[i].sequence); }
        items.sort();
        out('SCAN' + round.toString() + ' files=' + idx.files.length.toString() + ' seqs=' + items.join(',') + ' status=' + scanner.status() + ' ' + this.diag(scanner));
        this.check('l2_scan' + round.toString() + '_ok', idx.files.length >= 2, scanner.status());
      } catch (e) {
        this.check('l2_scan' + round.toString() + '_ok', false, String((e as Error).message).substring(0, 100) + ' phase=' + scanner.failedPhase());
      }
    }

    // E1.b: fetch each file in its own (single-use) session; the hash is read back from disk
    const files: string[] = ['x5-file.dat', 'e1-multi.bin'];
    const stamp: string = Date.now().toString();
    for (let i = 0; i < files.length; i++) {
      const s: SyncSession = new SyncSession(cfg);
      const tx: string = 'h011-e1-' + stamp + '-' + i.toString();
      try {
        const t = await s.fetch(this.dir, tx, files[i]);
        if (t.outcome === FetchOutcome.Committed && t.result !== undefined) {
          const r: SyncResult = t.result;
          const back: string = await this.readback(r);
          out('FILE name=' + r.name + ' size=' + r.size + ' sha256=' + r.sha256 + ' readback=' + back + ' blocks=' + r.blocks.toString() +
            ' network=' + r.networkBytes.toString() + ' status=' + s.status() + ' terminal=' + t.outcome + ' diskCommitted=' + t.diskCommitted.toString() +
            ' restartRequired=' + t.restartRequired.toString() + ' ' + this.diag(s));
        } else {
          out('FILE_FAILED name=' + files[i] + ' terminal=' + t.outcome + ' phase=' + t.phase + ' msg=' + String(t.cause === undefined ? '' : t.cause.message).substring(0, 100));
        }
      } catch (e) {
        out('FILE_ERROR name=' + files[i] + ' msg=' + String((e as Error).message).substring(0, 100));
      }
    }

    // E1.c: a name the peer never indexed must end in a failed terminal state without creating anything
    const miss: SyncSession = new SyncSession(cfg);
    const mtx: string = 'h011-e1-' + stamp + '-absent';
    const t2 = await miss.fetch(this.dir, mtx, 'absent.bin');
    out('ABSENT terminal=' + t2.outcome + ' status=' + miss.status() + ' dir_created=' + fileIo.accessSync(this.dir + '/' + mtx).toString() +
      ' msg=' + String(t2.cause === undefined ? '' : t2.cause.message).substring(0, 60) + ' restartRequired=' + t2.restartRequired.toString());
  }

  private async run(): Promise<void> {
    const ctx = this.getUIContext().getHostContext() as common.UIAbilityContext;
    this.dir = ctx.filesDir + '/e1';
    if (!fileIo.accessSync(this.dir)) { fileIo.mkdirSync(this.dir); }
    const counter: NativeTextFile = new NativeTextFile(this.dir, 'runs.txt');
    const prev: string | undefined = await counter.read();
    const n: number = (prev === undefined ? 0 : Number(prev)) + 1;
    await counter.write(n.toString());
    out('START run=' + n.toString());
    if (n === 1) { await this.launch1(); } else { await this.launch2(); }
    out('DONE run=' + n.toString() + ' fails=' + this.fails.toString());
    this.status = 'E1 run ' + n.toString() + ' done';
  }
  aboutToAppear(): void { this.run().catch((e: Error) => { out('FATAL ' + String(e.message).substring(0, 120)); }); }
  build() { Text(this.status).fontSize(16) }
}
