import { hilog } from '@kit.PerformanceAnalysisKit';
import { common } from '@kit.AbilityKit';
import { fileIo } from '@kit.CoreFileKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import {
  SyncSession, SyncConfig, FileIndex, IdentityStore, IdentityLoad, IdentityRecord, PeerStore, PeerLoad, PeerRejected,
  composeConfig, ConfigResult, NativeTextFile, nativeCertDigest, nativeGenerateIdentity, nativeCheckIdentity,
  fetchPeerCertificatePem, buildCertificate, pem, CertSpec
} from '@harmonysync/core';

// H017 X7: the production identity store, peer store and config composition with the real platform seams, three launches of the
// same app (the process is stopped between them), against a real Syncthing that learns our device ID only after launch 1.
const TAG: string = 'H017X7';
function out(s: string): void { hilog.info(0x0017, TAG, '%{public}s', s); }

@Component
export struct X7Probe {
  @State status: string = 'X7: ready';
  private dir: string = '';
  private fails: number = 0;

  private check(name: string, cond: boolean, detail: string = ''): void {
    if (!cond) { this.fails++; }
    out('CHECK ' + name + ' ' + (cond ? 'ok' : 'FAIL ' + detail));
  }
  private async raw(name: string): Promise<string> {
    const ctx = this.getUIContext().getHostContext() as common.UIAbilityContext;
    const bytes: Uint8Array = await ctx.resourceManager.getRawFileContent('h017-x7/' + name);
    let s: string = '';
    for (let i = 0; i < bytes.length; i++) { s += String.fromCharCode(bytes[i]); }
    return s.trim();
  }
  private identities(): IdentityStore {
    return new IdentityStore(new NativeTextFile(this.dir, 'identity.json'), nativeCertDigest, nativeCheckIdentity, nativeGenerateIdentity);
  }
  private peers(): PeerStore { return new PeerStore(new NativeTextFile(this.dir, 'peer.json'), nativeCertDigest); }

  private async scan(cfg: SyncConfig): Promise<string> {
    const session: SyncSession = new SyncSession(cfg);
    try { const idx: FileIndex = await session.scan(); return 'SCAN_OK files=' + idx.files.length.toString(); }
    catch (e) { return 'SCAN_FAILED phase=' + session.failedPhase() + ' msg=' + String((e as Error).message).substring(0, 110); }
  }
  private async rejection(p: Promise<void>): Promise<string> {
    try { await p; return 'none'; } catch (e) { return e instanceof PeerRejected ? (e as PeerRejected).code : 'other'; }
  }

  private async runOne(n: number): Promise<void> {
    const ids: IdentityStore = this.identities();
    const peers: PeerStore = this.peers();
    const idMemo: NativeTextFile = new NativeTextFile(this.dir, 'id-run1.txt');
    const garbage: string = '{"v":1,"this":"is not a record"}';
    if (n === 1) {
      const e: IdentityLoad = await ids.load();
      this.check('r1_empty', e.state === 'EMPTY');
      const t0: number = Date.now();
      const a: IdentityLoad = await ids.ensure();
      this.check('r1_created', a.state === 'READY' && a.identity !== undefined, a.reason);
      if (a.identity === undefined) { return; }
      out('IDENTITY deviceId=' + a.identity.deviceId + ' ms=' + (Date.now() - t0).toString());
      await idMemo.write(a.identity.deviceId);
      const b: IdentityLoad = await ids.ensure();
      this.check('r1_idempotent', b.identity !== undefined && b.identity.deviceId === a.identity.deviceId);
      this.check('r1_no_tmp', !fileIo.accessSync(this.dir + '/identity.json.tmp'));
      // the platform check judged on its own, with records the store would never have written
      const rec: IdentityRecord = { certPem: a.identity.certPem, keyPem: a.identity.keyPem };
      const other: IdentityRecord = await nativeGenerateIdentity();
      this.check('r1_check_ok', (await nativeCheckIdentity(rec)) === '');
      this.check('r1_key_mismatch', (await nativeCheckIdentity({ certPem: rec.certPem, keyPem: other.keyPem })) === 'IDENTITY_KEY_MISMATCH');
      this.check('r1_bad_key', (await nativeCheckIdentity({ certPem: rec.certPem, keyPem: 'not a key' })) === 'IDENTITY_INVALID');
      this.check('r1_bad_cert', (await nativeCheckIdentity({ certPem: 'not a cert', keyPem: rec.keyPem })) === 'IDENTITY_INVALID');
      const gen = cryptoFramework.createAsyKeyGenerator('ECC256');
      const pair: cryptoFramework.KeyPair = await gen.generateKeyPair();
      const now: number = Date.now();
      const spec: CertSpec = { name: 'syncthing', spki: pair.pubKey.getEncoded().data, serial: (await cryptoFramework.createRandom().generateRandom(16)).data,
        notBeforeMs: now - 3 * 86400000, notAfterMs: now - 86400000 };
      const der: Uint8Array = await buildCertificate(spec, async (tbs: Uint8Array): Promise<Uint8Array> => {
        const s = cryptoFramework.createSign('ECC256|SHA256'); await s.init(pair.priKey); return (await s.sign({ data: tbs })).data; });
      const sec1: Uint8Array = pair.priKey.getEncoded().data;
      this.check('r1_expired', (await nativeCheckIdentity({ certPem: pem('CERTIFICATE', der), keyPem: pem('EC PRIVATE KEY', sec1) })) === 'IDENTITY_EXPIRED');
    } else if (n === 2) {
      const a: IdentityLoad = await ids.load();
      const first: string | undefined = await idMemo.read();
      this.check('r2_same_identity', a.state === 'READY' && a.identity !== undefined && a.identity.deviceId === first, a.reason);
      if (a.identity === undefined) { return; }
      const idA: string = await this.raw('idA.txt');
      const portA: number = Number(await this.raw('portA.txt'));
      const portB: number = Number(await this.raw('portB.txt'));
      this.check('r2_peer_empty', (await peers.load()).state === 'EMPTY');
      this.check('r2_no_config_without_peer', (await composeConfig(ids, peers, 'x7-phone')).code === 'PEER_MISSING');
      await peers.pair({ deviceId: idA, address: '10.0.2.2', port: portA, folder: 'x5', name: 'syncthing-a', certPem: '' });
      this.check('r2_not_enrolled', (await composeConfig(ids, peers, 'x7-phone')).code === 'PEER_NOT_ENROLLED');
      const certB: string = await fetchPeerCertificatePem('10.0.2.2', portB, a.identity.certPem, a.identity.keyPem);
      this.check('r2_foreign_cert_refused', (await this.rejection(peers.storeCertificate(certB))) === 'CERT_MISMATCH');
      this.check('r2_still_not_enrolled', (await composeConfig(ids, peers, 'x7-phone')).code === 'PEER_NOT_ENROLLED');
      const certA: string = await fetchPeerCertificatePem('10.0.2.2', portA, a.identity.certPem, a.identity.keyPem);
      await peers.storeCertificate(certA);
      this.check('r2_enrolled', (await peers.load()).state === 'READY');
      this.check('r2_pair_again_refused', (await this.rejection(peers.pair({ deviceId: idA, address: '10.0.2.2', port: portA, folder: 'x5', name: 'x', certPem: '' }))) === 'PEER_EXISTS');
      const c: ConfigResult = await composeConfig(ids, peers, 'x7-phone');
      this.check('r2_config_ok', c.config !== undefined && c.code === '', c.code);
      if (c.config !== undefined) {
        const s1: string = await this.scan(c.config);
        out('SCAN1 ' + s1);
        this.check('r2_scan_ok', s1.startsWith('SCAN_OK'), s1);
        const s2: string = await this.scan(c.config);
        this.check('r2_second_scan_ok', s2.startsWith('SCAN_OK'), s2);
      }
      // damage both records on disk; the stores must report it and the config must not be composed
      await new NativeTextFile(this.dir, 'peer.json').write(garbage);
      this.check('r2_peer_corruption_detected', (await peers.load()).state === 'CORRUPT' && (await composeConfig(ids, peers, 'x7-phone')).code === 'PEER_CORRUPT');
      await new NativeTextFile(this.dir, 'identity.json').write(garbage);
      this.check('r2_identity_corruption_detected', (await ids.load()).state === 'CORRUPT' && (await composeConfig(ids, peers, 'x7-phone')).code === 'IDENTITY_CORRUPT');
    } else {
      const first: string | undefined = await idMemo.read();
      const a: IdentityLoad = await ids.load();
      this.check('r3_identity_corrupt_persists', a.state === 'CORRUPT' && a.reason === 'IDENTITY_RECORD_INVALID', a.reason);
      const e: IdentityLoad = await ids.ensure();
      const after: string | undefined = await new NativeTextFile(this.dir, 'identity.json').read();
      this.check('r3_no_regeneration', e.state === 'CORRUPT' && after === garbage, e.state);
      const p: PeerLoad = await peers.load();
      this.check('r3_peer_corrupt_persists', p.state === 'CORRUPT');
      this.check('r3_pair_refused_on_corrupt_peer', (await this.rejection(peers.pair({ deviceId: await this.raw('idA.txt'), address: '10.0.2.2', port: 1, folder: 'x5', name: 'x', certPem: '' }))) === 'PEER_EXISTS');
      await ids.clear();
      const b: IdentityLoad = await ids.ensure();
      this.check('r3_new_identity_only_after_clear', b.state === 'READY' && b.identity !== undefined && b.identity.deviceId !== first, b.reason);
      out('IDENTITY_AFTER_CLEAR deviceId=' + (b.identity !== undefined ? b.identity.deviceId : '-'));
      await peers.clear();
      this.check('r3_peer_clear', (await peers.load()).state === 'EMPTY');
    }
  }

  private async run(): Promise<void> {
    const ctx = this.getUIContext().getHostContext() as common.UIAbilityContext;
    this.dir = ctx.filesDir + '/x7';
    if (!fileIo.accessSync(this.dir)) { fileIo.mkdirSync(this.dir); }
    const counter: NativeTextFile = new NativeTextFile(this.dir, 'runs.txt');
    const prev: string | undefined = await counter.read();
    const n: number = (prev === undefined ? 0 : Number(prev)) + 1;
    await counter.write(n.toString());
    out('START run=' + n.toString());
    await this.runOne(n);
    out('DONE run=' + n.toString() + ' fails=' + this.fails.toString());
    this.status = 'X7 run ' + n.toString() + ' done';
  }
  aboutToAppear(): void { this.run().catch((e: Error) => { out('FATAL ' + String(e.message).substring(0, 120)); }); }
  build() { Text(this.status).fontSize(16) }
}
