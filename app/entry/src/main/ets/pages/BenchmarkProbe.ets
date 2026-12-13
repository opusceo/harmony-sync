import { common } from '@kit.AbilityKit';
import { BusinessError, systemDateTime } from '@kit.BasicServicesKit';
import { socket } from '@kit.NetworkKit';
import { fileIo } from '@kit.CoreFileKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';

@Component
export struct BenchmarkProbe {
  @State status: string = 'H005.5b: ready';
  @State busy: boolean = false;
  private now(): number {
    return systemDateTime.getUptime(systemDateTime.TimeType.ACTIVE, true) / 1000000;
  }
  private async sha(data: ArrayBuffer): Promise<string> {
    const md = cryptoFramework.createMd('SHA256');
    await md.update({ data: new Uint8Array(data) });
    const result = await md.digest();
    let hex = '';
    for (let i = 0; i < result.data.length; i++) {
      hex += result.data[i].toString(16).padStart(2, '0');
    }
    return hex;
  }
  private async fileRoundtrip(path: string, data: ArrayBuffer): Promise<ArrayBuffer> {
    const f = await fileIo.open(path, fileIo.OpenMode.CREATE | fileIo.OpenMode.READ_WRITE);
    try {
      const n = await fileIo.write(f.fd, data);
      if (n !== data.byteLength) { throw new Error('short write'); }
      const result = new ArrayBuffer(data.byteLength);
      const read = await fileIo.read(f.fd, result, { offset: 0 });
      if (read !== data.byteLength) { throw new Error('short read'); }
      return result;
    } finally { await fileIo.close(f); }
  }
  private async sample(dir: string, n: number, seq: number): Promise<void> {
    const tcp: socket.TCPSocket = socket.constructTCPSocketInstance();
    const outPath = dir + '/out-' + seq.toString() + '.bin';
    const inPath = dir + '/in-' + seq.toString() + '.bin';
    let bound = false;
    let stage = 'prepare';
    const totalStart = this.now();
    try {
      const original = new ArrayBuffer(n);
      const bytes = new Uint8Array(original);
      for (let i = 0; i < n; i++) { bytes[i] = (i * 31 + 7 + seq) & 255; }
      const outbound = await this.fileRoundtrip(outPath, original);
      const expected = await this.sha(original);
      if (await this.sha(outbound) !== expected) { throw new Error('local hash mismatch'); }
      const incoming = new ArrayBuffer(n);
      const dest = new Uint8Array(incoming);
      let received = 0;
      let failed = '';
      let finished = 0;
      tcp.on('message', (message: socket.SocketMessageInfo) => {
        const chunk = new Uint8Array(message.message);
        if (received + chunk.length > n) { failed = 'excess data'; return; }
        dest.set(chunk, received);
        received += chunk.length;
        if (received === n) { finished = this.now(); }
      });
      tcp.on('error', (error: BusinessError) => { failed = error.code + ' ' + error.message; });
      stage = 'connect';
      const connectStart = this.now();
      await tcp.bind({ address: '0.0.0.0', port: 0, family: 1 });
      bound = true;
      await tcp.connect({ address: { address: '10.0.2.2', port: 18765, family: 1 }, timeout: 5000 });
      const connectMs = this.now() - connectStart;
      stage = 'transfer';
      const started = this.now();
      for (let offset = 0; offset < n; offset += 65536) {
        await tcp.send({ data: outbound.slice(offset, Math.min(n, offset + 65536)) });
      }
      while (received < n && failed === '' && this.now() - started < 15000) {
        await new Promise<void>((resolve) => { setTimeout(() => { resolve(); }, 5); });
      }
      if (failed !== '' || received !== n || finished <= started) {
        throw new Error('received=' + received.toString() + ' ' + failed);
      }
      const elapsed = finished - started;
      stage = 'verify';
      const inbound = await this.fileRoundtrip(inPath, incoming);
      const actual = await this.sha(inbound);
      if (actual !== expected) { throw new Error('SHA256 mismatch'); }
      const totalMs = this.now() - totalStart;
      console.info('H005B_SAMPLE seq=' + seq.toString() + ' bytes=' + n.toString() +
        ' transfer_ms=' + elapsed.toFixed(3) + ' connect_ms=' + connectMs.toFixed(3) +
        ' total_ms=' + totalMs.toFixed(3) + ' sha256=' + actual);
    } catch (e) {
      const err = e as BusinessError;
      console.error('H005B_FAIL seq=' + seq.toString() + ' stage=' + stage + ' ' + err.message);
      throw new Error(stage + ': ' + err.message);
    } finally {
      if (bound) { try { await tcp.close(); } catch (_) {} }
      try { await fileIo.unlink(outPath); } catch (_) {}
      try { await fileIo.unlink(inPath); } catch (_) {}
    }
  }
  private async run(): Promise<void> {
    if (this.busy) { return; }
    this.busy = true;
    const sizes: number[] = [4096, 262144, 1048576, 4194304];
    let dir = '';
    let done = 0;
    try {
      const ctx = this.getUIContext().getHostContext() as common.UIAbilityContext;
      dir = ctx.filesDir + '/h005b-' + Date.now().toString();
      await fileIo.mkdir(dir);
      console.info('H005B_START planned=84');
      for (let round = 0; round < 21; round++) {
        for (let j = 0; j < sizes.length; j++) {
          const seq = round * sizes.length + j;
          this.status = 'H005.5b: ' + done.toString() + '/84; ' + sizes[j].toString() + ' B';
          await this.sample(dir, sizes[j], seq);
          done++;
        }
      }
      await fileIo.rmdir(dir);
      console.info('H005B_DONE completed=' + done.toString());
      this.status = 'H005.5b: 84/84 SHA256 OK';
    } catch (e) {
      const error = e as BusinessError;
      this.status = 'H005.5b stopped at ' + done.toString() + '/84: ' + error.message;
      console.error(this.status);
      if (dir !== '') { try { await fileIo.rmdir(dir); } catch (_) {} }
    } finally { this.busy = false; }
  }
  build() {
    Column({ space: 10 }) {
      Text(this.status).fontSize(16)
      Button('Run H005 benchmark').enabled(!this.busy).onClick(() => { this.run(); })
    }.padding(12)
  }
}
