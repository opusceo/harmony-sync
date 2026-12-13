import { common } from '@kit.AbilityKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { socket } from '@kit.NetworkKit';
import { fileIo } from '@kit.CoreFileKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';

@Component
export struct NetworkProbe {
  @State status: string = 'H005: ready';
  @State busy: boolean = false;
  private readonly payloadSize: number = 262144;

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

  private async run(): Promise<void> {
    if (this.busy) { return; }
    this.busy = true;
    const tcp: socket.TCPSocket = socket.constructTCPSocketInstance();
    let stage = 'prepare';
    let dir = '';
    let connected = false;
    try {
      const ctx = this.getUIContext().getHostContext() as common.UIAbilityContext;
      dir = ctx.filesDir + '/h005-' + Date.now().toString();
      await fileIo.mkdir(dir);
      const original = new ArrayBuffer(this.payloadSize);
      const bytes = new Uint8Array(original);
      for (let i = 0; i < bytes.length; i++) { bytes[i] = (i * 31 + 7) & 255; }
      const outbound = await this.fileRoundtrip(dir + '/out.bin', original);
      const expected = await this.sha(original);
      if (await this.sha(outbound) !== expected) { throw new Error('local hash mismatch'); }

      const incoming = new ArrayBuffer(this.payloadSize);
      const dest = new Uint8Array(incoming);
      let received = 0;
      let failed = '';
      tcp.on('message', (message: socket.SocketMessageInfo) => {
        const chunk = new Uint8Array(message.message);
        if (received + chunk.length > dest.length) { failed = 'excess data'; return; }
        dest.set(chunk, received);
        received += chunk.length;
      });
      tcp.on('error', (error: BusinessError) => { failed = error.code + ' ' + error.message; });

      stage = 'connect';
      this.status = 'H005: connecting';
      await tcp.bind({ address: '0.0.0.0', port: 0, family: 1 });
      await tcp.connect({ address: { address: '10.0.2.2', port: 18765, family: 1 }, timeout: 5000 });
      connected = true;
      stage = 'transfer';
      const started = Date.now();
      await tcp.send({ data: outbound });
      while (received < this.payloadSize && failed === '' && Date.now() - started < 15000) {
        await new Promise<void>((resolve) => { setTimeout(() => { resolve(); }, 20); });
      }
      const elapsed = Date.now() - started;
      if (failed !== '' || received !== this.payloadSize) {
        throw new Error('received=' + received.toString() + ' ' + failed);
      }
      stage = 'verify';
      const inbound = await this.fileRoundtrip(dir + '/in.bin', incoming);
      const actual = await this.sha(inbound);
      if (actual !== expected) { throw new Error('SHA256 mismatch'); }
      console.info('H005_RESULT bytes=' + received.toString() + ' ms=' + elapsed.toString() + ' sha256=' + actual);
      this.status = 'H005: TCP + SHA256 OK; 256 KiB each way; ' + elapsed.toString() + ' ms';
      stage = 'cleanup';
      await fileIo.unlink(dir + '/out.bin');
      await fileIo.unlink(dir + '/in.bin');
      await fileIo.rmdir(dir);
    } catch (e) {
      const error = e as BusinessError;
      this.status = 'H005 ' + stage + ': ' + (error.code ?? 0).toString() + ' ' + error.message;
      console.error(this.status);
    } finally {
      if (connected) { try { await tcp.close(); } catch (_) {} }
      this.busy = false;
    }
  }

  build() {
    Column({ space: 10 }) {
      Text(this.status).fontSize(16)
      Button('Run H005 TCP test').enabled(!this.busy).onClick(() => { this.run(); })
    }.padding(12)
  }
}
