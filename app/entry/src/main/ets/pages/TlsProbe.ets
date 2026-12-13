import { common } from '@kit.AbilityKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { socket } from '@kit.NetworkKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { cert } from '@kit.DeviceCertificateKit';

@Component
export struct TlsProbe {
  @State status: string = 'H006: ready';
  @State busy: boolean = false;
  private async raw(name: string): Promise<Uint8Array> {
    const ctx = this.getUIContext().getHostContext() as common.UIAbilityContext;
    return await ctx.resourceManager.getRawFileContent('h006-test/' + name);
  }
  private async pem(name: string): Promise<string> {
    const bytes = await this.raw(name);
    let s = '';
    for (let i = 0; i < bytes.length; i++) { s += String.fromCharCode(bytes[i]); }
    return s;
  }
  private async sha(data: Uint8Array): Promise<string> {
    const md = cryptoFramework.createMd('SHA256');
    await md.update({data: data});
    const result = await md.digest();
    let hex = '';
    for (let i = 0; i < result.data.length; i++) { hex += result.data[i].toString(16).padStart(2, '0'); }
    return hex;
  }
  private async test(label: string, port: number, identity: string, expect: string): Promise<boolean> {
    let tls: socket.TLSSocket | undefined = undefined;
    let stage = 'prepare';
    try {
      const ca = await this.pem('trusted.pem');
      const pin = await this.sha(await this.raw('server.der'));
      const opts: socket.TLSSecureOptions = {ca: ca, protocols: [socket.Protocol.TLSv12, socket.Protocol.TLSv13], isBidirectionalAuthentication: true};
      if (identity !== 'none') {
        opts.cert = await this.pem(identity + '.pem');
        opts.key = await this.pem(identity + '.key');
      }
      tls = socket.constructTLSSocketInstance();
      const received = new Uint8Array(65536);
      let count = 0;
      let error = '';
      stage = 'bind';
      await tls.bind({address:'0.0.0.0',port:0,family:1});
      stage = 'handshake';
      await tls.connect({address:{address:'10.0.2.2',port:port,family:1},secureOptions:opts,skipRemoteValidation:false,timeout:5000});
      tls.on('message', (message: socket.SocketMessageInfo) => {
        const chunk = new Uint8Array(message.message);
        if (count + chunk.length > received.length) { error = 'excess data'; return; }
        received.set(chunk, count);
        count += chunk.length;
      });
      tls.on('error', (e: BusinessError) => { error = e.code + ' ' + e.message; });
      stage = 'peer-pin';
      const remote: cert.EncodingBlob = await tls.getRemoteCertificate();
      const x509 = await cert.createX509Cert(remote);
      const encoded = await x509.getEncoded();
      const actualPin = await this.sha(encoded.data);
      if (actualPin !== pin) {
        console.info('H006_CASE ' + label + ' PIN_REJECT');
        return expect === 'pin';
      }
      stage = 'protocol';
      const protocol: string = await tls.getProtocol();
      console.info('H006_STAGE ' + label + ' protocol=' + protocol);
      stage = 'transfer';
      const payload = new Uint8Array(65536);
      for (let i = 0; i < payload.length; i++) { payload[i] = (i * 31 + 7) & 255; }
      console.info('H006_STAGE ' + label + ' sending');
      await tls.send(payload.buffer);
      console.info('H006_STAGE ' + label + ' sent');
      const start = Date.now();
      while (count < payload.length && error === '' && Date.now() - start < 8000) {
        await new Promise<void>((resolve) => { setTimeout(() => { resolve(); }, 10); });
      }
      if (error !== '' || count !== payload.length) { throw new Error('incomplete echo: ' + count.toString() + ' ' + error); }
      console.info('H006_STAGE ' + label + ' received=' + count.toString());
      if (await this.sha(payload) !== await this.sha(received)) { throw new Error('SHA256 mismatch'); }
      console.info('H006_CASE ' + label + ' ECHO_OK protocol=' + protocol + ' sha256=' + await this.sha(received));
      return expect === 'pass';
    } catch (e) {
      const err = e as BusinessError;
      console.info('H006_CASE ' + label + ' ERROR stage=' + stage + ' code=' + (err.code ?? 0).toString() + ' ' + err.message);
      return false;
    } finally { if (tls !== undefined) { try { await tls.close(); } catch (_) {} } }
  }
  private async run(): Promise<void> {
    if (this.busy) { return; }
    this.busy = true;
    try {
      this.status = 'H006: trusted peer';
      const valid = await this.test('trusted',18776,'client','pass');
      if (!valid) { this.status = 'H006: trusted connection failed; inspect log'; return; }
      this.status = 'H006: rejection controls';
      await this.test('rogue-server',18777,'client','reject');
      const pin = await this.test('wrong-server',18778,'client','pin');
      await this.test('no-client-cert',18776,'none','reject');
      await this.test('rogue-client',18776,'rogue-client','reject');
      this.status = 'H006: trusted echo OK; wrong peer pin=' + pin.toString() + '; inspect controls';
      console.info('H006_DONE trusted=' + valid.toString() + ' wrong_pin=' + pin.toString());
    } finally { this.busy = false; }
  }
  build() {
    Column({space:12}) {
      Text(this.status).fontSize(16)
      Button('Run H006 TLS test').enabled(!this.busy).onClick(() => { this.run(); })
    }.padding(12)
  }
}
