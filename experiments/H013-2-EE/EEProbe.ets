import { hilog } from '@kit.PerformanceAnalysisKit';
import { common } from '@kit.AbilityKit';
import { fileIo } from '@kit.CoreFileKit';
import {
  TlsPort, NativeTlsPort, nativeSha256, unhex, NativeTextFile, MonoClock, monotonicClock, EeExecutor, EePlatform, EeStep, parsePlan
} from '@harmonysync/core';

// H013.2 E-E (lab probe, NOT production; scratch bundle org.harmonysync.h017lab only). One launch executes one plan (rawfile
// ee/plan-<n>.txt, n = launch number in this installation) with the shared lab executor EeLab (production Responder, labRun: true)
// against: 'peer' = a real Syncthing on the host, 'relay' = the host TCP relay in front of it (E-E4A), 'synthetic' = the host BEP peer
// with a scripted request sequence (E-E5). Expectations are fixed in run_ee.py / ACCEPTANCE-E-E.md before the run.
// The journal (filesDir/ee-journal/journal-<n>.txt) is read by the host as root; the host supervisor has a hard cap per launch.
const TAG: string = 'H013EE';
let journalFd: number = -1;
let seq: number = 0;
const clock: MonoClock = monotonicClock();
function out(s: string): void {
  seq++;
  const line: string = 'q=' + seq.toString() + ' t=' + Date.now().toString() + ' m=' + Math.round(clock.now()).toString() + ' ' + s;
  hilog.info(0x0131, TAG, '%{public}s', line);
  if (journalFd >= 0) { try { fileIo.writeSync(journalFd, line + '\n'); } catch (e) { } }
}

class ProbeTarget {
  ca: string = '';
  pin: Uint8Array = new Uint8Array(0);
  port: number = 0;
}

class ProbePlatform implements EePlatform {
  ctx: common.UIAbilityContext;
  localDevice: Uint8Array;
  folderId: string;
  private targets: Map<string, ProbeTarget>;
  private certPem: string;
  private keyPem: string;
  constructor(ctx: common.UIAbilityContext, local: Uint8Array, folderId: string, targets: Map<string, ProbeTarget>, certPem: string, keyPem: string) {
    this.ctx = ctx; this.localDevice = local; this.folderId = folderId; this.targets = targets; this.certPem = certPem; this.keyPem = keyPem;
  }
  private t(name: string): ProbeTarget {
    const x: ProbeTarget | undefined = this.targets.get(name);
    if (x === undefined) { throw new Error('unknown target'); }
    return x;
  }
  portFor(target: string): TlsPort { return new NativeTlsPort(this.t(target).ca, this.certPem, this.keyPem); }
  addressOf(target: string): string { return '10.0.2.2'; }
  portOf(target: string): number { return this.t(target).port; }
  pinOf(target: string): Uint8Array { return this.t(target).pin; }
  sha256(data: Uint8Array): Promise<Uint8Array> { return nativeSha256(data); }
  out(line: string): void { out(line); }
  sleep(ms: number): Promise<void> { return new Promise<void>((resolve): void => { setTimeout((): void => { resolve(); }, ms); }); }
}

@Component
export struct EEProbe {
  @State status: string = 'E-E: ready';
  private hb: number = 0;
  private timer: number = -1;

  private async raw(name: string): Promise<string> {
    const ctx = this.getUIContext().getHostContext() as common.UIAbilityContext;
    const bytes: Uint8Array = await ctx.resourceManager.getRawFileContent('ee/' + name);
    let s: string = '';
    for (let i = 0; i < bytes.length; i++) { s += String.fromCharCode(bytes[i]); }
    return s.trim();
  }

  private async target(name: string, portName: string, caName: string, pinName: string): Promise<ProbeTarget> {
    const t: ProbeTarget = new ProbeTarget();
    t.ca = await this.raw(caName); t.pin = unhex(await this.raw(pinName)); t.port = Number(await this.raw(portName));
    return t;
  }

  private async run(): Promise<void> {
    const ctx = this.getUIContext().getHostContext() as common.UIAbilityContext;
    const dir: string = ctx.filesDir + '/ee-journal';
    if (!fileIo.accessSync(dir)) { fileIo.mkdirSync(dir); }
    const counter: NativeTextFile = new NativeTextFile(dir, 'launches.txt');
    const prev: string | undefined = await counter.read();
    const n: number = (prev === undefined ? 0 : Number(prev)) + 1;
    await counter.write(n.toString());
    const jf = fileIo.openSync(dir + '/journal-' + n.toString() + '.txt', fileIo.OpenMode.CREATE | fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.APPEND);
    journalFd = jf.fd;
    out('START run=' + n.toString());
    this.timer = setInterval((): void => { this.hb++; out('HB hb=' + this.hb.toString()); }, 1000);
    let okRun: boolean = false;
    try {
      const planText: string = await this.raw('plan-' + n.toString() + '.txt');
      const steps: EeStep[] = parsePlan(planText);
      const targets: Map<string, ProbeTarget> = new Map<string, ProbeTarget>();
      targets.set('peer', await this.target('peer', 'port-peer.txt', 'ca-peer.pem', 'pin-peer.hex'));
      targets.set('relay', await this.target('relay', 'port-relay.txt', 'ca-peer.pem', 'pin-peer.hex'));
      targets.set('synthetic', await this.target('synthetic', 'port-syn.txt', 'ca-syn.pem', 'pin-syn.hex'));
      const platform: ProbePlatform = new ProbePlatform(ctx, unhex(await this.raw('local.hex')), await this.raw('folder.txt'), targets,
        await this.raw('client.pem'), await this.raw('client.key'));
      okRun = await new EeExecutor(platform).run(steps);
    } catch (e) {
      out('FATAL ' + String((e as Error).message).replace(/[^A-Za-z0-9 _.:=-]/g, '?').substring(0, 120));
    }
    this.status = 'E-E: done ok=' + (okRun ? '1' : '0');
    out('DONE run=' + n.toString() + ' ok=' + (okRun ? '1' : '0'));
    clearInterval(this.timer);
    try { fileIo.closeSync(journalFd); } catch (e) { }
    journalFd = -1;
  }

  aboutToAppear(): void { this.run().catch((e: Error) => { out('FATAL ' + String(e.message).substring(0, 120)); }); }

  build() {
    Column() { Text(this.status).fontSize(14) }.width('100%').height('100%')
  }
}
