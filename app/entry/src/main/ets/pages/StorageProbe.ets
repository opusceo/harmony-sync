import { common } from '@kit.AbilityKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { Environment, fileIo, picker } from '@kit.CoreFileKit';

@Component
export struct StorageProbe {
  @State status: string = 'H003: not run';
  @State busy: boolean = false;
  private message(e: BusinessError): string {
    return 'Error ' + e.code + ': ' + e.message;
  }
  private async sandbox(): Promise<void> {
    if (this.busy) { return; }
    this.busy = true;
    try {
      const ctx = this.getUIContext().getHostContext() as common.UIAbilityContext;
      const dir = ctx.filesDir + '/h003-' + Date.now().toString();
      const path = dir + '/probe.txt';
      await fileIo.mkdir(dir);
      const handle = await fileIo.open(path, fileIo.OpenMode.CREATE | fileIo.OpenMode.READ_WRITE);
      try {
        const written = await fileIo.write(handle.fd, 'H003');
        const buf = new ArrayBuffer(4);
        const count = await fileIo.read(handle.fd, buf, { offset: 0 });
        const bytes = new Uint8Array(buf);
        const listed = await fileIo.listFile(dir);
        if (written !== 4 || count !== 4 || bytes[0] !== 72 || bytes[1] !== 48 ||
            bytes[2] !== 48 || bytes[3] !== 51 || listed.indexOf('probe.txt') < 0) {
          this.status = 'Sandbox: unexpected result';
          return;
        }
      } finally {
        await fileIo.close(handle);
      }
      await fileIo.unlink(path);
      await fileIo.rmdir(dir);
      this.status = 'Sandbox: write/read/list/delete OK';
    } catch (e) {
      this.status = 'Sandbox: ' + this.message(e as BusinessError);
    } finally { this.busy = false; }
  }
  private async publicFolder(): Promise<void> {
    if (this.busy) { return; }
    this.busy = true;
    let obtained = false;
    try {
      const dir = Environment.getUserDownloadDir();
      obtained = true;
      const entries = await fileIo.listFile(dir);
      this.status = 'Download: listing OK (' + entries.length.toString() + ')';
    } catch (e) {
      this.status = (obtained ? 'Download list: ' : 'Download obtain: ') + this.message(e as BusinessError);
    } finally { this.busy = false; }
  }
  private async createFile(): Promise<void> {
    if (this.busy) { return; }
    this.busy = true;
    try {
      const ctx = this.getUIContext().getHostContext() as common.UIAbilityContext;
      const name = 'harmony-sync-h003-' + Date.now().toString() + '.txt';
      const opts = new picker.DocumentSaveOptions();
      opts.newFileNames = [name];
      const selected = await new picker.DocumentViewPicker(ctx).save(opts);
      if (selected.length !== 1) { this.status = 'Save cancelled or unavailable'; return; }
      const uri = selected[0];
      if (!decodeURIComponent(uri).endsWith('/' + name)) {
        this.status = 'Save: unexpected file name; no write'; return;
      }
      const handle = await fileIo.open(uri, fileIo.OpenMode.READ_WRITE);
      try {
        const info = await fileIo.stat(handle.fd);
        if (info.size !== 0 || !info.isFile()) { this.status = 'Save: not a new empty file; no write'; return; }
        const count = await fileIo.write(handle.fd, 'Harmony Sync H003 test');
        this.status = 'Save: wrote ' + count.toString() + ' bytes';
      } finally { await fileIo.close(handle); }
    } catch (e) { this.status = 'Save: ' + this.message(e as BusinessError); }
    finally { this.busy = false; }
  }
  build() {
    Column({ space: 6 }) {
      Text(this.status).fontSize(13)
      Button('Sandbox test').enabled(!this.busy).onClick(() => { this.sandbox(); })
      Button('Public Download probe').enabled(!this.busy).onClick(() => { this.publicFolder(); })
      Button('Create test file').enabled(!this.busy).onClick(() => { this.createFile(); })
    }.padding(8)
  }
}
