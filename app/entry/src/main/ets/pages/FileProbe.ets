import { common } from '@kit.AbilityKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { fileIo, picker } from '@kit.CoreFileKit';

@Component
export struct FileProbe {
  @State status: string = 'H002: not run';
  @State busy: boolean = false;

  private async probe(folder: boolean): Promise<void> {
    if (this.busy) { return; }
    this.busy = true;
    try {
      const context = this.getUIContext().getHostContext() as common.UIAbilityContext;
      const view = new picker.DocumentViewPicker(context);
      const opts = new picker.DocumentSelectOptions();
      opts.maxSelectNumber = 1;
      if (folder) { opts.selectMode = picker.DocumentSelectMode.FOLDER; }
      const selected = await view.select(opts);
      if (selected.length !== 1) {
        this.status = 'Selection cancelled or unavailable';
        return;
      }
      const uri = selected[0];
      if (folder) {
        const handle = await fileIo.open(uri, fileIo.OpenMode.READ_ONLY | fileIo.OpenMode.DIR);
        try {
          const info = await fileIo.stat(handle.fd);
          if (!info.isDirectory()) { throw new Error('Not a directory'); }
          this.status = 'Directory handle: OK. Listing not tested.';
        } finally {
          await fileIo.close(handle);
        }
      } else {
        const handle = await fileIo.open(uri, fileIo.OpenMode.READ_ONLY);
        try {
          const buffer = new ArrayBuffer(64);
          const count = await fileIo.read(handle.fd, buffer);
          this.status = 'Selected file read: OK (' + count.toString() + ' bytes)';
        } finally {
          await fileIo.close(handle);
        }
      }
    } catch (e) {
      const error = e as BusinessError;
      this.status = 'Probe failed: ' + error.code + ' ' + error.message;
    } finally {
      this.busy = false;
    }
  }

  build() {
    Column({ space: 8 }) {
      Text(this.status).fontSize(14)
      Button('Read selected file').enabled(!this.busy).onClick(() => { this.probe(false); })
      Button('Test folder access').enabled(!this.busy).onClick(() => { this.probe(true); })
    }.padding(12)
  }
}
