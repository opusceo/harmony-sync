import { common } from '@kit.AbilityKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { fileIo, fileShare, picker } from '@kit.CoreFileKit';

@Component
export struct PersistenceProbe {
  @State status: string = 'H004: not run';
  @State busy: boolean = false;
  private readonly capability: string = 'SystemCapability.FileManagement.AppFileService.FolderAuthorization';

  private recordPath(): string {
    const ctx = this.getUIContext().getHostContext() as common.UIAbilityContext;
    return ctx.filesDir + '/h004-uri.txt';
  }
  private async verifyFile(uri: string): Promise<boolean> {
    const expected = 'Harmony Sync H003 test';
    const handle = await fileIo.open(uri, fileIo.OpenMode.READ_ONLY);
    try {
      const info = await fileIo.stat(handle.fd);
      if (!info.isFile() || info.size !== expected.length) { return false; }
      const buf = new ArrayBuffer(expected.length);
      const n = await fileIo.read(handle.fd, buf);
      if (n !== expected.length) { return false; }
      const b = new Uint8Array(buf);
      for (let i = 0; i < n; i++) {
        if (b[i] !== expected.charCodeAt(i)) { return false; }
      }
      return true;
    } finally { await fileIo.close(handle); }
  }
  private async selectAndPersist(): Promise<void> {
    if (this.busy) { return; }
    this.busy = true;
    let stage = 'Capability';
    try {
      if (!canIUse(this.capability)) {
        this.status = 'H004: FolderAuthorization unsupported';
        return;
      }
      stage = 'Select';
      const ctx = this.getUIContext().getHostContext() as common.UIAbilityContext;
      const opts = new picker.DocumentSelectOptions();
      opts.maxSelectNumber = 1;
      const files = await new picker.DocumentViewPicker(ctx).select(opts);
      if (files.length !== 1) { this.status = 'H004: selection cancelled'; return; }
      const uri = files[0];
      if (!/\/harmony-sync-h003-\d+\.txt$/.test(decodeURIComponent(uri))) {
        this.status = 'H004: select our H003 test file only'; return;
      }
      stage = 'Verify';
      if (!(await this.verifyFile(uri))) { this.status = 'H004: content mismatch'; return; }
      stage = 'Persist';
      const policies: fileShare.PolicyInfo[] = [{ uri: uri, operationMode: fileShare.OperationMode.READ_MODE }];
      await fileShare.persistPermission(policies);
      stage = 'Check before activation';
      const before = await fileShare.checkPersistentPermission(policies);
      console.info('H004_DIAG before=' + JSON.stringify(before));
      stage = 'Activate';
      await fileShare.activatePermission(policies);
      stage = 'Check after activation';
      const result = await fileShare.checkPersistentPermission(policies);
      console.info('H004_DIAG after=' + JSON.stringify(result));
      if (result.length !== 1 || result[0] !== true) {
        this.status = 'H004: before=' + JSON.stringify(before) + ' after=' + JSON.stringify(result);
        return;
      }
      stage = 'Record';
      const handle = await fileIo.open(this.recordPath(), fileIo.OpenMode.CREATE | fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.TRUNC);
      try { await fileIo.write(handle.fd, uri); } finally { await fileIo.close(handle); }
      this.status = 'H004: persisted; restart app';
    } catch (e) {
      const error = e as BusinessError;
      this.status = stage + ': ' + error.code + ' ' + error.message;
    } finally { this.busy = false; }
  }
  private async reopen(): Promise<void> {
    if (this.busy) { return; }
    this.busy = true;
    let stage = 'Record';
    try {
      if (!canIUse(this.capability)) { this.status = 'H004: FolderAuthorization unsupported'; return; }
      const uri = fileIo.readTextSync(this.recordPath());
      const policies: fileShare.PolicyInfo[] = [{ uri: uri, operationMode: fileShare.OperationMode.READ_MODE }];
      stage = 'Activate';
      await fileShare.activatePermission(policies);
      stage = 'Check';
      const result = await fileShare.checkPersistentPermission(policies);
      if (result.length !== 1 || result[0] !== true) { this.status = 'H004: check=' + JSON.stringify(result); return; }
      stage = 'Read';
      this.status = await this.verifyFile(uri) ? 'H004: exact content OK without picker' : 'H004: content mismatch';
    } catch (e) {
      const error = e as BusinessError;
      this.status = stage + ': ' + error.code + ' ' + error.message;
    } finally { this.busy = false; }
  }
  build() {
    Column({ space: 6 }) {
      Text(this.status).fontSize(13)
      Button('Remember test file').enabled(!this.busy).onClick(() => { this.selectAndPersist(); })
      Button('Reopen remembered file').enabled(!this.busy).onClick(() => { this.reopen(); })
    }.padding(8)
  }
}
