/**
 * H013.2 P5: the system side of FolderGrantPlatform. Picker in FOLDER mode (one folder, no broad storage permission), fileShare for the
 * persistent READ grant of exactly that URI, FsBoundary for the listing (after activation, D9a budgets). Nothing here interprets an answer: the keeper
 * requires the platform to confirm. Nothing is logged (the URI is a user path).
 *
 * Not exercised by host tests (the host shims have no picker and no fileUri); native behaviour is claimed only from emulator runs.
 */
import { common } from '@kit.AbilityKit';
import { fileUri, picker } from '@kit.CoreFileKit';
import { FsBoundary } from '../FsBoundary';
import { BoundedGrantCalls, FolderEntry, FolderGrantPlatform, listFolderEntries } from './FolderGrant';

/** Anything but exactly one folder URI is not a choice. */
export function oneFolder(uris: string[]): string | null {
  if (!Array.isArray(uris) || uris.length !== 1 || typeof uris[0] !== 'string') { return null; }
  return uris[0];
}

export class NativeFolderGrantPlatform implements FolderGrantPlatform {
  private ctx: common.UIAbilityContext;
  private grants: BoundedGrantCalls = new BoundedGrantCalls();

  constructor(ctx: common.UIAbilityContext) { this.ctx = ctx; }

  /** The picker's own answer, unchanged (the laboratory observes it; the rule is oneFolder). */
  async selectRaw(): Promise<string[]> {
    const opts: picker.DocumentSelectOptions = new picker.DocumentSelectOptions();
    opts.selectMode = picker.DocumentSelectMode.FOLDER;
    opts.maxSelectNumber = 1;
    return await new picker.DocumentViewPicker(this.ctx).select(opts);
  }

  async pickFolder(): Promise<string | null> { return oneFolder(await this.selectRaw()); }

  /** P51-M04: every fileShare call inside its FsBoundary budget (BoundedGrantCalls); the picker above has no deadline (a dialog). */
  async persist(uri: string): Promise<void> { await this.grants.persist(uri); }

  async check(uri: string): Promise<boolean[]> { return await this.grants.check(uri); }

  async activate(uri: string): Promise<void> { await this.grants.activate(uri); }

  async revoke(uri: string): Promise<void> { await this.grants.revoke(uri); }

  /** P5.1-M02: through FsBoundary (D9a budgets), listNum bounds the native listing (listFolderEntries). */
  async list(uri: string, limit: number): Promise<FolderEntry[]> {
    return await listFolderEntries(new FsBoundary(), new fileUri.FileUri(uri).path, limit);
  }
}
