import { UIAbility, Want, AbilityConstant, bundleManager } from '@kit.AbilityKit';
import { window } from '@kit.ArkUI';
import { BusinessError } from '@kit.BasicServicesKit';
import { fileIo } from '@kit.CoreFileKit';
import { WindowServices } from '../model/WindowServices';
import {
  LifecycleAttachment, LifecycleServices, LifecycleClient, LifecycleCheck, OperationEnvelope, EnvelopeTicket, processAbilityLifecycle,
  BackupRecordFile, IdentityLoad, PeerLoad, ConfigResult, composeConfig, devicesStageOf, productionBackupPorts, FolderRefusedError, IdentityStore, PeerStore, FolderGrantKeeper, TrustedSyncAdapter, createNativeIdentityStore, createNativePeerStore,
  nativeFolderKeeper, nativeFolderPlatform, PRODUCTION_BACKUP_ENABLED, shutdownAdapterCertain
} from '@harmonysync/core';

export default class EntryAbility extends UIAbility {
  private attachment: LifecycleAttachment | undefined = undefined;
  private storage: LocalStorage = new LocalStorage();
  private revision: number = 0;
  private stageGeneration: number = 0;
  private adapter: TrustedSyncAdapter | undefined = undefined;

  onCreate(_want: Want, _launchParam: AbilityConstant.LaunchParam): void {
    const client: LifecycleClient = {
      create: (envelope: OperationEnvelope): LifecycleServices => {
        const dir: string = this.context.filesDir + '/pairing';
        const identities: IdentityStore = createNativeIdentityStore(envelope, dir);
        const peers: PeerStore = createNativePeerStore(envelope, dir);
        const folderPlatform = nativeFolderPlatform(this.context);
        const keeper: FolderGrantKeeper = nativeFolderKeeper(this.context, folderPlatform, envelope);
        const configSource = (): Promise<ConfigResult> => composeConfig(identities, peers, 'Harmony Sync', envelope);
        const info = bundleManager.getBundleInfoForSelfSync(bundleManager.BundleFlag.GET_BUNDLE_INFO_DEFAULT);
        this.storage.setOrCreate<string>('appVersion', info.versionName);
        const adapter: TrustedSyncAdapter = TrustedSyncAdapter.forAbility(this.context, 'harmonysync-prod.db', undefined, configSource, productionBackupPorts(this.context, configSource, keeper, folderPlatform, info.versionName),
          { envelope: envelope, identities: identities, peers: peers, localName: 'Harmony Sync' }, new BackupRecordFile(this.context.filesDir));
        this.adapter = adapter;
        const windowServices: WindowServices = { adapter: adapter, identities: identities, peers: peers, keeper: keeper, envelope: envelope };
        const services: LifecycleServices = {
          windowServices: windowServices,
          initialize: async (ticket: EnvelopeTicket): Promise<LifecycleCheck> => {
            if (!envelope.authorized(ticket, 'READ_STATUS')) { return { ok: false, uncertain: false }; }
            // Synchronous directory setup is inside the owned initialization operation.
            if (!fileIo.accessSync(dir)) { fileIo.mkdirSync(dir); }
            const identity: IdentityLoad = await identities.loadBorrowed(ticket);
            const peer: PeerLoad = await peers.loadBorrowed(ticket);
            try { await keeper.stateBorrowed(ticket); } catch (e) {
              if (!(e instanceof FolderRefusedError) || (e as FolderRefusedError).uncertain) { throw e as Error; }
            }
            const terminal = await adapter.initializeBorrowed(ticket);
            if (terminal.ok && envelope.authorized(ticket, 'READ_STATUS')) {
              this.storage.setOrCreate<string>('deviceStage', devicesStageOf(identity, peer));
              this.storage.setOrCreate<string>('ownDeviceId', identity.identity !== undefined ? identity.identity.deviceId : '');
              this.storage.setOrCreate<string>('peerName', peer.peer !== undefined ? peer.peer.name : '');
              this.storage.setOrCreate<string>('peerAddress', peer.peer !== undefined ? peer.peer.address + ':' + peer.peer.port.toString() : '');
              this.storage.setOrCreate<string>('peerFolder', peer.peer !== undefined ? peer.peer.folder : '');
              this.storage.setOrCreate<string>('peerDeviceId', peer.peer !== undefined ? peer.peer.deviceId : '');
            }
            return { ok: terminal.ok, uncertain: terminal.restartRequired };
          },
          shutdown: async (): Promise<boolean> => { await adapter.shutdown(); const s = adapter.snapshot(); return s.state === 'CLOSED' && !s.restartRequired && !s.busy && !s.catalog.uncertain && !s.catalog.fsOverdue && s.catalog.retainedLeases === 0; }
        };
        return services;
      },
      ready: (_services: LifecycleServices): void => { this.revision++; this.storage.setOrCreate<number>('deviceRevision', this.revision); this.storage.setOrCreate<boolean>('servicesReady', true); }
    };
    this.attachment = processAbilityLifecycle().attach(client);
    this.storage.setOrCreate<LifecycleAttachment>('lifecycleAttachment', this.attachment);
    this.storage.setOrCreate<boolean>('backupEnabled', PRODUCTION_BACKUP_ENABLED);
  }
  onWindowStageCreate(stage: window.WindowStage): void {
    const generation: number = ++this.stageGeneration;
    if (this.attachment !== undefined) { processAbilityLifecycle().stageLost(this.attachment); }
    // Keep system controls legible on the light page surface.
    try {
      stage.getMainWindowSync().setWindowSystemBarProperties({
        statusBarColor: '#F1F3F5', statusBarContentColor: '#182431',
        navigationBarColor: '#F1F3F5', navigationBarContentColor: '#182431'
      }).catch((): void => {});
    } catch { /* System bar styling is optional on some window types. */ }
    stage.loadContent('pages/Index', this.storage, (error: BusinessError): void => {
      if (error !== undefined && error.code === 0 && generation === this.stageGeneration && this.attachment !== undefined) {
        processAbilityLifecycle().stageReady(this.attachment);
      }
    });
  }
  onWindowStageDestroy(): void { this.stageGeneration++; if (this.attachment !== undefined) { processAbilityLifecycle().stageLost(this.attachment); } }
  onForeground(): void { if (this.attachment !== undefined) { processAbilityLifecycle().foreground(this.attachment); } }
  onBackground(): void { if (this.attachment !== undefined) { processAbilityLifecycle().background(this.attachment); } }
  onDestroy(): void { this.stageGeneration++; if (this.attachment !== undefined) { processAbilityLifecycle().detach(this.attachment); this.attachment = undefined; } }
}
