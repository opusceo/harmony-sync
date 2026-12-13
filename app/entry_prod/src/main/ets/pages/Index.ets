import { UIUtils } from '@kit.ArkUI';
import { pasteboard } from '@kit.BasicServicesKit';
import { socket } from '@kit.NetworkKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import {
  BackupStartResult, FolderChoice, FolderGrantKeeper, FolderRefusedError, FolderStatus, ForgetResult, OutcomeText, outcomeText,
  DiagnosticSnapshot, IdentityLoad, IdentityStore, PairResult, PeerStore, TrustedSyncAdapter, enrollPeer,
  fetchPeerCertificatePem, pairPeer, OperationEnvelope, ChoiceConfirmation, LifecycleAttachment, processAbilityLifecycle, IdentityAdmissionError, parseDeviceId
} from '@harmonysync/core';
import { DevicesScreen } from './DevicesScreen';
import { BackupScreen } from './BackupScreen';
import { SettingsScreen } from './SettingsScreen';
import {
  ActionAvailability,
  ConnectionLevel,
  RestartPresentation,
  actionAvailability,
  connectionOf,
  diagnosticRows,
  restartPresentationOf,
  snapshotKey
} from '../model/AppViewModel';
import { BackupResultView, BackupView, backupViewOf } from '../model/BackupViewModel';
import {
  DiscoveredPeer,
  LOCAL_DISCOVERY_PORT,
  MAX_DISCOVERY_BYTES,
  mergeDiscoveredPeer,
  parseLocalAnnouncement
} from '../model/LocalDiscovery';
import { WindowServices } from '../model/WindowServices';

const REFRESH_INTERVAL_MS: number = 1000;
// LocalStorage wraps objects for observation. Tokens and services require the original reference.
function windowReference<T extends object>(value: T | undefined): T | undefined {
  return value === undefined ? undefined : UIUtils.getTarget(value);
}

const LOG_DOMAIN: number = 0x0000;
const LOG_TAG: string = 'F2B3_PROD';

/**
 * Product shell of Harmony Sync: bottom navigation over four screens.
 *
 * The adapter shared by this window through LocalStorage is the only source of the
 * shown state. The snapshot is refreshed automatically once per second and
 * after every action, so the screens never show a stale or invented value.
 *
 * The periodic refresh runs only while the page is visible: it is stopped in
 * onPageHide and started again in onPageShow, so a backgrounded app performs
 * no UI polling. The timer is never started twice.
 *
 * The refresh is also change driven: the snapshot is assigned only when its
 * stable key changed, so an idle app does not re-render four screens every
 * second for nothing.
 *
 * Readiness, catalog level, summary and the restart flag all come from the
 * single restartPresentationOf() projection of the view model, so the banner,
 * the chips, the summary sentence and the diagnostics table can never
 * disagree about a demanded restart or an uncertain catalog.
 */
@Entry({ useSharedStorage: true })
@ComponentV2
struct Index {
  @Local private historyState: string = 'loading';
  @Local private ownerState: string = 'CHECKING';
  private renderedOutcome: Object | null = null;
  @Local private snapshot: DiagnosticSnapshot | undefined = undefined;
  @Local private selectedTab: number = 0;
  @Local private appVersion: string = '';
  @Local private deviceStage: string = 'loading';
  @Local private ownDevice: string = '';
  @Local private peerNameValue: string = '';
  @Local private peerAddressValue: string = '';
  @Local private peerFolderValue: string = '';
  @Local private peerIdValue: string = '';
  @Local private deviceBusy: boolean = false;
  @Local private deviceError: string = '';
  // H013.2 P6: the Backup screen. Codes and counts only; never a URI or path.
  @Local private folderCode: string = '';
  @Local private knownCount: number = 0;
  @Local private historyFull: boolean = false;
  @Local private folderOpCode: string = '';
  @Local private grantBusy: boolean = false;
  @Local private backupRunning: boolean = false;
  @Local private cancelRequested: boolean = false;
  @Local private backupResult: BackupResultView | undefined = undefined;
  @Local private outcomeHeadline: string = '';
  @Local private outcomeLines: string[] = [];
  @Local private copyStatus: string = '';
  @Local private showDeviceSetup: boolean = false;
  @Local private pastedPeerId: string = '';
  @Local private pasteNonce: number = 0;
  @Local private pasteStatus: string = '';
  @Local private discoveredPeers: DiscoveredPeer[] = [];
  @Local private discoveryActive: boolean = false;
  @Local private selectedLanguage: string = 'en-US';
  private discoverySocket: socket.UDPSocket | undefined = undefined;

  private async copyDeviceId(): Promise<void> {
    const id: string = this.ownDeviceId();
    try {
      parseDeviceId(id);
      const data = pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, id);
      const property = data.getProperty();
      property.shareOption = pasteboard.ShareOption.LOCALDEVICE;
      data.setProperty(property);
      await pasteboard.getSystemPasteboard().setData(data);
      if (id === this.ownDeviceId()) { this.copyStatus = 'copied'; }
    } catch (_e) { if (id === this.ownDeviceId()) { this.copyStatus = 'failed'; } }
  }

  private async pastePeerDeviceId(): Promise<void> {
    try {
      const data = await pasteboard.getSystemPasteboard().getData();
      const raw: string = data.getPrimaryText();
      const cleaned: string = raw.replace(/\s+/g, '').toUpperCase();
      if (cleaned.length === 0) {
        this.pasteStatus = 'empty';
        return;
      }
      this.pastedPeerId = cleaned;
      this.pasteNonce++;
      this.pasteStatus = 'pasted';
    } catch (_e) {
      this.pasteStatus = 'failed';
    }
  }

  private openDeviceSetup(): void {
    this.keeper?.cancelChoice();
    this.dismissChoice();
    this.pasteStatus = '';
    this.showDeviceSetup = true;
    this.startDiscovery();
  }

  private closeDeviceSetup(): void {
    this.stopDiscovery();
    this.showDeviceSetup = false;
  }

  private startDiscovery(): void {
    if (this.discoverySocket !== undefined || this.selectedTab !== 0 || !this.pageVisible || !this.showDeviceSetup) {
      return;
    }
    try {
      const udp: socket.UDPSocket = socket.constructUDPSocketInstance();
      this.discoverySocket = udp;
      udp.bind({ address: '0.0.0.0', port: LOCAL_DISCOVERY_PORT, family: 1 }).then(() => {
        if (this.discoverySocket !== udp) {
          try { udp.close().catch(() => {}); } catch (_e) {}
          return;
        }
        this.discoveryActive = true;
        try { udp.setExtraOptions({ broadcast: true }).catch(() => {}); } catch (_e) {}
        udp.on('message', (info: socket.SocketMessageInfo) => {
          try {
            if (this.discoverySocket !== udp || info === undefined || info.message === undefined) { return; }
            const byteLength: number = info.message.byteLength;
            if (typeof byteLength !== 'number' || byteLength < 6 || byteLength > MAX_DISCOVERY_BYTES) { return; }
            const sender: string = info.remoteInfo !== undefined && typeof info.remoteInfo.address === 'string'
              ? info.remoteInfo.address : '';
            const peer: DiscoveredPeer | undefined = parseLocalAnnouncement(new Uint8Array(info.message), sender);
            if (peer !== undefined) {
              this.discoveredPeers = mergeDiscoveredPeer(this.discoveredPeers, peer, this.ownDeviceId());
            }
          } catch (_e) { /* Ignore malformed discovery datagrams. */ }
        });
        udp.on('error', () => {
          if (this.discoverySocket === udp) { this.stopDiscovery(); }
        });
        udp.on('close', () => {
          if (this.discoverySocket === udp) {
            this.discoverySocket = undefined;
            this.discoveryActive = false;
          }
        });
      }).catch(() => {
        if (this.discoverySocket === udp) {
          this.discoverySocket = undefined;
          this.discoveryActive = false;
        }
        try { udp.close().catch(() => {}); } catch (_e) {}
      });
    } catch (_e) {
      this.discoverySocket = undefined;
      this.discoveryActive = false;
    }
  }

  private stopDiscovery(): void {
    const udp: socket.UDPSocket | undefined = this.discoverySocket;
    this.discoverySocket = undefined;
    this.discoveredPeers = [];
    this.discoveryActive = false;
    if (udp !== undefined) {
      try { udp.off('message'); } catch (_e) {}
      try { udp.off('error'); } catch (_e) {}
      try { udp.off('close'); } catch (_e) {}
      try { udp.close().catch(() => {}); } catch (_e) {}
    }
  }

  private keeper: FolderGrantKeeper | undefined = undefined;
  private backupEnabled: boolean = false;
  private adapter: TrustedSyncAdapter | undefined = undefined;
  private identities: IdentityStore | undefined = undefined;
  private peers: PeerStore | undefined = undefined;
  private refreshTimer: number = -1;
  private renderedKey: string = 'none';
  private envelope: OperationEnvelope | undefined = undefined;
  private folderEpoch: number = 0;
  private folderReadPending: boolean = false;
  private pageVisible: boolean = true;
  private deviceRevision: number = -1;
  private displayedChoice: ChoiceConfirmation | undefined = undefined;
  private tabsController: TabsController = new TabsController();

  private switchTab(index: number): void {
    this.selectedTab = index;
    this.tabsController.changeIndex(index);
  }

  aboutToAppear(): void {
    this.applyLanguage(this.selectedLanguage);
    this.bindServices();
    this.refreshFolder();

    this.refresh();
    this.startRefresh();
  }

  private applyLanguage(lang: string): void {
    this.selectedLanguage = lang;
    try {
      const ctx = this.getUIContext().getHostContext();
      ctx?.getApplicationContext().setLanguage(lang);
    } catch (_e) { /* Ignore if platform rejects runtime language override. */ }
    if (this.renderedOutcome !== null) {
      this.renderedOutcome = null;
      this.refresh();
    }
  }

  onPageShow(): void {
    this.pageVisible = true;
    this.startDiscovery();
    this.refreshFolder();
    this.refresh();
    this.startRefresh();
  }

  onPageHide(): void {
    this.pageVisible = false;
    this.stopDiscovery();
    this.dismissChoice();
    this.folderEpoch++;
    this.stopRefresh();
  }

  aboutToDisappear(): void {
    this.stopDiscovery();
    this.keeper?.cancelChoice();
    this.dismissChoice();
    this.pageVisible = false;
    this.folderEpoch++;
    this.stopRefresh();
  }

  private startRefresh(): void {
    if (this.refreshTimer >= 0) {
      return;
    }
    this.refreshTimer = setInterval(() => {
      this.refresh();
    }, REFRESH_INTERVAL_MS);
    hilog.info(LOG_DOMAIN, LOG_TAG, 'periodic refresh started, interval=%{public}d ms', REFRESH_INTERVAL_MS);
  }

  private stopRefresh(): void {
    if (this.refreshTimer < 0) {
      return;
    }
    clearInterval(this.refreshTimer);
    this.refreshTimer = -1;
    hilog.info(LOG_DOMAIN, LOG_TAG, 'periodic refresh stopped');
  }

  private bindServices(): void {
    if (this.adapter !== undefined) { return; }
    const storage: LocalStorage | undefined = this.getUIContext().getSharedLocalStorage();
    if (storage === undefined) { return; }
    if (storage.get<boolean>('servicesReady') !== true) { return; }
    const attachment: LifecycleAttachment | undefined = windowReference(storage.get<LifecycleAttachment>('lifecycleAttachment'));
    if (attachment === undefined) { return; }
    const services = processAbilityLifecycle().servicesFor(attachment);
    if (services === undefined || services.windowServices === undefined) { return; }
    const ui: WindowServices = services.windowServices as WindowServices;
    this.adapter = ui.adapter;
    this.identities = ui.identities;
    this.peers = ui.peers;
    this.keeper = ui.keeper;
    this.envelope = ui.envelope;
    this.backupEnabled = storage.get<boolean>('backupEnabled') ?? false;

    this.refreshFolder();
  }

  // Use the same resource selection as the surrounding screen. A saved outcome
  // cannot be attributed to the currently paired computer.
  private outcomeLanguage(): string {
    try {
      const ctx = this.getUIContext().getHostContext();
      if (ctx?.resourceManager.getStringSync($r('app.string.outcome_locale').id) === 'cs') { return 'cs'; }
    } catch (e) { }
    return 'en';
  }

  private refresh(): void {
    this.bindServices();
    this.ownerState = this.currentOwnerState();
    this.confirmPendingChoice();
    const storage = this.getUIContext().getSharedLocalStorage();
    if (storage !== undefined) {
      const revision: number = storage.get<number>('deviceRevision') ?? -1;
      if (revision > this.deviceRevision) {
        this.deviceStage = storage.get<string>('deviceStage') ?? 'loading';
        this.ownDevice = storage.get<string>('ownDeviceId') ?? '';
        this.peerNameValue = storage.get<string>('peerName') ?? '';
        this.peerAddressValue = storage.get<string>('peerAddress') ?? '';
        this.peerFolderValue = storage.get<string>('peerFolder') ?? '';
        this.peerIdValue = storage.get<string>('peerDeviceId') ?? '';
        this.deviceRevision = revision;
        this.refreshFolder();
      }
      this.appVersion = storage.get<string>('appVersion') ?? '';
    }
    if (this.adapter === undefined) {
      return;
    }
    this.historyState = this.adapter.backupHistoryState();
    const outcome = this.adapter.lastBackup();
    if (outcome !== null && outcome !== this.renderedOutcome) {
      this.renderedOutcome = outcome;
      const lang: string = this.outcomeLanguage();
      const text = outcomeText(outcome, lang, lang === 'cs' ? 'příjemce' : 'the recipient');
      this.outcomeHeadline = text.headline; this.outcomeLines = text.lines;
    }
    const next: DiagnosticSnapshot | undefined = this.adapter.snapshot();
    const key: string = snapshotKey(next);
    if (key === this.renderedKey) {
      return;
    }
    this.renderedKey = key;
    this.snapshot = next;
  }

  private dismissChoice(): void {
    if (this.displayedChoice !== undefined) { this.keeper?.confirmChoice(this.displayedChoice, false); }
    this.displayedChoice = undefined;
  }

  private currentOwnerState(): string {
    const attachment = windowReference(this.getUIContext().getSharedLocalStorage()?.get<LifecycleAttachment>('lifecycleAttachment'));
    return attachment === undefined ? 'CHECKING' : processAbilityLifecycle().stateFor(attachment);
  }

  private confirmPendingChoice(): void {
    const keeper = this.keeper;
    const choice = keeper?.pendingChoice();
    if (keeper === undefined || choice === undefined) { return; }
    if (!this.pageVisible || this.selectedTab !== 0 || this.showDeviceSetup) { keeper.confirmChoice(choice, false); return; }
    if (choice === this.displayedChoice) { return; }
    this.displayedChoice = choice;
    try { this.getUIContext().showAlertDialog({
      title: $r('app.string.picker_confirm_title'), message: $r('app.string.picker_confirm_body'),
      autoCancel: true,
      cancel: (): void => { keeper.confirmChoice(choice, false); },
      primaryButton: { value: $r('app.string.confirm_cancel'), action: (): void => { keeper.confirmChoice(choice, false); } },
      secondaryButton: { value: $r('app.string.picker_confirm_accept'), action: (): void => { keeper.confirmChoice(choice, this.displayedChoice === choice && this.pageVisible && this.selectedTab === 0 && !this.showDeviceSetup); } }
    }); } catch (_e) { this.displayedChoice = undefined; keeper.confirmChoice(choice, false); }
  }

  /**
   * Runs one device action at a time and shows its stable result code. Whatever the action throws is shown as a failed save:
   * no error text from the platform reaches the screen or the log.
   */
  private async runDeviceAction(op: () => Promise<string>): Promise<void> {
    if (this.deviceBusy || this.currentOwnerState() !== 'READY') {
      return;
    }
    this.deviceBusy = true;
    this.deviceError = '';
    try {
      this.deviceError = await op();
    } catch (e) {
      if (!(e instanceof IdentityAdmissionError)) { this.envelope?.quarantine(); this.ownerState = 'QUARANTINED'; }
      this.deviceError = 'STORE_FAILED';
      hilog.error(LOG_DOMAIN, LOG_TAG, 'device action failed');
    } finally {
      this.deviceBusy = false;
    }
    this.refresh();
  }

  private createIdentity(): void {
    const store: IdentityStore | undefined = this.identities;
    if (store === undefined) {
      return;
    }
    this.runDeviceAction(async (): Promise<string> => {
      const loaded: IdentityLoad = await store.ensure();
      return loaded.state === 'READY' ? '' : (loaded.state === 'CORRUPT' && loaded.reason !== 'IDENTITY_GENERATE_FAILED' ? 'IDENTITY_CORRUPT' : 'STORE_FAILED');
    });
  }

  private resetIdentity(): void {
    const store: IdentityStore | undefined = this.identities;
    if (store === undefined) {
      return;
    }
    this.runDeviceAction(async (): Promise<string> => {
      await store.clear();
      return '';
    });
  }

  private pairDevice(deviceId: string, address: string, port: string, folder: string, name: string): void {
    const ids: IdentityStore | undefined = this.identities;
    const peers: PeerStore | undefined = this.peers;
    if (ids === undefined || peers === undefined || this.envelope === undefined) {
      return;
    }
    const portText: string = port.trim();
    const portNumber: number = portText.length === 0 ? 0 : Number(portText);
    this.runDeviceAction(async (): Promise<string> => {
      const result: PairResult = await pairPeer(ids, peers, fetchPeerCertificatePem, deviceId, address.trim(), portNumber, folder.trim(), name.trim(), this.envelope);
      return result.code;
    });
  }

  private enrollDevice(): void {
    const ids: IdentityStore | undefined = this.identities;
    const peers: PeerStore | undefined = this.peers;
    if (ids === undefined || peers === undefined || this.envelope === undefined) {
      return;
    }
    this.runDeviceAction(async (): Promise<string> => {
      const result: PairResult = await enrollPeer(ids, peers, fetchPeerCertificatePem, this.envelope);
      return result.code;
    });
  }

  private removePeer(): void {
    const peers: PeerStore | undefined = this.peers;
    if (peers === undefined) {
      return;
    }
    this.runDeviceAction(async (): Promise<string> => {
      await peers.clear();
      return '';
    });
  }

  private ownDeviceId(): string { return this.ownDevice; }

  private peerField(field: string): string {
    switch (field) {
      case 'name': return this.peerNameValue;
      case 'address': return this.peerAddressValue;
      case 'folder': return this.peerFolderValue;
      default: return this.peerIdValue;
    }
  }

  // ---------- H013.2 P6: Backup screen actions ----------

  private refreshFolder(): void {
    if (!this.pageVisible || this.keeper === undefined || this.folderReadPending || this.grantBusy || this.backupRunning) {
      return;
    }
    this.folderCode = '';
    this.folderReadPending = true;
    const epoch: number = ++this.folderEpoch;
    this.keeper.status().then((s: FolderStatus) => {
      if (epoch !== this.folderEpoch) { return; }
      this.folderCode = s.code;
      this.knownCount = s.knownCount;
      this.historyFull = s.historyFull;
    }).catch((): void => {
      if (epoch !== this.folderEpoch) { return; }
      this.folderCode = '';
    }).finally((): void => {
      this.folderReadPending = false;
      if (epoch !== this.folderEpoch && this.pageVisible) { this.refreshFolder(); }
    });
  }

  private codeOfRefusal(e: Object): string {
    if (!(e instanceof FolderRefusedError) || (e as FolderRefusedError).uncertain) { this.envelope?.quarantine(); this.ownerState = 'QUARANTINED'; }
    return e instanceof FolderRefusedError ? (e as FolderRefusedError).code : 'GRANT_RECORD_UNCERTAIN';
  }

  private async grantOperation(work: (k: FolderGrantKeeper) => Promise<string>): Promise<void> {
    if (this.keeper === undefined || this.grantBusy || this.currentOwnerState() !== 'READY') {
      return;
    }
    this.grantBusy = true;
    try {
      this.folderOpCode = await work(this.keeper);
    } catch (e) {
      this.folderOpCode = this.codeOfRefusal(e as Object);
    } finally {
      this.grantBusy = false;
      this.refreshFolder();
      this.refresh();
    }
  }

  private chooseFolder(): void {
    this.grantOperation(async (k: FolderGrantKeeper): Promise<string> => (await k.chooseConfirmed()).code);
  }

  /** G1: the screen asked the user and the user confirmed. */
  private forgetKnown(): void {
    this.grantOperation(async (k: FolderGrantKeeper): Promise<string> => (await k.forgetKnown(true) as ForgetResult).code);
  }

  /** G3: the screen asked the user and the user confirmed. */
  private forgetCurrent(): void {
    this.grantOperation(async (k: FolderGrantKeeper): Promise<string> => (await k.forgetCurrent(true) as ForgetResult).code);
  }

  private async startBackup(): Promise<void> {
    if (this.adapter === undefined || this.backupRunning || this.currentOwnerState() !== 'READY') {
      return;
    }
    this.backupRunning = true;
    this.cancelRequested = false;
    this.outcomeHeadline = '';
    this.outcomeLines = [];
    try {
      const r: BackupStartResult = await this.adapter.startBackup();
      this.backupResult = { code: r.code, errorClass: r.errorClass, manualRetry: r.manualRetry, restartRequired: r.restartRequired };
      if (r.outcome !== null) {
        // P3: the four claims, in the reviewed text of the core; never "backed up"
        const lang: string = this.outcomeLanguage();
        const t: OutcomeText = outcomeText(r.outcome, lang, lang === 'cs' ? 'příjemce' : 'the recipient');
        this.outcomeHeadline = t.headline;
        this.outcomeLines = t.lines;
      }
    } catch (_e) {
      this.envelope?.quarantine();
      this.ownerState = 'QUARANTINED';
      this.backupResult = { code: 'SESSION_FAILED', errorClass: 'uncertain', manualRetry: false, restartRequired: true };
    } finally {
      this.backupRunning = false;
      this.cancelRequested = false;
      this.refreshFolder();
      this.refresh();
    }
  }

  /** P51-M05: an accepted request is shown as "cancelling" until startBackup has really returned. */
  private cancelBackup(): void {
    if (this.adapter === undefined || !this.backupRunning) {
      return;
    }
    if (this.adapter.cancel('user-cancelled')) {
      this.cancelRequested = true;
    }
    this.refresh();
  }

  private backupView(): BackupView {
    const view: BackupView = backupViewOf({
      ownerState: this.ownerState,
      enabled: this.backupEnabled, folderCode: this.folderCode, knownCount: this.knownCount, historyFull: this.historyFull,
      running: this.backupRunning, cancelRequested: this.cancelRequested, grantBusy: this.grantBusy,
      restartRequired: this.restartDemanded() === true, result: this.backupResult
    });
    if (this.ownerState !== 'READY' || this.currentOwnerState() !== 'READY') {
      view.canChoose = false; view.canStart = false; view.canForgetKnown = false; view.canForgetCurrent = false;
    }
    return view;
  }

  private cancelOperation(): void {
    if (this.adapter === undefined) {
      return;
    }
    this.adapter.cancel('user-cancelled');
    this.refresh();
  }

  // Render all tabs from one observable snapshot. Admission handlers still check the live owner.
  private presentation(): RestartPresentation {
    const p = restartPresentationOf(this.snapshot);
    const state = this.ownerState;
    if (state === 'QUARANTINED') { p.demanded = true; p.readiness = 'degraded'; p.catalog = 'uncertain'; p.summaryKey = 'summary_restart_required'; p.restartValueKey = 'value_yes'; }
    else if (state === 'CHECKING') { p.readiness = 'initializing'; p.catalog = 'not_ready'; p.summaryKey = 'summary_initializing'; }
    else if (state === 'BUSY') { p.readiness = 'busy'; p.catalog = 'not_ready'; p.summaryKey = 'summary_already_running'; }
    else if (state === 'CLOSING') { p.readiness = 'closed'; p.catalog = 'not_ready'; p.summaryKey = 'summary_closed'; }
    return p;
  }

  private connection(): ConnectionLevel {
    const state = this.ownerState;
    if (state === 'BUSY') { return 'busy'; }
    if (state === 'QUARANTINED') { return 'degraded'; }
    return state === 'READY' ? connectionOf(this.snapshot) : 'unknown';
  }

  private restartDemanded(): boolean | undefined {
    return this.ownerState === 'QUARANTINED' || this.presentation().demanded;
  }

  private actions(): ActionAvailability {
    const actions = actionAvailability(this.snapshot);
    const state = this.ownerState;
    if (state !== 'READY') { actions.checkReadiness = state === 'CHECKING'; actions.scan = false; actions.scheduleBackup = false; }
    if (state === 'QUARANTINED' || state === 'CLOSING') { actions.cancelOperation = false; }
    return actions;
  }

  private tabIcon(index: number): Resource {
    return index === 1 ? $r('app.media.icon_settings') : $r('app.media.icon_backup');
  }

  private tabTitle(index: number): Resource {
    return index === 1 ? $r('app.string.nav_settings') : $r('app.string.nav_backup');
  }

  @Builder
  tabItem(index: number) {
    Column({ space: 3 }) {
      Image(this.tabIcon(index))
        .width(38)
        .height(30)
        .padding({ left: 9, right: 9, top: 5, bottom: 5 })
        .borderRadius(10)
        .backgroundColor(this.selectedTab === index ? $r('app.color.accent_soft') : Color.Transparent)
        .fillColor(this.selectedTab === index ? $r('app.color.accent') : $r('app.color.text_tertiary'))
        .accessibilityLevel('no')
      Text(this.tabTitle(index))
        .fontSize(11)
        .fontWeight(this.selectedTab === index ? FontWeight.Bold : FontWeight.Normal)
        .fontColor(this.selectedTab === index ? $r('app.color.accent') : $r('app.color.text_tertiary'))
        .maxLines(2)
        .textAlign(TextAlign.Center)
        .width('100%')
        .padding({ left: 2, right: 2 })
    }
    .width('100%')
    .height(64)
    .justifyContent(FlexAlign.Center)
    .accessibilityGroup(true)
    .accessibilityText(this.tabTitle(index))
    .accessibilitySelected(this.selectedTab === index)
  }

  private ownerLabel(): Resource {
    switch (this.ownerState) {
      case 'READY': return $r('app.string.owner_ready');
      case 'BUSY': return $r('app.string.owner_busy');
      case 'CLOSING': return $r('app.string.owner_closing');
      case 'QUARANTINED': return $r('app.string.owner_quarantined');
      default: return $r('app.string.owner_checking');
    }
  }

  @Builder
  appHeader() {
    Row({ space: 10 }) {
      if (this.selectedTab === 0 && this.showDeviceSetup) {
        Button($r('app.string.nav_back'))
          .height(34)
          .padding({ left: 12, right: 12 })
          .borderRadius(17)
          .fontSize(13)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.accent'))
          .backgroundColor($r('app.color.accent_soft'))
          .onClick(() => { this.closeDeviceSetup(); })
        Text($r('app.string.devices_peer_title'))
          .fontSize(20)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.text_primary'))
          .layoutWeight(1)
      } else {
        if (this.selectedTab === 0) {
          Image($r('app.media.icon'))
            .width(28)
            .height(28)
            .borderRadius(7)
            .accessibilityLevel('no')
        }
        Text(this.selectedTab === 0 ? $r('app.string.app_name') : this.tabTitle(this.selectedTab))
          .fontSize(20)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.text_primary'))
          .layoutWeight(1)
      }
      Text(this.ownerLabel())
        .fontSize(12)
        .fontWeight(FontWeight.Bold)
        .fontColor(this.ownerState === 'READY' ? $r('app.color.status_ok_text') :
          this.ownerState === 'QUARANTINED' ? $r('app.color.status_error_text') : $r('app.color.accent'))
        .backgroundColor(this.ownerState === 'READY' ? $r('app.color.status_ok_bg') :
          this.ownerState === 'QUARANTINED' ? $r('app.color.status_error_bg') : $r('app.color.accent_soft'))
        .padding({ left: 11, right: 11, top: 5, bottom: 5 })
        .borderRadius(16)
    }
    .width('100%')
    .padding({ left: 16, right: 16, top: 14, bottom: 14 })
    .alignItems(VerticalAlign.Center)
  }

  build() {
    Column() {
      this.appHeader()
      Tabs({ barPosition: BarPosition.End, index: this.selectedTab, controller: this.tabsController }) {
        TabContent() {
          if (this.showDeviceSetup) {
            DevicesScreen({
              connection: this.connection(),
              stage: this.deviceStage,
              ownDeviceId: this.ownDeviceId(),
              copyStatus: this.copyStatus,
              onCopyIdentity: (): void => { this.copyDeviceId(); },
              pastedPeerId: this.pastedPeerId,
              pasteNonce: this.pasteNonce,
              pasteStatus: this.pasteStatus,
              onPastePeerId: (): void => { this.pastePeerDeviceId(); },
              discoveredPeers: this.discoveredPeers,
              discoveryActive: this.discoveryActive,
              peerName: this.peerField('name'),
              peerAddress: this.peerField('address'),
              peerFolder: this.peerField('folder'),
              peerDeviceId: this.peerField('id'),
              busy: this.deviceBusy || this.ownerState !== 'READY',
              errorCode: this.deviceError,
              onCreateIdentity: () => {
                this.createIdentity();
              },
              onResetIdentity: () => {
                this.resetIdentity();
              },
              onPair: (deviceId: string, address: string, port: string, folder: string, name: string) => {
                this.pairDevice(deviceId, address, port, folder, name);
              },
              onEnroll: () => {
                this.enrollDevice();
              },
              onRemovePeer: () => {
                this.removePeer();
              },
              onDone: () => {
                this.closeDeviceSetup();
              }
            })
          } else {
            BackupScreen({
              view: this.backupView(),
              restartDemanded: this.restartDemanded(),
              deviceStage: this.deviceStage,
              peerName: this.peerField('name'),
              historyState: this.historyState,
              outcomeHeadline: this.outcomeHeadline,
              outcomeLines: this.outcomeLines,
              knownCount: this.knownCount,
              folderOpCode: this.folderOpCode,
              onOpenDevices: () => {
                this.openDeviceSetup();
              },
              onChoose: () => {
                this.chooseFolder();
              },
              onStart: () => {
                this.startBackup();
              },
              onCancel: () => {
                this.cancelBackup();
              },
              onForgetKnown: () => {
                this.forgetKnown();
              },
              onForgetCurrent: () => {
                this.forgetCurrent();
              }
            })
          }
        }
        .tabBar(this.tabItem(0))

        TabContent() {
          SettingsScreen({
            rows: diagnosticRows(this.snapshot, this.ownerState),
            restartDemanded: this.restartDemanded(),
            appVersion: this.appVersion,
            refreshEnabled: this.actions().refresh,
            selectedLanguage: this.selectedLanguage,
            onSelectLanguage: (lang: string): void => {
              this.applyLanguage(lang);
            },
            onRefresh: this.refresh,
            onOpenDevices: () => {
              this.switchTab(0);
              this.openDeviceSetup();
            }
          })
        }
        .tabBar(this.tabItem(1))
      }
      .onChange((index: number) => {
        if (index !== 0) {
          this.stopDiscovery();
          this.keeper?.cancelChoice();
          this.dismissChoice();
        }
        this.selectedTab = index;
        if (index === 0) { this.startDiscovery(); }
      })
      .barHeight(68)
      .barBackgroundColor($r('app.color.nav_background'))
      .divider({ strokeWidth: 1, color: $r('app.color.divider') })
      .layoutWeight(1)
    }
    .width('100%')
    .height('100%')
    .backgroundColor($r('app.color.app_background'))
  }
}
