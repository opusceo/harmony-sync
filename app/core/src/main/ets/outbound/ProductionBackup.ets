/**
 * H013.2 P6: the production backup ports behind TrustedSyncAdapter.startBackup, and the production switch.
 *
 * Enabled by the owner for the private 0.0.1 test with disposable data only.
 * NativeBackupPorts still fails closed with BACKUP_DISABLED when this switch is off.
 *
 * ProductionBackupPorts wires the approved core only, in the order the coordinator decides:
 *   acquire  -> acquireBackupLifecycle (a new LifecycleLease and the SendCatalog in it; targets from the paired peer)
 *   prepare  -> prepareFolderGeneration (the grant verified at every start, limits, cancellation, discard on failure)
 *   open     -> Responder over PinnedTlsTransport (the pin is the paired peer's certificate digest from PeerStore, never a hostname)
 *   records  -> BackupRecordFile (the four claims of P3; never "backed up")
 * The platform (TLS port, digest, random ids, folder platform) is injected: the host tests run exactly this class with a scripted
 * peer; NativeBackupPorts.ets supplies the system implementations. Nothing here logs a path, address, key or raw error.
 */
import { common } from '@kit.AbilityKit';
import { FsBoundary, FsUncertainError } from '../FsBoundary';
import { SyncConfig } from '../SyncSession';
import { EnvelopeTicket } from '../OperationEnvelope';
import { BackupLifecycle, BackupPorts, BackupRecordStore, BackupSession, acquireBackupLifecycle, CODE_CANCELLED } from './BackupCoordinator';
import { BackupRecordFile } from './BackupRecordFile';
import { ContentReader } from './ContentReader';
import { FolderGrantKeeper, FolderGrantPlatform, FolderRefusedError } from './FolderGrant';
import { PreparedFolderGeneration, prepareFolderGeneration } from './FolderGeneration';
import { Hello } from '../BepCodec';
import { PinnedTlsTransport, TlsPort } from './PinnedTlsTransport';
import { RESPONDER_IDLE_MS, RESPONDER_MAX_INVALID, Responder, ResponderConfig, ResponderInput, ResponderResult } from './Responder';
import { SandboxAuthorization } from './SandboxAuthorization';
import { OutboundBlockedError, OutboundTarget, TargetSource } from './SendCatalog';
import { shortIdOf } from './VersionAnchor';
import { VerifiedStaging } from './VerifiedStaging';

/** The production switch. false: no production ports, startBackup is BACKUP_DISABLED. Changed only by an owner decision. */
export const PRODUCTION_BACKUP_ENABLED: boolean = true;

export const PRODUCTION_CATALOG_NAME: string = 'harmonysync-outbound.db';
const STAGING_DIR: string = 'backup-staging';

export interface ProductionBackupDeps {
  ctx: common.UIAbilityContext;
  catalogName: string;
  keeper: FolderGrantKeeper;
  platform: FolderGrantPlatform;
  /** A new, unconnected TLS port for this configuration (NativeTlsPort in production). */
  port: (config: SyncConfig) => TlsPort;
  sha256: (data: Uint8Array) => Promise<Uint8Array>;
  /** 32 lowercase hex characters from the platform random source. */
  newId: () => Promise<string>;
  clientVersion: string;
  /** The Responder's run permission; the production factory passes PRODUCTION_BACKUP_ENABLED. */
  enabled: boolean;
}

/** The one target comes from this session’s already composed configuration. */
class ConfigTargets implements TargetSource {
  private peerDigest: Uint8Array;
  private folder: string;
  constructor(config: SyncConfig) { this.peerDigest = config.peerDigest.slice(); this.folder = config.folder; }
  async readTargets(): Promise<OutboundTarget[]> {
    const out: OutboundTarget[] = [];
    const t: OutboundTarget = {
      deviceId: this.peerDigest.slice(), shortId: shortIdOf(this.peerDigest), certSha256: this.peerDigest.slice(), folderId: this.folder,
      label: this.folder, localRoot: '.'
    };
    out.push(t);
    return out;
  }
}

class ResponderSession implements BackupSession {
  private r: Responder;
  constructor(r: Responder) { this.r = r; }
  async run(): Promise<ResponderResult> { return await this.r.run(); }
  abort(reason: string): void { this.r.abort(reason); }
  async release(): Promise<boolean> { return await this.r.release(); }
}

export class ProductionBackupPorts implements BackupPorts {
  readonly records: BackupRecordStore;
  private deps: ProductionBackupDeps;
  private authorization: SandboxAuthorization;
  private reader: ContentReader;
  private staging: VerifiedStaging;
  private stagingRoot: string;
  private prepared: PreparedFolderGeneration | null = null;

  constructor(deps: ProductionBackupDeps) {
    this.deps = deps;
    this.records = new BackupRecordFile(deps.ctx.filesDir);
    this.authorization = new SandboxAuthorization([deps.ctx.filesDir]);
    this.reader = new ContentReader(this.authorization);
    this.stagingRoot = deps.ctx.filesDir + '/' + STAGING_DIR;
    this.staging = new VerifiedStaging(this.authorization, this.stagingRoot, this.reader);
  }

  async acquire(config: SyncConfig, checkpoint?: () => void): Promise<BackupLifecycle> {
    return await acquireBackupLifecycle(this.deps.ctx, this.deps.catalogName, new ConfigTargets(config), checkpoint);
  }

  async prepare(lc: BackupLifecycle, config: SyncConfig, cancelled: () => boolean, ticket?: EnvelopeTicket): Promise<string> {
    this.prepared = null;
    const io: FsBoundary = new FsBoundary();
    if (cancelled()) { throw new FolderRefusedError(CODE_CANCELLED); }
    const present: boolean = await io.access(this.stagingRoot);
    if (cancelled()) { throw new FolderRefusedError(CODE_CANCELLED); }
    if (!present) { await io.mkdir(this.stagingRoot); }
    if (cancelled()) { throw new FolderRefusedError(CODE_CANCELLED); }
    try { await lc.catalog.retirePriorStaging(this.staging, (): void => { if (cancelled()) { throw new FolderRefusedError(CODE_CANCELLED); } }); }
    catch (e) {
      if (FsBoundary.hasUncertain() || e instanceof FsUncertainError) { throw new FolderRefusedError('STAGING_RETENTION_UNCERTAIN', true); }
      if (cancelled()) { throw new FolderRefusedError(CODE_CANCELLED); }
      // A bounded-history refusal keeps its own stable code (GENERATION_HISTORY_FULL), shown as it is; a confirmed
      // removal failure or an unknown object remains a generic blocked retention.
      if (e instanceof OutboundBlockedError && (e as OutboundBlockedError).reason === 'generation_history_full') {
        throw new FolderRefusedError('GENERATION_HISTORY_FULL');
      }
      throw new FolderRefusedError('STAGING_RETENTION_BLOCKED');
    }
    if (cancelled()) { throw new FolderRefusedError(CODE_CANCELLED); }
    const g: PreparedFolderGeneration = await prepareFolderGeneration({
      keeper: this.deps.keeper, platform: this.deps.platform, catalog: lc.catalog, authorization: this.authorization,
      reader: this.reader, staging: this.staging, folderId: config.folder, localDevice: config.localDigest.slice(),
      ticket: ticket, lease: lc.lease, leaseRoot: this.deps.ctx.filesDir, newGenerationId: async (): Promise<string> => 'generation-' + (await this.deps.newId()), cancelled: cancelled
    });
    this.prepared = g;
    return g.generationId;
  }

  async open(lc: BackupLifecycle, token: number, generationId: string, config: SyncConfig): Promise<BackupSession> {
    const g: PreparedFolderGeneration | null = this.prepared;
    if (g === null || g.generationId !== generationId) { throw new Error('no prepared generation for this session'); }
    const hello: Hello = { deviceName: config.localName, clientName: 'harmony-sync', clientVersion: this.deps.clientVersion };
    const cfg: ResponderConfig = {
      labRun: this.deps.enabled, address: config.address, port: config.port, connectMs: 10000,
      localDevice: config.localDigest.slice(), remoteDevice: config.peerDigest.slice(), folderLabel: config.folder,
      localName: config.localName, peerName: config.peerName, hello: hello, idleMs: RESPONDER_IDLE_MS, helloMs: 10000, sendMs: 10000,
      closeMs: 5000, blockMs: 15000, maxInvalid: RESPONDER_MAX_INVALID
    };
    const input: ResponderInput = {
      lease: lc.lease, leaseRoot: this.deps.ctx.filesDir, catalog: lc.catalog, staging: this.staging, guard: g.guard,
      authorization: this.authorization, manifest: g.manifest, published: g.published, sources: g.sources, catalogToken: token
    };
    const transport: PinnedTlsTransport = new PinnedTlsTransport(this.deps.port(config), config.peerDigest.slice(),
      (d: Uint8Array): Promise<Uint8Array> => this.deps.sha256(d));
    return new ResponderSession(new Responder(cfg, input, transport));
  }

  async newSessionId(): Promise<string> { return await this.deps.newId(); }
}
