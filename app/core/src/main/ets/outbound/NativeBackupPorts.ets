/**
 * H013.2 P6: the system side of the production backup. Not host-tested (TLS socket, crypto, picker); its parts are:
 * NativeTlsPort (E-B), NativeFolderGrantPlatform (P5), the platform SHA-256 and random source. ProductionBackupPorts.ets holds the
 * logic and is host-tested with the same code paths.
 *
 * productionBackupPorts() returns undefined while PRODUCTION_BACKUP_ENABLED is false: the adapter then has no ports and every backup
 * start is BACKUP_DISABLED before any I/O. The folder keeper exists regardless: choosing a folder and managing its grants (G1-G3)
 * do not send anything.
 */
import { common } from '@kit.AbilityKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { util } from '@kit.ArkTS';
import { ConfigResult } from '../ConfigProvider';
import { LifecycleLease } from '../LifecycleLease';
import { OperationEnvelope } from '../OperationEnvelope';
import { SyncConfig } from '../SyncSession';
import { BackupPorts } from './BackupCoordinator';
import { BackupRecordFile } from './BackupRecordFile';
import { FOLDER_GRANT_RECORD_NAME, FolderGrantKeeper, FolderGrantPlatform } from './FolderGrant';
import { NativeFolderGrantPlatform } from './NativeFolderGrant';
import { NativeTlsPort } from './NativeTlsPort';
import { TlsPort } from './PinnedTlsTransport';
import { PRODUCTION_BACKUP_ENABLED, PRODUCTION_CATALOG_NAME, ProductionBackupPorts } from './ProductionBackup';

async function nativeId(): Promise<string> { return util.generateRandomUUID(false).replace(/-/g, ''); }

async function nativeSha256(data: Uint8Array): Promise<Uint8Array> {
  const md: cryptoFramework.Md = cryptoFramework.createMd('SHA256');
  await md.update({ data: data });
  return (await md.digest()).data;
}

/** The folder of the backup: one keeper per process (its busy flag and the session lease guard the grant operations). */
export function nativeFolderKeeper(ctx: common.UIAbilityContext, platform: FolderGrantPlatform, envelope?: OperationEnvelope): FolderGrantKeeper {
  return new FolderGrantKeeper(platform, new BackupRecordFile(ctx.filesDir, FOLDER_GRANT_RECORD_NAME), nativeId,
    async (): Promise<LifecycleLease> => await LifecycleLease.acquire(ctx.filesDir), envelope, ctx.filesDir);
}

export function nativeFolderPlatform(ctx: common.UIAbilityContext): NativeFolderGrantPlatform {
  return new NativeFolderGrantPlatform(ctx);
}

/** The production ports, or undefined while the production switch is off (BACKUP_DISABLED). */
export function productionBackupPorts(ctx: common.UIAbilityContext, configSource: () => Promise<ConfigResult>,
  keeper: FolderGrantKeeper, platform: FolderGrantPlatform, clientVersion: string): BackupPorts | undefined {
  if (!PRODUCTION_BACKUP_ENABLED) { return undefined; }
  return new ProductionBackupPorts({
    ctx: ctx, catalogName: PRODUCTION_CATALOG_NAME, keeper: keeper, platform: platform,
    port: (c: SyncConfig): TlsPort => new NativeTlsPort(c.ca, c.clientCert, c.clientKey), sha256: nativeSha256, newId: nativeId,
    clientVersion: clientVersion, enabled: PRODUCTION_BACKUP_ENABLED
  });
}
