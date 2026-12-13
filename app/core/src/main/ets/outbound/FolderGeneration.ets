/**
 * H013.2 P5 (design §4): the production preparation of one generation from the user-selected folder, with the existing core only:
 * SandboxAuthorization ('uri' grant per file, below the folder grant), SourceScanner (limits), ContentReader + BlockHasher (first pass),
 * SendCatalog.stageItem with VerifiedStaging (second pass against the first, source identity re-checked), ManifestBuilder and
 * SendCatalog.assignVersions (P2). It runs inside the session lifecycle (BackupPorts.prepare) BEFORE the session operation.
 *
 * Scope (owner decision for P5): one folder, its regular files directly inside it. A subfolder or any other entry refuses the whole
 * generation with a stable code instead of being skipped silently. Limits (design §4 point 5) refuse before anything is published:
 * LIMIT_FILES (1000), LIMIT_BLOCKS (8192 blocks), LIMIT_SIZE (4 GiB). A grant lost during the work is GRANT_REVOKED before the
 * generation exists, GENERATION_INVALID after; a source that changed is SOURCE_CHANGED. A generation that fails after it began is
 * discarded (its own staging copies only); a discard that does not confirm is uncertain. Nothing deletes a source or remote data.
 *
 * P5.1-M02: the folder listing is bounded (FolderGrantPlatform.list with limit MAX_SOURCE_FILES: listNum and D9a budgets in
 * listFolderEntries). P5.1-M04: input.cancelled is polled between every native step (after each hashed block of the first pass and
 * between staged files). A cancellation is CANCELLED only when nothing of this preparation can still be running natively (no overdue
 * FsBoundary call) and a begun generation was discarded with confirmation; otherwise it is CANCEL_UNCERTAIN (uncertain, quarantine).
 * The latency of a cancellation is one native step: at most one block of the first pass, or one whole file of the second pass.
 */
import { BlockInfo } from '../IndexCodec';
import { EnvelopeTicket } from '../OperationEnvelope';
import { LifecycleLease } from '../LifecycleLease';
import { BlockHasher } from './BlockHasher';
import { ContentReader, GrantLostError, SourceChangedError, SourceHandle } from './ContentReader';
import { GenerationGuard, GenerationInvalidatedError } from './GenerationGuard';
import { Manifest, ManifestBuilder, ManifestFile } from './ManifestBuilder';
import { SandboxAuthorization } from './SandboxAuthorization';
import { GenerationState, OutboundBlockedError, PublishedGeneration, SendCatalog, VersionAssignment } from './SendCatalog';
import { CatalogUncertainError } from '../TransactionBoundary';
import {
  DEFAULT_BLOCK_SIZE, MAX_SOURCE_BYTES, MAX_SOURCE_FILES, SourceCandidate, SourceDescriptor, SourceScanner, UnsupportedSourceError
} from './SourceScanner';
import { CLEANUP_REMOVED, CLEANUP_UNCERTAIN, StagingError, StagingRecord, VerifiedStaging } from './VerifiedStaging';
import { FsBoundary, FsTimeoutError } from '../FsBoundary';
import {
  CODE_FOLDER_UNREADABLE, CODE_FOLDER_UNSUPPORTED_ENTRY, CODE_LIMIT_FILES, FolderEntry, plainName, FolderGrantKeeper, FolderGrantPlatform, FolderRefusedError, VerifiedFolder
} from './FolderGrant';
import { CODE_CANCELLED } from './BackupCoordinator';

export { CODE_FOLDER_UNREADABLE, CODE_FOLDER_UNSUPPORTED_ENTRY, CODE_LIMIT_FILES } from './FolderGrant';
export const CODE_CANCEL_UNCERTAIN: string = 'CANCEL_UNCERTAIN';
export const CODE_FOLDER_EMPTY: string = 'FOLDER_EMPTY';
export const CODE_FOLDER_HAS_SUBFOLDERS: string = 'FOLDER_HAS_SUBFOLDERS';
export const CODE_LIMIT_BLOCKS: string = 'LIMIT_BLOCKS';
export const CODE_LIMIT_SIZE: string = 'LIMIT_SIZE';
export const CODE_SOURCE_CHANGED: string = 'SOURCE_CHANGED';
export const CODE_GENERATION_INVALID: string = 'GENERATION_INVALID';
export const CODE_GENERATION_DISCARD_UNCERTAIN: string = 'GENERATION_DISCARD_UNCERTAIN';

/** What the session needs from the prepared generation (the Responder input), nothing more. */
export interface PreparedFolderGeneration {
  generationId: string;
  folder: VerifiedFolder;
  manifest: Manifest;
  published: PublishedGeneration;
  guard: GenerationGuard;
  sources: SourceDescriptor[];
}

export interface FolderGenerationInput {
  keeper: FolderGrantKeeper;
  ticket?: EnvelopeTicket;
  lease?: LifecycleLease;
  leaseRoot?: string;
  platform: FolderGrantPlatform;
  catalog: SendCatalog;
  authorization: SandboxAuthorization;
  reader: ContentReader;
  staging: VerifiedStaging;
  folderId: string;
  localDevice: Uint8Array;
  /** A new generation identity (platform random). */
  newGenerationId: () => Promise<string>;
  /** P5.1-M04: true once the user (or the lifecycle) cancelled; polled between native steps, never interrupts one. */
  cancelled?: () => boolean;
}

/** Thrown at a cancellation point; converted by prepareFolderGeneration into CANCELLED or CANCEL_UNCERTAIN. */
class PrepareCancelled extends Error {
  constructor() { super('cancelled'); }
}

function stopIfCancelled(input: FolderGenerationInput): void {
  if (input.cancelled !== undefined && input.cancelled()) { throw new PrepareCancelled(); }
}

function limitOf(e: UnsupportedSourceError): string {
  if (e.reason === 'block count limit') { return CODE_LIMIT_BLOCKS; }
  if (e.reason === 'file size limit') { return CODE_LIMIT_SIZE; }
  if (e.reason.startsWith('source not authorized')) { return 'GRANT_REVOKED'; }
  return CODE_FOLDER_UNREADABLE;
}

/** The class of a failure while the generation is being built: typed, never read from a message. */
function codeOf(e: Error, begun: boolean): FolderRefusedError {
  if (e instanceof StagingError && (e as StagingError).rootCause instanceof PrepareCancelled) {
    const safe: boolean = (e as StagingError).cleanup.state === CLEANUP_REMOVED && !FsBoundary.hasUncertain();
    return new FolderRefusedError(safe ? CODE_CANCELLED : CODE_CANCEL_UNCERTAIN, !safe);
  }
  if (e instanceof StagingError && (e as StagingError).cleanup.state === CLEANUP_UNCERTAIN) {
    return new FolderRefusedError(CODE_GENERATION_DISCARD_UNCERTAIN, true);
  }
  if (e instanceof PrepareCancelled) {
    // a cancellation is complete only when no native call of this preparation is still running
    return new FolderRefusedError(FsBoundary.hasUncertain() ? CODE_CANCEL_UNCERTAIN : CODE_CANCELLED, FsBoundary.hasUncertain());
  }
  if (e instanceof FolderRefusedError) { return e as FolderRefusedError; }
  if (e instanceof FsTimeoutError || FsBoundary.hasUncertain()) { return new FolderRefusedError(CODE_FOLDER_UNREADABLE, true); }
  if (e instanceof GrantLostError) { return new FolderRefusedError(begun ? CODE_GENERATION_INVALID : 'GRANT_REVOKED'); }
  if (e instanceof GenerationInvalidatedError) { return new FolderRefusedError(CODE_GENERATION_INVALID); }
  if (e instanceof SourceChangedError) { return new FolderRefusedError(CODE_SOURCE_CHANGED); }
  if (e instanceof UnsupportedSourceError) { return new FolderRefusedError(limitOf(e as UnsupportedSourceError)); }
  return new FolderRefusedError(begun ? CODE_GENERATION_INVALID : CODE_FOLDER_UNREADABLE);
}

async function nextEpoch(catalog: SendCatalog): Promise<number> {
  const all: GenerationState[] = await catalog.generations();
  let max: number = 0;
  for (const g of all) { if (g.epoch > max) { max = g.epoch; } }
  return max + 1;
}

/** The candidates of the folder: its regular files, sorted, each authorized later by its own URI below the folder grant. */
async function candidatesOf(input: FolderGenerationInput, folder: VerifiedFolder): Promise<SourceCandidate[]> {
  let entries: FolderEntry[] = [];
  try {
    entries = await input.platform.list(folder.uri, MAX_SOURCE_FILES);
  } catch (e) {
    if (e instanceof FolderRefusedError) { throw e as Error; }
    // an expired D9a budget leaves a native call running: uncertain, never a plain refusal
    if (e instanceof FsTimeoutError || FsBoundary.hasUncertain()) { throw new FolderRefusedError(CODE_FOLDER_UNREADABLE, true); }
    throw new FolderRefusedError(CODE_FOLDER_UNREADABLE);
  }
  if (!Array.isArray(entries) || entries.length > MAX_SOURCE_FILES + 1) { throw new FolderRefusedError(CODE_FOLDER_UNREADABLE); }
  if (entries.length > MAX_SOURCE_FILES) { throw new FolderRefusedError(CODE_LIMIT_FILES); }
  const names: string[] = [];
  for (const entry of entries) {
    if (entry.kind === 'directory') { throw new FolderRefusedError(CODE_FOLDER_HAS_SUBFOLDERS); }
    if (entry.kind !== 'file' || !plainName(entry.name)) { throw new FolderRefusedError(CODE_FOLDER_UNSUPPORTED_ENTRY); }
    names.push(entry.name);
  }
  if (names.length === 0) { throw new FolderRefusedError(CODE_FOLDER_EMPTY); }
  names.sort();
  const out: SourceCandidate[] = [];
  for (let i = 0; i < names.length; i++) {
    stopIfCancelled(input);
    const uri: string = folder.uri + '/' + encodeURIComponent(names[i]);
    const key: string = await input.catalog.sourceItemKey(input.folderId, 'file', uri, names[i], (): void => { stopIfCancelled(input); });
    const c: SourceCandidate = {
      itemKey: key, name: names[i], kind: 'file', sourceUri: uri,
      grant: { grantId: folder.grantId, kind: 'uri' }, versionJson: '[{"id":"1","value":"1"}]', sequence: String(i + 1)
    };
    out.push(c);
  }
  return out;
}

/**
 * Verifies the grant (every start), then builds, stages and records the generation. Throws FolderRefusedError only; uncertain=true
 * means the caller quarantines. The returned generation is published in the catalog (state closed, manifest recorded).
 */
export async function prepareFolderGeneration(input: FolderGenerationInput): Promise<PreparedFolderGeneration> {
  if (input.ticket !== undefined && (input.lease === undefined || input.leaseRoot === undefined)) { throw new FolderRefusedError('GRANT_BUSY'); }
  const folder: VerifiedFolder = input.ticket !== undefined ? await input.keeper.verifyBorrowed(input.ticket, input.lease!, input.leaseRoot!) :
    input.lease !== undefined && input.leaseRoot !== undefined ? await input.keeper.verifyExistingLease(input.lease, input.leaseRoot) : await input.keeper.verify();
  let generationId: string = '';
  let begun: boolean = false;
  try {
    stopIfCancelled(input);
    const candidates: SourceCandidate[] = await candidatesOf(input, folder);
    stopIfCancelled(input);
    const descriptors: SourceDescriptor[] = await new SourceScanner(input.authorization).scan(candidates, DEFAULT_BLOCK_SIZE, (): void => { stopIfCancelled(input); });
    stopIfCancelled(input);
    let total: number = 0;
    for (const d of descriptors) { total += Number(d.size); }
    if (total > MAX_SOURCE_BYTES) { throw new FolderRefusedError(CODE_LIMIT_SIZE); }
    // first pass: the blocks the staging copy must reproduce
    const expected: BlockInfo[][] = [];
    const onBlock = async (index: number): Promise<void> => { stopIfCancelled(input); };
    const checkpoint = (): void => { stopIfCancelled(input); };
    for (const d of descriptors) {
      stopIfCancelled(input);
      const handle: SourceHandle = await input.reader.open(d, 'folder-first-pass', checkpoint);
      let primary: Error | undefined = undefined;
      try {
        stopIfCancelled(input);
        expected.push((await new BlockHasher(d.blockSize).hashPass(handle, d.size, { onBlock: onBlock, checkpoint: checkpoint })).blocks);
      } catch (e) {
        primary = e as Error;
        throw e as Error;
      } finally {
        await handle.close(primary);
      }
    }
    stopIfCancelled(input);
    generationId = await input.newGenerationId();
    stopIfCancelled(input);
    const epoch: number = await nextEpoch(input.catalog);
    stopIfCancelled(input);
    const snapshot: Record<string, string> = {};
    for (const d of descriptors) { snapshot[d.itemKey] = d.grant.grantId; }
    await input.catalog.beginGeneration({
      generationId: generationId, epoch: epoch, folderId: input.folderId, root: folder.uri,
      grantSnapshot: JSON.stringify(snapshot), itemCount: descriptors.length
    }, undefined, checkpoint);
    begun = true;
    stopIfCancelled(input);
    const records: StagingRecord[] = [];
    // second pass: each staged copy is verified against the first pass and the source identity (VerifiedStaging)
    for (let i = 0; i < descriptors.length; i++) {
      stopIfCancelled(input);
      records.push(await input.catalog.stageItem(generationId, descriptors[i], expected[i], input.staging, undefined, (): void => { stopIfCancelled(input); }));
    }
    stopIfCancelled(input);
    await input.catalog.closeGeneration(generationId, undefined, checkpoint);
    stopIfCancelled(input);
    const files: ManifestFile[] = [];
    for (let i = 0; i < descriptors.length; i++) {
      const r: StagingRecord = records[i];
      const f: ManifestFile = {
        itemKey: descriptors[i].itemKey, name: descriptors[i].name, kind: 'file', size: r.size, blockSize: r.blockSize, blocks: r.blocks,
        mtimeMs: descriptors[i].mtimeMs, versionJson: descriptors[i].versionJson, sequence: String(i + 1), deleted: false,
        origin: 'staging', stagedSha256: r.stagedSha256, grantId: r.grantId
      };
      files.push(f);
    }
    // Version assignments are never rolled back; cancellation still prevents manifest publication.
    stopIfCancelled(input);
    const assigned: VersionAssignment[] = await input.catalog.assignVersions(generationId, input.localDevice, files, checkpoint);
    stopIfCancelled(input);
    for (const f of files) {
      let found: boolean = false;
      for (const a of assigned) { if (a.name === f.name) { f.versionJson = a.versionJson; found = true; } }
      if (!found) { throw new FolderRefusedError(CODE_GENERATION_INVALID); }
    }
    const manifest: Manifest = await new ManifestBuilder().build({
      generationId: generationId, epoch: epoch, folderId: input.folderId, state: 'closed', serveMode: 'staging', files: files
    }, checkpoint);
    stopIfCancelled(input);
    await input.catalog.recordManifest(manifest, checkpoint);
    stopIfCancelled(input);
    const published: PublishedGeneration = {
      generationId: generationId, epoch: epoch, manifestId: manifest.manifestId, folderId: input.folderId
    };
    const p: PreparedFolderGeneration = {
      generationId: generationId, folder: folder, manifest: manifest, published: published,
      guard: new GenerationGuard(generationId, new FsBoundary(), input.reader), sources: descriptors
    };
    return p;
  } catch (e) {
    // an uncertain catalog stays uncertain as it is (the coordinator quarantines); nothing more is attempted on it
    if (e instanceof CatalogUncertainError) { throw e as Error; }
    // the catalog's own refusals (P2 version codes, busy) keep their typed error after the discard
    const own: boolean = e instanceof OutboundBlockedError;
    const refusal: FolderRefusedError = codeOf(e as Error, begun);
    if (!begun) { if (own) { throw e as Error; } throw refusal; }
    // the failed generation is never offered: its staging copies are discarded; the source is never touched
    let discarded: boolean = false;
    try { discarded = await input.catalog.discardGeneration(generationId, 'prepare-' + refusal.code.toLowerCase()); }
    catch (x) { discarded = false; }
    if (!discarded || refusal.uncertain) { throw new FolderRefusedError(refusal.uncertain ? refusal.code : CODE_GENERATION_DISCARD_UNCERTAIN, true); }
    if (own) { throw e as Error; }
    throw refusal;
  }
}
