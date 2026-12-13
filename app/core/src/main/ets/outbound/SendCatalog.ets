import { common } from '@kit.AbilityKit';
import { NativeCatalogStore, OutboundCatalogSchema } from '../CatalogStore';
import { LifecycleLease } from '../LifecycleLease';
import { SessionRejectedError } from '../SessionAdmission';
import { CatalogTx, CatalogUncertainError, SqlValue } from '../TransactionBoundary';
import { FsBoundary, FsUncertainError } from '../FsBoundary';
import { CoreLog } from '../CoreLog';
import { hex, unhex } from '../BepCodec';
import { BlockInfo, Counter, FileIndex, FileInfo, encodeIndex, transferable } from '../IndexCodec';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { util } from '@kit.ArkTS';
import {
  OUTBOUND_DDL, OUTBOUND_MIGRATABLE_SCHEMA_VERSIONS, OUTBOUND_SCHEMA_VERSION, OUTBOUND_SCHEMA_VERSION_KEY, OUTBOUND_TABLES,
  OUTBOUND_TRIGGERS, OUTBOUND_V2_TABLES, OUTBOUND_V2_TRIGGERS, OUTBOUND_V3_TABLES, OUTBOUND_V3_TRIGGERS
} from './OutboundDDL';
import {
  Manifest, ManifestFile, WIRE_INVALID, WIRE_NO_PERMISSIONS, WIRE_TYPE, versionContentOfFile, versionContentText
} from './ManifestBuilder';
import {
  AnchorCorruptError, AnchorEntry, MAX_EPOCH, VersionAnchorFile, deviceHexOf, folderHexOf, shortIdOf, versionJsonOf
} from './VersionAnchor';
import { SourceDescriptor } from './SourceScanner';
import { SandboxAuthorization, isUriLocation } from './SandboxAuthorization';
import { BlockRequest } from '../BlockCodec';
import { isBootId, processBootId } from './ProcessBoot';
import {
  CLEANUP_ABSENT_DETAIL, CLEANUP_NOT_ATTEMPTED, CLEANUP_REFUSED, CLEANUP_REMOVED, CLEANUP_UNCERTAIN,
  STAGING_MISMATCH, STAGING_MISSING,
  STAGING_VERIFIED, StagingError, StagingObjectPaths, StagingOutcome, StagingRecord, VerifiedStaging, BlockGrant
} from './VerifiedStaging';

/** States of a recorded staging object. Only 'verified' may ever be part of an available file. */
export const STAGING_STATE_CLAIMED:string='claimed';
export const STAGING_STATE_VERIFIED:string='verified';
export const STAGING_STATE_ABANDONED:string='abandoned';
export const STAGING_STATE_REMOVED:string='removed';
export const STAGING_STATE_MISSING:string='missing';
export const STAGING_STATE_STALE:string='stale';
export const STAGING_STATE_UNCERTAIN:string='uncertain';

/**
 * D2-D (section 10, mentor finding): the metadata of historical generations (source_generations, manifests,
 * manifest_files, manifest_blocks, staging_records, generation_items, generation_versions, generation_boot) grows
 * with every backup and has no upper bound; retiring the physical staging does not bound the database. The first
 * beta therefore refuses a further backup once the retained generation history reaches this bound: no destructive
 * compaction, no automatic history reset (both need a separately approved decision). BEP version history
 * (file_versions) and the version anchor are NOT counted by this limit and are never reset.
 */
export const MAX_RETAINED_GENERATIONS:number=16;

/** A backup target as the inbound catalog knows it. It is copied into the outbound catalog, never linked. */
export interface OutboundTarget {
  deviceId:Uint8Array;shortId:string;certSha256:Uint8Array;
  folderId:string;label:string;localRoot:string;
}

/**
 * The only way the outbound catalog may read the inbound catalog: a read-only source of the target
 * snapshot. It is an explicit seam so a test can replace it, and it never writes into the inbound database.
 */
export interface TargetSource { readTargets():Promise<OutboundTarget[]>; }

export interface SourceItemRecord {
  itemKey:string;folderId:string;name:string;kind:string;sourceUri:string;
  fileId:string;grantId:string;grantPersisted:boolean;available:boolean;unavailableReason:string;
}

export interface GenerationRecord {
  generationId:string;epoch:number;folderId:string;root:string;grantSnapshot:string;itemCount:number;
}

export interface StagingIntent {
  generationId:string;epoch:number;folderId:string;itemKey:string;grantId:string;stagedPath:string;
}

export interface GenerationState {
  generationId:string;epoch:number;folderId:string;state:string;itemCount:number;
}

export interface StagingState {
  recordId:number;generationId:string;epoch:number;folderId:string;itemKey:string;grantId:string;
  manifestId:string;stagedPath:string;state:string;size:string;stagedSha256:string;blockCount:number;detail:string;
}

export interface AvailableFile {
  manifestId:string;generationId:string;epoch:number;folderId:string;name:string;itemKey:string;
  /** The grant this generation was bound to, never the grant the item happens to carry now. */
  grantId:string;
  /** The location this generation was bound to. */
  sourceUri:string;
  /** The grant the item carries at this moment. It is reported, never used to widen the binding. */
  currentGrantId:string;
  origin:string;size:string;blockSize:number;stagedPath:string;stagedSha256:string;
  blocks:BlockInfo[];
}

/** One item bound to one generation with the grant and the location it had when it was bound. */
export interface BoundItem {
  itemKey:string;folderId:string;grantId:string;sourceUri:string;currentGrantId:string;
}

/** One recorded manifest file row, as the proof that the recorded rows are the canonical manifest reads it. */
interface StoredFileRow {
  name:string;itemKey:string;origin:string;stagedSha256:string;size:string;blockSize:number;
  modifiedS:string;modifiedNs:number;modifiedBy:string;permissions:number;deleted:number;
  versionJson:string;sequence:string;symlinkTarget:string;
}

/** One staging record of a generation, as the completeness check and the manifest recording read it. */
interface StagingRow {
  itemKey:string;grantId:string;epoch:number;folderId:string;state:string;path:string;sha:string;
  size:string;blockCount:number;manifestId:string;
}

export interface SourceItemState {itemKey:string;sourceUri:string;grantId:string;}

export interface RecordedCopy {name:string;size:string;blockSize:number;stagedSha256:string;blocks:BlockInfo[];}

export interface RecoveryEntry {
  generationId:string;itemKey:string;path:string;action:string;state:string;detail:string;
}

export interface SendRecoveryReport {
  discardedGenerations:string[];
  entries:RecoveryEntry[];
  /** Objects below the staging root that no record of this catalog accounts for. Reported, never touched. */
  unrecorded:string[];
  verified:number;removed:number;missing:number;stale:number;uncertain:number;
  /** Recorded objects whose removal returned a definite native error (confirmed still present): a blocked cleanup, never a quarantine. */
  refused:number;
  /** Recorded objects that were already gone when this recovery ran: confirmed gone, but nothing was removed. */
  absent:number;
  /** Staging records that were still 'claimed' when this recovery ran: the abandoned claims it cleaned. */
  abandoned:number;
}

// ---- RequestBudget (H013.2 E-C) begin ----
/**
 * H013.2 E-C (contract T4, acceptance R07): the limits of the block requests of one outbound session. It lives in this file because
 * the accepted design adds ONE query interface to SendCatalog and no new module for E-C.
 *
 * One budget belongs to one published generation (its manifest) and to one session. It distinguishes four limits:
 *  - requests in flight at the same time (authorized, not yet released),
 *  - bytes of those requests (memory bound: an authorized block may be held in memory until its Response is written),
 *  - the size of one requested block,
 *  - the bytes requested over the whole session (a full retransmission fits, a peer that loops does not).
 * The first violation ends the budget for the session (contract T4: exceeding a limit ends the session 'refused'); every later
 * request gets the same first cause. Releasing is idempotent; abort() (the session is interrupted) releases everything at once and
 * makes later releases no-ops. A refusal of a request (wrong block, wrong hash) releases its reservation, but its bytes stay counted
 * in the session total: they were requested.
 *
 * The values live in REQUEST_LIMITS and nowhere else. A budget may be built with tighter limits (tests), never with looser ones.
 * No platform call, no I/O; this module only counts. No Map/Set deletion (the emulator runtime throws on Map.delete).
 */

export interface RequestLimits {
  readonly maxConcurrent: number;
  readonly maxOutstandingBytes: number;
  readonly maxBlockBytes: number;
  readonly sessionFactor: number;
}

/**
 * The one place of the values (rationale in docs/H013-2-DESIGN.md T4 and experiments/H013-1B/RESULT-E-C.md):
 *  - maxConcurrent 16: the proposal of contract T4.
 *  - maxBlockBytes 1 MiB: a power-of-two block size inside the BEP range (128 KiB .. 16 MiB); every file ManifestBuilder accepts
 *    (at most 4 GiB, at most 8192 blocks per manifest) can be cut into blocks of at most 1 MiB; one Response with such a block fits
 *    the FrameRules Response cap and the PeerLink queue (4 MiB).
 *  - maxOutstandingBytes 8 MiB: the memory the authorized-but-unwritten blocks of one session may hold; two PeerLink queues, at least
 *    eight maximal blocks; deliberately below maxConcurrent x maxBlockBytes, so it is its own limit.
 *  - sessionFactor 2: the session may request at most twice the bytes of the generation (contract T4).
 */
export const REQUEST_LIMITS: RequestLimits = {
  maxConcurrent: 16,
  maxOutstandingBytes: 8388608,
  maxBlockBytes: 1048576,
  sessionFactor: 2,
};

/**
 * E-C.1 / EC-M03: the contract the budgets are built and judged by is a private snapshot taken when this module is evaluated, before
 * any importer runs. The readonly fields make a write into REQUEST_LIMITS a compile error in ArkTS (Object.freeze is not available,
 * arkts-limited-stdlib); the snapshot makes even such a write (plain JS, a forced cast) unable to widen what a budget admits.
 */
const CONTRACT_LIMITS: RequestLimits = {
  maxConcurrent: REQUEST_LIMITS.maxConcurrent,
  maxOutstandingBytes: REQUEST_LIMITS.maxOutstandingBytes,
  maxBlockBytes: REQUEST_LIMITS.maxBlockBytes,
  sessionFactor: REQUEST_LIMITS.sessionFactor,
};

/** Stable codes of RequestLimitError. */
export const LIMIT_CONCURRENT: string = 'concurrent_requests';
export const LIMIT_OUTSTANDING: string = 'outstanding_bytes';
export const LIMIT_BLOCK: string = 'block_size';
export const LIMIT_SESSION: string = 'session_bytes';
export const LIMIT_INVALID: string = 'request_invalid';
export const LIMIT_CLOSED: string = 'budget_closed';

/** A request limit was exceeded: the session ends ('refused'). The message is the code and nothing else. */
export class RequestLimitError extends Error {
  readonly code: string;
  constructor(code: string) { super(code); this.code = code; }
}

function positiveInteger(n: number): boolean {
  return typeof n === 'number' && Number.isSafeInteger(n) && n > 0;
}

/** One admitted request. release() returns its share exactly once; later calls (and calls after abort) do nothing. */
export class Reservation {
  readonly size: number;
  private budget: RequestBudget;
  private released: boolean = false;
  constructor(budget: RequestBudget, size: number) { this.budget = budget; this.size = size; }
  isReleased(): boolean { return this.released; }
  release(): void {
    if (this.released) { return; }
    this.released = true;
    this.budget.returned(this);
  }
  /** Used by abort(): the budget has already dropped this share. */
  markReleased(): void { this.released = true; }
}

export class RequestBudget {
  readonly manifestId: string;
  readonly generationBytes: number;
  private readonly limits: RequestLimits;
  private live: Reservation[] = [];
  private bytesInFlight: number = 0;
  private requested: number = 0;
  private firstCause: string = '';
  private closed: boolean = false;

  constructor(manifestId: string, generationBytes: number, limits?: RequestLimits) {
    if (typeof manifestId !== 'string' || manifestId.length === 0) { throw new Error('a budget needs the manifest it belongs to'); }
    if (typeof generationBytes !== 'number' || !Number.isSafeInteger(generationBytes) || generationBytes < 0) {
      throw new Error('invalid generation size');
    }
    const l: RequestLimits = limits === undefined ? CONTRACT_LIMITS : limits;
    // Limits can only be tightened: a looser budget than the contract is a configuration error, never a silent widening.
    if (!positiveInteger(l.maxConcurrent) || !positiveInteger(l.maxOutstandingBytes) || !positiveInteger(l.maxBlockBytes) ||
      !positiveInteger(l.sessionFactor) || l.maxConcurrent > CONTRACT_LIMITS.maxConcurrent ||
      l.maxOutstandingBytes > CONTRACT_LIMITS.maxOutstandingBytes || l.maxBlockBytes > CONTRACT_LIMITS.maxBlockBytes ||
      l.sessionFactor > CONTRACT_LIMITS.sessionFactor) {
      throw new Error('request limits looser than the contract');
    }
    this.manifestId = manifestId;
    this.generationBytes = generationBytes;
    this.limits = { maxConcurrent: l.maxConcurrent, maxOutstandingBytes: l.maxOutstandingBytes, maxBlockBytes: l.maxBlockBytes,
      sessionFactor: l.sessionFactor };
  }

  inFlight(): number { return this.live.length; }
  outstandingBytes(): number { return this.bytesInFlight; }
  sessionBytes(): number { return this.requested; }
  /** The first violated limit ('' while none): once set the session is over. */
  trippedBy(): string { return this.firstCause; }
  /** E-C.1: the session still admits requests (neither aborted nor tripped). Terminal: once false it never becomes true again. */
  isLive(): boolean { return !this.closed && this.firstCause === ''; }

  /** Admits one request of `size` bytes, or throws RequestLimitError. Nothing is reserved when it throws. */
  reserve(size: number): Reservation {
    if (this.firstCause !== '') { throw new RequestLimitError(this.firstCause); }
    if (this.closed) { throw new RequestLimitError(LIMIT_CLOSED); }
    if (!positiveInteger(size)) { this.trip(LIMIT_INVALID); }
    if (size > this.limits.maxBlockBytes) { this.trip(LIMIT_BLOCK); }
    if (this.live.length + 1 > this.limits.maxConcurrent) { this.trip(LIMIT_CONCURRENT); }
    if (this.bytesInFlight + size > this.limits.maxOutstandingBytes) { this.trip(LIMIT_OUTSTANDING); }
    if (this.requested + size > this.generationBytes * this.limits.sessionFactor) { this.trip(LIMIT_SESSION); }
    const r: Reservation = new Reservation(this, size);
    this.live.push(r);
    this.bytesInFlight += size;
    this.requested += size;
    return r;
  }

  /** The session is interrupted: every reservation is released now, nothing is admitted any more. Idempotent. */
  abort(): void {
    this.closed = true;
    const list: Reservation[] = this.live;
    this.live = [];
    this.bytesInFlight = 0;
    for (let i = 0; i < list.length; i++) { list[i].markReleased(); }
  }

  /** Called by Reservation.release() exactly once per reservation. */
  returned(r: Reservation): void {
    const at: number = this.live.indexOf(r);
    if (at < 0) { return; }
    this.live.splice(at, 1);
    this.bytesInFlight -= r.size;
  }

  private trip(code: string): never {
    if (this.firstCause === '') { this.firstCause = code; }
    throw new RequestLimitError(this.firstCause);
  }
}
// ---- RequestBudget (H013.2 E-C) end ----

/**
 * H013.2 E-C: the generation a session has published, as the session knows it (never as the peer says it). The four values identify
 * one immutable generation: its id and epoch, the digest of its manifest and its folder.
 */
export interface PublishedGeneration {generationId:string;epoch:number;manifestId:string;folderId:string;}

/** H013.2 E-C: BlockGrant (one block of one published generation) is declared in VerifiedStaging.ets since E-D (D1 reads it there). */

/** OutboundBlockedError.reason of every refusal of authorizeBlock / requestBudget; the detail is one of the BLOCK_* codes. */
export const BLOCK_REFUSED:string='block_refused';
export const BLOCK_REQUEST_INVALID:string='request_invalid';
export const BLOCK_BUDGET_MISMATCH:string='budget_mismatch';
export const BLOCK_FOLDER_MISMATCH:string='folder_mismatch';
export const BLOCK_GENERATION_MISMATCH:string='generation_mismatch';
export const BLOCK_NOT_STAGED:string='not_staged';
export const BLOCK_METADATA_INVALID:string='metadata_invalid';
export const BLOCK_NO_SUCH_BLOCK:string='no_such_block';
export const BLOCK_HASH_MISMATCH:string='hash_mismatch';
export const BLOCK_NOT_SERVABLE:string='not_servable';
/** H013.2 P1: the generation was begun by an earlier process (or carries no process binding): it is never served again. */
export const BLOCK_GENERATION_STALE:string='generation_stale';

/** The run may not continue. Nothing is written and nothing is repaired silently. */
export class OutboundBlockedError extends Error {
  readonly reason:string;
  readonly detail:string;
  constructor(reason:string,detail:string){
    super('outbound catalog blocked: '+reason+': '+detail);
    this.reason=reason;this.detail=detail;
  }
}

type Args = SqlValue[];

function requireOk(ok:boolean,message:string):void{if(!ok){throw new Error(message);}}

function refuseBlock(code:string):never{throw new OutboundBlockedError(BLOCK_REFUSED,code);}

/**
 * H013.2 P2: production version vectors. VERSION_STATE_LOST is the reason of an OutboundBlockedError of assignVersions and the detail
 * of a refused requestBudget when the version history of a (device, folder) cannot be proven: the catalog and its anchor disagree, one
 * of them is missing or corrupt, or a catalog with recorded manifests has no version state. Publication is then refused; versions are
 * never started again silently.
 */
export const VERSION_STATE_LOST:string='version_state_lost';
export const BLOCK_VERSION_STATE_LOST:string='version_state_lost';
/** requestBudget: a newer version of one of the files was assigned since (an older generation is never published over it). */
export const BLOCK_VERSION_SUPERSEDED:string='version_superseded';
/** requestBudget: the generation carries no assigned versions, versions of another device, or versions of other content. */
export const BLOCK_VERSION_INVALID:string='version_invalid';
/**
 * assignVersions (P2-M02): the epoch would exceed MAX_EPOCH. Refused before the anchor is written; the counters are never reset, so
 * the (device, folder) can publish no new version any more (the last one stays publishable).
 */
export const VERSION_EPOCH_EXHAUSTED:string='version_epoch_exhausted';
const SESSION_OPERATION:string='backup-session';
/** requestBudget: a reservation was started and not committed (anchor 'reserved'); a new reservation must commit first. */
export const BLOCK_VERSION_RESERVATION_OPEN:string='version_reservation_open';

export interface VersionAssignment {name:string;value:string;versionJson:string;reused:boolean;}

function versionLost(why:string):never{
  CoreLog.error('H0132P2_VERSION_STATE_LOST');
  throw new OutboundBlockedError(VERSION_STATE_LOST,why);
}

class VersionPre {
  state:string='';folder:string='';boot:string='';
  assignedEpoch:number=0;assignedDevice:string='';
  hasState:boolean=false;instance:string='';lastEpoch:number=0;
  history:number=0;
}

class VersionGateRow {
  name:string='';versionJson:string='';contentText:string='';
}

async function randomInstanceId():Promise<string>{
  const blob:cryptoFramework.DataBlob=await cryptoFramework.createRandom().generateRandom(16);
  requireOk(blob.data.length===16&&blob.data.some((b:number):boolean=>b!==0),'no random instance id');
  return hex(blob.data);
}

const DECIMAL_OFFSET:RegExp=new RegExp('^(0|[1-9][0-9]{0,15})$');

function nonEmpty(v:string):boolean{return typeof v==='string'&&v.length>0;}

/** A copy of the published identity, or a refusal: nothing the caller changes later can alter a decision taken on it. */
function publishedCopy(g:PublishedGeneration|undefined):PublishedGeneration{
  if(g===undefined||g===null||!nonEmpty(g.generationId)||!nonEmpty(g.manifestId)||!nonEmpty(g.folderId)||
    typeof g.epoch!=='number'||!Number.isSafeInteger(g.epoch)||g.epoch<1){refuseBlock(BLOCK_REQUEST_INVALID);}
  return {generationId:g.generationId,epoch:g.epoch,manifestId:g.manifestId,folderId:g.folderId};
}

function sameBytes(a:Uint8Array,b:Uint8Array):boolean{
  if(a.length!==b.length){return false;}
  let diff:number=0;
  for(let i=0;i<a.length;i++){diff|=a[i]^b[i];}
  return diff===0;
}

/**
 * The recorded blocks of one file describe it exactly: they start at 0, follow each other without gap or overlap, none is empty or
 * larger than the block size of the file, every hash is a SHA-256 and together they cover the recorded size. The catalog records
 * them immutably; this re-check of the one row a decision is taken on is defence against a damaged catalog, not a second manifest.
 */
function blocksIntact(row:AvailableFile):boolean{
  let next:number=0;
  for(const b of row.blocks){
    if(!DECIMAL_OFFSET.test(b.offset)||Number(b.offset)!==next){return false;}
    if(!Number.isSafeInteger(b.size)||b.size<=0||b.size>row.blockSize){return false;}
    if(!(b.hash instanceof Uint8Array)||b.hash.length!==32){return false;}
    next+=b.size;
  }
  return next===Number(row.size);
}

async function scalar(tx:CatalogTx,sql:string,args:Args=[]):Promise<string>{
  const rs=await tx.querySql(sql,args);
  try{requireOk(rs.goToFirstRow(),'catalog row missing');return rs.getString(0);}finally{rs.close();}
}
async function textOrEmpty(tx:CatalogTx,sql:string,args:Args=[]):Promise<string>{
  const rs=await tx.querySql(sql,args);
  try{if(!rs.goToFirstRow()){return '';}return rs.getString(0);}finally{rs.close();}
}
async function tableNames(tx:CatalogTx):Promise<string[]>{
  const rs=await tx.querySql("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'");
  const out:string[]=[];
  try{
    if(rs.goToFirstRow()){do{out.push(rs.getString(0));}while(rs.goToNextRow());}
  }finally{rs.close();}
  return out;
}
async function changes(tx:CatalogTx):Promise<void>{
  requireOk(await scalar(tx,'SELECT changes()')==='1','catalog stale transition');
}

/** The digest of a text, as the lowercase hexadecimal form the manifest carries. */
async function sha256Hex(text:string,checkpoint?:()=>void):Promise<string>{
  if(checkpoint!==undefined){checkpoint();}
  const md=cryptoFramework.createMd('SHA256');
  await md.update({data:new util.TextEncoder().encodeInto(text)});
  if(checkpoint!==undefined){checkpoint();}
  const value=await md.digest();
  if(checkpoint!==undefined){checkpoint();}
  return hex(value.data);
}

/**
 * Runs inside the initialization transaction, before the first DDL statement. A refusal rolls the whole
 * transaction back, so a database this module may not initialize is left exactly as it was.
 *
 * It refuses four states that must never be repaired silently:
 *   - a database that carries the inbound schema marker: the outbound code never touches the inbound file;
 *   - a database that holds a table this schema does not define: a foreign database is never adopted;
 *   - a database with a different outbound version: a newer schema is not downgraded;
 *   - a database that holds recorded outbound evidence but no version row: a half-initialized catalog is
 *     never completed, because completing it would adopt records this module cannot prove it wrote.
 * A database that holds no table at all, or only empty outbound tables, is initialized normally. Every DDL
 * statement of this schema is written with IF NOT EXISTS, so an interrupted initialization is completed in
 * place: nothing is dropped and nothing is lost. The one table that is not treated as evidence is
 * 'backup_targets', which holds no work of this module and is re-derived from the inbound catalog on
 * every open.
 */
async function outboundGuard(tx:CatalogTx,checkpoint?:()=>void):Promise<void>{
  if(checkpoint!==undefined){checkpoint();}
  const tables:string[]=await tableNames(tx);
  if(checkpoint!==undefined){checkpoint();}
  if(tables.length===0){return;}
  if(tables.indexOf('schema_meta')<0){
    throw new OutboundBlockedError('catalog_inconsistent','the database holds tables that are not an outbound catalog');
  }
  if((await scalar(tx,"SELECT count(*) FROM schema_meta WHERE key='schema_version'"))!=='0'){
    throw new OutboundBlockedError('catalog_inconsistent','the database carries the inbound schema marker');
  }
  if(checkpoint!==undefined){checkpoint();}
  for(const table of tables){
    if(OUTBOUND_TABLES.indexOf(table)<0){
      throw new OutboundBlockedError('catalog_inconsistent','the database holds a table that is not an outbound catalog: '+table);
    }
  }
  const present:string=await scalar(tx,'SELECT count(*) FROM schema_meta WHERE key=?',[OUTBOUND_SCHEMA_VERSION_KEY]);
  if(checkpoint!==undefined){checkpoint();}
  if(present==='1'){
    const version:string=await scalar(tx,'SELECT value FROM schema_meta WHERE key=?',[OUTBOUND_SCHEMA_VERSION_KEY]);
    if(checkpoint!==undefined){checkpoint();}
    if(OUTBOUND_MIGRATABLE_SCHEMA_VERSIONS.indexOf(version)>=0){
      // H013.2 P1/P2: version 1 or 2 is migrated in place, in this one transaction. Its structure must be exactly that version (the
      // objects of every later version absent, everything else as this schema defines it); the DDL that follows then adds only the
      // later objects. No row is touched: generations of version 1 get no process binding (never served, P1), and a migrated catalog
      // gets no version state, so one that already recorded a manifest refuses every new version (P2, version_state_lost).
      await verifyStructureOf(tx,schemaObjectsOf(version),checkpoint);
      if(checkpoint!==undefined){checkpoint();}
      await migrateSourceIdentityV4(tx,version,checkpoint);
      if(checkpoint!==undefined){checkpoint();}
      await tx.execute('UPDATE schema_meta SET value=? WHERE key=? AND value=?',
        [OUTBOUND_SCHEMA_VERSION,OUTBOUND_SCHEMA_VERSION_KEY,version]);
      if(checkpoint!==undefined){checkpoint();}
      requireOk((await scalar(tx,'SELECT value FROM schema_meta WHERE key=?',[OUTBOUND_SCHEMA_VERSION_KEY]))===OUTBOUND_SCHEMA_VERSION,
        'the outbound schema version could not be migrated');
      CoreLog.info('H0132P2_SCHEMA_MIGRATED from='+version+' to='+OUTBOUND_SCHEMA_VERSION);
      return;
    }
    if(version!==OUTBOUND_SCHEMA_VERSION){
      throw new OutboundBlockedError('catalog_inconsistent','unsupported outbound schema version '+version);
    }
    // An initialized catalog is verified before the first DDL statement: a database whose structure is not
    // this schema must not be completed into this schema by the statements that follow.
    await verifyOutboundStructure(tx,checkpoint);
    return;
  }
  for(const table of OUTBOUND_TABLES){
    if(table==='schema_meta'||table==='backup_targets'||tables.indexOf(table)<0){continue;}
    if(checkpoint!==undefined){checkpoint();}
    if((await scalar(tx,'SELECT count(*) FROM '+table))!=='0'){
      throw new OutboundBlockedError('catalog_inconsistent','recorded outbound evidence without a schema version: '+table);
    }
  }
}

/**
 * The text of a schema statement as it is compared: comments removed, the IF NOT EXISTS clause removed,
 * every whitespace run collapsed. The relational store keeps the statement it was given minus the
 * IF NOT EXISTS clause, so this is the form in which a stored definition and this schema are the same.
 */
function normalizeSchemaSql(sql:string):string{
  let text:string=sql;
  text=text.replace(/\/\*[\s\S]*?\*\//g,' ');
  text=text.replace(/--[^\n]*/g,' ');
  text=text.replace(/\bIF NOT EXISTS\b/gi,' ');
  text=text.replace(/\s+/g,' ');
  return text.trim();
}

/** Every object this schema defines, as 'type:name' and its normalized definition. */
function expectedSchemaObjects():Map<string,string>{
  const out:Map<string,string>=new Map<string,string>();
  for(const statement of OUTBOUND_DDL){
    const match:RegExpExecArray|null=/^CREATE\s+(TABLE|TRIGGER)\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_]+)/i.exec(statement);
    requireOk(match!==null,'the outbound schema holds a statement this module cannot classify');
    out.set(match![1].toLowerCase()+':'+match![2],normalizeSchemaSql(statement));
  }
  requireOk(out.size===OUTBOUND_TABLES.length+OUTBOUND_TRIGGERS.length,
    'the outbound schema and its object lists do not describe the same objects');
  return out;
}

/**
 * Verifies the structure a database really has: every table and every trigger of this schema must exist
 * with exactly the definition this schema gives it, and the database must hold no other object. A
 * correct version row alone proves nothing about columns, constraints or trigger bodies, so an existing
 * database whose structure differs is refused and left untouched: nothing is repaired, nothing is
 * dropped and nothing is created to make it fit.
 */
async function verifyOutboundStructure(tx:CatalogTx,checkpoint?:()=>void):Promise<void>{
  await verifyStructureOf(tx,expectedSchemaObjects(),checkpoint);
}

/** H013.2 P1: the objects of schema version 1: this schema without the objects version 2 added. */
/** The exact structure of an earlier schema version: this schema minus the objects every later version added. */
function schemaObjectsOf(version:string):Map<string,string>{
  const out:Map<string,string>=expectedSchemaObjects();
  const source:string|undefined=out.get('table:source_items');
  requireOk(source!==undefined,'source identity schema missing');
  out.set('table:source_items',source!.replace('UNIQUE (folder_id, kind, source_uri, name)','UNIQUE (folder_id, name)'));
  if(version==='3'){return out;}
  for(const table of OUTBOUND_V3_TABLES){requireOk(out.delete('table:'+table),'version-3 table missing from the schema');}
  for(const trigger of OUTBOUND_V3_TRIGGERS){requireOk(out.delete('trigger:'+trigger),'version-3 trigger missing from the schema');}
  if(version==='2'){return out;}
  requireOk(version==='1','no structure is known for this schema version');
  for(const table of OUTBOUND_V2_TABLES){requireOk(out.delete('table:'+table),'version-2 table missing from the schema');}
  for(const trigger of OUTBOUND_V2_TRIGGERS){requireOk(out.delete('trigger:'+trigger),'version-2 trigger missing from the schema');}
  return out;
}

/** Rebuild the parent and dependent tables in one transaction, without disabling foreign keys. */
async function migrateSourceIdentityV4(tx:CatalogTx,version:string,checkpoint?:()=>void):Promise<void>{
  const names:string[]=['source_items','manifest_files','manifest_blocks','staging_records','generation_items'];
  const preserved:string[]=names.concat(['source_generations','manifests']);
  if(version==='3'){preserved.push('version_state','generation_versions','file_versions');}
  const children:string[]=['manifest_files','manifest_blocks','staging_records','generation_items'];
  const check=():void=>{if(checkpoint!==undefined){checkpoint();}};
  const fk=await scalar(tx,'PRAGMA foreign_keys');requireOk(fk==='1','foreign keys required for migration');
  for(const name of preserved){check();await tx.execute('CREATE TEMP TABLE hs_v4_'+name+' AS SELECT * FROM '+name);}
  const old:Map<string,string>=schemaObjectsOf(version);
  for(const name of OUTBOUND_TRIGGERS){if(old.has('trigger:'+name)){check();await tx.execute('DROP TRIGGER '+name);}}
  for(let i=children.length-1;i>=0;i--){check();await tx.execute('DROP TABLE '+children[i]);}
  check();await tx.execute('DROP TABLE source_items');
  for(const name of names){
    const prefix:string='CREATE TABLE IF NOT EXISTS '+name+' (';
    let statement:string='';for(const ddl of OUTBOUND_DDL){if(ddl.startsWith(prefix)){statement=ddl;break;}}
    requireOk(statement.length>0,'migration table definition missing');check();await tx.execute(statement);
    check();await tx.execute('INSERT INTO '+name+' SELECT * FROM hs_v4_'+name);
  }
  for(const name of preserved){
    check();requireOk(await scalar(tx,'SELECT count(*) FROM (SELECT * FROM '+name+' EXCEPT SELECT * FROM hs_v4_'+name+')')==='0','migration data changed');
    check();requireOk(await scalar(tx,'SELECT count(*) FROM (SELECT * FROM hs_v4_'+name+' EXCEPT SELECT * FROM '+name+')')==='0','migration data lost');
  }
  check();const violations=await tx.querySql('PRAGMA foreign_key_check');try{requireOk(!violations.goToFirstRow(),'migration foreign key violation');}finally{violations.close();}
  check();requireOk(await scalar(tx,'PRAGMA integrity_check')==='ok','migration integrity check failed');
  for(const name of preserved){check();await tx.execute('DROP TABLE hs_v4_'+name);}
}

async function verifyStructureOf(tx:CatalogTx,expected:Map<string,string>,checkpoint?:()=>void):Promise<void>{
  if(checkpoint!==undefined){checkpoint();}
  const seen:Set<string>=new Set<string>();
  const rs=await tx.querySql("SELECT type,name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'");
  try{
    if(checkpoint!==undefined){checkpoint();}
    if(rs.goToFirstRow()){
      do{
        const type:string=rs.getString(0);
        const name:string=rs.getString(1);
        const key:string=type+':'+name;
        const want:string|undefined=expected.get(key);
        if(want===undefined){
          throw new OutboundBlockedError('catalog_inconsistent',
            'the database holds an object this schema does not define: '+key);
        }
        if(normalizeSchemaSql(rs.getString(2))!==want){
          throw new OutboundBlockedError('catalog_inconsistent',
            'the stored definition of '+key+' differs from this schema');
        }
        seen.add(key);
      }while(rs.goToNextRow());
    }
  }finally{rs.close();}
  for(const key of Array.from(expected.keys())){
    if(!seen.has(key)){
      throw new OutboundBlockedError('catalog_inconsistent','the database does not hold '+key);
    }
  }
}

const OUTBOUND_SCHEMA:OutboundCatalogSchema={
  ddl:OUTBOUND_DDL,versionKey:OUTBOUND_SCHEMA_VERSION_KEY,version:OUTBOUND_SCHEMA_VERSION,
  guard:outboundGuard,verify:verifyOutboundStructure
};

/**
 * Persistent outbound catalog of the approved H013 plan (H013-DATOVY-MODEL.md v1.2, H013-IMPLEMENTACNI-KONTRAKT.md §7).
 *
 * One database file, its own schema, its own version key. It is an instance of the shared CatalogStore
 * runner: no second migration runner, no second transaction boundary, and no contact with the inbound
 * schema or with schema_version of the inbound database.
 *
 * Ownership. This module never acquires a lifecycle lease. It is opened with a borrowed lease that the
 * application already holds, and every operation - staging, finalization, recovery and cleanup - requires
 * that this lease is still valid for the sandbox root at the moment of the operation. The lease is the
 * existing ownership contract of the core: one lock per filesDir, held by the adapter. A second process
 * therefore cannot open this catalog at all, and a second instance in the same process is refused here.
 * Nothing in this module is released by the passage of time: an abandoned claim or an unfinished
 * generation stays exactly as it is until an owner that currently holds the lease removes it explicitly.
 *
 * No adoption. The catalog records only what the staging module created and verified. It never scans the
 * staging space, never creates a record from a file it found on disk, and a recovery reports an object that
 * no record accounts for instead of removing it or adopting it.
 *
 * Availability. A file is available only when all of this holds: its manifest belongs to a generation whose
 * state is 'closed', the recorded blocks add up to the recorded size, and a staged file is bound to a
 * staging record in state 'verified' whose path, size and digest are the recorded ones. An unfinished or
 * invalidated generation is never available, and a mismatch is omitted, never reported as available.
 *
 * Recovery never widens an authorization: it re-checks the grants of the sources it already recorded with
 * the authorization object it was given, it never creates a grant and never adds a root.
 */
export class SendCatalog {
  private static openNames:Set<string>=new Set<string>();
  private static retainedStores:NativeCatalogStore[]=[];
  private db:NativeCatalogStore;
  private root:string;
  private name:string;
  private lease:LifecycleLease;
  private closed:boolean=false;
  private uncertain:boolean=false;
  private busy:boolean=false;
  /** 0 while no composite operation owns this catalog; otherwise the token of the operation that does. */
  private operationToken:number=0;
  private operationName:string='';
  private operationCounter:number=0;
  /** H013.2 P1: the boot id of this process (ProcessBoot), '' when it could not be drawn (then nothing is begun or served). */
  private readonly bootId:string;
  /** H013.2 P2: the version anchor of this catalog, in ctx.filesDir (VersionAnchor; not the database directory on the device). */
  private readonly anchor:VersionAnchorFile;

  private constructor(db:NativeCatalogStore,root:string,name:string,lease:LifecycleLease,bootId:string){
    this.db=db;this.root=root;this.name=name;this.lease=lease;this.bootId=bootId;
    this.anchor=new VersionAnchorFile(root,name);
  }

  /**
   * Opens the outbound catalog inside a lease the application already holds. A lease is mandatory: this
   * method never acquires one. The initialization is M1 of the approved plan (schema and version row in
   * one transaction); the target bootstrap is M2 and runs idempotently on every open.
   */
  static async open(ctx:common.UIAbilityContext,name:string,lease:LifecycleLease,
    targets?:TargetSource,checkpoint?:()=>void):Promise<SendCatalog>{
    if(lease===undefined||lease===null){
      throw new SessionRejectedError('the outbound catalog requires a borrowed lifecycle lease');
    }
    if(!lease.validFor(ctx.filesDir)){
      throw new SessionRejectedError('the outbound catalog lease is not valid for this sandbox root');
    }
    if(SendCatalog.openNames.has(name)){
      throw new SessionRejectedError('the outbound catalog is already open in this process');
    }
    SendCatalog.openNames.add(name);
    let db:NativeCatalogStore|undefined=undefined;
    try{
      if(checkpoint!==undefined){checkpoint();}
      const boot:string=await processBootId();
      if(checkpoint!==undefined){checkpoint();}
      db=await NativeCatalogStore.open(ctx,name,lease,OUTBOUND_SCHEMA,checkpoint);
      if(checkpoint!==undefined){checkpoint();}
      const catalog:SendCatalog=new SendCatalog(db,ctx.filesDir,name,lease,boot);
      if(targets!==undefined){await catalog.bootstrapTargets(targets,undefined,checkpoint);}
      if(checkpoint!==undefined){checkpoint();}
      return catalog;
    }catch(e){
      // The name stays registered when the store could not be closed cleanly: an uncertain store is never
      // replaced by a second instance in the same process.
      let clean:boolean=true;
      if(db!==undefined){
        if(db.isUncertain()){clean=false;}
        else{
          try{await db.close();}
          catch(close){clean=false;CoreLog.error('H0131D_OPEN_CLOSE_UNCERTAIN name='+name);}
        }
      }
      if(clean){SendCatalog.openNames.delete(name);}
      else{
        if(db!==undefined){SendCatalog.retainedStores.push(db);}
        throw new CatalogUncertainError('outbound-open-close',e as Error);
      }
      throw e as Error;
    }
  }

  isUncertain():boolean{return this.uncertain||this.db.isUncertain()||FsBoundary.hasUncertain();}

  private requireUsable():void{
    if(this.closed){throw new SessionRejectedError('the outbound catalog is closed');}
    if(this.isUncertain()){
      throw new SessionRejectedError('the outbound catalog is quarantined; restart required');
    }
    if(this.busy){throw new SessionRejectedError('the outbound catalog is busy');}
  }

  private requireLease():void{
    if(!this.lease.validFor(this.root)){
      throw new SessionRejectedError('the outbound catalog requires the current lifecycle lease');
    }
  }

  /**
   * Ownership of a single-statement operation: no composite operation of this catalog is running, the
   * catalog is usable and the borrowed lease is still the current lease of this sandbox root.
   */
  private requireIdle():void{
    this.requireUsable();
    if(this.operationToken!==0){
      throw new SessionRejectedError('the outbound catalog is running another operation: '+this.operationName);
    }
    this.requireLease();
  }

  /**
   * Ownership of one step of a composite operation: this very operation is still the active operation and
   * the borrowed lease is still the current lease. Every step of a composite operation is checked with
   * this, so an operation that loses the lease stops before its next effect instead of continuing with
   * transactions that are individually protected but no longer owned.
   */
  private requireOperation(token:number|undefined):void{
    this.requireUsable();
    if(token===undefined||token===0||token!==this.operationToken){
      throw new SessionRejectedError('the outbound catalog requires the active operation');
    }
    this.requireLease();
  }

  /**
   * Takes the exclusive ownership of one composite operation for its whole duration. While it is held no
   * other operation of this catalog may start, and every step of this operation must present the token.
   */
  private beginOperation(name:string):number{
    this.requireIdle();
    this.operationCounter++;
    this.operationToken=this.operationCounter;
    this.operationName=name;
    return this.operationToken;
  }

  private endOperation(token:number):void{
    if(this.operationToken===token){this.operationToken=0;this.operationName='';}
  }

  /**
   * H013.2 P4 (P2-M03): the one operation a backup session holds from its version gate (requestBudget) through the Index to its end.
   * While it is held, every call without this token is refused (assignVersions, a new generation, recovery, close: busy), and the
   * session passes the token to its own calls (ResponderInput.catalogToken). Refused like any operation when the catalog is busy,
   * closed, quarantined or without its lease.
   */
  beginSessionOperation():number{return this.beginOperation(SESSION_OPERATION);}

  /** Ends the session operation; false (nothing changes) for any token that is not the held session operation. */
  endSessionOperation(token:number):boolean{
    if(token===0||this.operationToken!==token||this.operationName!==SESSION_OPERATION){return false;}
    this.endOperation(token);
    return true;
  }

  /** True while a backup session holds the catalog. */
  sessionOperationHeld():boolean{return this.operationToken!==0&&this.operationName===SESSION_OPERATION;}

  private async runWith<T>(token:number|undefined,fn:(tx:CatalogTx)=>Promise<T>,checkpoint?:()=>void):Promise<T>{
    if(token===undefined){this.requireIdle();}else{this.requireOperation(token);}
    this.busy=true;
    try{
      try{return await this.db.transaction<T>(fn,checkpoint);}
      catch(e){
        if(this.db.isUncertain()||e instanceof CatalogUncertainError){this.uncertain=true;}
        throw e as Error;
      }
    }finally{this.busy=false;}
  }

  /**
   * Closes the catalog. An operation that is still running is never interrupted by a close, and the
   * borrowed lease is never finished here: this module does not own it.
   */
  async close():Promise<void>{
    if(this.closed){return;}
    if(this.busy||this.operationToken!==0){throw new SessionRejectedError('the outbound catalog is busy');}
    this.closed=true;
    try{await this.db.close();}
    catch(e){this.uncertain=true;throw e as Error;}
    SendCatalog.openNames.delete(this.name);
  }

  /** M2 of the approved plan: the target snapshot is copied from the inbound catalog, idempotently. */
  async bootstrapTargets(source:TargetSource,token?:number,checkpoint?:()=>void):Promise<number>{
    if(checkpoint!==undefined){checkpoint();}
    const list:OutboundTarget[]=await source.readTargets();
    if(checkpoint!==undefined){checkpoint();}
    return await this.runWith<number>(token,async (tx:CatalogTx):Promise<number>=>{
      const now:number=Date.now();
      let inserted:number=0;
      for(const target of list){
        if(checkpoint!==undefined){checkpoint();}
        requireOk(target.deviceId.length===32&&target.certSha256.length===32,'invalid target identity');
        const before:string=await scalar(tx,'SELECT count(*) FROM backup_targets WHERE device_id=? AND folder_id=?',
          [target.deviceId,target.folderId]);
        if(checkpoint!==undefined){checkpoint();}
        if(before==='0'){
          await tx.execute('INSERT INTO backup_targets(device_id,short_id,cert_sha256,folder_id,label,local_root,captured_ms,source) VALUES(?,?,?,?,?,?,?,?)',
            [target.deviceId,target.shortId,target.certSha256,target.folderId,target.label,target.localRoot,now,'inbound']);
          if(checkpoint!==undefined){checkpoint();}
          await changes(tx);
          inserted++;
          continue;
        }
        // An existing row is never updated: the identity of a target is immutable, so a difference is a
        // blocked state and never a silent repair.
        const rs=await tx.querySql('SELECT short_id,cert_sha256,local_root FROM backup_targets WHERE device_id=? AND folder_id=?',
          [target.deviceId,target.folderId]);
        try{
          if(checkpoint!==undefined){checkpoint();}
          requireOk(rs.goToFirstRow(),'target row missing');
          if(rs.getString(0)!==target.shortId||hex(rs.getBlob(1))!==hex(target.certSha256)||
            rs.getString(2)!==target.localRoot){
            throw new OutboundBlockedError('identity_mismatch','the recorded target differs from the inbound target');
          }
        }finally{rs.close();}
      }
      return inserted;
    },checkpoint);
  }

  async generationOf(generationId:string,token?:number):Promise<GenerationState>{
    return await this.runWith<GenerationState>(token,async (tx:CatalogTx):Promise<GenerationState>=>{
      const rs=await tx.querySql('SELECT generation_id,epoch,folder_id,state,item_count FROM source_generations WHERE generation_id=?',
        [generationId]);
      try{
        requireOk(rs.goToFirstRow(),'unknown generation');
        return {generationId:rs.getString(0),epoch:rs.getLong(1),folderId:rs.getString(2),
          state:rs.getString(3),itemCount:rs.getLong(4)};
      }finally{rs.close();}
    });
  }

  async generations(token?:number,checkpoint?:()=>void):Promise<GenerationState[]>{
    return await this.runWith<GenerationState[]>(token,async (tx:CatalogTx):Promise<GenerationState[]>=>{
      const rs=await tx.querySql('SELECT generation_id,epoch,folder_id,state,item_count FROM source_generations ORDER BY epoch');
      const out:GenerationState[]=[];
      try{
        if(rs.goToFirstRow()){
          do{
            out.push({generationId:rs.getString(0),epoch:rs.getLong(1),folderId:rs.getString(2),
              state:rs.getString(3),itemCount:rs.getLong(4)});
          }while(rs.goToNextRow());
        }
      }finally{rs.close();}
      return out;
    },checkpoint);
  }

  /** A new generation is always 'open'. Its epoch must be greater than every epoch recorded so far. */
  async beginGeneration(g:GenerationRecord,token?:number,checkpoint?:()=>void):Promise<void>{
    if(checkpoint!==undefined){checkpoint();}
    await this.runWith<void>(token,async (tx:CatalogTx):Promise<void>=>{
      if(checkpoint!==undefined){checkpoint();}
      const max:string=await scalar(tx,'SELECT COALESCE(max(epoch),0) FROM source_generations');
      requireOk(Number.isSafeInteger(g.epoch)&&g.epoch>Number(max),'generation epoch must exceed every recorded epoch');
      // H013.2 P1: a generation is begun only with the boot id of this process, bound in the same transaction (generation_boot).
      requireOk(isBootId(this.bootId),'the process has no boot id; no generation can be begun');
      if(checkpoint!==undefined){checkpoint();}
      await tx.execute("INSERT INTO source_generations(generation_id,epoch,folder_id,root,grant_snapshot,started_ms,state,item_count) VALUES(?,?,?,?,?,?,'open',?)",
        [g.generationId,g.epoch,g.folderId,g.root,g.grantSnapshot,Date.now(),g.itemCount]);
      if(checkpoint!==undefined){checkpoint();}
      await changes(tx);
      if(checkpoint!==undefined){checkpoint();}
      await tx.execute('INSERT INTO generation_boot(generation_id,boot_id) VALUES(?,?)',[g.generationId,this.bootId]);
      if(checkpoint!==undefined){checkpoint();}
      await changes(tx);
    },checkpoint);
  }

  async closeGeneration(generationId:string,token?:number,checkpoint?:()=>void):Promise<void>{
    if(checkpoint!==undefined){checkpoint();}
    await this.runWith<void>(token,async (tx:CatalogTx):Promise<void>=>{
      if(checkpoint!==undefined){checkpoint();}
      await tx.execute("UPDATE source_generations SET state='closed',closed_ms=? WHERE generation_id=? AND state='open'",
        [Date.now(),generationId]);
      if(checkpoint!==undefined){checkpoint();}
      await changes(tx);
    },checkpoint);
  }

  /** Invalidates a generation. Idempotent: an already discarded generation is reported as unchanged. */
  async discardGeneration(generationId:string,reason:string,token?:number,checkpoint?:()=>void):Promise<boolean>{
    return await this.runWith<boolean>(token,async (tx:CatalogTx):Promise<boolean>=>{
      const state:string=await textOrEmpty(tx,'SELECT state FROM source_generations WHERE generation_id=?',[generationId]);
      if(checkpoint!==undefined){checkpoint();}
      requireOk(state.length>0,'unknown generation');
      if(state==='discarded'){return false;}
      await tx.execute("UPDATE source_generations SET state='discarded',closed_ms=COALESCE(closed_ms,?) WHERE generation_id=? AND state IN ('open','closed')",
        [Date.now(),generationId]);
      if(checkpoint!==undefined){checkpoint();}
      await changes(tx);
      CoreLog.error('H0131D_GENERATION_DISCARDED generation='+generationId+' reason='+reason);
      return true;
    },checkpoint);
  }

  /** Resolve the local source identity without changing historical item keys or remote version identity. */
  async sourceItemKey(folderId:string,kind:string,uri:string,name:string,checkpoint?:()=>void):Promise<string>{
    const existing:string=await this.runWith<string>(undefined,async(tx:CatalogTx):Promise<string>=>{
      if(checkpoint!==undefined){checkpoint();}
      const rows=await tx.querySql('SELECT item_key FROM source_items WHERE folder_id=? AND kind=? AND source_uri=? AND name=?',[folderId,kind,uri,name]);
      try{return rows.goToFirstRow()?rows.getString(0):'';}finally{rows.close();}
    },checkpoint);
    if(checkpoint!==undefined){checkpoint();}
    if(existing.length>0){return existing;}
    return 'source-v1:'+await sha256Hex(JSON.stringify([folderId,kind,uri,name]),checkpoint);
  }

  /**
   * Records a source item. The identity of an item (folder, name, kind, location) is immutable; the
   * availability, the grant and the observation time may change.
   */
  async upsertSourceItem(item:SourceItemRecord,token?:number,checkpoint?:()=>void):Promise<void>{
    await this.runWith<void>(token,async (tx:CatalogTx):Promise<void>=>{
      const rs=await tx.querySql('SELECT folder_id,name,kind,source_uri FROM source_items WHERE item_key=?',[item.itemKey]);
      let known:boolean=false;
      let folder:string='';let name:string='';let kind:string='';let uri:string='';
      try{
        if(rs.goToFirstRow()){known=true;folder=rs.getString(0);name=rs.getString(1);kind=rs.getString(2);uri=rs.getString(3);}
      }finally{rs.close();}
      if(checkpoint!==undefined){checkpoint();}
      const now:number=Date.now();
      if(!known){
        await tx.execute('INSERT INTO source_items(item_key,folder_id,name,kind,source_uri,file_id,grant_id,grant_persisted,available,unavailable_reason,last_seen_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
          [item.itemKey,item.folderId,item.name,item.kind,item.sourceUri,item.fileId.length>0?item.fileId:null,
            item.grantId,item.grantPersisted?1:0,item.available?1:0,
            item.unavailableReason.length>0?item.unavailableReason:null,now]);
        if(checkpoint!==undefined){checkpoint();}
        await changes(tx);
        return;
      }
      if(folder!==item.folderId||name!==item.name||kind!==item.kind||uri!==item.sourceUri){
        throw new Error('source item identity mismatch');
      }
      await tx.execute('UPDATE source_items SET file_id=?,grant_id=?,grant_persisted=?,available=?,unavailable_reason=?,last_seen_ms=? WHERE item_key=?',
        [item.fileId.length>0?item.fileId:null,item.grantId,item.grantPersisted?1:0,item.available?1:0,
          item.unavailableReason.length>0?item.unavailableReason:null,now,item.itemKey]);
      if(checkpoint!==undefined){checkpoint();}
      await changes(tx);
    },checkpoint);
  }

  /** The recorded intent of one staging operation, written before the first byte is copied. */
  async recordStagingIntent(intent:StagingIntent,token?:number,checkpoint?:()=>void):Promise<void>{
    if(checkpoint!==undefined){checkpoint();}
    await this.runWith<void>(token,async (tx:CatalogTx):Promise<void>=>{
      const now:number=Date.now();
      if(checkpoint!==undefined){checkpoint();}
      await tx.execute("INSERT INTO staging_records(generation_id,epoch,folder_id,item_key,grant_id,staged_path,state,created_ms,updated_ms) VALUES(?,?,?,?,?,?,'claimed',?,?)",
        [intent.generationId,intent.epoch,intent.folderId,intent.itemKey,intent.grantId,intent.stagedPath,now,now]);
      if(checkpoint!==undefined){checkpoint();}
      await changes(tx);
    },checkpoint);
  }

  /** Only a copy that the staging module read back and verified becomes 'verified'. */
  async recordStagingVerified(generationId:string,itemKey:string,record:StagingRecord,token?:number,checkpoint?:()=>void):Promise<void>{
    requireOk(record.generationId===generationId&&record.itemKey===itemKey,'staging record identity mismatch');
    if(checkpoint!==undefined){checkpoint();}
    await this.runWith<void>(token,async (tx:CatalogTx):Promise<void>=>{
      if(checkpoint!==undefined){checkpoint();}
      await tx.execute("UPDATE staging_records SET state='verified',size=?,staged_sha256=?,block_count=?,updated_ms=? WHERE generation_id=? AND item_key=? AND state='claimed'",
        [record.size,unhex(record.stagedSha256),record.blocks.length,Date.now(),generationId,itemKey]);
      if(checkpoint!==undefined){checkpoint();}
      await changes(tx);
    },checkpoint);
  }

  /** Moves a staging record to another state. A terminal state is never written again. */
  async recordStagingState(generationId:string,itemKey:string,state:string,detail:string,token?:number,checkpoint?:()=>void):Promise<void>{
    await this.runWith<void>(token,async (tx:CatalogTx):Promise<void>=>{
      const current:string=await textOrEmpty(tx,'SELECT state FROM staging_records WHERE generation_id=? AND item_key=?',
        [generationId,itemKey]);
      if(checkpoint!==undefined){checkpoint();}
      requireOk(current.length>0,'unknown staging record');
      if(current===state){return;}
      if(current===STAGING_STATE_REMOVED||current===STAGING_STATE_MISSING||current===STAGING_STATE_STALE){
        return;
      }
      await tx.execute('UPDATE staging_records SET state=?,detail=?,updated_ms=? WHERE generation_id=? AND item_key=? AND state=?',
        [state,detail.length>0?detail:null,Date.now(),generationId,itemKey,current]);
      if(checkpoint!==undefined){checkpoint();}
      await changes(tx);
    },checkpoint);
  }

  async stagingRecords(generationId:string,token?:number,checkpoint?:()=>void):Promise<StagingState[]>{
    return await this.runWith<StagingState[]>(token,async (tx:CatalogTx):Promise<StagingState[]>=>{
      // A BLOB column is never read through a COALESCE expression here: the relational store of API 23
      // refuses to read such a column inside a transaction (error 14800000), while a plain BLOB column
      // reads a NULL as an empty value. Measured on the device, see experiments/H013-1D.
      const rs=await tx.querySql('SELECT record_id,generation_id,epoch,folder_id,item_key,grant_id,COALESCE(manifest_id,\'\'),'+
        'staged_path,state,COALESCE(size,\'\'),staged_sha256,COALESCE(block_count,-1),COALESCE(detail,\'\') '+
        'FROM staging_records WHERE generation_id=? ORDER BY record_id',[generationId]);
      const out:StagingState[]=[];
      try{
        if(rs.goToFirstRow()){
          do{
            out.push({recordId:rs.getLong(0),generationId:rs.getString(1),epoch:rs.getLong(2),folderId:rs.getString(3),
              itemKey:rs.getString(4),grantId:rs.getString(5),manifestId:rs.getString(6),stagedPath:rs.getString(7),
              state:rs.getString(8),size:rs.getString(9),stagedSha256:hex(rs.getBlob(10)),
              blockCount:rs.getLong(11),detail:rs.getString(12)});
          }while(rs.goToNextRow());
        }
      }finally{rs.close();}
      return out;
    },checkpoint);
  }

  private async blocksOf(tx:CatalogTx,manifestId:string,name:string):Promise<BlockInfo[]>{
    const rs=await tx.querySql('SELECT offset,size,hash FROM manifest_blocks WHERE manifest_id=? AND name=? ORDER BY idx',
      [manifestId,name]);
    const out:BlockInfo[]=[];
    try{
      if(rs.goToFirstRow()){
        do{out.push({offset:rs.getString(0),size:rs.getLong(1),hash:rs.getBlob(2).slice()});}while(rs.goToNextRow());
      }
    }finally{rs.close();}
    return out;
  }

  /**
   * Stages one source and records it. The intent is committed before the first byte is copied, so an
   * interrupted run leaves a record of the objects it may have created. A failure is recorded as what the
   * staging module reported: 'removed' only when the removal is confirmed, otherwise 'uncertain'.
   */
  async stageItem(generationId:string,source:SourceDescriptor,expected:BlockInfo[],
    staging:VerifiedStaging,readChunk?:number,checkpoint?:()=>void):Promise<StagingRecord>{
    // The whole operation owns the catalog exclusively: no other operation may start, and every step below
    // presents this token. A step that lost the borrowed lease stops before its next effect.
    const token:number=this.beginOperation('stage');
    try{
      if(checkpoint!==undefined){checkpoint();}
      const generation:GenerationState=await this.generationOf(generationId,token);
      if(checkpoint!==undefined){checkpoint();}
      requireOk(generation.state==='open','staging requires an open generation');
      await this.upsertSourceItem({itemKey:source.itemKey,folderId:generation.folderId,name:source.name,
        kind:source.kind,sourceUri:source.sourceUri,fileId:'',grantId:source.grant.grantId,
        grantPersisted:source.grant.kind==='uri',available:true,unavailableReason:''},token,checkpoint);
      if(checkpoint!==undefined){checkpoint();}
      // The item is bound to this generation with the grant and the location it has right now. The binding
      // is immutable: a later grant never authorizes this generation.
      await this.bindGenerationItem(generationId,source.itemKey,generation.folderId,
        source.grant.grantId,source.sourceUri,token,checkpoint);
      if(checkpoint!==undefined){checkpoint();}
      this.requireOperation(token);
      const paths:StagingObjectPaths=await staging.objectPaths(generationId,source.itemKey,checkpoint);
      if(checkpoint!==undefined){checkpoint();}
      await this.recordStagingIntent({generationId:generationId,epoch:generation.epoch,folderId:generation.folderId,
        itemKey:source.itemKey,grantId:source.grant.grantId,stagedPath:paths.final},token,checkpoint);
      if(checkpoint!==undefined){checkpoint();}
      // The ownership is checked again immediately before the first byte is copied.
      this.requireOperation(token);
      let record:StagingRecord|undefined=undefined;
      try{
        record=await staging.stage(generationId,source,expected,readChunk,checkpoint);
        if(checkpoint!==undefined){checkpoint();}
        await this.recordStagingVerified(generationId,source.itemKey,record,token,checkpoint);
      }catch(e){
        let err:Error=e as Error;
        if(err instanceof SessionRejectedError && !this.lease.validFor(this.root)){throw err;}
        if(err instanceof CatalogUncertainError || this.db.isUncertain() || FsBoundary.hasUncertain() ||
          (err instanceof StagingError && (err as StagingError).cleanup.state===CLEANUP_UNCERTAIN)){
          this.uncertain=true;
          throw err instanceof CatalogUncertainError ? err : new CatalogUncertainError('staging-uncertain',err);
        }
        if(record!==undefined){
          const cleanup:StagingOutcome=await staging.discard(record.stagedPath);
          if(cleanup.state!==CLEANUP_REMOVED){
            this.uncertain=true;
            throw new CatalogUncertainError('staging-cleanup',err);
          }
          try{await this.recordStagingState(generationId,source.itemKey,STAGING_STATE_REMOVED,cleanup.state+': '+cleanup.detail,token);}
          catch(write){this.uncertain=true;throw new CatalogUncertainError('staging-state',err,write as Error);}
          throw new StagingError('staging-finalize','staging finalization did not complete',cleanup,err);
        }
        let state:string=STAGING_STATE_UNCERTAIN;
        let detail:string=err.message;
        if(err instanceof StagingError){
          const cleanup:StagingOutcome=(err as StagingError).cleanup;
          if(cleanup.state===CLEANUP_REMOVED){state=STAGING_STATE_REMOVED;}
          detail=cleanup.state+': '+cleanup.detail;
        }
        try{await this.recordStagingState(generationId,source.itemKey,state,detail,token);}
        catch(write){
          this.uncertain=true;
          throw new CatalogUncertainError('staging-state',err,write as Error);
        }
        throw err;
      }
      return record!;
    }finally{this.endOperation(token);}
  }

  /**
   * Records a manifest in one transaction: the header, every file and every block.
   *
   * The manifest is validated by the authority that owns it - ManifestBuilder produced it and IndexCodec
   * must accept its encoding - and by the catalog itself: the canonical representation must hash to the
   * recorded digest, the generation must be closed and carry no other manifest, every file must be a bound
   * item of the generation with the grant of its binding, and every recorded staging object of the
   * generation must be a verified object of exactly one staged file of this manifest. A generation whose
   * files, items, grants and staging objects do not describe the same set is refused as a whole.
   */
  async recordManifest(manifest:Manifest,checkpoint?:()=>void):Promise<void>{
    const token:number=this.beginOperation('record-manifest');
    try{
      const files:ManifestFile[]=manifest.files;
      // ManifestBuilder and IndexCodec stay the authority: the digest must be the digest of the canonical
      // representation, and the production encoder must accept the file set and its block spans.
      if(checkpoint!==undefined){checkpoint();}
      requireOk(await sha256Hex(manifest.canonical,checkpoint)===manifest.digest,
        'the manifest digest does not match its canonical representation');
      // The wire index is produced by ManifestBuilder and accepted by IndexCodec: it is the authority for
      // every wire column that is recorded below, so the catalog derives none of them a second time.
      const expected:FileIndex=manifest.toFileIndex();
      encodeIndex(expected);
      // AC-ENC: an entry that carries FileInfo.encrypted or a non-zero FileInfo.encryption_trailer_size is
      // outside the approved MVP scope and must never become a recorded, servable row of this catalog. The
      // refusal is taken here, before the transaction, so nothing of such a manifest is ever written; the
      // predicate is the single production predicate of IndexCodec, never a second one.
      for(const entry of expected.files){
        requireOk(transferable(entry),'the wire index of the manifest carries an unsupported encrypted entry');
      }
      // H013.2 P2: the content key of every file (what its version must stand for), computed before the transaction
      const contentKeys:Map<string,string>=new Map<string,string>();
      for(const file of files){if(checkpoint!==undefined){checkpoint();}contentKeys.set(file.name,await sha256Hex(versionContentOfFile(file),checkpoint));}
      if(checkpoint!==undefined){checkpoint();}
      await this.runWith<void>(token,async (tx:CatalogTx):Promise<void>=>{
        if(checkpoint!==undefined){checkpoint();}
        const rs=await tx.querySql('SELECT state,epoch,folder_id,item_count FROM source_generations WHERE generation_id=?',
          [manifest.generationId]);
        let state:string='';let epoch:number=0;let folder:string='';let itemCount:number=0;
        try{
          requireOk(rs.goToFirstRow(),'unknown generation');
          state=rs.getString(0);epoch=rs.getLong(1);folder=rs.getString(2);itemCount=rs.getLong(3);
        }finally{rs.close();}
        requireOk(state==='closed','a manifest requires a closed generation');
        requireOk(epoch===manifest.epoch&&folder===manifest.folderId,'the manifest identity does not match the generation');
        // H013.2 P1: a manifest is recorded only for a generation this process began (a stale generation is never published).
        if(checkpoint!==undefined){checkpoint();}
        requireOk(isBootId(this.bootId)&&(await textOrEmpty(tx,'SELECT boot_id FROM generation_boot WHERE generation_id=?',
          [manifest.generationId]))===this.bootId,'the generation was not begun by this process');
        if(checkpoint!==undefined){checkpoint();}
        requireOk((await scalar(tx,'SELECT count(*) FROM manifests WHERE generation_id=?',[manifest.generationId]))==='0',
          'the generation already carries a manifest');
        if(checkpoint!==undefined){checkpoint();}
        const bound:Map<string,BoundItem>=await this.boundItemsOf(tx,manifest.generationId);
        requireOk(bound.size===itemCount,'the bound item count is not the item count of the generation');
        requireOk(files.length===bound.size,'the manifest does not cover every bound item of the generation');
        if(checkpoint!==undefined){checkpoint();}
        const records:Map<string,StagingRow>=await this.stagingRowsOf(tx,manifest.generationId);
        let total:number=0;
        let blockTotal:number=0;
        let stagingFiles:number=0;
        let singleGrant:string='';
        let mixedGrant:boolean=false;
        const seen:Set<string>=new Set<string>();
        for(const file of files){
          requireOk(!seen.has(file.itemKey),'a manifest file repeats a bound item');
          seen.add(file.itemKey);
          const binding:BoundItem|undefined=bound.get(file.itemKey);
          requireOk(binding!==undefined,'a manifest file is not bound to this generation');
          requireOk(binding!.grantId===file.grantId,'the manifest file does not carry the grant of its binding');
          let sum:number=0;
          for(const block of file.blocks){sum+=block.size;}
          requireOk(sum===Number(file.size),'the recorded blocks do not add up to the recorded size');
          total+=Number(file.size);
          blockTotal+=file.blocks.length;
          if(singleGrant.length===0){singleGrant=file.grantId;}
          else if(singleGrant!==file.grantId){mixedGrant=true;}
          if(file.origin==='staging'){
            stagingFiles++;
            const record:StagingRow|undefined=records.get(file.itemKey);
            requireOk(record!==undefined,'a staged manifest file without a staging record');
            requireOk(record!.state===STAGING_STATE_VERIFIED,'the staging record is not verified');
            requireOk(record!.sha===file.stagedSha256&&record!.size===file.size,
              'the staging record does not match the manifest file');
            requireOk(record!.blockCount===file.blocks.length,
              'the staging record does not carry the block count of the manifest file');
            requireOk(record!.grantId===binding!.grantId&&record!.epoch===manifest.epoch&&
              record!.folderId===manifest.folderId,'the staging record identity does not match the generation');
            requireOk(record!.manifestId.length===0,'the staging record already belongs to a manifest');
          }else{
            requireOk(records.get(file.itemKey)===undefined,
              'a source file of the manifest carries a staging record');
          }
        }
        requireOk(stagingFiles===records.size,'a staging record of the generation is not part of the manifest');
        // H013.2 P2: every file carries exactly the version the catalog assigned to its content in this generation (assignVersions);
        // a caller's own version vector (a lab ledger, an older or a guessed value) is never recorded.
        if(checkpoint!==undefined){checkpoint();}
        await this.requireAssignedVersions(tx,manifest.generationId,manifest.folderId,files,contentKeys,checkpoint);
        requireOk(expected.folder===manifest.folderId&&expected.files.length===files.length,
          'the wire index of the manifest does not describe the manifest files');
        const wire:Map<string,FileInfo>=new Map<string,FileInfo>();
        for(const entry of expected.files){
          requireOk(!wire.has(entry.name),'the wire index of the manifest repeats a file');
          wire.set(entry.name,entry);
        }
        if(checkpoint!==undefined){checkpoint();}
        await tx.execute('INSERT INTO manifests(manifest_id,folder_id,generation_id,epoch,grant_id,serve_mode,created_ms,digest,file_count,total_size) VALUES(?,?,?,?,?,?,?,?,?,?)',
          [manifest.manifestId,manifest.folderId,manifest.generationId,manifest.epoch,
            mixedGrant?null:singleGrant,manifest.serveMode,Date.now(),unhex(manifest.digest),
            files.length,total.toString()]);
        if(checkpoint!==undefined){checkpoint();}
        await changes(tx);
        for(const file of files){
          let stagingPath:string|null=null;
          if(file.origin==='staging'){
            stagingPath=records.get(file.itemKey)!.path;
          }
          const entry:FileInfo|undefined=wire.get(file.name);
          requireOk(entry!==undefined,'a manifest file is not part of the wire index of the manifest');
          requireOk(entry!.size===file.size&&entry!.blockSize===file.blockSize&&
            entry!.blocks.length===file.blocks.length,
            'the wire entry of a manifest file does not describe the manifest file');
          if(checkpoint!==undefined){checkpoint();}
          await tx.execute('INSERT INTO manifest_files(manifest_id,name,source_item_key,origin,staged_sha256,size,block_size,modified_s,modified_ns,modified_by,permissions,deleted,version_json,sequence,symlink_target,staging_path) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
            [manifest.manifestId,entry!.name,file.itemKey,file.origin,
              file.origin==='staging'?unhex(file.stagedSha256):null,
              entry!.size,entry!.blockSize,entry!.modifiedS,entry!.modifiedNs,entry!.modifiedBy,
              entry!.permissions,entry!.deleted?1:0,file.versionJson,entry!.sequence,entry!.symlinkTarget,
              stagingPath]);
          if(checkpoint!==undefined){checkpoint();}
          await changes(tx);
          for(let i=0;i<entry!.blocks.length;i++){
            const block:BlockInfo=entry!.blocks[i];
            if(checkpoint!==undefined){checkpoint();}
            await tx.execute('INSERT INTO manifest_blocks(manifest_id,name,idx,offset,size,hash) VALUES(?,?,?,?,?,?)',
              [manifest.manifestId,entry!.name,i,block.offset,block.size,block.hash]);
          }
          if(file.origin==='staging'){
            if(checkpoint!==undefined){checkpoint();}
            await tx.execute("UPDATE staging_records SET manifest_id=?,updated_ms=? WHERE generation_id=? AND item_key=? AND state='verified'",
              [manifest.manifestId,Date.now(),manifest.generationId,file.itemKey]);
            if(checkpoint!==undefined){checkpoint();}
            await changes(tx);
          }
        }
        // The rows that were just written must be the rows of the manifest: count, total size, block count
        // and the staging links are read back inside the same transaction.
        if(checkpoint!==undefined){checkpoint();}
        requireOk((await scalar(tx,'SELECT count(*) FROM manifest_files WHERE manifest_id=?',[manifest.manifestId]))===
          String(files.length),'the recorded file rows are not the manifest file count');
        if(checkpoint!==undefined){checkpoint();}
        requireOk(Number(await scalar(tx,'SELECT COALESCE(sum(CAST(size AS INTEGER)),0) FROM manifest_files WHERE manifest_id=?',
          [manifest.manifestId]))===total,'the recorded total size is not the manifest total size');
        if(checkpoint!==undefined){checkpoint();}
        requireOk((await scalar(tx,'SELECT count(*) FROM manifest_blocks WHERE manifest_id=?',[manifest.manifestId]))===
          String(blockTotal),'the recorded block rows are not the manifest block count');
        if(checkpoint!==undefined){checkpoint();}
        requireOk((await scalar(tx,'SELECT count(*) FROM staging_records WHERE generation_id=? AND manifest_id=?',
          [manifest.generationId,manifest.manifestId]))===String(stagingFiles),
          'a staging record was not linked to the manifest');
        if(checkpoint!==undefined){checkpoint();}
        await this.assertStoredManifest(tx,manifest,expected,files,checkpoint);
      },checkpoint);
    }finally{this.endOperation(token);}
  }

  /**
   * Proves that the rows just written are the manifest ManifestBuilder produced.
   *
   * The recorded header is compared with the manifest, every recorded file row with the manifest file it
   * was written from and with the wire entry of that file, every recorded block with the block of that
   * entry, and the recorded index must encode to exactly the bytes of the canonical wire index. Both
   * sides are encoded by IndexCodec, which stays the only validator of an index: nothing here re-implements
   * a manifest validation, and a recorded row that differs in any recorded column refuses the manifest.
   */
  private async assertStoredManifest(tx:CatalogTx,manifest:Manifest,
    expected:FileIndex,files:ManifestFile[],checkpoint?:()=>void):Promise<void>{
    if(checkpoint!==undefined){checkpoint();}
    const head=await tx.querySql('SELECT folder_id,generation_id,epoch,serve_mode,digest,file_count,total_size '+
      'FROM manifests WHERE manifest_id=?',[manifest.manifestId]);
    let folder:string='';let total:string='';
    try{
      requireOk(head.goToFirstRow(),'the recorded manifest header is missing');
      folder=head.getString(0);total=head.getString(6);
      requireOk(folder===manifest.folderId&&head.getString(1)===manifest.generationId&&
        head.getLong(2)===manifest.epoch&&head.getString(3)===manifest.serveMode,
        'the recorded manifest header is not the manifest');
      requireOk(hex(head.getBlob(4))===manifest.digest,
        'the recorded manifest digest is not the digest of the manifest');
      requireOk(head.getLong(5)===files.length,'the recorded file count is not the manifest file count');
    }finally{head.close();}
    let sum:number=0;
    const wire:Map<string,FileInfo>=new Map<string,FileInfo>();
    for(const entry of expected.files){wire.set(entry.name,entry);sum+=Number(entry.size);}
    requireOk(total===sum.toString(),'the recorded total size is not the manifest total size');
    // A BLOB column is read as a plain column: the relational store of API 23 refuses a BLOB inside a
    // COALESCE expression in a transaction.
    if(checkpoint!==undefined){checkpoint();}
    const rs=await tx.querySql('SELECT name,source_item_key,origin,staged_sha256,size,block_size,modified_s,'+
      'modified_ns,COALESCE(modified_by,\'\'),permissions,deleted,version_json,sequence,symlink_target '+
      'FROM manifest_files WHERE manifest_id=?',[manifest.manifestId]);
    const rows:Map<string,StoredFileRow>=new Map<string,StoredFileRow>();
    try{
      if(rs.goToFirstRow()){
        do{
          const row:StoredFileRow={name:rs.getString(0),itemKey:rs.getString(1),origin:rs.getString(2),
            stagedSha256:hex(rs.getBlob(3)),size:rs.getString(4),blockSize:rs.getLong(5),
            modifiedS:rs.getString(6),modifiedNs:rs.getLong(7),modifiedBy:rs.getString(8),
            permissions:rs.getLong(9),deleted:rs.getLong(10),versionJson:rs.getString(11),
            sequence:rs.getString(12),symlinkTarget:rs.getString(13)};
          requireOk(!rows.has(row.name),'a recorded manifest file repeats a name');
          rows.set(row.name,row);
        }while(rs.goToNextRow());
      }
    }finally{rs.close();}
    requireOk(rows.size===files.length,'the recorded file rows are not the manifest files');
    const stored:FileInfo[]=[];
    for(const file of files){
      const row:StoredFileRow|undefined=rows.get(file.name);
      const entry:FileInfo|undefined=wire.get(file.name);
      requireOk(row!==undefined,'a manifest file is not recorded');
      requireOk(entry!==undefined,'a manifest file is not part of the wire index of the manifest');
      requireOk(row!.itemKey===file.itemKey&&row!.origin===file.origin,
        'the recorded file row is not the manifest file');
      requireOk(row!.stagedSha256===(file.origin==='staging'?file.stagedSha256:''),
        'the recorded staging digest is not the staging digest of the manifest file');
      requireOk(row!.versionJson===file.versionJson,
        'the recorded version vector is not the version vector of the manifest file');
      requireOk(row!.size===entry!.size&&row!.blockSize===entry!.blockSize&&
        row!.modifiedS===entry!.modifiedS&&row!.modifiedNs===entry!.modifiedNs&&
        row!.modifiedBy===entry!.modifiedBy&&row!.permissions===entry!.permissions&&
        (row!.deleted===1)===entry!.deleted&&row!.sequence===entry!.sequence&&
        row!.symlinkTarget===entry!.symlinkTarget,
        'the recorded file row is not the wire entry of the manifest file');
      if(checkpoint!==undefined){checkpoint();}
      const blocks:BlockInfo[]=await this.blocksOf(tx,manifest.manifestId,file.name);
      requireOk(blocks.length===entry!.blocks.length,
        'the recorded blocks are not the blocks of the manifest file');
      for(let i=0;i<blocks.length;i++){
        requireOk(blocks[i].offset===entry!.blocks[i].offset&&blocks[i].size===entry!.blocks[i].size&&
          hex(blocks[i].hash)===hex(entry!.blocks[i].hash),
          'a recorded block is not the block of the manifest file');
      }
      stored.push({name:row!.name,type:WIRE_TYPE,size:row!.size,permissions:row!.permissions,
        modifiedS:row!.modifiedS,modifiedNs:row!.modifiedNs,modifiedBy:row!.modifiedBy,
        deleted:row!.deleted===1,invalid:WIRE_INVALID,noPermissions:WIRE_NO_PERMISSIONS,
        version:JSON.parse(row!.versionJson) as Counter[],sequence:row!.sequence,
        blockSize:row!.blockSize,blocks:blocks,symlinkTarget:row!.symlinkTarget,
        // AC-ENC: the outbound schema records no column for FileInfo.encrypted or for
        // FileInfo.encryption_trailer_size, so a recorded row is by construction an entry without either
        // marker. The canonical comparison below is what proves it: an index that carried a marker could
        // not encode to the bytes of the manifest.
        encrypted:new Uint8Array(0),encryptionTrailerSize:0});
    }
    const recorded:Uint8Array=encodeIndex({folder:folder,files:stored});
    const canonical:Uint8Array=encodeIndex(expected);
    requireOk(recorded.length===canonical.length&&hex(recorded)===hex(canonical),
      'the recorded rows are not the canonical manifest');
  }

  /**
   * The files this catalog may hand over. Everything that is not provably complete and bound to a verified
   * staging record is omitted; nothing is read from the filesystem here, so a file that exists on disk
   * without a record is never available.
   *
   * Availability is catalog state and never an authorization: the grant reported here is the grant the
   * generation was bound to, and handing a file over requires assertServable.
   */
  async available(folderId:string,token?:number):Promise<AvailableFile[]>{
    return await this.runWith<AvailableFile[]>(token,async (tx:CatalogTx):Promise<AvailableFile[]>=>{
      const out:AvailableFile[]=await this.availableOf(tx,folderId,'','','');
      out.sort((a:AvailableFile,b:AvailableFile):number=>a.manifestId===b.manifestId?
        (a.name<b.name?-1:(a.name>b.name?1:0)):(a.manifestId<b.manifestId?-1:1));
      return out;
    });
  }

  /**
   * The one path from recorded rows to availability. available() and assertServable() both go through it,
   * so an authorization decision can never be taken on a rule that the availability contract does not
   * apply, and there is no second validation of a generation anywhere.
   *
   * A generation is read only when it is closed at this very moment and complete by the single
   * completeness check a recovery uses; the rows of any other generation are omitted as a whole.
   */
  private async availableOf(tx:CatalogTx,folderId:string,generationId:string,
    manifestId:string,name:string,stale?:string[],checkpoint?:()=>void):Promise<AvailableFile[]>{
    const where:string[]=[];
    const args:Args=[];
    if(folderId.length>0){where.push('m.folder_id=?');args.push(folderId);}
    if(generationId.length>0){where.push('m.generation_id=?');args.push(generationId);}
    if(manifestId.length>0){where.push('m.manifest_id=?');args.push(manifestId);}
    requireOk(where.length>0,'an availability query needs at least one bound');
    if(checkpoint!==undefined){checkpoint();}
    const rs=await tx.querySql('SELECT DISTINCT m.generation_id,g.state,COALESCE(b.boot_id,\'\') FROM manifests m '+
      'JOIN source_generations g ON g.generation_id=m.generation_id '+
      'LEFT JOIN generation_boot b ON b.generation_id=m.generation_id '+
      'WHERE '+where.join(' AND ')+' ORDER BY m.generation_id',args);
    const ids:string[]=[];const states:string[]=[];const boots:string[]=[];
    try{
      if(rs.goToFirstRow()){
        do{ids.push(rs.getString(0));states.push(rs.getString(1));boots.push(rs.getString(2));}while(rs.goToNextRow());
      }
    }finally{rs.close();}
    const out:AvailableFile[]=[];
    for(let i=0;i<ids.length;i++){
      if(states[i]!=='closed'){
        CoreLog.error('H0131D_AVAILABLE_OMITTED generation='+ids[i]+' reason=the generation is '+states[i]);
        continue;
      }
      // H013.2 P1 (F-EE0-1): only a generation begun by THIS process is available. A generation of an earlier process, a version-1
      // generation without a binding and any generation while this process has no boot id are omitted, whoever asks.
      if(!isBootId(this.bootId)||boots[i]!==this.bootId){
        CoreLog.error('H0132P1_AVAILABLE_OMITTED generation='+ids[i]+' reason=the generation was not begun by this process');
        if(stale!==undefined){stale.push(ids[i]);}
        continue;
      }
      // The same completeness check a recovery uses decides this; there is no second validation here.
      if(checkpoint!==undefined){checkpoint();}
      const incomplete:string=await this.firstIncompleteness(tx,ids[i],checkpoint);
      if(incomplete.length>0){
        CoreLog.error('H0131D_AVAILABLE_OMITTED generation='+ids[i]+' reason='+incomplete);
        continue;
      }
      if(checkpoint!==undefined){checkpoint();}
      const rows:AvailableFile[]=await this.availableRowsOf(tx,folderId,ids[i],manifestId,name,checkpoint);
      for(const row of rows){out.push(row);}
    }
    return out;
  }

  private async availableRowsOf(tx:CatalogTx,folderId:string,generationId:string,
    manifestId:string,name:string,checkpoint?:()=>void):Promise<AvailableFile[]>{
    const where:string[]=[];
    const args:Args=[];
    if(folderId.length>0){where.push('m.folder_id=?');args.push(folderId);}
    if(generationId.length>0){where.push('m.generation_id=?');args.push(generationId);}
    if(manifestId.length>0){where.push('m.manifest_id=?');args.push(manifestId);}
    if(name.length>0){where.push('f.name=?');args.push(name);}
    requireOk(where.length>0,'an availability query needs at least one bound');
    if(checkpoint!==undefined){checkpoint();}
    const rs=await tx.querySql('SELECT m.manifest_id,m.generation_id,m.epoch,m.folder_id,f.name,'+
      'f.source_item_key,f.origin,f.size,f.block_size,f.staged_sha256,COALESCE(f.staging_path,\'\'),'+
      'b.grant_id,b.source_uri,COALESCE(i.grant_id,\'\'),COALESCE(s.state,\'\'),COALESCE(s.staged_path,\'\'),'+
      's.staged_sha256,COALESCE(s.size,\'\'),COALESCE(s.grant_id,\'\') '+
      'FROM manifests m JOIN source_generations g ON g.generation_id=m.generation_id '+
      'JOIN manifest_files f ON f.manifest_id=m.manifest_id '+
      'JOIN generation_items b ON b.generation_id=m.generation_id AND b.item_key=f.source_item_key '+
      'JOIN source_items i ON i.item_key=f.source_item_key '+
      'LEFT JOIN staging_records s ON s.generation_id=m.generation_id AND s.item_key=f.source_item_key '+
      'WHERE '+where.join(' AND ')+' ORDER BY m.manifest_id,f.name',args);
    const rows:AvailableFile[]=[];
    const recordStates:string[]=[];const recordPaths:string[]=[];const recordShas:string[]=[];
    const recordSizes:string[]=[];const recordGrants:string[]=[];
    try{
      if(rs.goToFirstRow()){
        do{
          rows.push({manifestId:rs.getString(0),generationId:rs.getString(1),epoch:rs.getLong(2),
            folderId:rs.getString(3),name:rs.getString(4),itemKey:rs.getString(5),origin:rs.getString(6),
            size:rs.getString(7),blockSize:rs.getLong(8),stagedSha256:hex(rs.getBlob(9)),
            stagedPath:rs.getString(10),grantId:rs.getString(11),sourceUri:rs.getString(12),
            currentGrantId:rs.getString(13),blocks:[]});
          recordStates.push(rs.getString(14));recordPaths.push(rs.getString(15));
          recordShas.push(hex(rs.getBlob(16)));recordSizes.push(rs.getString(17));
          recordGrants.push(rs.getString(18));
        }while(rs.goToNextRow());
      }
    }finally{rs.close();}
    const out:AvailableFile[]=[];
    for(let i=0;i<rows.length;i++){
      const row:AvailableFile=rows[i];
      if(checkpoint!==undefined){checkpoint();}
      const blocks:BlockInfo[]=await this.blocksOf(tx,row.manifestId,row.name);
      let sum:number=0;
      for(const block of blocks){sum+=block.size;}
      if(sum!==Number(row.size)){
        CoreLog.error('H0131D_AVAILABLE_OMITTED manifest='+row.manifestId+' name='+row.name+
          ' reason=recorded blocks do not add up to the recorded size');
        continue;
      }
      if(row.origin==='staging'){
        // The record that carries the bytes must be the verified record of this file and must carry the
        // grant this generation was bound to; a record of another grant never authorizes this file.
        if(recordStates[i]!==STAGING_STATE_VERIFIED||recordPaths[i]!==row.stagedPath||
          recordShas[i]!==row.stagedSha256||recordSizes[i]!==row.size||recordGrants[i]!==row.grantId){
          CoreLog.error('H0131D_AVAILABLE_OMITTED manifest='+row.manifestId+' name='+row.name+
            ' reason=staging record is not the verified record of this file bound to this grant');
          continue;
        }
      }else if(row.stagedPath.length>0||row.stagedSha256.length>0){
        CoreLog.error('H0131D_AVAILABLE_OMITTED manifest='+row.manifestId+' name='+row.name+
          ' reason=source file carries staging metadata');
        continue;
      }
      row.blocks=blocks;
      out.push(row);
    }
    return out;
  }

  /**
   * The only place where catalog availability becomes permission to hand a file over.
   *
   * The decision is taken through the one availability path (availableOf), never through a rule of its
   * own: the generation must be closed at this very moment and complete by the single completeness check,
   * the row must be a verified row of that generation whose staging record carries the bound grant, and
   * the grant the item carries right now must be the grant this generation was bound to, so a newer grant
   * never authorizes an older generation. The authorization object must then confirm the bound location
   * at this very moment.
   *
   * The whole decision is one owned operation. Without a token this method takes the exclusive ownership
   * of the catalog for the catalog read and for the authorization check, so no other operation can change
   * the state the decision was taken on; with a token it is a step of the operation that owns it.
   *
   * The ownership is verified before and after the asynchronous grant check, so a decision is never
   * returned by an operation that lost the catalog, the lease or the token while the check was running.
   *
   * Nothing here reads the staged bytes and nothing keeps the operation open after the return: handing the
   * bytes over is the separate duty of a future responder, which must own its own operation, must read
   * the copy through the staging module and must not treat this row as a permission that outlives the
   * operation it was taken in.
   */
  async assertServable(manifestId:string,name:string,authorization:SandboxAuthorization,
    token?:number,checkpoint?:()=>void):Promise<AvailableFile>{
    const own:boolean=token===undefined;
    const operation:number=own?this.beginOperation('serve'):token!;
    try{
      const row:AvailableFile=await this.runWith<AvailableFile>(operation,
        async (tx:CatalogTx):Promise<AvailableFile>=>{
          const stale:string[]=[];
          const rows:AvailableFile[]=await this.availableOf(tx,'','',manifestId,name,stale,checkpoint);
          if(stale.length>0){refuseBlock(BLOCK_GENERATION_STALE);}
          if(rows.length!==1){
            throw new OutboundBlockedError('not_servable',
              'the catalog holds no complete file of a closed and complete generation for this manifest and name');
          }
          const candidate:AvailableFile=rows[0];
          if(candidate.currentGrantId!==candidate.grantId){
            throw new OutboundBlockedError('not_servable',
              'the current grant of the item is not the grant this generation was bound to');
          }
          return candidate;
        },checkpoint);
      // The ownership is verified again before the authorization: the decision is owned as a whole, not
      // only inside its transaction.
      if(checkpoint!==undefined){checkpoint();}
      this.requireOperation(operation);
      const kind:string=isUriLocation(row.sourceUri)?'uri':'sandbox';
      await authorization.assertGrant(kind,row.sourceUri,'serve',false,checkpoint);
      // The grant check is asynchronous: the catalog, the borrowed lease and the operation may have changed
      // while it ran. The decision is owned only if this operation still owns it after the check.
      if(checkpoint!==undefined){checkpoint();}
      this.requireOperation(operation);
      return row;
    }finally{
      if(own){this.endOperation(operation);}
    }
  }

  /**
   * H013.2 E-C (R07): the request budget of one session that serves this published generation. The generation must be servable as a
   * whole at this moment (closed and complete, through the one availability path), every file must come from a verified staging copy
   * and carry the published identity; the budget is bound to its manifest and sized by the bytes of the generation.
   */
  /**
   * H013.2 P2: the version vectors of the files of ONE closed generation of this process, decided by this catalog alone (never by a
   * caller's ledger, never by any delivery confirmation). The counter id is the short id of the local device; the value is either the
   * version this device last assigned to exactly the same index entry of the name (the content key, versionContentText), or the
   * epoch reserved now, which exceeds every version this (device, folder) ever had.
   *
   * Order (requirement: reservation and versions are durable before any Index): (1) the catalog and its anchor must agree, otherwise
   * VERSION_STATE_LOST; (2) the anchor records the new epoch as 'reserved' (fsync, rename, directory fsync); (3) ONE transaction
   * advances version_state, binds the generation to the epoch and appends the new file versions; (4) the anchor records 'committed'.
   * A crash between (2) and (3) burns the epoch (a gap); a crash between (3) and (4) leaves a reservation that the next reservation
   * closes; nothing is published while the anchor is not 'committed' (versionGate). A second call for the same generation returns
   * the same assignment for the same content and refuses any other content.
   */
  async assignVersions(generationId:string,localDevice:Uint8Array,files:ManifestFile[],checkpoint?:()=>void):Promise<VersionAssignment[]>{
    requireOk(localDevice!==undefined&&localDevice!==null&&localDevice.length===32,'invalid local device');
    requireOk(Array.isArray(files)&&files.length>0,'no files to version');
    const device:Uint8Array=localDevice.slice();
    const shortId:string=shortIdOf(device);
    const keys:Map<string,string>=new Map<string,string>();
    for(const f of files){
      if(checkpoint!==undefined){checkpoint();}
      requireOk(!keys.has(f.name),'a file name repeats in the version request');
      keys.set(f.name,await sha256Hex(versionContentOfFile(f),checkpoint));
    }
    if(checkpoint!==undefined){checkpoint();}
    const token:number=this.beginOperation('assign-versions');
    try{
      const pre:VersionPre=await this.runWith<VersionPre>(token,async (tx:CatalogTx):Promise<VersionPre>=>{
        const out:VersionPre=new VersionPre();
        const rs=await tx.querySql('SELECT state,folder_id FROM source_generations WHERE generation_id=?',[generationId]);
        try{requireOk(rs.goToFirstRow(),'unknown generation');out.state=rs.getString(0);out.folder=rs.getString(1);}finally{rs.close();}
        if(checkpoint!==undefined){checkpoint();}
        out.boot=await textOrEmpty(tx,'SELECT boot_id FROM generation_boot WHERE generation_id=?',[generationId]);
        if(checkpoint!==undefined){checkpoint();}
        const gv=await tx.querySql('SELECT epoch,local_device FROM generation_versions WHERE generation_id=?',[generationId]);
        try{if(gv.goToFirstRow()){out.assignedEpoch=gv.getLong(0);out.assignedDevice=hex(gv.getBlob(1));}}finally{gv.close();}
        if(checkpoint!==undefined){checkpoint();}
        const st=await tx.querySql('SELECT instance_id,last_epoch FROM version_state WHERE local_device=? AND folder_id=?',[device,out.folder]);
        try{if(st.goToFirstRow()){out.hasState=true;out.instance=st.getString(0);out.lastEpoch=st.getLong(1);}}finally{st.close();}
        if(checkpoint!==undefined){checkpoint();}
        out.history=Number(await scalar(tx,'SELECT count(*) FROM manifests WHERE folder_id=?',[out.folder]));
        return out;
      },checkpoint);
      if(checkpoint!==undefined){checkpoint();}
      requireOk(pre.state==='closed','versions are assigned to a closed generation');
      requireOk(isBootId(this.bootId)&&pre.boot===this.bootId,'the generation was not begun by this process');
      if(pre.assignedEpoch>0){
        requireOk(pre.assignedDevice===hex(device),'the versions of this generation belong to another device');
        return await this.runWith<VersionAssignment[]>(token,async (tx:CatalogTx):Promise<VersionAssignment[]>=>{
          const out:VersionAssignment[]=[];
          for(const f of files){
            if(checkpoint!==undefined){checkpoint();}
            const rs=await tx.querySql('SELECT value,content_key FROM file_versions WHERE local_device=? AND folder_id=? AND name=? AND value<=? ORDER BY value DESC LIMIT 1',
              [device,pre.folder,f.name,pre.assignedEpoch]);
            let value:number=0;let key:string='';
            try{if(rs.goToFirstRow()){value=rs.getLong(0);key=rs.getString(1);}}finally{rs.close();}
            requireOk(value>0&&key===keys.get(f.name),'the generation was versioned for other content');
            out.push({name:f.name,value:value.toString(),versionJson:versionJsonOf(shortId,value),reused:value!==pre.assignedEpoch});
          }
          return out;
        },checkpoint);
      }
      if(checkpoint!==undefined){checkpoint();}
      const all:AnchorEntry[]=await this.anchorEntries(checkpoint);
      if(checkpoint!==undefined){checkpoint();}
      const devHex:string=deviceHexOf(device);const folderHex:string=folderHexOf(pre.folder);
      let mine:AnchorEntry|undefined=undefined;
      const others:AnchorEntry[]=[];
      for(const e of all){if(e.deviceHex===devHex&&e.folderHex===folderHex){mine=e;}else{others.push(e);}}
      let instance:string='';
      let next:number=0;
      if(!pre.hasState){
        if(mine!==undefined){versionLost('the anchor holds versions the catalog does not');}
        if(pre.history>0){versionLost('the catalog recorded manifests of this folder but holds no version state');}
        instance=await randomInstanceId();
        if(checkpoint!==undefined){checkpoint();}
        next=1;
      }else{
        if(mine===undefined){versionLost('the catalog holds versions the anchor does not');}
        const m:AnchorEntry=mine!;
        if(m.instanceId!==pre.instance){versionLost('the anchor belongs to another catalog');}
        if(m.phase==='committed'&&m.epoch!==pre.lastEpoch){versionLost('the catalog is not the state the anchor committed');}
        if(m.phase==='reserved'&&m.epoch!==pre.lastEpoch&&m.epoch!==pre.lastEpoch+1){versionLost('the catalog is not the state the anchor reserved');}
        instance=pre.instance;next=Math.max(m.epoch,pre.lastEpoch)+1;
      }
      if(!(Number.isSafeInteger(next)&&next>0&&next<=MAX_EPOCH)){
        throw new OutboundBlockedError(VERSION_EPOCH_EXHAUSTED,'the next epoch exceeds the maximum epoch');
      }
      const reserved:AnchorEntry=new AnchorEntry();
      reserved.instanceId=instance;reserved.deviceHex=devHex;reserved.folderHex=folderHex;reserved.epoch=next;reserved.phase='reserved';
      if(checkpoint!==undefined){checkpoint();}
      // Once reservation starts, finish its durable resolution as required teardown.
      await this.anchor.write(others.concat([reserved]));
      const out:VersionAssignment[]=await this.runWith<VersionAssignment[]>(token,async (tx:CatalogTx):Promise<VersionAssignment[]>=>{
        const now:number=Date.now();
        if(!pre.hasState){
          await tx.execute('INSERT INTO version_state(local_device,folder_id,short_id,instance_id,last_epoch,updated_ms) VALUES(?,?,?,?,?,?)',
            [device,pre.folder,shortId,instance,next,now]);
        }else{
          await tx.execute('UPDATE version_state SET last_epoch=?,updated_ms=? WHERE local_device=? AND folder_id=? AND last_epoch=? AND instance_id=?',
            [next,now,device,pre.folder,pre.lastEpoch,instance]);
        }
        await changes(tx);
        await tx.execute('INSERT INTO generation_versions(generation_id,local_device,folder_id,epoch) VALUES(?,?,?,?)',[generationId,device,pre.folder,next]);
        await changes(tx);
        const result:VersionAssignment[]=[];
        for(const f of files){
          const key:string=keys.get(f.name)!;
          const rs=await tx.querySql('SELECT value,content_key FROM file_versions WHERE local_device=? AND folder_id=? AND name=? ORDER BY value DESC LIMIT 1',
            [device,pre.folder,f.name]);
          let latest:number=0;let latestKey:string='';
          try{if(rs.goToFirstRow()){latest=rs.getLong(0);latestKey=rs.getString(1);}}finally{rs.close();}
          if(latest>0&&latestKey===key){
            result.push({name:f.name,value:latest.toString(),versionJson:versionJsonOf(shortId,latest),reused:true});
          }else{
            await tx.execute('INSERT INTO file_versions(local_device,folder_id,name,value,content_key,generation_id) VALUES(?,?,?,?,?,?)',
              [device,pre.folder,f.name,next,key,generationId]);
            await changes(tx);
            result.push({name:f.name,value:next.toString(),versionJson:versionJsonOf(shortId,next),reused:false});
          }
        }
        return result;
      });
      const committed:AnchorEntry=new AnchorEntry();
      committed.instanceId=instance;committed.deviceHex=devHex;committed.folderHex=folderHex;committed.epoch=next;committed.phase='committed';
      await this.anchor.write(others.concat([committed]));
      CoreLog.info('H0132P2_VERSIONS_ASSIGNED epoch='+next.toString()+' files='+out.length.toString());
      return out;
    }finally{this.endOperation(token);}
  }

  /** The anchor entries; a missing anchor is an empty list, a corrupt one is VERSION_STATE_LOST (any other failure propagates). */
  private async anchorEntries(checkpoint?:()=>void):Promise<AnchorEntry[]>{
    let entries:AnchorEntry[]|undefined=undefined;
    try{entries=await this.anchor.read(checkpoint);}
    catch(e){if(e instanceof AnchorCorruptError){versionLost('the version anchor is corrupt');}throw e as Error;}
    return entries===undefined?[]:entries;
  }

  /** H013.2 P2 (inside recordManifest): every file carries the version assigned in this generation to exactly its content. */
  private async requireAssignedVersions(tx:CatalogTx,generationId:string,folderId:string,files:ManifestFile[],
    keys:Map<string,string>,checkpoint?:()=>void):Promise<void>{
    if(checkpoint!==undefined){checkpoint();}
    const gv=await tx.querySql('SELECT epoch,local_device FROM generation_versions WHERE generation_id=? AND folder_id=?',[generationId,folderId]);
    let epoch:number=0;let device:Uint8Array=new Uint8Array(0);
    try{if(gv.goToFirstRow()){epoch=gv.getLong(0);device=gv.getBlob(1);}}finally{gv.close();}
    requireOk(epoch>0&&device.length===32,'no version was assigned to the generation');
    const shortId:string=shortIdOf(device);
    for(const file of files){
      if(checkpoint!==undefined){checkpoint();}
      const rs=await tx.querySql('SELECT value,content_key FROM file_versions WHERE local_device=? AND folder_id=? AND name=? AND value<=? ORDER BY value DESC LIMIT 1',
        [device,folderId,file.name,epoch]);
      let value:number=0;let key:string='';
      try{if(rs.goToFirstRow()){value=rs.getLong(0);key=rs.getString(1);}}finally{rs.close();}
      requireOk(value>0&&key===keys.get(file.name),'the version of a manifest file was not assigned to its content');
      requireOk(file.versionJson===versionJsonOf(shortId,value),'the manifest file does not carry the version the catalog assigned');
    }
  }

  /**
   * H013.2 P2: the version check of publication (requestBudget, before any Index). The anchor and the catalog must agree on a
   * COMMITTED epoch; the generation must carry the versions of its device; every file must carry the newest version of its name, and
   * that version must stand for exactly this file's index entry. Refusals: version_state_lost, version_reservation_open,
   * version_invalid, version_superseded.
   */
  private async versionGate(token:number|undefined,g:PublishedGeneration,localDevice?:Uint8Array,checkpoint?:()=>void):Promise<void>{
    const pre:VersionPre=new VersionPre();
    const rows:VersionGateRow[]=[];
    let device:Uint8Array=new Uint8Array(0);
    if(checkpoint!==undefined){checkpoint();}
    await this.runWith<void>(token,async (tx:CatalogTx):Promise<void>=>{
      if(checkpoint!==undefined){checkpoint();}
      const gv=await tx.querySql('SELECT epoch,local_device FROM generation_versions WHERE generation_id=? AND folder_id=?',[g.generationId,g.folderId]);
      try{if(gv.goToFirstRow()){pre.assignedEpoch=gv.getLong(0);device=gv.getBlob(1);}}finally{gv.close();}
      if(pre.assignedEpoch===0||device.length!==32){return;}
      if(checkpoint!==undefined){checkpoint();}
      const st=await tx.querySql('SELECT instance_id,last_epoch FROM version_state WHERE local_device=? AND folder_id=?',[device,g.folderId]);
      try{if(st.goToFirstRow()){pre.hasState=true;pre.instance=st.getString(0);pre.lastEpoch=st.getLong(1);}}finally{st.close();}
      if(checkpoint!==undefined){checkpoint();}
      const rs=await tx.querySql('SELECT name,size,block_size,modified_s,modified_ns,version_json FROM manifest_files WHERE manifest_id=? ORDER BY name',[g.manifestId]);
      const heads:string[][]=[];
      try{
        if(rs.goToFirstRow()){
          do{heads.push([rs.getString(0),rs.getString(1),rs.getLong(2).toString(),rs.getString(3),rs.getLong(4).toString(),rs.getString(5)]);}
          while(rs.goToNextRow());
        }
      }finally{rs.close();}
      for(const h of heads){
        const blocks:BlockInfo[]=[];
        if(checkpoint!==undefined){checkpoint();}
        const bs=await tx.querySql('SELECT offset,size,hash FROM manifest_blocks WHERE manifest_id=? AND name=? ORDER BY idx',[g.manifestId,h[0]]);
        try{if(bs.goToFirstRow()){do{blocks.push({offset:bs.getString(0),size:bs.getLong(1),hash:bs.getBlob(2)});}while(bs.goToNextRow());}}
        finally{bs.close();}
        const row:VersionGateRow=new VersionGateRow();
        row.name=h[0];row.versionJson=h[5];row.contentText=versionContentText(h[0],h[1],Number(h[2]),h[3],Number(h[4]),blocks);
        rows.push(row);
      }
    },checkpoint);
    if(pre.assignedEpoch===0||device.length!==32){refuseBlock(BLOCK_VERSION_INVALID);}
    if(localDevice!==undefined&&(localDevice.length!==32||hex(localDevice)!==hex(device))){refuseBlock(BLOCK_VERSION_INVALID);}
    if(!pre.hasState){refuseBlock(BLOCK_VERSION_STATE_LOST);}
    let all:AnchorEntry[]=[];
    if(checkpoint!==undefined){checkpoint();}
    try{all=await this.anchorEntries(checkpoint);}
    catch(e){if(e instanceof OutboundBlockedError&&(e as OutboundBlockedError).reason===VERSION_STATE_LOST){refuseBlock(BLOCK_VERSION_STATE_LOST);}throw e as Error;}
    const devHex:string=deviceHexOf(device);const folderHex:string=folderHexOf(g.folderId);
    let mine:AnchorEntry|undefined=undefined;
    for(const e of all){if(e.deviceHex===devHex&&e.folderHex===folderHex){mine=e;}}
    if(mine===undefined||mine.instanceId!==pre.instance){refuseBlock(BLOCK_VERSION_STATE_LOST);}
    const m:AnchorEntry=mine!;
    if(m.phase!=='committed'){
      if(m.epoch===pre.lastEpoch||m.epoch===pre.lastEpoch+1){refuseBlock(BLOCK_VERSION_RESERVATION_OPEN);}
      refuseBlock(BLOCK_VERSION_STATE_LOST);
    }
    if(m.epoch!==pre.lastEpoch){refuseBlock(BLOCK_VERSION_STATE_LOST);}
    const keys:string[]=[];
    for(const row of rows){if(checkpoint!==undefined){checkpoint();}keys.push(await sha256Hex(row.contentText,checkpoint));}
    const shortId:string=shortIdOf(device);
    let verdict:string='';
    if(checkpoint!==undefined){checkpoint();}
    await this.runWith<void>(token,async (tx:CatalogTx):Promise<void>=>{
      for(let i=0;i<rows.length&&verdict.length===0;i++){
        if(checkpoint!==undefined){checkpoint();}
        const rs=await tx.querySql('SELECT value,content_key FROM file_versions WHERE local_device=? AND folder_id=? AND name=? ORDER BY value DESC LIMIT 1',
          [device,g.folderId,rows[i].name]);
        let value:number=0;let key:string='';
        try{if(rs.goToFirstRow()){value=rs.getLong(0);key=rs.getString(1);}}finally{rs.close();}
        if(value===0){verdict=BLOCK_VERSION_INVALID;}
        else if(rows[i].versionJson!==versionJsonOf(shortId,value)||key!==keys[i]){
          // an older version of this very content is superseded; anything else was never assigned to it
          if(checkpoint!==undefined){checkpoint();}
          const own=await scalar(tx,'SELECT count(*) FROM file_versions WHERE local_device=? AND folder_id=? AND name=? AND content_key=?',
            [device,g.folderId,rows[i].name,keys[i]]);
          verdict=own!=='0'?BLOCK_VERSION_SUPERSEDED:BLOCK_VERSION_INVALID;
        }
      }
    },checkpoint);
    if(rows.length===0){refuseBlock(BLOCK_VERSION_INVALID);}
    if(verdict.length>0){refuseBlock(verdict);}
  }

  async requestBudget(published:PublishedGeneration,token?:number,localDevice?:Uint8Array,checkpoint?:()=>void):Promise<RequestBudget>{
    const g:PublishedGeneration=publishedCopy(published);
    const stale:string[]=[];
    const rows:AvailableFile[]=await this.runWith<AvailableFile[]>(token,
      async (tx:CatalogTx):Promise<AvailableFile[]>=>await this.availableOf(tx,'','',g.manifestId,'',stale,checkpoint),checkpoint);
    if(stale.length>0){refuseBlock(BLOCK_GENERATION_STALE);}
    if(rows.length===0){refuseBlock(BLOCK_NOT_SERVABLE);}
    let bytes:number=0;
    for(const row of rows){
      if(row.generationId!==g.generationId||row.epoch!==g.epoch||row.folderId!==g.folderId){refuseBlock(BLOCK_GENERATION_MISMATCH);}
      if(row.origin!=='staging'||row.stagedPath.length===0){refuseBlock(BLOCK_NOT_STAGED);}
      // H013.2 E-D, D5: the one place where a generation with a block above the contract maximum is refused. The budget is created
      // before the Index is sent (D2), so such a generation is never published.
      if(!(row.blockSize>0)||row.blockSize>CONTRACT_LIMITS.maxBlockBytes){refuseBlock(LIMIT_BLOCK);}
      for(const block of row.blocks){
        if(!(block.size>0)||block.size>CONTRACT_LIMITS.maxBlockBytes){refuseBlock(LIMIT_BLOCK);}
      }
      bytes+=Number(row.size);
    }
    // H013.2 P2: publication needs versions whose history is proven (before the Index, D2: the budget precedes it)
    if(checkpoint!==undefined){checkpoint();}
    await this.versionGate(token,g,localDevice,checkpoint);
    if(checkpoint!==undefined){checkpoint();}
    return new RequestBudget(g.manifestId,bytes);
  }

  /**
   * H013.2 E-C (R06, C1-C4): the only decision whether ONE block requested by the peer may be handed over.
   *
   * It is granted only when all of this holds, checked in this order, and refused otherwise (no fallback):
   *  1. the published identity and the request are well formed (a copy is taken before the first await);
   *  2. the budget belongs to this manifest and the request names the published folder;
   *  3. the session's request budget admits it (RequestLimitError ends the session; T4);
   *  4. assertServable admits the file - the generation is closed and complete at this moment, the row is the verified staging row
   *     of the bound grant, the current grant is the bound grant and the authorization confirms the location (the one availability
   *     path; there is no second validation of a generation here);
   *  5. the row belongs to the published generation (id, epoch, folder) and its bytes come from the staging copy, never from the
   *     live source (C4: a reverify row is refused);
   *  6. the recorded blocks of the file are intact (blocksIntact);
   *  7. offset AND size are exactly those of one recorded block (no range inside, no span) and the hash is that block's hash.
   * Any other outcome, any exception and any unknown state is a refusal; the reservation of a refused request is released (its bytes
   * stay counted in the session total). Nothing here reads a file. AC-ENC holds by construction: an encrypted entry is refused before
   * it is recorded (recordManifest), so it never has a row to be authorized on. The grant does not outlive the request: the caller
   * releases it after the Response, and re-hashes the bytes it reads from the staging copy before sending them (E-D).
   */
  async authorizeBlock(published:PublishedGeneration,request:BlockRequest,authorization:SandboxAuthorization,
    budget:RequestBudget,token?:number,checkpoint?:()=>void):Promise<BlockGrant>{
    const g:PublishedGeneration=publishedCopy(published);
    if(request===undefined||request===null||budget===undefined||budget===null||!(budget instanceof RequestBudget)){
      refuseBlock(BLOCK_REQUEST_INVALID);
    }
    const folder:string=request.folder;const name:string=request.name;const offset:string=request.offset;
    const size:number=request.size;const raw:Uint8Array=request.hash;
    if(!nonEmpty(folder)||!nonEmpty(name)||typeof offset!=='string'||!DECIMAL_OFFSET.test(offset)||
      typeof size!=='number'||!Number.isSafeInteger(size)||size<=0||!(raw instanceof Uint8Array)||raw.length!==32){
      refuseBlock(BLOCK_REQUEST_INVALID);
    }
    const hash:Uint8Array=raw.slice();
    if(budget.manifestId!==g.manifestId){refuseBlock(BLOCK_BUDGET_MISMATCH);}
    if(folder!==g.folderId){refuseBlock(BLOCK_FOLDER_MISMATCH);}
    const reservation:Reservation=budget.reserve(size);
    try{
      // The catalog read and the grant check are one owned operation inside assertServable (its own, or the caller's token); every
      // check below is synchronous on the row that operation returned.
      const row:AvailableFile=await this.assertServable(g.manifestId,name,authorization,token,checkpoint);
      if(row.generationId!==g.generationId||row.epoch!==g.epoch||row.folderId!==g.folderId||row.manifestId!==g.manifestId){
        refuseBlock(BLOCK_GENERATION_MISMATCH);
      }
      if(row.origin!=='staging'||row.stagedPath.length===0){refuseBlock(BLOCK_NOT_STAGED);}
      if(!blocksIntact(row)){refuseBlock(BLOCK_METADATA_INVALID);}
      let index:number=-1;
      for(let i=0;i<row.blocks.length;i++){
        if(row.blocks[i].offset===offset){index=i;break;}
      }
      if(index<0||row.blocks[index].size!==size){refuseBlock(BLOCK_NO_SUCH_BLOCK);}
      const block:BlockInfo=row.blocks[index];
      if(!sameBytes(block.hash,hash)){refuseBlock(BLOCK_HASH_MISMATCH);}
      // E-C.1 / EC-M01: the session may have ended while the grant check was awaited (abort, or another request of the same session
      // violated a limit). Such a decision never yields a grant: the first cause of a tripped budget wins, an aborted one is closed.
      if(budget.trippedBy()!==''){throw new RequestLimitError(budget.trippedBy());}
      if(!budget.isLive()||reservation.isReleased()){throw new RequestLimitError(LIMIT_CLOSED);}
      return {generationId:row.generationId,epoch:row.epoch,manifestId:row.manifestId,folderId:row.folderId,name:row.name,
        itemKey:row.itemKey,stagedPath:row.stagedPath,stagedSha256:row.stagedSha256,fileSize:row.size,blockIndex:index,
        offset:block.offset,size:block.size,hash:block.hash.slice(),release:():void=>{reservation.release();},
        active:():boolean=>!reservation.isReleased()&&budget.isLive()};
    }catch(e){
      reservation.release();
      throw e as Error;
    }
  }

  /**
   * Binds one item to one generation with the grant and the location it has at this moment. The binding is
   * immutable: it is never updated and never deleted, so the grant a generation was built with stays the
   * grant that generation is judged by.
   */
  async bindGenerationItem(generationId:string,itemKey:string,folderId:string,grantId:string,
    sourceUri:string,token?:number,checkpoint?:()=>void):Promise<void>{
    await this.runWith<void>(token,async (tx:CatalogTx):Promise<void>=>{
      const rs=await tx.querySql('SELECT folder_id,grant_id,source_uri FROM generation_items WHERE generation_id=? AND item_key=?',
        [generationId,itemKey]);
      let known:boolean=false;let folder:string='';let grant:string='';let uri:string='';
      try{
        if(rs.goToFirstRow()){known=true;folder=rs.getString(0);grant=rs.getString(1);uri=rs.getString(2);}
      }finally{rs.close();}
      if(checkpoint!==undefined){checkpoint();}
      if(known){
        requireOk(folder===folderId&&grant===grantId&&uri===sourceUri,
          'the item is already bound to this generation with another grant or location');
        return;
      }
      await tx.execute('INSERT INTO generation_items(generation_id,item_key,folder_id,grant_id,source_uri,created_ms) VALUES(?,?,?,?,?,?)',
        [generationId,itemKey,folderId,grantId,sourceUri,Date.now()]);
      if(checkpoint!==undefined){checkpoint();}
      await changes(tx);
    },checkpoint);
  }

  private async boundItemsOf(tx:CatalogTx,generationId:string):Promise<Map<string,BoundItem>>{
    const out:Map<string,BoundItem>=new Map<string,BoundItem>();
    const rs=await tx.querySql('SELECT b.item_key,b.folder_id,b.grant_id,b.source_uri,COALESCE(i.grant_id,\'\') '+
      'FROM generation_items b LEFT JOIN source_items i ON i.item_key=b.item_key '+
      'WHERE b.generation_id=? ORDER BY b.item_key',[generationId]);
    try{
      if(rs.goToFirstRow()){
        do{
          out.set(rs.getString(0),{itemKey:rs.getString(0),folderId:rs.getString(1),grantId:rs.getString(2),
            sourceUri:rs.getString(3),currentGrantId:rs.getString(4)});
        }while(rs.goToNextRow());
      }
    }finally{rs.close();}
    return out;
  }

  /** The items bound to a generation, each with the grant it carries right now. */
  async boundItems(generationId:string,token?:number):Promise<BoundItem[]>{
    return await this.runWith<BoundItem[]>(token,async (tx:CatalogTx):Promise<BoundItem[]>=>{
      const map:Map<string,BoundItem>=await this.boundItemsOf(tx,generationId);
      const out:BoundItem[]=[];
      map.forEach((item:BoundItem):void=>{out.push(item);});
      out.sort((a:BoundItem,b:BoundItem):number=>a.itemKey<b.itemKey?-1:(a.itemKey>b.itemKey?1:0));
      return out;
    });
  }

  private async stagingRowsOf(tx:CatalogTx,generationId:string):Promise<Map<string,StagingRow>>{
    const out:Map<string,StagingRow>=new Map<string,StagingRow>();
    const rs=await tx.querySql('SELECT item_key,grant_id,epoch,folder_id,state,staged_path,staged_sha256,'+
      'COALESCE(size,\'\'),COALESCE(block_count,-1),COALESCE(manifest_id,\'\') '+
      'FROM staging_records WHERE generation_id=? ORDER BY item_key',[generationId]);
    try{
      if(rs.goToFirstRow()){
        do{
          out.set(rs.getString(0),{itemKey:rs.getString(0),grantId:rs.getString(1),epoch:rs.getLong(2),
            folderId:rs.getString(3),state:rs.getString(4),path:rs.getString(5),sha:hex(rs.getBlob(6)),
            size:rs.getString(7),blockCount:rs.getLong(8),manifestId:rs.getString(9)});
        }while(rs.goToNextRow());
      }
    }finally{rs.close();}
    return out;
  }

  /**
   * The one completeness check of a generation: the bound items, the single manifest, the files of that
   * manifest and the recorded staging objects must describe the same set. An empty result means the
   * generation is complete; every other result is the reason why it is not. A generation that is not
   * complete is never available and is never kept by a recovery.
   */
  private async firstIncompleteness(tx:CatalogTx,generationId:string,checkpoint?:()=>void):Promise<string>{
    if(checkpoint!==undefined){checkpoint();}
    const itemCount:string=await textOrEmpty(tx,'SELECT item_count FROM source_generations WHERE generation_id=?',[generationId]);
    requireOk(itemCount.length>0,'unknown generation');
    if(checkpoint!==undefined){checkpoint();}
    const bound:string=await scalar(tx,'SELECT count(*) FROM generation_items WHERE generation_id=?',[generationId]);
    if(bound!==itemCount){
      return 'the bound item count '+bound+' is not the item count of the generation '+itemCount;
    }
    if(checkpoint!==undefined){checkpoint();}
    const manifests:string=await scalar(tx,'SELECT count(*) FROM manifests WHERE generation_id=?',[generationId]);
    if(manifests!=='1'){return 'the generation carries '+manifests+' manifests instead of exactly one';}
    if(checkpoint!==undefined){checkpoint();}
    const rs=await tx.querySql('SELECT manifest_id,epoch,folder_id,file_count FROM manifests WHERE generation_id=?',[generationId]);
    let manifestId:string='';let epoch:number=0;let folder:string='';let fileCount:number=0;
    try{
      requireOk(rs.goToFirstRow(),'manifest row missing');
      manifestId=rs.getString(0);epoch=rs.getLong(1);folder=rs.getString(2);fileCount=rs.getLong(3);
    }finally{rs.close();}
    if(checkpoint!==undefined){checkpoint();}
    const gen=await tx.querySql('SELECT epoch,folder_id FROM source_generations WHERE generation_id=?',[generationId]);
    try{
      requireOk(gen.goToFirstRow(),'generation row missing');
      if(gen.getLong(0)!==epoch||gen.getString(1)!==folder){
        return 'the manifest identity does not match the generation';
      }
    }finally{gen.close();}
    if(fileCount!==Number(bound)){return 'the manifest file count is not the bound item count';}
    if(checkpoint!==undefined){checkpoint();}
    const files:string=await scalar(tx,'SELECT count(*) FROM manifest_files WHERE manifest_id=?',[manifestId]);
    if(files!==String(fileCount)){return 'the recorded file rows are not the manifest file count';}
    if(checkpoint!==undefined){checkpoint();}
    const linked:string=await scalar(tx,'SELECT count(*) FROM manifest_files f JOIN generation_items b '+
      'ON b.generation_id=? AND b.item_key=f.source_item_key WHERE f.manifest_id=?',[generationId,manifestId]);
    if(linked!==String(fileCount)){return 'a manifest file is not bound to this generation';}
    if(checkpoint!==undefined){checkpoint();}
    const distinct:string=await scalar(tx,'SELECT count(DISTINCT source_item_key) FROM manifest_files WHERE manifest_id=?',[manifestId]);
    if(distinct!==String(fileCount)){return 'a manifest file repeats a bound item';}
    if(checkpoint!==undefined){checkpoint();}
    const stagingFiles:string=await scalar(tx,"SELECT count(*) FROM manifest_files WHERE manifest_id=? AND origin='staging'",[manifestId]);
    if(checkpoint!==undefined){checkpoint();}
    const records:string=await scalar(tx,'SELECT count(*) FROM staging_records WHERE generation_id=?',[generationId]);
    if(records!==stagingFiles){return 'a recorded staging object is not part of the manifest';}
    if(checkpoint!==undefined){checkpoint();}
    const verified:string=await scalar(tx,"SELECT count(*) FROM staging_records WHERE generation_id=? AND state='verified' AND manifest_id=?",
      [generationId,manifestId]);
    if(verified!==records){return 'a recorded staging object is not a verified object of the manifest';}
    if(checkpoint!==undefined){checkpoint();}
    const foreign:string=await scalar(tx,"SELECT count(*) FROM manifest_files f JOIN staging_records s "+
      "ON s.generation_id=? AND s.item_key=f.source_item_key WHERE f.manifest_id=? AND f.origin='source'",[generationId,manifestId]);
    if(foreign!=='0'){return 'a source file of the manifest carries a staging record';}
    if(checkpoint!==undefined){checkpoint();}
    const blocks:string=await scalar(tx,'SELECT count(*) FROM staging_records s JOIN manifest_files f '+
      'ON f.manifest_id=s.manifest_id AND f.source_item_key=s.item_key '+
      'WHERE s.generation_id=? AND COALESCE(s.block_count,-1)<>(SELECT count(*) FROM manifest_blocks k '+
      'WHERE k.manifest_id=f.manifest_id AND k.name=f.name)',[generationId]);
    if(blocks!=='0'){return 'a staging record does not carry the block count of its manifest file';}
    return '';
  }

  /** The recorded copy of one item of one manifest: its size, its block size, its digest and its blocks. */
  async recordedCopy(manifestId:string,itemKey:string,token?:number):Promise<RecordedCopy|undefined>{
    return await this.runWith<RecordedCopy|undefined>(token,async (tx:CatalogTx):Promise<RecordedCopy|undefined>=>{
      const rs=await tx.querySql('SELECT name,size,block_size,staged_sha256 FROM manifest_files WHERE manifest_id=? AND source_item_key=?',
        [manifestId,itemKey]);
      let found:boolean=false;let name:string='';let size:string='';let blockSize:number=0;let sha:string='';
      try{
        if(rs.goToFirstRow()){
          found=true;name=rs.getString(0);size=rs.getString(1);blockSize=rs.getLong(2);sha=hex(rs.getBlob(3));
        }
      }finally{rs.close();}
      if(!found){return undefined;}
      const blocks:BlockInfo[]=await this.blocksOf(tx,manifestId,name);
      return {name:name,size:size,blockSize:blockSize,stagedSha256:sha,blocks:blocks};
    });
  }

  /**
   * Brings the catalog and the staging space back into a consistent state after an interrupted process.
   *
   * The decision is taken for the whole generation before anything of that generation is removed, and every
   * recorded object of the generation is then settled in the same run: a generation is invalidated as a
   * whole, and a later run is never needed to finish what this run could safely finish.
   *
   * What decides:
   *   - an unfinished generation ('open') is invalidated;
   *   - a generation whose bound grants no longer hold is invalidated; the grants are only re-checked,
   *     never created and never widened;
   *   - a generation that is not complete - bound items, manifest, files and staging objects do not
   *     describe the same set - is invalidated;
   *   - a generation whose recorded copy is missing, damaged or unverifiable is invalidated, so an
   *     unverified copy can never become available.
   * What is settled:
   *   - every recorded staging object of an invalidated generation is removed, and a record that was still
   *     'claimed' is first recorded as 'abandoned';
   *   - the leftovers of an interrupted finalization of a kept generation are removed; an uncertain removal
   *     invalidates the generation and settles all of its objects in this same run;
   *   - an object below the staging root that no record accounts for is reported and never removed and
   *     never adopted.
   * Every removal is bound to the recorded object and to the current ownership: nothing is released by the
   * passage of time, and an uncertain filesystem result is reported as uncertain, never as a success.
   */
  /** Retire earlier generations under the existing catalog operation and lifecycle lease. */
  async retirePriorStaging(staging:VerifiedStaging,checkpoint?:()=>void):Promise<void>{
    const token:number=this.beginOperation('recover');
    const check=():void=>{if(checkpoint!==undefined){checkpoint();}if(FsBoundary.hasUncertain()){throw new FsUncertainError('retention','filesystem quarantined');}};
    try{
      check();await staging.verifyRoot();check();
      const generations:GenerationState[]=await this.generations(token,checkpoint);check();
      // D2-D (section 10): the retained generation history is bounded; refuse a further backup instead of a
      // destructive compaction or a silent history reset (both require a separately approved decision).
      if(generations.length>=MAX_RETAINED_GENERATIONS){
        throw new OutboundBlockedError('generation_history_full','the catalog history has reached its retained limit');
      }
      const roots:string[]=await staging.retentionDirectories(checkpoint);check();
      const known:string[]=[];
      for(const generation of generations){check();known.push(await staging.generationDirectoryName(generation.generationId,checkpoint));}
      for(const name of roots){if(known.indexOf(name)<0){throw new OutboundBlockedError('staging_retention_blocked','unknown staging object');}}
      // Preflight every recorded generation before invalidating or removing any object.
      for(const generation of generations){
        check();
        if(generation.state==='open'){
          const boot:string=await this.runWith<string>(token,async(tx:CatalogTx):Promise<string>=>
            await textOrEmpty(tx,'SELECT boot_id FROM generation_boot WHERE generation_id=?',[generation.generationId]),checkpoint);
          check();if(!isBootId(boot)||boot===this.bootId){throw new OutboundBlockedError('staging_retention_blocked','active generation');}
        }
        const records:StagingState[]=await this.stagingRecords(generation.generationId,token,checkpoint);check();
        const objects:string[]=await staging.listObjects(generation.generationId,checkpoint,3000);check();
        const allowed:string[]=[];
        for(const record of records){
          check();if(record.state===STAGING_STATE_UNCERTAIN){throw new OutboundBlockedError('staging_retention_blocked','uncertain staging state');}
          const paths:StagingObjectPaths=await staging.objectPaths(generation.generationId,record.itemKey,checkpoint);check();
          if(paths.final!==record.stagedPath){throw new OutboundBlockedError('staging_retention_blocked','staging identity mismatch');}
          if(record.state===STAGING_STATE_REMOVED){
            if(objects.indexOf(paths.final)>=0||objects.indexOf(paths.partial)>=0||objects.indexOf(paths.claim)>=0){throw new OutboundBlockedError('staging_retention_blocked','removed object reappeared');}
          }else{allowed.push(paths.final);allowed.push(paths.partial);allowed.push(paths.claim);}
          // D2-D FINAL: a 'verified' record whose final object is absent is NOT a block. It can arise from a
          // confirmed removal whose record write was interrupted (cancellation); cleanRecord settles it as
          // 'removed'/'absent' below. The generation is being discarded, never served, so nothing is lost.
        }
        for(const object of objects){if(allowed.indexOf(object)<0){throw new OutboundBlockedError('staging_retention_blocked','unrecorded staging object');}}
      }
      for(const generation of generations){
        check();const records:StagingState[]=await this.stagingRecords(generation.generationId,token,checkpoint);check();
        if(generation.state!=='discarded'){await this.discardGeneration(generation.generationId,'retention',token,checkpoint);check();}
        for(const record of records){
          if(record.state===STAGING_STATE_REMOVED){continue;}
          check();const report:SendRecoveryReport={discardedGenerations:[],entries:[],unrecorded:[],verified:0,removed:0,missing:0,stale:0,uncertain:0,refused:0,absent:0,abandoned:0};
          await this.cleanRecord(staging,record,report,token,checkpoint);
          if(report.uncertain>0){throw new FsUncertainError('retention','cleanup not confirmed');}check();
          // A confirmed removal failure is never a quarantine, but the object is still present, so the next
          // backup is refused (the capacity contract cannot be honoured).
          if(report.refused>0){throw new OutboundBlockedError('staging_retention_blocked','a staging object could not be removed');}
        }
        check();if(!await staging.removeEmptyGeneration(generation.generationId,checkpoint)){check();throw new OutboundBlockedError('staging_retention_blocked','directory not empty');}check();
      }
      const left:string[]=await staging.retentionDirectories(checkpoint);check();
      if(left.length>0){throw new OutboundBlockedError('staging_retention_blocked','staging root not empty');}
    }finally{this.endOperation(token);}
  }

  async recover(staging:VerifiedStaging,authorization:SandboxAuthorization):Promise<SendRecoveryReport>{
    const token:number=this.beginOperation('recover');
    try{
      const report:SendRecoveryReport={discardedGenerations:[],entries:[],unrecorded:[],
        verified:0,removed:0,missing:0,stale:0,uncertain:0,refused:0,absent:0,abandoned:0};
      const generations:GenerationState[]=await this.generations(token);
      const knownDirectories:string[]=[];
      for(const generation of generations){
        // The staging root and its identity are verified for every generation, not from an earlier operation.
        await staging.verifyRoot();
        knownDirectories.push(await staging.generationDirectoryName(generation.generationId));
        const records:StagingState[]=await this.stagingRecords(generation.generationId,token);
        await this.reportUnrecorded(staging,generation.generationId,records,report);
        let reason:string='';
        if(generation.state==='open'){
          reason='recovery: unfinished generation';
        }else if(generation.state==='closed'){
          const lost:string=await this.firstLostGrant(generation.generationId,authorization,token);
          if(lost.length>0){
            report.entries.push({generationId:generation.generationId,itemKey:'',path:'',action:'grant',
              state:'lost',detail:lost});
            reason='recovery: authorization lost';
          }else{
            const incomplete:string=await this.runWith<string>(token,
              async (tx:CatalogTx):Promise<string>=>
                await this.firstIncompleteness(tx,generation.generationId));
            if(incomplete.length>0){
              report.entries.push({generationId:generation.generationId,itemKey:'',path:'',
                action:'completeness',state:'incomplete',detail:incomplete});
              reason='recovery: incomplete generation';
            }
          }
        }
        let keep:boolean=reason.length===0&&generation.state==='closed';
        if(keep){
          for(const record of records){
            if(record.state!==STAGING_STATE_VERIFIED||record.manifestId.length===0){
              keep=false;
              reason='recovery: a recorded staging object is not part of the manifest';
              break;
            }
            const verified:boolean=await this.verifyRecord(staging,record,report,token);
            if(!verified){keep=false;reason='recovery: staging copy not verified';break;}
            if(report.uncertain>0){break;}
          }
        }
        if(report.uncertain>0){return report;}
        if(keep){
          let clean:boolean=true;
          for(const record of records){
            if(!await this.cleanLeftovers(staging,record,report,token)){clean=false;}
            if(report.uncertain>0){break;}
          }
          if(report.uncertain>0){return report;}
          if(clean){continue;}
          reason='recovery: the leftovers of an interrupted finalization could not be removed';
        }
        if(generation.state!=='discarded'){
          if(await this.discardGeneration(generation.generationId,reason,token)){
            report.discardedGenerations.push(generation.generationId);
          }
        }
        // Every recorded object of the invalidated generation is settled now, in this run.
        for(const record of records){
          await this.cleanRecord(staging,record,report,token);
          if(report.uncertain>0){break;}
        }
        if(report.uncertain>0){return report;}
      }
      if(report.uncertain>0){return report;}
      const directories:string[]=await staging.listGenerationDirectories();
      for(const directory of directories){
        if(knownDirectories.indexOf(directory)<0){
          report.unrecorded.push('generation-directory:'+directory);
        }
      }
      return report;
    }finally{this.endOperation(token);}
  }

  private async reportUnrecorded(staging:VerifiedStaging,generationId:string,records:StagingState[],
    report:SendRecoveryReport):Promise<void>{
    let objects:string[]=[];
    try{objects=await staging.listObjects(generationId);}
    catch(e){
      report.entries.push({generationId:generationId,itemKey:'',path:'',action:'list',state:'uncertain',
        detail:(e as Error).message});
      report.uncertain++;
      return;
    }
    const recorded:string[]=[];
    for(const record of records){
      const paths:StagingObjectPaths=await staging.objectPaths(generationId,record.itemKey);
      recorded.push(paths.final);recorded.push(paths.partial);recorded.push(paths.claim);
    }
    for(const object of objects){
      if(recorded.indexOf(object)<0){report.unrecorded.push(object);}
    }
  }

  /**
   * The first bound item of a generation whose authorization no longer holds. The grant of the binding must
   * still be the grant of the item, and the authorization object must confirm the bound location now.
   */
  private async firstLostGrant(generationId:string,authorization:SandboxAuthorization,
    token:number):Promise<string>{
    const items:BoundItem[]=await this.boundItems(generationId,token);
    for(const item of items){
      if(item.currentGrantId!==item.grantId){
        return item.itemKey+': the current grant is not the grant this generation was bound to';
      }
      const kind:string=isUriLocation(item.sourceUri)?'uri':'sandbox';
      try{await authorization.assertGrant(kind,item.sourceUri,'recovery',false);}
      catch(e){return item.itemKey+': '+(e as Error).message;}
    }
    return '';
  }

  /**
   * Removes every recorded object of one record. A record that was still 'claimed' is first recorded as
   * 'abandoned'. A genuinely uncertain removal quarantines the shared owner (VerifiedStaging does it) and
   * stops this run at once, before any further effect; a confirmed removal failure ('refused' or
   * 'not-attempted') is reported and the other objects are still settled in this run (D2-D). Cancellation stops before the next object or state write.
   * discard still verifies a started removal. A discarded generation with an unfinished record
   * is retried by retention, including objects already confirmed absent.
   */
  private async cleanRecord(staging:VerifiedStaging,record:StagingState,
    report:SendRecoveryReport,token:number,checkpoint?:()=>void):Promise<void>{
    if(record.state===STAGING_STATE_CLAIMED){
      report.abandoned++;
      await this.recordStagingState(record.generationId,record.itemKey,STAGING_STATE_ABANDONED,
        'recovery: the claim of an interrupted operation',token,checkpoint);
    }
    const paths:StagingObjectPaths=await staging.objectPaths(record.generationId,record.itemKey,checkpoint);
    if(paths.final!==record.stagedPath){
      report.entries.push({generationId:record.generationId,itemKey:record.itemKey,path:record.stagedPath,
        action:'cleanup',state:'uncertain',detail:'the recorded path is not the derived path of this item'});
      report.uncertain++;
      return;
    }
    let refused:string='';
    let removedAny:boolean=false;
    const candidates:string[]=[paths.final,paths.partial,paths.claim];
    for(const path of candidates){
      const outcome:StagingOutcome=await staging.discard(path,checkpoint);
      report.entries.push({generationId:record.generationId,itemKey:record.itemKey,path:path,
        action:'cleanup',state:outcome.state,detail:outcome.detail});
      if(outcome.state===CLEANUP_REMOVED){
        // A record whose objects were already gone is confirmed gone, but this run removed nothing.
        if(outcome.detail!==CLEANUP_ABSENT_DETAIL){removedAny=true;}
        continue;
      }
      if(outcome.state===CLEANUP_UNCERTAIN){
        // Genuine uncertainty: the shared owner is quarantined now. Nothing further may run, not even a
        // catalog write, so the record keeps its state and the loop stops immediately.
        report.uncertain++;
        return;
      }
      // CLEANUP_REFUSED or CLEANUP_NOT_ATTEMPTED: a confirmed failure, never a quarantine. The other objects
      // of this record are still settled in this run.
      if(checkpoint!==undefined){checkpoint();}
    if(refused.length===0){refused=outcome.state+': '+outcome.detail;}
    }
    if(checkpoint!==undefined){checkpoint();}
    if(refused.length===0){
      await this.recordStagingState(record.generationId,record.itemKey,STAGING_STATE_REMOVED,'',token,checkpoint);
      if(removedAny){report.removed++;}else{report.absent++;}
    }else{
      // A confirmed removal failure: the object stays and the record keeps its state; the run reports it and
      // the next backup is refused (the capacity contract cannot be honoured), but this is never a quarantine.
      report.refused++;
    }
  }

  /**
   * Removes the temporary name and the claim of a verified record. The final name is never touched here.
   * Returns true only when both removals are confirmed. A genuinely uncertain removal quarantines the shared
   * owner and reports uncertain; a confirmed removal failure is reported as refused, never as a quarantine.
   */
  private async cleanLeftovers(staging:VerifiedStaging,record:StagingState,
    report:SendRecoveryReport,token:number):Promise<boolean>{
    const paths:StagingObjectPaths=await staging.objectPaths(record.generationId,record.itemKey);
    if(paths.final!==record.stagedPath){
      report.entries.push({generationId:record.generationId,itemKey:record.itemKey,path:record.stagedPath,
        action:'cleanup',state:'uncertain',detail:'the recorded path is not the derived path of this item'});
      report.uncertain++;
      await this.recordStagingState(record.generationId,record.itemKey,STAGING_STATE_UNCERTAIN,
        'the recorded path is not the derived path of this item',token);
      return false;
    }
    let refused:string='';
    const leftovers:string[]=[paths.partial,paths.claim];
    for(const path of leftovers){
      const outcome:StagingOutcome=await staging.discard(path);
      report.entries.push({generationId:record.generationId,itemKey:record.itemKey,path:path,
        action:'cleanup',state:outcome.state,detail:outcome.detail});
      if(outcome.state===CLEANUP_REMOVED){continue;}
      if(outcome.state===CLEANUP_UNCERTAIN){
        // Genuine uncertainty: the shared owner is quarantined now; nothing further may run.
        report.uncertain++;
        return false;
      }
      if(refused.length===0){refused=outcome.state+': '+outcome.detail;}
    }
    if(refused.length===0){return true;}
    report.refused++;
    return false;
  }

  /**
   * Reads a recorded copy back and compares it with the manifest that refers to it. Returns true only when
   * the copy is verified; every other outcome is recorded on the staging record and never becomes
   * available.
   */
  private async verifyRecord(staging:VerifiedStaging,record:StagingState,
    report:SendRecoveryReport,token:number):Promise<boolean>{
    const copy:RecordedCopy|undefined=await this.recordedCopy(record.manifestId,record.itemKey,token);
    if(copy===undefined){
      report.entries.push({generationId:record.generationId,itemKey:record.itemKey,path:record.stagedPath,
        action:'verify',state:'uncertain',detail:'the manifest does not refer to this item'});
      report.uncertain++;
      return false;
    }
    const outcome:StagingOutcome=await staging.verifyCopy(record.stagedPath,copy.size,copy.blockSize,
      copy.blocks,copy.stagedSha256);
    report.entries.push({generationId:record.generationId,itemKey:record.itemKey,path:record.stagedPath,
      action:'verify',state:outcome.state,detail:outcome.detail});
    if(outcome.state===STAGING_VERIFIED){report.verified++;return true;}
    let state:string=STAGING_STATE_UNCERTAIN;
    if(outcome.state===STAGING_MISSING){state=STAGING_STATE_MISSING;report.missing++;}
    else if(outcome.state===STAGING_MISMATCH){state=STAGING_STATE_STALE;report.stale++;}
    else{report.uncertain++;}
    await this.recordStagingState(record.generationId,record.itemKey,state,outcome.detail,token);
    return false;
  }
}
