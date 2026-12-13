import { fileIo } from '@kit.CoreFileKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { util } from '@kit.ArkTS';
import { FsBoundary } from '../FsBoundary';
import { BlockInfo } from '../IndexCodec';
import { SourceDescriptor } from './SourceScanner';
import { BlockHasher, BlockSource, HashPassResult } from './BlockHasher';
import { ContentReader, SourceHandle, HANDLE_CLOSED, HANDLE_UNCERTAIN } from './ContentReader';
import { SandboxAuthorization } from './SandboxAuthorization';

/** A verified staging copy carries this suffix; anything else in the staging directory is not servable. */
export const STAGING_FINAL_SUFFIX:string='.stage';
/** The temporary name of a staging copy that is not verified yet. It is never handed over. */
export const STAGING_PARTIAL_SUFFIX:string='.partial';
/**
 * The exclusive claim of one staging operation on one item. It is a directory, because mkdir is the only
 * create-or-fail primitive this platform offers: OpenMode has no EXCL and there is no link().
 */
export const STAGING_CLAIM_SUFFIX:string='.claim';

export const CLEANUP_REMOVED:string='removed';
export const CLEANUP_UNCERTAIN:string='uncertain';
/** A removal that was attempted and returned a definite native error: the object is confirmed still present. Not uncertainty. */
export const CLEANUP_REFUSED:string='refused';
/** The detail of a removal whose object was already gone before the call: nothing was removed. */
export const CLEANUP_ABSENT_DETAIL:string='no staging object was present';
export const CLEANUP_NOT_ATTEMPTED:string='not-attempted';

/** An outcome that must not be read as more than it is: a state and the reason of that state. */
export interface StagingOutcome {state:string;detail:string;}

/** A staging copy that was written, synchronized, reopened and independently verified. */
export interface StagingRecord {
  generationId:string;itemKey:string;name:string;grantId:string;
  stagedPath:string;size:string;stagedSha256:string;
  blockSize:number;blocks:BlockInfo[];
  /** Measured, not estimated: streaming into the staging file, its synchronization, and the read-back. */
  writeMs:number;fsyncMs:number;verifyMs:number;totalMs:number;
}

/** The three object paths of one item of one generation. Derived by this module, never by a caller. */
export interface StagingObjectPaths {final:string;partial:string;claim:string;}

/** A recorded staging copy was read back and matches what the catalog recorded. */
export const STAGING_VERIFIED:string='verified';
/** The recorded staging copy is confirmed absent. */
export const STAGING_MISSING:string='missing';
/** The recorded staging copy exists but does not match what the catalog recorded. */
export const STAGING_MISMATCH:string='mismatch';

export class StagingCancelledError extends Error { constructor(){super('staging cancelled');} }

export class StagingError extends Error {
  readonly stage:string;
  readonly detail:string;
  /** Whether the temporary staging data is confirmed to be gone. Never assumed. */
  readonly cleanup:StagingOutcome;
  readonly rootCause:Error|undefined;
  constructor(stage:string,detail:string,cleanup:StagingOutcome,rootCause?:Error){
    super('staging failed at '+stage+': '+detail);
    this.stage=stage;this.detail=detail;this.cleanup=cleanup;this.rootCause=rootCause;
  }
}

const NOTHING:StagingOutcome={state:CLEANUP_NOT_ATTEMPTED,detail:''};
class ClaimProgress { created:boolean=false; }

/**
 * H013.2 E-C: the permission to hand over ONE block of ONE published generation, read from its verified staging copy. It is not a
 * permission to read the file, it does not outlive the request, and it holds a share of the session's request budget until release().
 * SendCatalog.authorizeBlock creates it; it is declared here since E-D because readGrantedBlock (D1) reads it (no import cycle).
 */
export interface BlockGrant {
  generationId:string;epoch:number;manifestId:string;folderId:string;name:string;itemKey:string;
  stagedPath:string;stagedSha256:string;fileSize:string;blockIndex:number;offset:string;size:number;hash:Uint8Array;
  release:()=>void;
  /** E-C.1: false once the grant is released or its session is aborted or tripped; the responder checks it before reading the block
   *  and again before writing the Response (a late completion of either step must not act for an ended session). */
  active:()=>boolean;
}

/** D1: the largest block readGrantedBlock reads (checked before any allocation); equal to REQUEST_LIMITS.maxBlockBytes (host test). */
export const GRANTED_BLOCK_MAX:number=1048576;

/** Stable codes of BlockReadError. Only 'uncertain' leaves the filesystem state unknown (quarantine, D6). */
export const READ_GRANT_INVALID:string='grant_invalid';
export const READ_GRANT_INACTIVE:string='grant_inactive';
export const READ_NOT_OWNED:string='not_owned';
export const READ_NOT_REGULAR:string='not_regular';
export const READ_SIZE_MISMATCH:string='size_mismatch';
export const READ_SHORT:string='short_read';
export const READ_HASH_MISMATCH:string='hash_mismatch';
export const READ_ENDED:string='ended';
export const READ_UNCERTAIN:string='uncertain';

/** readGrantedBlock refused or failed. No bytes ever accompany it. */
export class BlockReadError extends Error {
  readonly code:string;
  constructor(code:string){super(code);this.code=code;}
}

function sameDigest(a:Uint8Array,b:Uint8Array):boolean{
  if(a.length!==32||b.length!==32){return false;}
  let diff:number=0;
  for(let i=0;i<32;i++){diff|=a[i]^b[i];}
  return diff===0;
}
const BLOCK_OFFSET:RegExp=new RegExp('^(0|[1-9][0-9]{0,15})$');
const DIGEST_LENGTH:number=64;

function hexOf(bytes:Uint8Array):string{
  let out:string='';
  for(let i=0;i<bytes.length;i++){out+=bytes[i].toString(16).padStart(2,'0');}
  return out;
}
async function digestOfText(text:string,checkpoint?:()=>void):Promise<string>{
  if(checkpoint!==undefined){checkpoint();}
  const md:cryptoFramework.Md=cryptoFramework.createMd('SHA256');
  await md.update({data:new util.TextEncoder().encodeInto(text)});
  if(checkpoint!==undefined){checkpoint();}
  const digest=await md.digest();
  if(checkpoint!==undefined){checkpoint();}
  return hexOf(digest.data);
}
/** A lowercase hexadecimal SHA-256 digest of exactly 64 characters. */
function isDigest(value:string):boolean{
  if(typeof value!=='string'||value.length!==DIGEST_LENGTH){return false;}
  for(let i=0;i<value.length;i++){
    const c:number=value.charCodeAt(i);
    const digit:boolean=c>=48&&c<=57;
    const lower:boolean=c>=97&&c<=102;
    if(!digit&&!lower){return false;}
  }
  return true;
}

/**
 * Reads the authorized source and writes every byte it returns into the staging file. The digest of the
 * whole content is accumulated over exactly the bytes that were written.
 */
class StagingSink implements BlockSource {
  private source:SourceHandle;
  private io:FsBoundary;
  private fd:number;
  private md:cryptoFramework.Md;
  private written:number=0;
  private checkpoint:(()=>void)|undefined;
  constructor(source:SourceHandle,io:FsBoundary,fd:number,checkpoint?:()=>void){
    this.source=source;this.io=io;this.fd=fd;this.checkpoint=checkpoint;
    this.md=cryptoFramework.createMd('SHA256');
  }
  get sourceName():string{return this.source.sourceName;}
  get bytesWritten():number{return this.written;}
  async readAt(offset:number,buffer:ArrayBuffer):Promise<number>{
    if(this.checkpoint!==undefined){this.checkpoint();}
    const n:number=await this.source.readAt(offset,buffer);
    if(this.checkpoint!==undefined){this.checkpoint();}
    if(n>0){
      const bytes:Uint8Array=new Uint8Array(buffer,0,n);
      // A write is complete or it fails; a short write is never treated as progress.
      await this.io.write(this.fd,bytes,offset);
      if(this.checkpoint!==undefined){this.checkpoint();}
      await this.md.update({data:bytes});
      this.written=this.written+n;
    }
    return n;
  }
  async wholeDigest():Promise<string>{return hexOf((await this.md.digest()).data);}
}

/** Reads the stored staging bytes back. Nothing here goes through a source grant: the copy is app owned. */
class StoredBytes implements BlockSource {
  private io:FsBoundary;
  private fd:number;
  private name:string;
  private md:cryptoFramework.Md;
  private checkpoint:(()=>void)|undefined;
  constructor(io:FsBoundary,fd:number,name:string,checkpoint?:()=>void){
    this.io=io;this.fd=fd;this.name=name;this.checkpoint=checkpoint;
    this.md=cryptoFramework.createMd('SHA256');
  }
  get sourceName():string{return this.name;}
  async readAt(offset:number,buffer:ArrayBuffer):Promise<number>{
    if(this.checkpoint!==undefined){this.checkpoint();}
    const n:number=await this.io.read(this.fd,buffer,offset);
    if(this.checkpoint!==undefined){this.checkpoint();}
    if(n>0){await this.md.update({data:new Uint8Array(buffer,0,n)});}
    return n;
  }
  async wholeDigest():Promise<string>{return hexOf((await this.md.digest()).data);}
}

/**
 * Verified local staging of an authorized source.
 *
 * What it does. The source is opened through the existing authorized reader, never through a second
 * reading or authorization path. The real bytes are streamed into a temporary file inside a directory this
 * application owns, the digests of the whole content and of every block are computed while writing, the
 * file is synchronized and closed, then reopened and read back independently: size, whole content digest
 * and every block must match what was written and must match the blocks of the verified generation. Only
 * then is the file renamed to its final name and the directory synchronized.
 *
 * What it never does. An incomplete, unverified or invalidated staging is never issued as successful. A
 * staging path is derived from the generation identity and the item identity, never from a candidate. An
 * existing staging file is never overwritten and never adopted: a verified copy is not discarded silently
 * and the leftover of an interrupted run is not handed over. A removal is reported as removed only when
 * the object is confirmed to be gone; an uncertain filesystem state is reported as uncertain and never as a
 * confirmed removal.
 *
 * Ownership of a removal. Creating and removing use the same boundary. This module removes exactly one
 * shape of object: `<root>/<generation digest>/<item digest>` followed by `.stage`, `.partial` or
 * `.claim`. Anything else below the root, anything outside the root, a symbolic link, an object that is
 * neither a regular file nor a directory, an owned directory that is not empty, and any state that cannot
 * be verified are refused before anything is touched. A refused removal is reported as `not-attempted`,
 * never as `removed`. The emptiness check is not cosmetic: the rmdir of this platform removes the
 * content of a directory as well, so without it a removal could delete objects this module never created.
 *
 * Exclusive ownership of an operation. One staging operation owns one item at a time. The claim is a
 * directory created with mkdir, which fails when it already exists; the platform offers neither O_EXCL nor
 * link(), so a file cannot be created exclusively and a final name cannot be linked without overwriting.
 * The claim therefore also covers the finalization: while it is held, no cooperating run can create or
 * replace the staging objects of that item, and the check for an existing verified copy is race free.
 *
 * Mandatory integration condition, NOT implemented here: this exclusion holds between runs that cooperate
 * through the claim. A future SendCatalog lease is required to guarantee that no second process may stage
 * the same generation at all, and to guarantee that an abandoned claim of a dead process is detected and
 * released by an owner rather than by a timer. Until such a lease exists, an abandoned claim blocks its
 * item exactly like an interrupted leftover: it is reported and must be removed explicitly.
 *
 * Three different things that must never be confused:
 *   - a verified file: the stored bytes were read back and matched. That is what a `StagingRecord` says;
 *   - a completed generation: every source of the generation was verified, staged and re-verified, and the
 *     manifest was built. Only the builder decides this, never the presence of a file;
 *   - a catalog publication: a future step that is not implemented here.
 * The `.stage` suffix is a name, not an authorization. A `.stage` file may exist for a generation that
 * was never completed (a process killed after one item was finalized), and such a file is never adopted:
 * the next run refuses it as an existing copy until it is removed explicitly.
 *
 * Lifecycle and authorization, stated explicitly:
 *   - The copy is created while the source is authorized, and the record keeps the grant identity of that
 *     source so that any later use can re-check it.
 *   - The bytes already copied stay on disk after a grant is revoked. That is the documented limitation of
 *     this platform (an open descriptor also stays readable), not a defect of this module.
 *   - Whether such a copy may later be served to a peer is NOT decided here. The approved H013 plan keeps
 *     staging and reverify mandatory at serving time, and the laboratory verdict of H013.0 derives no
 *     permission to issue files. Serving is out of the scope of this module.
 */
export class VerifiedStaging {
  private io:FsBoundary;
  private authorization:SandboxAuthorization;
  private reader:ContentReader;
  private root:string;
  private rootChecked:boolean=false;
  private reading:number=0;

  constructor(authorization:SandboxAuthorization,stagingRoot:string,reader:ContentReader,io?:FsBoundary){
    this.authorization=authorization;
    this.reader=reader;
    this.io=io!==undefined?io:new FsBoundary();
    this.root=stagingRoot;
  }

  /** The staging root is verified once, before anything is written into it. */
  private async ensureRoot(checkpoint?:()=>void):Promise<void>{
    if(this.rootChecked){return;}
    if(typeof this.root!=='string'||this.root.length===0||this.root.charAt(0)!=='/'){
      throw new StagingError('staging-root','the staging root is not an absolute path',NOTHING);
    }
    let normalized:string='';
    try{normalized=await this.authorization.assertOwnedDirectory(this.root,'staging-root',checkpoint);}
    catch(e){if(checkpoint!==undefined){checkpoint();}throw new StagingError('staging-root',(e as Error).message,NOTHING);}
    this.root=normalized;
    this.rootChecked=true;
  }

  private async generationDirectory(generationId:string,checkpoint?:()=>void):Promise<string>{
    return this.root+'/'+(await this.generationDirectoryName(generationId,checkpoint));
  }

  /** The directory name of a generation below the staging root. Derived here, never by a caller. */
  async generationDirectoryName(generationId:string,checkpoint?:()=>void):Promise<string>{
    return await digestOfText('generation\u0000'+generationId,checkpoint);
  }

  private async ensureDirectory(dir:string,checkpoint?:()=>void):Promise<void>{
    let present:boolean=false;
    try{present=await this.io.access(dir);}catch(e){present=false;}
    if(checkpoint!==undefined){checkpoint();}
    if(!present){
      try{await this.io.mkdir(dir);}
      catch(e){/* created concurrently, or the verification below refuses it */}
    }
    if(checkpoint!==undefined){checkpoint();}
    try{await this.authorization.assertOwnedDirectory(dir,'staging-generation',checkpoint);}
    catch(e){if(checkpoint!==undefined){checkpoint();}throw new StagingError('staging-directory',(e as Error).message,NOTHING);}
  }

  /**
   * The one shape this module may remove: a digest directory of this root, and inside it a digest name
   * with one of the three staging suffixes. The text alone decides, so a path can never be smuggled in.
   */
  private isOwnedStagingObject(path:string):boolean{
    if(typeof path!=='string'||path.length<=this.root.length||!path.startsWith(this.root+'/')){return false;}
    const parts:string[]=path.substring(this.root.length+1).split('/');
    if(parts.length!==2){return false;}
    if(!isDigest(parts[0])){return false;}
    const name:string=parts[1];
    if(name.length<=DIGEST_LENGTH||!isDigest(name.substring(0,DIGEST_LENGTH))){return false;}
    const suffix:string=name.substring(DIGEST_LENGTH);
    return suffix===STAGING_FINAL_SUFFIX||suffix===STAGING_PARTIAL_SUFFIX||suffix===STAGING_CLAIM_SUFFIX;
  }

  /**
   * Closes a descriptor of this module under the already approved contract: the close is confirmed only
   * when it returned, the filesystem boundary did not retain the descriptor and the process is not in
   * quarantine. Everything else is uncertain, and an uncertain close without a primary error is a failure
   * of the caller.
   */
  private async closeDescriptor(file:fileIo.File,primary:Error|undefined):Promise<StagingOutcome>{
    const retainedBefore:number=FsBoundary.retainedCount();
    let failure:Error|undefined=undefined;
    try{await this.io.closeAfter(file,primary);}
    catch(e){failure=e as Error;}
    if(failure===undefined&&FsBoundary.retainedCount()===retainedBefore&&!FsBoundary.hasUncertain()){
      return {state:HANDLE_CLOSED,detail:''};
    }
    return {state:HANDLE_UNCERTAIN,detail:failure!==undefined?failure.message:
      (FsBoundary.hasUncertain()?'the filesystem boundary is in quarantine':
        'the descriptor was retained by the filesystem boundary')};
  }

  /**
   * Removes one staging object of this root. The follow-up verification has exactly three outcomes:
   *   - 'absent'  (access confirmed the object is gone) -> 'removed';
   *   - 'present' (access confirmed the object is still there) -> 'refused' when the removal returned a definite
   *     native error (a confirmed ordinary failure, never a quarantine), else 'uncertain' (the removal claimed
   *     success but the object is still there);
   *   - 'unknown' (access threw, or the removal errored and the state cannot be confirmed) -> 'uncertain' and the
   *     shared owner is quarantined at once, before any further effect.
   * An access() exception is never read as confirmed presence. Anything that is not provably an owned staging object
   * of this root is 'not-attempted' before it is touched. The already-started native removal is always evaluated:
   * no cancellation checkpoint sits between the removal and its verification.
   */
  async discard(path:string,checkpoint?:()=>void):Promise<StagingOutcome>{
    const check=():void=>{if(checkpoint!==undefined){checkpoint();}};check();
    try{await this.ensureRoot(checkpoint);check();}
    catch(e){
      check();return {state:CLEANUP_NOT_ATTEMPTED,detail:'the staging root could not be verified: '+(e as Error).message};
    }
    if(!this.isOwnedStagingObject(path)){
      return {state:CLEANUP_NOT_ATTEMPTED,detail:'not an owned staging object of this staging root'};
    }
    // The parent must be a real directory of this root, never a symbolic link that redirects the removal.
    const dir:string=path.substring(0,path.lastIndexOf('/'));
    let parent:fileIo.Stat|undefined=undefined;
    try{parent=await this.io.lstat(dir);check();}
    catch(e){
      check();return {state:CLEANUP_UNCERTAIN,detail:'the staging directory could not be inspected: '+(e as Error).message};
    }
    if(parent===undefined||!parent.isDirectory()||parent.isSymbolicLink()){
      return {state:CLEANUP_NOT_ATTEMPTED,detail:'the staging directory is not an owned directory'};
    }
    let st:fileIo.Stat|undefined=undefined;
    try{st=await this.io.lstat(path);check();}
    catch(e){
      check();
      // A missing object and an object that cannot be inspected look the same here; only the first is gone.
      let present:boolean=true;
      try{present=await this.io.access(path);check();}catch(e2){check();present=true;}
      if(!present){return {state:CLEANUP_REMOVED,detail:CLEANUP_ABSENT_DETAIL};}
      return {state:CLEANUP_UNCERTAIN,detail:'the staging object could not be inspected: '+(e as Error).message};
    }
    if(st===undefined){
      return {state:CLEANUP_UNCERTAIN,detail:'the staging object could not be inspected'};
    }
    if(st.isSymbolicLink()){
      return {state:CLEANUP_NOT_ATTEMPTED,detail:'a symbolic link is never removed as a staging object'};
    }
    const directory:boolean=st.isDirectory();
    if(!directory&&!st.isFile()){
      return {state:CLEANUP_NOT_ATTEMPTED,detail:'the object is neither a regular file nor a directory'};
    }
    if(directory){
      // rmdir of this platform removes the content of the directory as well, and a staging directory of
      // this module is always empty. A directory that is not empty is therefore refused before anything is
      // touched: its content was never created by this module and is not an owned staging object.
      let content:string[]=[];
      try{content=await this.io.list(path);check();}
      catch(e){
        check();return {state:CLEANUP_UNCERTAIN,detail:'the staging directory could not be listed: '+(e as Error).message};
      }
      if(content.length>0){
        return {state:CLEANUP_NOT_ATTEMPTED,
          detail:'an owned staging directory must be empty; it holds '+content.length.toString()+
            ' object(s) that this module did not create'};
      }
    }
    check();const retainedBefore:number=FsBoundary.retainedCount();
    let removalError:string='';
    try{
      if(directory){await this.io.rmdir(path);}else{await this.io.unlink(path);}
    }catch(e){removalError=(e as Error).message;}
    // NOTE: no cancellation checkpoint here and none before the follow-up verification: the already-started native
    // effect must still be evaluated, and its result must be classified (D2-D FINAL mentor correction).
    // A timeout or a retained handle during the removal already quarantined the shared owner (D2-A): the native
    // outcome is unknown, so the removal is uncertain and nothing further may run.
    if(FsBoundary.hasUncertain()){
      return {state:CLEANUP_UNCERTAIN,detail:removalError.length>0?removalError:'the filesystem boundary is in quarantine'};
    }
    // The follow-up verification has exactly three outcomes, never a two-valued guess: an access() exception is NOT
    // confirmed presence — the object state is unknown (conservative, until the platform error is documented).
    let absence:string='unknown';
    try{absence=(await this.io.access(path))?'present':'absent';}catch(e){absence='unknown';}
    if(FsBoundary.hasUncertain()){
      return {state:CLEANUP_UNCERTAIN,detail:'the filesystem boundary is in quarantine'};
    }
    if(absence==='absent'&&FsBoundary.retainedCount()===retainedBefore){
      return {state:CLEANUP_REMOVED,detail:''};
    }
    // A native removal that returned a definite error AND whose object is confirmed still present is a confirmed
    // ordinary failure, never uncertainty: a following backup cannot honour the capacity contract (refused, no
    // quarantine). An error whose object state is unknown stays conservative (uncertain, quarantined).
    if(removalError.length>0&&absence==='present'){
      return {state:CLEANUP_REFUSED,detail:removalError};
    }
    // The removal reported success but the object is still present (or its state is unknown), or the removal errored
    // and the state is unknown: the native state is unknown. Record it now, before any further effect (D2-D): the
    // shared owner is quarantined at once. The reason is a stable code, never the staging path (privacy).
    FsBoundary.markUncertain('staging-removal-unverified');
    return {state:CLEANUP_UNCERTAIN,detail:removalError.length>0?
      'the removal errored and the object state is unknown':'the staging object is still present'};
  }

  /** Removes several owned staging objects. Reported as removed only when every one of them is gone. */
  private async discardAll(paths:string[]):Promise<StagingOutcome>{
    for(const path of paths){
      const outcome:StagingOutcome=await this.discard(path);
      if(outcome.state!==CLEANUP_REMOVED){return outcome;}
    }
    return {state:CLEANUP_REMOVED,detail:''};
  }

  /**
   * Claims the staging operation of one item exclusively. mkdir fails when the directory already exists,
   * so a second run can never share the item; the claim is verified to be a real directory afterwards.
   */
  private async claim(claimPath:string,progress:ClaimProgress,checkpoint?:()=>void):Promise<void>{
    try{await this.io.mkdir(claimPath);}
    catch(e){
      throw new StagingError('staging-target',
        'the staging operation of this item could not be claimed exclusively: '+(e as Error).message,NOTHING);
    }
    progress.created=true;
    if(checkpoint!==undefined){checkpoint();}
    let st:fileIo.Stat|undefined=undefined;
    try{st=await this.io.lstat(claimPath);}
    catch(e){
      throw new StagingError('staging-target','the staging claim could not be inspected: '+(e as Error).message,NOTHING);
    }
    if(st===undefined||!st.isDirectory()||st.isSymbolicLink()){
      throw new StagingError('staging-target','the staging claim is not a directory',NOTHING);
    }
  }

  private async listIncomplete(dir:string):Promise<string[]>{
    let entries:string[]=[];
    try{entries=await this.io.list(dir);}
    catch(e){
      // A directory that cannot be listed is an unverifiable state, not an empty directory: a leftover of
      // an interrupted run may exist without being visible. It is refused and never read as "nothing there".
      throw new StagingError('staging-target',
        'the staging directory could not be listed: '+(e as Error).message,NOTHING);
    }
    const out:string[]=[];
    for(const entry of entries){
      if(entry.endsWith(STAGING_PARTIAL_SUFFIX)||entry.endsWith(STAGING_CLAIM_SUFFIX)){
        out.push(dir+'/'+entry);
      }
    }
    return out;
  }

  /** What an interrupted run left behind: a temporary staging file or the claim of an unfinished operation. */
  async incomplete(generationId:string):Promise<string[]>{
    await this.ensureRoot();
    return await this.listIncomplete(await this.generationDirectory(generationId));
  }

  /**
   * Verifies the staging root and prepares the directory of this generation. It is called before the first
   * source is read, so a staging root that is not an owned directory is refused before any descriptor of a
   * source is opened and before anything is written.
   */
  async prepare(generationId:string):Promise<void>{
    await this.ensureRoot();
    await this.ensureDirectory(await this.generationDirectory(generationId));
  }

  /**
   * Verifies the staging root and its identity at this moment. The cached verification of an earlier
   * operation is not used, so a root that was replaced after an earlier staging operation is refused
   * before a cleanup or a recovery touches anything below it.
   */
  async verifyRoot():Promise<void>{
    this.rootChecked=false;
    await this.ensureRoot();
  }

  /**
   * The paths of the three staging objects of one item. Nothing is created, inspected or removed; the
   * derivation stays inside this module, so a caller can record the exact objects this module may create.
   */
  async objectPaths(generationId:string,itemKey:string,checkpoint?:()=>void):Promise<StagingObjectPaths>{
    await this.ensureRoot(checkpoint);
    if(checkpoint!==undefined){checkpoint();}
    const dir:string=await this.generationDirectory(generationId,checkpoint);
    if(checkpoint!==undefined){checkpoint();}
    const base:string=await digestOfText('item\u0000'+generationId+'\u0000'+itemKey,checkpoint);
    return {final:dir+'/'+base+STAGING_FINAL_SUFFIX,partial:dir+'/'+base+STAGING_PARTIAL_SUFFIX,
      claim:dir+'/'+base+STAGING_CLAIM_SUFFIX};
  }

  /**
   * The names of the generation directories that currently exist below the staging root. This is a report
   * for a recovery that must distinguish recorded objects from objects it may not touch; nothing is
   * removed, nothing is adopted, and a root that cannot be listed is refused.
   */
  async listGenerationDirectories():Promise<string[]>{
    await this.ensureRoot();
    let entries:string[]=[];
    try{entries=await this.io.list(this.root);}
    catch(e){throw new StagingError('staging-root','the staging root could not be listed: '+(e as Error).message,NOTHING);}
    const out:string[]=[];
    for(const entry of entries){if(isDigest(entry)){out.push(entry);}}
    return out;
  }

  /** Complete bounded root inventory for retention; unrecognized names are returned, never adopted. */
  async retentionDirectories(checkpoint?:()=>void):Promise<string[]>{
    await this.ensureRoot(checkpoint);if(checkpoint!==undefined){checkpoint();}
    const entries:string[]=await this.io.list(this.root,4097);
    if(checkpoint!==undefined){checkpoint();}
    if(entries.length>4096){throw new Error('staging inventory limit');}
    return entries;
  }
  /** Remove only the derived generation directory, after confirming it is empty and not a link. */
  async removeEmptyGeneration(generationId:string,checkpoint?:()=>void):Promise<boolean>{
    await this.ensureRoot(checkpoint);const dir:string=await this.generationDirectory(generationId,checkpoint);
    if(checkpoint!==undefined){checkpoint();}const exists:boolean=await this.io.access(dir);
    if(checkpoint!==undefined){checkpoint();}if(!exists){return true;}
    if(FsBoundary.hasUncertain()){return false;}
    const st:fileIo.Stat=await this.io.lstat(dir);if(checkpoint!==undefined){checkpoint();}
    if(FsBoundary.hasUncertain()){return false;}
    if(!st.isDirectory()||st.isSymbolicLink()){return false;}
    const entries:string[]=await this.io.list(dir,1);if(checkpoint!==undefined){checkpoint();}
    if(entries.length!==0){return false;}
    let removalError:string='';
    try{await this.io.rmdir(dir);}catch(e){removalError=(e as Error).message;}
    // No cancellation checkpoint here: the already-started rmdir must still be evaluated.
    if(FsBoundary.hasUncertain()){
      return false;
    }
    // The follow-up verification has three outcomes; an access() exception is unknown, never confirmed presence.
    let absence:string='unknown';
    try{absence=(await this.io.access(dir))?'present':'absent';}catch(e){absence='unknown';}
    if(FsBoundary.hasUncertain()){
      return false;
    }
    if(absence==='absent'){return true;}
    // rmdir returned a definite error and the directory is confirmed present: a confirmed failure (blocked).
    if(removalError.length>0&&absence==='present'){return false;}
    // rmdir claimed success but the directory is still present, or the state is unknown: genuine uncertainty.
    FsBoundary.markUncertain('staging-generation-removal-unverified');
    return false;
  }

  /**
   * Reads a recorded staging copy back and compares it with what the catalog recorded: the size, every
   * block and the digest of the whole content. The result is 'verified' only when all of them match and
   * the read-back descriptor was closed under the confirmed-close contract. A confirmed absence is
   * 'missing', a difference is 'mismatch', and anything that cannot be established is 'uncertain'.
   * Nothing is removed and nothing is written.
   */
  async verifyCopy(path:string,size:string,blockSize:number,blocks:BlockInfo[],sha256:string,
    readChunk?:number):Promise<StagingOutcome>{
    await this.ensureRoot();
    if(!this.isOwnedStagingObject(path)){
      return {state:CLEANUP_NOT_ATTEMPTED,detail:'not an owned staging object of this staging root'};
    }
    let present:boolean=true;
    try{present=await this.io.access(path);}
    catch(e){
      return {state:CLEANUP_UNCERTAIN,detail:'the staged object could not be inspected: '+(e as Error).message};
    }
    if(!present){return {state:STAGING_MISSING,detail:'the staged object is confirmed absent'};}
    let file:fileIo.File|undefined=undefined;
    let primary:Error|undefined=undefined;
    let mismatch:string='';
    try{
      file=await this.io.open(path,fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.NOFOLLOW);
      const st:fileIo.Stat=await this.io.stat(file.fd);
      if(!st.isFile()||st.isSymbolicLink()){mismatch='the staged object is not a regular file';}
      else if(st.size.toString()!==size){mismatch='the staged size differs from the recorded size';}
      else{
        const view:StoredBytes=new StoredBytes(this.io,file.fd,path);
        const pass:HashPassResult=await new BlockHasher(blockSize,readChunk).hashPass(view,size);
        if(pass.bytesRead!==size){mismatch='the staged byte count differs from the recorded size';}
        else{
          try{BlockHasher.verify(blocks,pass.blocks);}
          catch(e){mismatch='the staged blocks differ from the recorded blocks';}
          if(mismatch.length===0){
            const digest:string=await view.wholeDigest();
            if(digest!==sha256){mismatch='the stored content digest differs from the recorded digest';}
          }
        }
      }
    }catch(e){primary=e as Error;}
    let closed:boolean=true;
    if(file!==undefined){
      const outcome:StagingOutcome=await this.closeDescriptor(file,primary);
      closed=outcome.state===HANDLE_CLOSED;
    }
    if(primary!==undefined){
      return {state:CLEANUP_UNCERTAIN,detail:'the staged object could not be verified: '+primary.message};
    }
    if(!closed){return {state:CLEANUP_UNCERTAIN,detail:'the read-back descriptor could not be closed'};}
    if(mismatch.length>0){return {state:STAGING_MISMATCH,detail:mismatch};}
    return {state:STAGING_VERIFIED,detail:''};
  }

  /** D7: block reads of this module that have not finished (whatever ended the wait for them). */
  readsInFlight():number{return this.reading;}

  /**
   * H013.2 E-D, D1: the only path to the bytes of a block. It takes nothing but the grant: no path, offset or size from elsewhere.
   *  - before opening: the grant is active, its size is at most GRANTED_BLOCK_MAX (checked before allocation), its span lies inside the
   *    recorded file size, and its path is a FINAL staging object of this root (never a partial, a claim or anything outside);
   *  - the copy is opened READ_ONLY|NOFOLLOW, fstat must show a regular file of exactly the recorded size; exactly grant.size bytes are
   *    read from grant.offset into a new buffer, a short read is a mismatch;
   *  - the SHA-256 of those bytes must equal grant.hash (constant-time comparison, D3);
   *  - the descriptor is closed under the confirmed-close contract; an exception, a timeout or an uncertain close is READ_UNCERTAIN;
   *  - after the read the grant must still be active, else the bytes are dropped and READ_ENDED is thrown (D8);
   *  - the returned bytes belong to the caller; no descriptor is kept. The live source is never opened (C4).
   */
  async readGrantedBlock(grant:BlockGrant):Promise<Uint8Array>{
    if(grant===undefined||grant===null){throw new BlockReadError(READ_GRANT_INVALID);}
    let live:boolean=false;
    try{live=grant.active();}catch(e){live=false;}
    if(!live){throw new BlockReadError(READ_GRANT_INACTIVE);}
    // A snapshot of the grant before the first await: nothing the caller changes later alters what is read or compared.
    const path:string=grant.stagedPath;const offsetText:string=grant.offset;const size:number=grant.size;
    const fileSize:string=grant.fileSize;const raw:Uint8Array=grant.hash;
    if(typeof size!=='number'||!Number.isSafeInteger(size)||size<1||size>GRANTED_BLOCK_MAX){throw new BlockReadError(READ_GRANT_INVALID);}
    if(typeof offsetText!=='string'||!BLOCK_OFFSET.test(offsetText)||typeof fileSize!=='string'||!BLOCK_OFFSET.test(fileSize)){
      throw new BlockReadError(READ_GRANT_INVALID);
    }
    const offset:number=Number(offsetText);
    if(!Number.isSafeInteger(offset+size)||offset+size>Number(fileSize)){throw new BlockReadError(READ_GRANT_INVALID);}
    if(!(raw instanceof Uint8Array)||raw.length!==32){throw new BlockReadError(READ_GRANT_INVALID);}
    const expected:Uint8Array=raw.slice();
    if(typeof path!=='string'){throw new BlockReadError(READ_NOT_OWNED);}
    // E-D.1 / ED-M02: a read is in flight (readsInFlight, D7) from its first await to its last: the root check, the read and the hash.
    this.reading++;
    try{
      return await this.readCounted(grant,path,offset,size,fileSize,expected);
    }finally{
      this.reading--;
    }
  }

  private async readCounted(grant:BlockGrant,path:string,offset:number,size:number,fileSize:string,
    expected:Uint8Array):Promise<Uint8Array>{
    const checkLive=():void=>{let live:boolean=false;try{live=grant.active();}catch(e){live=false;}
      if(!live){throw new BlockReadError(READ_ENDED);}};
    try{checkLive();await this.ensureRoot(checkLive);checkLive();}catch(e){
      if(e instanceof BlockReadError){throw e;}throw new BlockReadError(READ_NOT_OWNED);}
    if(!this.isOwnedStagingObject(path)||!path.endsWith(STAGING_FINAL_SUFFIX)){throw new BlockReadError(READ_NOT_OWNED);}
    // ED-M02: a grant that ended while the root was checked opens nothing (no read starts for an ended session, D8).
    checkLive();
    let file:fileIo.File|undefined=undefined;
    let primary:Error|undefined=undefined;
    let mismatch:string='';
    const bytes:Uint8Array=new Uint8Array(size);
    let closed:boolean=true;
    try{
      file=await this.io.open(path,fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.NOFOLLOW);
      checkLive();
      const st:fileIo.Stat=await this.io.stat(file.fd);
      checkLive();
      if(!st.isFile()||st.isSymbolicLink()){mismatch=READ_NOT_REGULAR;}
      else if(st.size.toString()!==fileSize){mismatch=READ_SIZE_MISMATCH;}
      else{
        let done:number=0;
        while(done<size){
          checkLive();
          const buffer:ArrayBuffer=new ArrayBuffer(size-done);
          const n:number=await this.io.read(file.fd,buffer,offset+done);
          checkLive();
          if(!(n>0)||n>size-done){mismatch=READ_SHORT;break;}
          bytes.set(new Uint8Array(buffer,0,n),done);
          done+=n;
        }
      }
    }catch(e){primary=e as Error;}
    if(file!==undefined){
      const outcome:StagingOutcome=await this.closeDescriptor(file,primary);
      closed=outcome.state===HANDLE_CLOSED;
    }
    if(!closed){bytes.fill(0);throw new BlockReadError(READ_UNCERTAIN);}
    if(primary!==undefined){bytes.fill(0);if(primary instanceof BlockReadError&&primary.code===READ_ENDED){throw primary;}
      throw new BlockReadError(READ_UNCERTAIN);}
    if(mismatch.length>0){bytes.fill(0);throw new BlockReadError(mismatch);}
    let digest:Uint8Array=new Uint8Array(0);
    try{
      checkLive();
      const md:cryptoFramework.Md=cryptoFramework.createMd('SHA256');
      await md.update({data:bytes});
      checkLive();
      digest=new Uint8Array((await md.digest()).data);
      checkLive();
    }catch(e){bytes.fill(0);if(e instanceof BlockReadError&&e.code===READ_ENDED){throw e;}
      throw new BlockReadError(READ_UNCERTAIN);}
    if(!sameDigest(digest,expected)){bytes.fill(0);throw new BlockReadError(READ_HASH_MISMATCH);}
    let still:boolean=false;
    try{still=grant.active();}catch(e){still=false;}
    if(!still){bytes.fill(0);throw new BlockReadError(READ_ENDED);}
    return bytes;
  }

  /**
   * Every object that currently exists in the directory of a generation, as full paths. This is a report,
   * never an authorization: nothing is removed and nothing is adopted. A directory that cannot be listed is
   * an unverifiable state and is refused; a directory that is confirmed absent is an empty result.
   */
  async listObjects(generationId:string,checkpoint?:()=>void,limit?:number):Promise<string[]>{
    await this.ensureRoot(checkpoint);
    const dir:string=await this.generationDirectory(generationId,checkpoint);
    if(checkpoint!==undefined){checkpoint();}
    let present:boolean=true;
    try{present=await this.io.access(dir);}catch(e){if(checkpoint!==undefined){checkpoint();}throw new StagingError('staging-directory','the staging directory could not be inspected',NOTHING);}
    if(checkpoint!==undefined){checkpoint();}if(!present){return [];}
    const st:fileIo.Stat=await this.io.lstat(dir);if(checkpoint!==undefined){checkpoint();}
    if(st.isSymbolicLink()||!st.isDirectory()){throw new StagingError('staging-directory','unsafe staging directory',NOTHING);}
    let entries:string[]=[];
    try{entries=await this.io.list(dir,limit===undefined?undefined:limit+1);}catch(e){if(checkpoint!==undefined){checkpoint();}throw new StagingError('staging-directory','the staging directory could not be listed',NOTHING);}
    if(checkpoint!==undefined){checkpoint();}
    if(limit!==undefined&&entries.length>limit){throw new StagingError('staging-directory','staging inventory limit',NOTHING);}
    const out:string[]=[];
    for(const entry of entries){out.push(dir+'/'+entry);}
    return out;
  }

  /**
   * Removes the temporary staging files and abandoned claims of a generation. Stops at the first uncertain
   * removal. When the incomplete objects cannot be determined at all, the outcome is 'uncertain': an
   * unknown state is never reported as a confirmed removal.
   */
  async discardIncomplete(generationId:string):Promise<StagingOutcome>{
    let paths:string[]=[];
    try{paths=await this.incomplete(generationId);}
    catch(e){
      return {state:CLEANUP_UNCERTAIN,
        detail:'the incomplete staging files could not be determined: '+(e as Error).message};
    }
    if(paths.length===0){return {state:CLEANUP_REMOVED,detail:'no incomplete staging file was present'};}
    for(const path of paths){
      const result:StagingOutcome=await this.discard(path);
      if(result.state!==CLEANUP_REMOVED){
        return {state:CLEANUP_UNCERTAIN,detail:path+': '+result.detail};
      }
    }
    return {state:CLEANUP_REMOVED,detail:''};
  }

  private async verifyStored(path:string,source:SourceDescriptor,expectedBlocks:BlockInfo[],
    expectedSha256:string,readChunk?:number,checkpoint?:()=>void):Promise<void>{
    if(checkpoint!==undefined){checkpoint();}
    const file:fileIo.File=await this.io.open(path,fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.NOFOLLOW);
    let primary:Error|undefined=undefined;
    try{
      if(checkpoint!==undefined){checkpoint();}
      const st:fileIo.Stat=await this.io.stat(file.fd);
      if(checkpoint!==undefined){checkpoint();}
      if(!st.isFile()||st.isSymbolicLink()){throw new Error('the staged object is not a regular file');}
      if(st.size.toString()!==source.size){throw new Error('the staged size does not match the source size');}
      const view:StoredBytes=new StoredBytes(this.io,file.fd,source.name,checkpoint);
      const pass:HashPassResult=await new BlockHasher(source.blockSize,readChunk).hashPass(view,source.size,{checkpoint:checkpoint});
      if(pass.bytesRead!==source.size){throw new Error('the staged byte count does not match the source size');}
      BlockHasher.verify(expectedBlocks,pass.blocks);
      if(checkpoint!==undefined){checkpoint();}
      const digest:string=await view.wholeDigest();
      if(checkpoint!==undefined){checkpoint();}
      if(digest!==expectedSha256){
        throw new Error('the stored content digest differs from the written content');
      }
    }catch(e){primary=e as Error;}
    // The read-back descriptor is closed under the same contract as every other descriptor of this module.
    const closed:StagingOutcome=await this.closeDescriptor(file,primary);
    if(closed.state!==HANDLE_CLOSED){throw new StagingError('staging-verify','the read-back descriptor could not be closed: '+closed.detail,{state:CLEANUP_UNCERTAIN,detail:closed.detail},primary);}
    if(primary!==undefined){throw primary;}
  }

  /**
   * Stages one source whose blocks were already verified by the generation. Returns a record only after
   * the stored bytes were read back and matched; every other path removes what it created and reports
   * whether that removal is confirmed.
   */
  async stage(generationId:string,source:SourceDescriptor,expected:BlockInfo[],readChunk?:number,checkpoint?:()=>void):Promise<StagingRecord>{
    if(checkpoint!==undefined){checkpoint();}
    await this.ensureRoot(checkpoint);
    if(checkpoint!==undefined){checkpoint();}
    const dir:string=await this.generationDirectory(generationId,checkpoint);
    if(checkpoint!==undefined){checkpoint();}
    await this.ensureDirectory(dir,checkpoint);
    if(checkpoint!==undefined){checkpoint();}
    const base:string=await digestOfText('item\u0000'+generationId+'\u0000'+source.itemKey,checkpoint);
    if(checkpoint!==undefined){checkpoint();}
    const finalPath:string=dir+'/'+base+STAGING_FINAL_SUFFIX;
    const partialPath:string=dir+'/'+base+STAGING_PARTIAL_SUFFIX;
    const claimPath:string=dir+'/'+base+STAGING_CLAIM_SUFFIX;
    // A leftover of an interrupted run makes the whole generation directory unusable until it is removed
    // explicitly: an unverified staging file is never adopted and never handed over.
    const leftovers:string[]=await this.listIncomplete(dir);
    if(checkpoint!==undefined){checkpoint();}
    if(leftovers.length>0){
      throw new StagingError('staging-target',
        'an incomplete staging file of an interrupted run exists: '+leftovers[0],NOTHING);
    }
    // Exclusive ownership of this item for the whole operation, including the finalization.
    const claimProgress:ClaimProgress=new ClaimProgress();
    let handle:SourceHandle|undefined=undefined;
    let file:fileIo.File|undefined=undefined;
    let fileClosed:boolean=false;
    let renamed:boolean=false;
    let primary:Error|undefined=undefined;
    const started:number=Date.now();
    try{
      if(checkpoint!==undefined){checkpoint();}
      await this.claim(claimPath,claimProgress,checkpoint);
      if(checkpoint!==undefined){checkpoint();}
      // With the claim held, no cooperating run can create or replace the objects of this item, so this
      // check is race free and an existing verified copy is never overwritten.
      if(checkpoint!==undefined){checkpoint();}
      if(await this.io.access(finalPath)){
        throw new StagingError('staging-target','a staging file of this item already exists',NOTHING);
      }
      if(checkpoint!==undefined){checkpoint();}
      handle=await this.reader.open(source,'staging-open',checkpoint);
      if(checkpoint!==undefined){checkpoint();}
      file=await this.io.open(partialPath,fileIo.OpenMode.CREATE|fileIo.OpenMode.WRITE_ONLY|
        fileIo.OpenMode.TRUNC|fileIo.OpenMode.NOFOLLOW);
      if(checkpoint!==undefined){checkpoint();}
      const writeStarted:number=Date.now();
      const sink:StagingSink=new StagingSink(handle,this.io,file.fd,checkpoint);
      const pass:HashPassResult=await new BlockHasher(source.blockSize,readChunk).hashPass(sink,source.size,{checkpoint:checkpoint});
      if(checkpoint!==undefined){checkpoint();}
      if(sink.bytesWritten!==Number(source.size)||pass.bytesRead!==source.size){
        throw new Error('the staged byte count does not match the source size');
      }
      // The staged blocks must be the blocks of the verified generation, compared by the existing verifier.
      BlockHasher.verify(expected,pass.blocks);
      if(checkpoint!==undefined){checkpoint();}
      const stagedSha256:string=await sink.wholeDigest();
      if(checkpoint!==undefined){checkpoint();}
      const writeMs:number=Date.now()-writeStarted;
      // The source descriptor is ended as soon as the copy is complete; a failing close is a real failure.
      await handle.close(undefined);
      if(checkpoint!==undefined){checkpoint();}
      const fsyncStarted:number=Date.now();
      await this.io.sync(file.fd);
      const fsyncMs:number=Date.now()-fsyncStarted;
      const closed:StagingOutcome=await this.closeDescriptor(file,undefined);
      fileClosed=true;
      if(closed.state!==HANDLE_CLOSED){
        throw new StagingError('staging-close','the staging descriptor could not be closed: '+closed.detail,{state:CLEANUP_UNCERTAIN,detail:closed.detail});
      }
      if(checkpoint!==undefined){checkpoint();}
      const verifyStarted:number=Date.now();
      await this.verifyStored(partialPath,source,pass.blocks,stagedSha256,readChunk,checkpoint);
      const verifyMs:number=Date.now()-verifyStarted;
      if(checkpoint!==undefined){checkpoint();}
      await this.io.rename(partialPath,finalPath);
      renamed=true;
      if(checkpoint!==undefined){checkpoint();}
      await this.io.syncDirectory(dir);
      if(checkpoint!==undefined){checkpoint();}
      const record:StagingRecord={generationId:generationId,itemKey:source.itemKey,name:source.name,
        grantId:source.grant.grantId,stagedPath:finalPath,size:source.size,stagedSha256:stagedSha256,
        blockSize:source.blockSize,blocks:pass.blocks,
        writeMs:writeMs,fsyncMs:fsyncMs,verifyMs:verifyMs,totalMs:Date.now()-started};
      // The claim is released only as a confirmed removal; a claim that cannot be released is not a clean
      // state, so the operation is not reported as successful.
      const released:StagingOutcome=await this.discard(claimPath);
      if(released.state!==CLEANUP_REMOVED){
        throw new StagingError('staging-claim','the staging claim could not be released: '+released.detail,released);
      }
      return record;
    }catch(e){
      primary=e as Error;
      let descriptorsCertain:boolean=true;
      if(handle!==undefined){
        if(!handle.isEnded){await handle.close(primary);}
        if(!handle.isClosedConfirmed){descriptorsCertain=false;}
      }
      if(file!==undefined&&!fileClosed){
        const ended:StagingOutcome=await this.closeDescriptor(file,primary);
        if(ended.state!==HANDLE_CLOSED){descriptorsCertain=false;}
      }
      // After a rename the temporary name no longer exists, so the final name must be considered too: a
      // cleanup that ignores it would report a confirmed removal while a file is still there. The final
      // name is only ever removed when this operation created it; a final name that already existed when
      // the claim was taken belongs to another run and is never touched.
      let cleanup:StagingOutcome=NOTHING;
      if(claimProgress.created){
        cleanup=renamed?await this.discardAll([partialPath,finalPath,claimPath]):await this.discardAll([partialPath,claimPath]);
      }
      if(!descriptorsCertain || (primary instanceof StagingError && (primary as StagingError).cleanup.state===CLEANUP_UNCERTAIN)){cleanup={state:CLEANUP_UNCERTAIN,detail:'a staging descriptor or operation was not confirmed closed'};}
      const suffix:string=renamed?' (the copy had already been renamed to its final name)':'';
      if(primary instanceof StagingError){
        throw new StagingError((primary as StagingError).stage,(primary as StagingError).detail+suffix,cleanup);
      }
      throw new StagingError('staging',primary.message+suffix,cleanup,primary);
    }
  }
}
