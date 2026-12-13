import { FsBoundary } from '../FsBoundary';
import { CoreLog } from '../CoreLog';
import { Manifest, ManifestBuilder, ManifestFile, ManifestGeneration } from './ManifestBuilder';
import { BlockHasher, HashPassOptions, HashPassResult } from './BlockHasher';
import { ContentReader, SourceHandle } from './ContentReader';
import { GenerationGuard, GenerationInvalidatedError } from './GenerationGuard';
import {
  MAX_SOURCE_BLOCKS, SourceCandidate, SourceDescriptor, SourceGrant, SourceScanner, UnsupportedSourceError
} from './SourceScanner';
import { SandboxAuthorization } from './SandboxAuthorization';
import { StagingOutcome, StagingRecord, VerifiedStaging } from './VerifiedStaging';

export interface OutboundGenerationInput {
  generationId:string;epoch:number;folderId:string;
  blockSize:number;readChunkBytes?:number;
  candidates:SourceCandidate[];
  /** Progress observers. They are awaited and must never influence what is read. */
  onBlock?:(index:number)=>Promise<void>;
  onStage?:(stage:string)=>Promise<void>;
  /**
   * When present, every verified source is also staged into the owned staging space and the manifest is
   * built in staging mode. Without it the generation stays a reverify generation, exactly as before.
   */
  staging?:VerifiedStaging;
}
export interface OutboundSourceResult {
  name:string;blocks:number;bytes:string;readCalls:number;
  firstPassMs:number;secondPassMs:number;
}
export interface OutboundGenerationResult {manifest:Manifest;sources:OutboundSourceResult[];staging:StagingRecord[];}
interface VerifiedSource {file:ManifestFile;result:OutboundSourceResult;}

/** The caller's input object changed while the generation was being built; nothing is handed over. */
export class OutboundInputChangedError extends Error {
  readonly field:string;
  constructor(field:string){
    super('the generation input changed while the generation was being built: '+field);
    this.field=field;
  }
}

/** What this generation really works with: a private copy taken before the first await. */
interface GenerationInputSnapshot {
  generationId:string;epoch:number;folderId:string;blockSize:number;
  readChunkBytes:number|undefined;
  candidates:SourceCandidate[];
  onBlock:((index:number)=>Promise<void>)|undefined;
  onStage:((stage:string)=>Promise<void>)|undefined;
  staging:VerifiedStaging|undefined;
}

function copyCandidate(candidate:SourceCandidate):SourceCandidate{
  if(candidate===undefined||candidate===null){throw new Error('invalid source candidate');}
  if(candidate.grant===undefined||candidate.grant===null){
    throw new UnsupportedSourceError(String(candidate.name),'missing grant');
  }
  const grant:SourceGrant={grantId:candidate.grant.grantId,kind:candidate.grant.kind};
  return {itemKey:candidate.itemKey,name:candidate.name,kind:candidate.kind,sourceUri:candidate.sourceUri,
    grant:grant,versionJson:candidate.versionJson,sequence:candidate.sequence};
}
function sameCandidate(a:SourceCandidate,b:SourceCandidate):boolean{
  return a.itemKey===b.itemKey&&a.name===b.name&&a.kind===b.kind&&a.sourceUri===b.sourceUri&&
    a.grant.grantId===b.grant.grantId&&a.grant.kind===b.grant.kind&&
    a.versionJson===b.versionJson&&a.sequence===b.sequence;
}
function snapshotOf(input:OutboundGenerationInput):GenerationInputSnapshot{
  if(!Array.isArray(input.candidates)){throw new Error('source count limit');}
  const candidates:SourceCandidate[]=[];
  for(const candidate of input.candidates){candidates.push(copyCandidate(candidate));}
  return {generationId:input.generationId,epoch:input.epoch,folderId:input.folderId,blockSize:input.blockSize,
    readChunkBytes:input.readChunkBytes,candidates:candidates,onBlock:input.onBlock,onStage:input.onStage,
    staging:input.staging};
}
/**
 * The caller's object is compared with the private copy at every checkpoint. A caller that changes its
 * own input during the build cannot make this generation read, hash or publish anything it did not scan.
 */
function assertInputUnchanged(input:OutboundGenerationInput,snapshot:GenerationInputSnapshot):void{
  if(input.generationId!==snapshot.generationId){throw new OutboundInputChangedError('generationId');}
  if(input.epoch!==snapshot.epoch){throw new OutboundInputChangedError('epoch');}
  if(input.folderId!==snapshot.folderId){throw new OutboundInputChangedError('folderId');}
  if(input.blockSize!==snapshot.blockSize){throw new OutboundInputChangedError('blockSize');}
  if(input.readChunkBytes!==snapshot.readChunkBytes){throw new OutboundInputChangedError('readChunkBytes');}
  if(input.onBlock!==snapshot.onBlock){throw new OutboundInputChangedError('onBlock');}
  if(input.onStage!==snapshot.onStage){throw new OutboundInputChangedError('onStage');}
  if(input.staging!==snapshot.staging){throw new OutboundInputChangedError('staging');}
  if(!Array.isArray(input.candidates)||input.candidates.length!==snapshot.candidates.length){
    throw new OutboundInputChangedError('candidates');
  }
  for(let i=0;i<snapshot.candidates.length;i++){
    const current:SourceCandidate=input.candidates[i];
    if(current===undefined||current===null||current.grant===undefined||current.grant===null||
      !sameCandidate(current,snapshot.candidates[i])){
      throw new OutboundInputChangedError('candidates['+i.toString()+']');
    }
  }
}

/**
 * Local reading path into the existing manifest module. Two streamed passes per source:
 * the first computes the block hashes, the second verifies them independently. Identity,
 * size and grant are checked before the passes, between them and after them, and the whole
 * generation is re-verified once more before the manifest is assembled. Any detected
 * inconsistency invalidates the whole generation and nothing is handed over.
 *
 * What this does not promise. The platform offers no atomic snapshot of a set of files, so a
 * generation is a sequence of per-source checks and never an atomic snapshot. Concretely:
 *   - the final check re-verifies authorization and metadata of every source, but it does not read
 *     the sources again, so a change made after a source was hashed that keeps inode, size and
 *     whole-second mtime is not detected here;
 *   - a change made after the final check is outside this module entirely;
 *   - the two passes catch a change made while a source is being read; they do not prove that no
 *     change happened between them.
 * The manifest is therefore always handed over as 'closed' with serveMode 'reverify': whoever serves
 * a block must verify it against the manifest. Staging and reverify stay mandatory.
 */
export class OutboundGenerationBuilder {
  private io:FsBoundary;
  private authorization:SandboxAuthorization;
  constructor(authorization:SandboxAuthorization,io?:FsBoundary){
    this.authorization=authorization;
    this.io=io!==undefined?io:new FsBoundary();
  }
  async build(input:OutboundGenerationInput):Promise<OutboundGenerationResult>{
    // Everything this generation uses is copied before the first await. The caller's object is compared
    // with that copy at every checkpoint below, so nothing the caller changes later can reach the read path.
    const snapshot:GenerationInputSnapshot=snapshotOf(input);
    // The staging space is verified before the first source is read: an unowned staging root is refused
    // before any source descriptor is opened and before anything is written.
    if(snapshot.staging!==undefined){await snapshot.staging.prepare(snapshot.generationId);}
    const scanner:SourceScanner=new SourceScanner(this.authorization,this.io);
    const sources:SourceDescriptor[]=await scanner.scan(snapshot.candidates,snapshot.blockSize);
    assertInputUnchanged(input,snapshot);
    const reader:ContentReader=new ContentReader(this.authorization,this.io);
    const guard:GenerationGuard=new GenerationGuard(snapshot.generationId,this.io,reader);
    const hasher:BlockHasher=new BlockHasher(snapshot.blockSize,snapshot.readChunkBytes);
    const options:HashPassOptions={};
    if(snapshot.onBlock!==undefined){options.onBlock=snapshot.onBlock;}
    const files:ManifestFile[]=[];
    const results:OutboundSourceResult[]=[];
    const staged:StagingRecord[]=[];
    try{
      for(const source of sources){
        const verified:VerifiedSource=await this.readSource(source,reader,guard,hasher,options,input,snapshot,staged);
        files.push(verified.file);
        results.push(verified.result);
      }
      await this.finalGenerationCheck(input,snapshot,sources,files,results,guard);
      // Only a fully verified generation reaches the manifest module, and only as 'closed'.
      const generation:ManifestGeneration={
        generationId:snapshot.generationId,epoch:snapshot.epoch,folderId:snapshot.folderId,
        state:'closed',serveMode:snapshot.staging!==undefined?'staging':'reverify',files:files};
      const manifest:Manifest=await new ManifestBuilder().build(generation);
      return {manifest:manifest,sources:results,staging:staged};
    }catch(e){
      // An invalidated generation must not leave a staging copy behind. The removal is reported as what it
      // is: an uncertain removal is never logged or returned as a confirmed one.
      const staging:VerifiedStaging|undefined=snapshot.staging;
      if(staging!==undefined){
        for(const record of staged){
          const outcome:StagingOutcome=await staging.discard(record.stagedPath);
          CoreLog.error('H0131C_STAGING_DISCARD generation='+snapshot.generationId+' item='+record.itemKey+
            ' state='+outcome.state+' detail='+outcome.detail);
        }
      }
      throw e as Error;
    }
  }
  /**
   * The last checkpoint before the manifest is assembled. It re-verifies the whole generation and not
   * only the source that was read last: every scanned source must still be authorized and must still have
   * the identity, size and modification time it was scanned with, and the verified file set must match the
   * scanned source set exactly, entry by entry and in the block budget.
   */
  private async finalGenerationCheck(input:OutboundGenerationInput,snapshot:GenerationInputSnapshot,
    sources:SourceDescriptor[],files:ManifestFile[],results:OutboundSourceResult[],
    guard:GenerationGuard):Promise<void>{
    assertInputUnchanged(input,snapshot);
    if(snapshot.onStage!==undefined){await snapshot.onStage('final-generation-check');}
    assertInputUnchanged(input,snapshot);
    if(files.length!==sources.length||results.length!==sources.length){
      throw new Error('final generation check: the verified file set does not match the scanned sources');
    }
    let blocks:number=0;
    for(let i=0;i<sources.length;i++){
      const source:SourceDescriptor=sources[i];
      const file:ManifestFile=files[i];
      if(file.name!==source.name||file.itemKey!==source.itemKey||file.kind!==source.kind||
        file.size!==source.size||file.blockSize!==source.blockSize||file.grantId!==source.grant.grantId){
        guard.fail(source,'final-generation-check','the manifest entry does not match the scanned source');
      }
      if(file.blocks.length!==source.blockCount){
        guard.fail(source,'final-generation-check','the block count does not match the scanned source');
      }
      blocks+=file.blocks.length;
      if(blocks>MAX_SOURCE_BLOCKS){guard.fail(source,'final-generation-check','block count limit');}
    }
    for(const source of sources){
      await guard.verifyState(source,'final-generation-check');
    }
  }
  private async readSource(source:SourceDescriptor,reader:ContentReader,guard:GenerationGuard,
    hasher:BlockHasher,options:HashPassOptions,input:OutboundGenerationInput,
    snapshot:GenerationInputSnapshot,staged:StagingRecord[]):Promise<VerifiedSource>{
    const check:()=>void=():void=>{assertInputUnchanged(input,snapshot);};
    await this.stage(source,guard,'before-first-pass',snapshot.onStage,check,async()=>{
      await guard.verifyState(source,'before-first-pass');
    });
    const firstStarted:number=Date.now();
    const first:HashPassResult=await this.stage(source,guard,'first-pass',snapshot.onStage,check,async()=>{
      return await this.hashPass(source,reader,hasher,options,'first-pass');
    });
    const firstPassMs:number=Date.now()-firstStarted;
    await this.stage(source,guard,'between-passes',snapshot.onStage,check,async()=>{
      await guard.probeAccess(source,'between-passes');
    });
    const secondStarted:number=Date.now();
    const second:HashPassResult=await this.stage(source,guard,'second-pass',snapshot.onStage,check,async()=>{
      return await this.hashPass(source,reader,hasher,options,'second-pass');
    });
    const secondPassMs:number=Date.now()-secondStarted;
    await this.stage(source,guard,'verify-passes',snapshot.onStage,check,async()=>{
      BlockHasher.verify(first.blocks,second.blocks);
    });
    await this.stage(source,guard,'after-second-pass',snapshot.onStage,check,async()=>{
      await guard.probeAccess(source,'after-second-pass');
    });
    let origin:string='source';
    let stagedSha256:string='';
    const staging:VerifiedStaging|undefined=snapshot.staging;
    if(staging!==undefined){
      // The staging metadata exists only after the stored bytes were read back and matched.
      const record:StagingRecord=await this.stage(source,guard,'staging',snapshot.onStage,check,async()=>{
        return await staging.stage(snapshot.generationId,source,first.blocks,snapshot.readChunkBytes);
      });
      staged.push(record);
      origin='staging';
      stagedSha256=record.stagedSha256;
    }
    const file:ManifestFile={
      itemKey:source.itemKey,name:source.name,kind:source.kind,size:source.size,
      blockSize:source.blockSize,blocks:first.blocks,mtimeMs:source.mtimeMs,
      versionJson:source.versionJson,sequence:source.sequence,deleted:false,
      origin:origin,stagedSha256:stagedSha256,grantId:source.grant.grantId};
    const result:OutboundSourceResult={
      name:source.name,blocks:first.blocks.length,bytes:source.size,
      readCalls:first.readCalls+second.readCalls,firstPassMs:firstPassMs,secondPassMs:secondPassMs};
    return {file:file,result:result};
  }
  /**
   * Every stage reports its own name, so evidence shows where an inconsistency was detected. The input
   * check runs outside the try block: a changed input is reported as such and is not turned into a source
   * inconsistency.
   */
  private async stage<T>(source:SourceDescriptor,guard:GenerationGuard,name:string,
    onStage:((stage:string)=>Promise<void>)|undefined,check:()=>void,action:()=>Promise<T>):Promise<T>{
    check();
    if(onStage!==undefined){await onStage(name);}
    check();
    try{return await action();}
    catch(e){
      if(e instanceof GenerationInvalidatedError){throw e as Error;}
      guard.fail(source,name,(e as Error).message);
    }
  }
  private async hashPass(source:SourceDescriptor,reader:ContentReader,hasher:BlockHasher,
    options:HashPassOptions,stage:string):Promise<HashPassResult>{
    const handle:SourceHandle=await reader.open(source,stage+'-open');
    let primary:Error|undefined=undefined;
    try{return await hasher.hashPass(handle,source.size,options);}
    catch(e){primary=e as Error;throw e as Error;}
    finally{await handle.close(primary);}
  }
}
