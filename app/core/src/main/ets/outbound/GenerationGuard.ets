import { fileIo } from '@kit.CoreFileKit';
import { FsBoundary } from '../FsBoundary';
import { CoreLog } from '../CoreLog';
import { SourceDescriptor } from './SourceScanner';
import { ContentReader, SourceHandle } from './ContentReader';

export class GenerationInvalidatedError extends Error {
  readonly generationId:string;
  readonly sourceName:string;
  readonly stage:string;
  readonly reason:string;
  constructor(generationId:string,sourceName:string,stage:string,reason:string){
    super('generation '+generationId+' invalidated at '+stage+' for '+sourceName+': '+reason);
    this.generationId=generationId;this.sourceName=sourceName;this.stage=stage;this.reason=reason;
  }
}
/**
 * Invalidates the whole generation on a detected source change, identity change, removal,
 * replacement, grant loss, read error or unresolved inconsistency. An invalidated
 * generation can never be handed over as successful.
 */
export class GenerationGuard {
  private generationId:string;
  private io:FsBoundary;
  private reader:ContentReader;
  private invalidated:boolean=false;
  private reasonText:string='';
  constructor(generationId:string,io:FsBoundary,reader:ContentReader){
    this.generationId=generationId;this.io=io;this.reader=reader;
  }
  get isInvalidated():boolean{return this.invalidated;}
  /** The reason of the first invalidation. Later refusals never replace it. */
  get reason():string{return this.reasonText;}
  fail(source:SourceDescriptor,stage:string,reason:string):never{
    // The first detected inconsistency is the diagnosis of the generation. Every later refusal is a
    // consequence of that first one and must not overwrite it.
    if(!this.invalidated){
      this.invalidated=true;
      this.reasonText=stage+': '+reason;
    }
    CoreLog.error('H0131B_GENERATION_INVALIDATED generation='+this.generationId+' source='+source.name+
      ' stage='+stage+' reason='+reason+' first='+this.reasonText);
    throw new GenerationInvalidatedError(this.generationId,source.name,stage,reason);
  }
  /**
   * Path identity and grant validity. The path view sees removal and replacement that an open descriptor
   * cannot. The authorization runs first: a source that is no longer authorized is refused before any
   * metadata of it is read, exactly as in the scanner.
   */
  async verifyState(source:SourceDescriptor,stage:string,checkpoint?:()=>void):Promise<void>{
    if(checkpoint!==undefined){checkpoint();}
    if(this.invalidated){this.fail(source,stage,'generation already invalidated');}
    try{await this.reader.assertGrant(source,stage,checkpoint);}
    catch(e){if(checkpoint!==undefined){checkpoint();}this.fail(source,stage,(e as Error).message);}
    if(checkpoint!==undefined){checkpoint();}
    let st:fileIo.Stat|undefined=undefined;
    try{st=await this.io.lstat(source.location);}
    catch(e){this.fail(source,stage,'source path not accessible: '+(e as Error).message);}
    if(checkpoint!==undefined){checkpoint();}
    if(st===undefined){this.fail(source,stage,'source path not accessible');}
    if(!st.isFile()||st.isSymbolicLink()){this.fail(source,stage,'source is no longer a regular file');}
    if(st.ino.toString()!==source.identity.ino){this.fail(source,stage,'source identity changed');}
    if(st.size.toString()!==source.identity.size){this.fail(source,stage,'source size changed');}
    if(st.mtime!==source.identity.mtimeS){this.fail(source,stage,'source modification time changed');}
  }
  /**
   * State check plus a fresh open and close: proves that access and identity still hold at this moment.
   * Access counts as confirmed only when the descriptor is known to be closed afterwards; a handle that
   * ended in an uncertain state proves nothing and invalidates the generation.
   */
  async probeAccess(source:SourceDescriptor,stage:string):Promise<void>{
    await this.verifyState(source,stage);
    let handleClosed:boolean=false;
    try{
      const handle:SourceHandle=await this.reader.open(source,stage);
      await handle.close(undefined);
      handleClosed=handle.isClosedConfirmed;
    }catch(e){this.fail(source,stage,(e as Error).message);}
    if(!handleClosed){this.fail(source,stage,'access could not be confirmed');}
  }
}
