import { fileIo } from '@kit.CoreFileKit';
import { FsBoundary } from '../FsBoundary';
import { CoreLog } from '../CoreLog';
import { SourceDescriptor } from './SourceScanner';
import { SandboxAuthorization } from './SandboxAuthorization';
import { BlockSource } from './BlockHasher';

export class GrantLostError extends Error {
  readonly grantId:string;
  readonly stage:string;
  constructor(grantId:string,stage:string,detail:string){
    super('source grant lost at '+stage+': '+detail);
    this.grantId=grantId;this.stage=stage;
  }
}
export class SourceChangedError extends Error {
  readonly sourceName:string;
  readonly stage:string;
  constructor(sourceName:string,stage:string,detail:string){
    super('source changed at '+stage+': '+detail);
    this.sourceName=sourceName;this.stage=stage;
  }
}
export class SourceReadError extends Error {
  readonly sourceName:string;
  readonly stage:string;
  constructor(sourceName:string,stage:string,detail:string){
    super('source read failed at '+stage+': '+detail);
    this.sourceName=sourceName;this.stage=stage;
  }
}
/** Handle states: the descriptor is open, the platform confirmed the close, or the handle ended with the resource state unknown. */
export const HANDLE_OPEN:string='open';
export const HANDLE_CLOSED:string='closed';
export const HANDLE_UNCERTAIN:string='uncertain';

/**
 * One opened source. The descriptor is owned until close() returns; every path ends the handle.
 *
 * Three states are distinguished and never conflated:
 *   - 'open': the descriptor may still be read;
 *   - 'closed': the platform confirmed that the descriptor is closed;
 *   - 'uncertain': the handle has ended, so no further read is possible, but the descriptor is not known
 *     to be closed. That is the case when a close fails, when a close times out and the process-wide
 *     quarantine starts, and when the filesystem boundary retains the descriptor instead of closing it.
 *
 * The timeout and quarantine rules of FsBoundary are unchanged: close() goes through closeAfter(), so a
 * close timeout while a primary error is in flight stays a secondary diagnostic, the descriptor of a
 * quarantined process is never closed, and a failing close without a primary error is still a real
 * failure. A close that returned without closing the descriptor is reported as uncertain, never as a
 * confirmed close, and without a primary error it is a failure.
 */
export class SourceHandle implements BlockSource {
  private io:FsBoundary;
  private source:SourceDescriptor;
  private fd:fileIo.File;
  private closed:boolean=false;
  private handleState:string=HANDLE_OPEN;
  private closeDetail:string='';
  constructor(io:FsBoundary,source:SourceDescriptor,fd:fileIo.File){
    this.io=io;this.source=source;this.fd=fd;
  }
  get sourceName():string{return this.source.name;}
  get descriptor():SourceDescriptor{return this.source;}
  /** 'open', 'closed' or 'uncertain'. */
  get state():string{return this.handleState;}
  /** True only when the descriptor is known to be closed. */
  get isClosedConfirmed():boolean{return this.handleState===HANDLE_CLOSED;}
  /** True once the handle has ended, whatever the state of the descriptor is. */
  get isEnded():boolean{return this.closed;}
  /** Why the handle is uncertain; empty in the other states. */
  get detail():string{return this.closeDetail;}
  /** Reads at most buffer.byteLength bytes at offset. Returns 0 only at end of file. */
  async readAt(offset:number,buffer:ArrayBuffer):Promise<number>{
    if(this.closed){throw new Error('source handle already closed');}
    if(!Number.isSafeInteger(offset)||offset<0){throw new Error('invalid read offset');}
    let n:number=0;
    try{n=await this.io.read(this.fd.fd,buffer,offset);}
    catch(e){throw new SourceReadError(this.source.name,'read',(e as Error).message);}
    if(!Number.isInteger(n)||n<0||n>buffer.byteLength){
      throw new SourceReadError(this.source.name,'read','invalid read length '+n.toString());
    }
    return n;
  }
  /** A failing close never replaces a primary error; without a primary error it is a real failure. */
  async close(primary:Error|undefined):Promise<void>{
    if(this.closed){return;}
    this.closed=true;
    const retainedBefore:number=FsBoundary.retainedCount();
    let failure:Error|undefined=undefined;
    try{await this.io.closeAfter(this.fd,primary);}
    catch(e){failure=e as Error;}
    // A close that returned is a confirmed close only when the boundary did not retain the descriptor and
    // the process is not quarantined. Otherwise the resource state is unknown and is reported as such.
    if(failure===undefined&&FsBoundary.retainedCount()===retainedBefore&&!FsBoundary.hasUncertain()){
      this.handleState=HANDLE_CLOSED;
    }else{
      this.handleState=HANDLE_UNCERTAIN;
      this.closeDetail=failure!==undefined?failure.message:'the descriptor was retained by the filesystem boundary';
    }
    if(primary!==undefined){
      if(failure!==undefined){
        CoreLog.error('H0131B_CLOSE_SECONDARY source='+this.source.name+' detail='+failure.message);
      }
      return;
    }
    if(failure!==undefined){throw failure;}
    if(this.handleState===HANDLE_UNCERTAIN){
      throw new Error('source handle close is uncertain: '+this.closeDetail);
    }
  }
}
/** Grant check at open, real descriptor, partial reads, end of file versus error, guaranteed close. */
export class ContentReader {
  private io:FsBoundary;
  private authorization:SandboxAuthorization;
  constructor(authorization:SandboxAuthorization,io?:FsBoundary){
    this.authorization=authorization;
    this.io=io!==undefined?io:new FsBoundary();
  }
  /**
   * The authorization point of the real reading path. It delegates to the single authorization point of
   * SandboxAuthorization, so the scan and the read path can never drift apart, and it reports a refusal as
   * a lost grant. It runs before every open and again at every checkpoint between and after the passes, so
   * a source that stops being authorized is refused before it is read, not only before a manifest is
   * assembled. The location is re-verified in its canonical form: what is opened is exactly what was
   * checked. No descriptor is opened before the authorization has been confirmed.
   */
  async assertGrant(source:SourceDescriptor,stage:string,checkpoint?:()=>void):Promise<void>{
    try{await this.authorization.assertGrant(source.grant.kind,source.location,stage,true,checkpoint);}
    catch(e){if(checkpoint!==undefined){checkpoint();}throw new GrantLostError(source.grant.grantId,stage,(e as Error).message);}
  }
  /** Checks the grant, opens read-only without following links and verifies the descriptor identity. */
  async open(source:SourceDescriptor,stage:string,checkpoint?:()=>void):Promise<SourceHandle>{
    await this.assertGrant(source,stage,checkpoint);
    if(checkpoint!==undefined){checkpoint();}
    const fd:fileIo.File=await this.io.open(source.location,fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.NOFOLLOW);
    const handle:SourceHandle=new SourceHandle(this.io,source,fd);
    let primary:Error|undefined=undefined;
    try{
      if(checkpoint!==undefined){checkpoint();}
      const st:fileIo.Stat=await this.io.stat(fd.fd);
      if(checkpoint!==undefined){checkpoint();}
      if(!st.isFile()||st.isSymbolicLink()){throw new SourceChangedError(source.name,stage,'not a regular file');}
      if(st.size.toString()!==source.identity.size){throw new SourceChangedError(source.name,stage,'size changed');}
      if(st.ino.toString()!==source.identity.ino){throw new SourceChangedError(source.name,stage,'identity changed');}
      if(st.mtime!==source.identity.mtimeS){throw new SourceChangedError(source.name,stage,'modification time changed');}
      return handle;
    }catch(e){primary=e as Error;throw e as Error;}
    finally{if(primary!==undefined){await handle.close(primary);}}
  }
}
