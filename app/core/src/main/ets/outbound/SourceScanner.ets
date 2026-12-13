import { fileIo } from '@kit.CoreFileKit';
import { FsBoundary } from '../FsBoundary';
import { emptyFile, encodeIndex, validPath } from '../IndexCodec';
import { SandboxAuthorization } from './SandboxAuthorization';

// Local conservative envelope of the outbound reading path. It never exceeds the
// limits of the existing manifest module; the manifest remains the authority.
export const MAX_SOURCE_FILES:number=1000;
export const MAX_SOURCE_BLOCKS:number=8192;
export const MAX_SOURCE_BYTES:number=4294967296;
export const DEFAULT_BLOCK_SIZE:number=131072;

/** grantId is the caller's grant identity; kind is 'sandbox' (own path) or 'uri' (platform URI grant). */
export interface SourceGrant {grantId:string;kind:string;}
export interface SourceCandidate {
  itemKey:string;name:string;kind:string;sourceUri:string;
  grant:SourceGrant;versionJson:string;sequence:string;
}
/** Identity available on this platform: inode, size and whole-second mtime. There is no ctime and no device id. */
export interface SourceIdentity {ino:string;size:string;mtimeS:number;}
export interface SourceDescriptor {
  itemKey:string;name:string;kind:string;sourceUri:string;
  /** What may be opened and re-checked: the canonical path of a sandbox source, or the URI of a URI source. */
  location:string;grant:SourceGrant;
  versionJson:string;sequence:string;size:string;mtimeMs:number;
  identity:SourceIdentity;blockSize:number;blockCount:number;
}
export class UnsupportedSourceError extends Error {
  readonly sourceName:string;
  readonly reason:string;
  constructor(sourceName:string,reason:string){
    super('unsupported source '+sourceName+': '+reason);
    this.sourceName=sourceName;this.reason=reason;
  }
}
function requireText(value:string,label:string):void{
  if(typeof value!=='string'||value.length===0||value.length>4096){throw new Error('invalid '+label);}
}
/**
 * The authoritative block-size rule stays in IndexCodec. This fails closed through the
 * production encoder instead of repeating the allowed set here.
 */
export function assertBlockSize(blockSize:number):void{
  if(!Number.isSafeInteger(blockSize)||blockSize<=0){throw new Error('invalid block size');}
  const sample=emptyFile('a');
  sample.blockSize=blockSize;
  encodeIndex({folder:'block-size-check',files:[sample]});
}
/** Identifies real sources and collects the metadata the manifest needs. No descriptor is opened here. */
export class SourceScanner {
  private io:FsBoundary;
  private authorization:SandboxAuthorization;
  constructor(authorization:SandboxAuthorization,io?:FsBoundary){
    this.authorization=authorization;
    this.io=io!==undefined?io:new FsBoundary();
  }
  async scan(candidates:SourceCandidate[],blockSize:number,checkpoint?:()=>void):Promise<SourceDescriptor[]>{
    if(!Array.isArray(candidates)||candidates.length>MAX_SOURCE_FILES){throw new Error('source count limit');}
    assertBlockSize(blockSize);
    const names:Set<string>=new Set<string>();
    const keys:Set<string>=new Set<string>();
    const result:SourceDescriptor[]=[];
    let blocks:number=0;
    for(const candidate of candidates){
      if(checkpoint!==undefined){checkpoint();}
      requireText(candidate.itemKey,'item identity');
      requireText(candidate.name,'name');
      requireText(candidate.sourceUri,'source location');
      requireText(candidate.versionJson,'version vector');
      requireText(candidate.sequence,'sequence');
      if(candidate.grant===undefined){throw new UnsupportedSourceError(candidate.name,'missing grant');}
      requireText(candidate.grant.grantId,'grant ID');
      if(candidate.grant.kind!=='sandbox'&&candidate.grant.kind!=='uri'){
        throw new UnsupportedSourceError(candidate.name,'unsupported grant kind');
      }
      // 'document' requires staging metadata and is therefore out of this reading path.
      if(candidate.kind!=='file'&&candidate.kind!=='media'){
        throw new UnsupportedSourceError(candidate.name,'unsupported source kind');
      }
      validPath(candidate.name);
      if(names.has(candidate.name)||keys.has(candidate.itemKey)){
        throw new UnsupportedSourceError(candidate.name,'duplicate source identity');
      }
      names.add(candidate.name);keys.add(candidate.itemKey);
      // The grant kind authorizes nothing by itself, and an unverified URI grant is not an authorized
      // source either. Both kinds go through the same authorization point, and it runs before any metadata
      // of the source is collected: no lstat, no size, no identity of an unauthorized location.
      let location:string='';
      try{location=await this.authorization.assertGrant(candidate.grant.kind,candidate.sourceUri,'scan',false,checkpoint);}
      catch(e){if(checkpoint!==undefined){checkpoint();}throw new UnsupportedSourceError(candidate.name,'source not authorized: '+(e as Error).message);}
      if(checkpoint!==undefined){checkpoint();}
      let st:fileIo.Stat|undefined=undefined;
      try{st=await this.io.lstat(location);}
      catch(e){throw new UnsupportedSourceError(candidate.name,'source not accessible: '+(e as Error).message);}
      if(checkpoint!==undefined){checkpoint();}
      if(st===undefined){throw new UnsupportedSourceError(candidate.name,'source not accessible');}
      if(!st.isFile()||st.isSymbolicLink()){throw new UnsupportedSourceError(candidate.name,'not a regular file');}
      if(!Number.isSafeInteger(st.size)||st.size<0||st.size>MAX_SOURCE_BYTES){
        throw new UnsupportedSourceError(candidate.name,'file size limit');
      }
      if(!Number.isSafeInteger(st.mtime)||st.mtime<0){
        throw new UnsupportedSourceError(candidate.name,'invalid modification time');
      }
      const count:number=st.size===0?0:Math.ceil(st.size/blockSize);
      blocks+=count;
      if(blocks>MAX_SOURCE_BLOCKS){throw new UnsupportedSourceError(candidate.name,'block count limit');}
      const identity:SourceIdentity={ino:st.ino.toString(),size:st.size.toString(),mtimeS:st.mtime};
      // mtime is whole seconds on this platform, so mtimeMs carries no sub-second part.
      const descriptor:SourceDescriptor={
        itemKey:candidate.itemKey,name:candidate.name,kind:candidate.kind,sourceUri:candidate.sourceUri,
        location:location,
        grant:{grantId:candidate.grant.grantId,kind:candidate.grant.kind},
        versionJson:candidate.versionJson,sequence:candidate.sequence,
        size:identity.size,mtimeMs:st.mtime*1000,identity:identity,blockSize:blockSize,blockCount:count};
      result.push(descriptor);
    }
    return result;
  }
}
