import { util } from '@kit.ArkTS';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { BlockInfo, Counter, FileIndex, FileInfo, emptyFile, encodeIndex } from '../IndexCodec';

export interface ManifestFile {
  itemKey:string; name:string; kind:string; size:string; blockSize:number;
  blocks:BlockInfo[]; mtimeMs:number; versionJson:string; sequence:string;
  deleted:boolean; origin:string; stagedSha256:string; grantId:string;
}
export interface ManifestGeneration {
  generationId:string; epoch:number; folderId:string; state:string;
  serveMode:string; files:ManifestFile[];
}
interface CanonicalBlock { offset:string; size:number; hash:string; }
interface CanonicalFile {
  itemKey:string; name:string; kind:string; size:string; blockSize:number;
  blocks:CanonicalBlock[]; version:Counter[]; sequence:string;
  origin:string; stagedSha256:string; grantId:string;
}
const MAX_FILES:number=1000;
const MAX_BLOCKS:number=8192;
const MAX_METADATA:number=2097152;
const MAX_FILE_SIZE:number=4294967296;

function text(value:string,label:string,max:number=4096):void {
  if(typeof value!=='string'||value.length===0||value.length>max||
    new util.TextEncoder().encodeInto(value).length>max){throw new Error('invalid '+label);}
}
function compare(a:string,b:string):number {return a<b?-1:a>b?1:0;}
function decimalCompare(a:string,b:string):number {
  return a.length===b.length?compare(a,b):a.length-b.length;
}
function uint64(value:string):void {
  if(typeof value!=='string'||! /^(0|[1-9][0-9]{0,19})$/.test(value)||
    decimalCompare(value,'18446744073709551615')>0){throw new Error('invalid version vector integer');}
}
function versions(raw:string):Counter[] {
  if(typeof raw!=='string'||raw.length>65536){throw new Error('invalid version vector');}
  const parsed=JSON.parse(raw) as Counter[];
  if(!Array.isArray(parsed)||parsed.length===0||parsed.length>1024){throw new Error('empty or excessive version vector');}
  const result:Counter[]=[];
  for(const counter of parsed){
    if(!counter){throw new Error('invalid version vector');}
    uint64(counter.id);uint64(counter.value);
    result.push({id:counter.id,value:counter.value});
  }
  result.sort((a:Counter,b:Counter):number=>decimalCompare(a.id,b.id));
  for(let i=1;i<result.length;i++){
    if(result[i-1].id===result[i].id){throw new Error('duplicate version vector identity');}
  }
  return result;
}
function copyBlocks(blocks:BlockInfo[]):BlockInfo[] {
  return blocks.map((block:BlockInfo):BlockInfo=>({
    offset:block.offset,size:block.size,hash:block.hash.slice()
  }));
}
function copyFile(file:ManifestFile):ManifestFile {
  return {itemKey:file.itemKey,name:file.name,kind:file.kind,size:file.size,
    blockSize:file.blockSize,blocks:copyBlocks(file.blocks),mtimeMs:file.mtimeMs,
    versionJson:file.versionJson,sequence:file.sequence,deleted:false,
    origin:file.origin,stagedSha256:file.stagedSha256,grantId:file.grantId};
}
/**
 * The wire fields of an index entry that the outbound schema records in no column. A recorded row is
 * rebuilt with exactly these values, so the single place that decides them is this module.
 */
export const WIRE_TYPE:number=0;
export const WIRE_INVALID:boolean=false;
export const WIRE_NO_PERMISSIONS:boolean=true;
const WIRE_PERMISSIONS:number=438;

function wireFile(file:ManifestFile):FileInfo {
  const result=emptyFile(file.name);
  result.type=WIRE_TYPE;result.invalid=WIRE_INVALID;
  result.size=file.size;result.blockSize=file.blockSize;result.blocks=copyBlocks(file.blocks);
  result.version=versions(file.versionJson);result.sequence=file.sequence;
  result.modifiedS=modifiedSOf(file.mtimeMs);result.modifiedNs=modifiedNsOf(file.mtimeMs);
  result.permissions=WIRE_PERMISSIONS;result.noPermissions=WIRE_NO_PERMISSIONS;
  return result;
}
function modifiedSOf(mtimeMs:number):string {return Math.floor(mtimeMs/1000).toString();}
function modifiedNsOf(mtimeMs:number):number {const seconds=Math.floor(mtimeMs/1000);return (mtimeMs-seconds*1000)*1000000;}
/** The one mapping of a manifest file onto an index entry. Nothing else derives wire metadata. */
export function wireFileOf(file:ManifestFile):FileInfo {return wireFile(file);}
/**
 * H013.2 P2: the content of an index entry that a version stands for: every wire field this module publishes except the version
 * and the sequence (name, type, size, block size, modification time, permissions, validity, deletion, every block). Two entries
 * with the same text are the same entry for the peer; any difference needs a new version. The text is hashed by the catalog.
 */
export function versionContentText(name:string,size:string,blockSize:number,modifiedS:string,modifiedNs:number,
  blocks:BlockInfo[]):string {
  let out:string='p2-content-1\n'+JSON.stringify(name)+'\n'+size+'\n'+blockSize.toString()+'\n'+modifiedS+'\n'+
    modifiedNs.toString()+'\n'+WIRE_TYPE.toString()+'\n'+WIRE_PERMISSIONS.toString()+'\n'+(WIRE_NO_PERMISSIONS?'1':'0')+'\n'+
    (WIRE_INVALID?'1':'0')+'\n0\n';
  for(const block of blocks){out+=block.offset+':'+block.size.toString()+':'+hex(block.hash)+'\n';}
  return out;
}
/** The version content text of a manifest file (versionJson and sequence are not part of it). */
export function versionContentOfFile(file:ManifestFile):string {
  return versionContentText(file.name,file.size,file.blockSize,modifiedSOf(file.mtimeMs),modifiedNsOf(file.mtimeMs),file.blocks);
}
function hex(bytes:Uint8Array):string {
  let result='';
  for(const byte of bytes){result+=byte.toString(16).padStart(2,'0');}
  return result;
}
function canonicalFile(file:ManifestFile):CanonicalFile {
  return {itemKey:file.itemKey,name:file.name,kind:file.kind,size:file.size,
    blockSize:file.blockSize,blocks:file.blocks.map((block:BlockInfo):CanonicalBlock=>({
      offset:block.offset,size:block.size,hash:hex(block.hash)
    })),version:versions(file.versionJson),sequence:file.sequence,origin:file.origin,
    stagedSha256:file.stagedSha256,grantId:file.grantId};
}

/** Metadata snapshot only: callers must separately prove source/staging IO and grant validity. */
export class Manifest {
  private snapshot:ManifestFile[];
  private id:string;
  private generation:string;
  private generationEpoch:number;
  private folder:string;
  private mode:string;
  private representation:string;
  private constructor(files:ManifestFile[],generation:ManifestGeneration,canonical:string,digest:string){
    this.snapshot=files;this.id=digest;this.generation=generation.generationId;
    this.generationEpoch=generation.epoch;this.folder=generation.folderId;
    this.mode=generation.serveMode;this.representation=canonical;
  }
  get digest():string{return this.id;}
  get manifestId():string{return this.id;}
  get generationId():string{return this.generation;}
  get epoch():number{return this.generationEpoch;}
  get folderId():string{return this.folder;}
  get serveMode():string{return this.mode;}
  get canonical():string{return this.representation;}
  get files():ManifestFile[]{return this.snapshot.map(copyFile);}
  toFileIndex():FileIndex {return {folder:this.folder,files:this.snapshot.map(wireFile)};}

  static async fromGeneration(input:ManifestGeneration,checkpoint?:()=>void):Promise<Manifest> {
    if(input.state!=='closed'){throw new Error('generation not closed');}
    text(input.generationId,'generation ID');text(input.folderId,'folder ID');
    if(!Number.isSafeInteger(input.epoch)||input.epoch<1){throw new Error('invalid epoch');}
    if(input.serveMode!=='staging'&&input.serveMode!=='reverify'){throw new Error('invalid serve mode');}
    if(!Array.isArray(input.files)||input.files.length>MAX_FILES){throw new Error('file count limit');}
    const generation:ManifestGeneration={generationId:input.generationId,epoch:input.epoch,
      folderId:input.folderId,state:'closed',serveMode:input.serveMode,files:[]};
    const files:ManifestFile[]=[];const names:Set<string>=new Set();const keys:Set<string>=new Set();
    let blockCount=0;
    for(const source of input.files){
      text(source.itemKey,'item identity');text(source.name,'name');text(source.grantId,'grant ID');
      if(names.has(source.name)||keys.has(source.itemKey)){throw new Error('duplicate file identity');}
      names.add(source.name);keys.add(source.itemKey);
      if(source.deleted!==false){throw new Error('deleted entries are forbidden');}
      if(source.kind!=='file'&&source.kind!=='document'&&source.kind!=='media'){throw new Error('invalid source kind');}
      if(source.kind==='document'&&generation.serveMode!=='staging'){throw new Error('document requires staging');}
      if(generation.serveMode==='staging'){
        if(source.origin!=='staging'||! /^[0-9a-f]{64}$/.test(source.stagedSha256)){throw new Error('invalid staging metadata');}
      }else if(source.origin!=='source'||source.stagedSha256!==''){throw new Error('invalid reverify metadata');}
      if(typeof source.size!=='string'||! /^(0|[1-9][0-9]{0,9})$/.test(source.size)||
        Number(source.size)>MAX_FILE_SIZE){throw new Error('file size limit');}
      if(!Number.isSafeInteger(source.mtimeMs)){throw new Error('invalid mtime');}
      if(!Array.isArray(source.blocks)){throw new Error('invalid blocks');}
      blockCount+=source.blocks.length;
      if(blockCount>MAX_BLOCKS){throw new Error('block count limit');}
      if(source.size==='0'&&source.blocks.length!==0){throw new Error('zero file must have zero blocks');}
      for(const block of source.blocks){
        if(!(block.hash instanceof Uint8Array)||block.hash.length!==32){throw new Error('invalid block hash');}
      }
      const file=copyFile(source);
      file.versionJson=JSON.stringify(versions(source.versionJson));
      files.push(file);
    }
    files.sort((a:ManifestFile,b:ManifestFile):number=>compare(a.name,b.name));
    // Reuse the production path, integer and contiguous block-span validation.
    encodeIndex({folder:generation.folderId,files:files.map(wireFile)});
    let canonical='{"generationId":'+JSON.stringify(generation.generationId)+
      ',"epoch":'+generation.epoch.toString()+',"folderId":'+JSON.stringify(generation.folderId)+
      ',"serveMode":'+JSON.stringify(generation.serveMode)+',"files":[';
    let bytes=new util.TextEncoder().encodeInto(canonical).length+2;
    const parts:string[]=[];
    for(const file of files){
      const part=JSON.stringify(canonicalFile(file));
      bytes+=new util.TextEncoder().encodeInto(part).length+(parts.length>0?1:0);
      if(bytes>MAX_METADATA){throw new Error('manifest metadata limit');}
      parts.push(part);
    }
    canonical+=parts.join(',')+']}';
    // Everything above snapshots caller-owned values before the first await.
    if(checkpoint!==undefined){checkpoint();}
    const hash=cryptoFramework.createMd('SHA256');
    await hash.update({data:new util.TextEncoder().encodeInto(canonical)});
    if(checkpoint!==undefined){checkpoint();}
    const digest=hex((await hash.digest()).data);
    if(checkpoint!==undefined){checkpoint();}
    return new Manifest(files,generation,canonical,digest);
  }
}
export class ManifestBuilder {
  async build(generation:ManifestGeneration,checkpoint?:()=>void):Promise<Manifest>{
    return Manifest.fromGeneration(generation,checkpoint);
  }
}
