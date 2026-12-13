import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { BlockInfo } from '../IndexCodec';
import { SourceHandle, SourceReadError } from './ContentReader';

export const DEFAULT_READ_CHUNK:number=1048576;

/** What a streamed pass reads from. The source handle of the reading path and the staging views implement it. */
export interface BlockSource {
  readonly sourceName:string;
  readAt(offset:number,buffer:ArrayBuffer):Promise<number>;
}

export interface HashPassOptions {
  checkpoint?:()=>void;
  /** Progress observer, awaited after each finished block. It never changes what is read. */
  onBlock?:(index:number)=>Promise<void>;
}
export interface HashPassResult {blocks:BlockInfo[];bytesRead:string;readCalls:number;}

function sameHash(a:Uint8Array,b:Uint8Array):boolean{
  if(a.length!==32||b.length!==32){return false;}
  let diff:number=0;
  for(let i=0;i<32;i++){diff|=a[i]^b[i];}
  return diff===0;
}
/**
 * Streamed SHA-256 of the real bytes, one digest per block. Memory stays bounded by one
 * read buffer plus the collected 32-byte block hashes; no block content is retained.
 */
export class BlockHasher {
  private blockSize:number;
  private chunk:number;
  constructor(blockSize:number,readChunk?:number){
    if(!Number.isSafeInteger(blockSize)||blockSize<=0){throw new Error('invalid block size');}
    if(readChunk!==undefined&&(!Number.isSafeInteger(readChunk)||readChunk<=0)){throw new Error('invalid read chunk');}
    this.blockSize=blockSize;
    this.chunk=readChunk!==undefined?Math.min(readChunk,blockSize):Math.min(DEFAULT_READ_CHUNK,blockSize);
  }
  get blockSizeBytes():number{return this.blockSize;}
  get readChunkBytes():number{return this.chunk;}
  async hashPass(handle:BlockSource,size:string,options?:HashPassOptions):Promise<HashPassResult>{
    const total:number=Number(size);
    if(!Number.isSafeInteger(total)||total<0){throw new Error('invalid source size');}
    const blocks:BlockInfo[]=[];
    let offset:number=0;
    let calls:number=0;
    if(total===0){return {blocks:blocks,bytesRead:'0',readCalls:0};}
    const buffer:ArrayBuffer=new ArrayBuffer(this.chunk);
    while(offset<total){
      if(options!==undefined&&options.checkpoint!==undefined){options.checkpoint();}
      const want:number=Math.min(this.blockSize,total-offset);
      const md=cryptoFramework.createMd('SHA256');
      let done:number=0;
      while(done<want){
        const need:number=Math.min(this.chunk,want-done);
        const target:ArrayBuffer=need===buffer.byteLength?buffer:new ArrayBuffer(need);
        if(options!==undefined&&options.checkpoint!==undefined){options.checkpoint();}
        const n:number=await handle.readAt(offset+done,target);
        if(options!==undefined&&options.checkpoint!==undefined){options.checkpoint();}
        calls++;
        // 0 means end of file; the source must still hold the bytes the identity promised.
        if(n===0){
          throw new SourceReadError(handle.sourceName,'read','unexpected end of file at '+(offset+done).toString());
        }
        await md.update({data:new Uint8Array(target,0,n)});
        if(options!==undefined&&options.checkpoint!==undefined){options.checkpoint();}
        done+=n;
      }
      if(options!==undefined&&options.checkpoint!==undefined){options.checkpoint();}
      const digest=await md.digest();
      if(options!==undefined&&options.checkpoint!==undefined){options.checkpoint();}
      const hash:Uint8Array=new Uint8Array(digest.data);
      if(hash.length!==32){throw new Error('invalid block digest length');}
      const block:BlockInfo={offset:offset.toString(),size:want,hash:hash};
      blocks.push(block);
      offset+=want;
      if(options!==undefined&&options.onBlock!==undefined){await options.onBlock(blocks.length-1);}
    }
    return {blocks:blocks,bytesRead:offset.toString(),readCalls:calls};
  }
  /** Independent second pass against the first one. Any difference is a source change. */
  static verify(first:BlockInfo[],second:BlockInfo[]):void{
    if(first.length!==second.length){throw new Error('block count changed between passes');}
    for(let i=0;i<first.length;i++){
      if(first[i].offset!==second[i].offset||first[i].size!==second[i].size){
        throw new Error('block layout changed between passes');
      }
      if(!sameHash(first[i].hash,second[i].hash)){
        throw new Error('block hash changed between passes at block '+i.toString());
      }
    }
  }
}
