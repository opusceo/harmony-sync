import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { BlockRequest, BlockResponse, PendingRequests, MatchedBlock } from './BlockCodec';
import { FileInfo } from './IndexCodec';

// A result owns its verified snapshot; callers receive copies, not aliases.
export interface VerifiedBlock {
  request():BlockRequest;
  bytes():Uint8Array;
}
function copyRequest(q:BlockRequest):BlockRequest{
  return {id:q.id,folder:q.folder,name:q.name,offset:q.offset,size:q.size,hash:q.hash.slice(),fromTemporary:q.fromTemporary,blockNo:q.blockNo};
}
class VerifiedSnapshot implements VerifiedBlock {
  private metadata:BlockRequest;
  private content:Uint8Array;
  constructor(q:BlockRequest,data:Uint8Array){this.metadata=copyRequest(q);this.content=data;}
  request():BlockRequest{return copyRequest(this.metadata);}
  bytes():Uint8Array{return this.content.slice();}
}
async function sha256(data:Uint8Array):Promise<Uint8Array>{
  const md=cryptoFramework.createMd('SHA256');
  await md.update({data:data});
  const digest=await md.digest();
  return digest.data;
}
function equal(a:Uint8Array,b:Uint8Array):boolean{
  if(a.length!==32||b.length!==32){return false;}
  let diff=0;for(let i=0;i<32;i++){diff|=a[i]^b[i];}return diff===0;
}
// One tracker per authenticated connection. No output before integrity verification.
// Hash jobs serialized; no new issue/accept while verifying, so the existing
// 4-request/32 MiB logical reservation is retained throughout verification.
export class VerifiedRequests {
  private pending:PendingRequests;
  private closed:boolean=false;
  private verifyingId:number=0;
  private verifyingSize:number=0;
  private discarded:boolean=false;
  constructor(folder:string){this.pending=new PendingRequests(folder);}
  count():number{return this.pending.count()+(this.verifyingId===0?0:1);}
  reservedBytes():number{return this.pending.reservedBytes()+this.verifyingSize;}
  issue(file:FileInfo,blockNo:number):BlockRequest{
    if(this.closed){throw new Error('session closed');}
    if(this.verifyingId!==0){throw new Error('verification busy');}
    return this.pending.issue(file,blockNo);
  }
  cancel(id:number):boolean{
    if(this.closed){return false;}
    if(this.verifyingId===id&&id!==0){
      if(this.discarded){return false;}
      this.discarded=true;return true;
    }
    return this.pending.cancel(id);
  }
  async accept(response:BlockResponse):Promise<VerifiedBlock>{
    if(this.closed){throw new Error('session closed');}
    if(this.verifyingId!==0){throw new Error('verification busy');}
    const matched:MatchedBlock=this.pending.accept(response);
    if(matched.response.code!==0){throw new Error('remote error '+matched.response.code.toString());}
    // Snapshot synchronously, before yielding to the async crypto API.
    const snapshot=matched.response.data.slice();
    const q=matched.request;
    this.verifyingId=q.id;this.verifyingSize=q.size;this.discarded=false;
    try{
      const digest=await sha256(snapshot);
      if(this.closed){throw new Error('session closed');}
      if(this.discarded){throw new Error('verification cancelled');}
      if(!equal(digest,q.hash)){throw new Error('block hash mismatch');}
      return new VerifiedSnapshot(q,snapshot);
    }finally{
      this.verifyingId=0;this.verifyingSize=0;this.discarded=false;
    }
  }
  close():void{this.closed=true;this.discarded=true;this.pending.close();}
}

// Local data has no network request ID. It is checked against the new manifest,
// not the old catalog claim; assembly independently verifies it again.
export async function verifyLocalBlock(folder:string,file:FileInfo,index:number,data:Uint8Array):Promise<VerifiedBlock>{
  if(file.type!==0||file.invalid||file.deleted||!Number.isInteger(index)||index<0||index>=file.blocks.length){throw new Error('invalid local block');}
  const b=file.blocks[index];const snapshot=data.slice();
  if(b.size===0||snapshot.length!==b.size||!equal(await sha256(snapshot),b.hash)){throw new Error('reuse block hash mismatch');}
  const q:BlockRequest={id:0,folder:folder,name:file.name,offset:b.offset,size:b.size,hash:b.hash.slice(),fromTemporary:false,blockNo:index};
  return new VerifiedSnapshot(q,snapshot);
}
