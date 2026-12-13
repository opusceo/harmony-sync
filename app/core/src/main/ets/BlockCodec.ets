import { Reader, Writer, validPath, FileInfo } from './IndexCodec';
import { RESPONSE_BODY_MAX } from './BepCodec';

export const BLOCK_MAX:number=16777216;
export interface BlockRequest {
  id:number; folder:string; name:string; offset:string; size:number;
  hash:Uint8Array; fromTemporary:boolean; blockNo:number;
}
export interface BlockResponse {id:number; data:Uint8Array; code:number;}
export interface MatchedBlock {request:BlockRequest; response:BlockResponse;}

function i32(n:number):void {
  if(!Number.isInteger(n)||n< -2147483648||n>2147483647){throw new Error('int32 range');}
}
function readI32(r:Reader):number {const n=Number(r.int64());i32(n);return n;}
function span(offset:string,size:number):void {
  if(!/^(0|[1-9][0-9]{0,18})$/.test(offset)){throw new Error('invalid offset');}
  // Subtract size from INT64_MAX using decimal digits, without Number rounding.
  const digits='9223372036854775807';let carry=size;let bound='';
  for(let i=digits.length-1;i>=0;i--){
    let v=digits.charCodeAt(i)-48-carry%10;carry=Math.floor(carry/10);
    if(v<0){v+=10;carry++;}
    bound=v.toString()+bound;
  }
  if(offset.length>bound.length||(offset.length===bound.length&&offset>bound)){throw new Error('offset overflow');}
}
function validateRequest(q:BlockRequest):void {
  i32(q.id);i32(q.blockNo);
  if(q.folder===''||q.folder.indexOf('\u0000')>=0){throw new Error('invalid folder');}
  validPath(q.name);
  if(!Number.isInteger(q.size)||q.size<1||q.size>BLOCK_MAX){throw new Error('block length limit');}
  if(q.blockNo<0){throw new Error('invalid block number');}
  if(q.hash.length!==0&&q.hash.length!==32){throw new Error('invalid request hash');}
  span(q.offset,q.size);
}
function validateResponse(q:BlockResponse):void {
  i32(q.id);
  if(!Number.isInteger(q.code)||q.code<0||q.code>3){throw new Error('unknown response code');}
  if(q.data.length>BLOCK_MAX){throw new Error('block length limit');}
  if(q.code===0&&q.data.length===0||q.code!==0&&q.data.length!==0){throw new Error('response data/code mismatch');}
}
export function encodeRequest(q:BlockRequest):Uint8Array{
  validateRequest(q);const w=new Writer();
  w.integer(1,q.id.toString(),true);w.text(2,q.folder);w.text(3,q.name);w.integer(4,q.offset,true);
  w.number(5,q.size);w.bytes(6,q.hash);w.number(7,q.fromTemporary?1:0);w.number(9,q.blockNo);
  return w.finish();
}
export function decodeRequest(a:Uint8Array,folder:string):BlockRequest{
  if(a.length>65536){throw new Error('request byte limit');}
  const r=new Reader(a);const q:BlockRequest={id:0,folder:'',name:'',offset:'0',size:0,hash:new Uint8Array(0),fromTemporary:false,blockNo:0};
  while(!r.done()){
    const t=r.tag();
    switch(t){
      case 8:q.id=readI32(r);break;case 18:q.folder=r.text();break;case 26:q.name=r.text();break;
      case 32:q.offset=r.int64();break;case 40:q.size=readI32(r);break;
      case 50:q.hash=r.bytes();break;case 56:q.fromTemporary=r.bool();break;
      case 72:q.blockNo=readI32(r);break;default:r.skip(t%8);
    }
  }
  validateRequest(q);if(q.folder!==folder){throw new Error('unexpected folder');}return q;
}
export function encodeResponse(q:BlockResponse):Uint8Array{
  validateResponse(q);const w=new Writer(RESPONSE_BODY_MAX);
  w.integer(1,q.id.toString(),true);w.bytes(2,q.data);w.number(3,q.code);return w.finish();
}
export function decodeResponse(a:Uint8Array):BlockResponse{
  if(a.length>RESPONSE_BODY_MAX){throw new Error('response byte limit');}
  const r=new Reader(a);const q:BlockResponse={id:0,data:new Uint8Array(0),code:0};
  while(!r.done()){
    const t=r.tag();if(t===8){q.id=readI32(r);}else if(t===18){q.data=r.bytes();}else if(t===24){q.code=readI32(r);}else{r.skip(t%8);}
  }
  validateResponse(q);return q;
}
function copyRequest(q:BlockRequest):BlockRequest{
  return {id:q.id,folder:q.folder,name:q.name,offset:q.offset,size:q.size,hash:q.hash.slice(),fromTemporary:q.fromTemporary,blockNo:q.blockNo};
}
// One instance per authenticated connection; positive IDs never reused in that connection.
export class PendingRequests {
  private nextId:number=1;
  private active:Map<number,BlockRequest>=new Map<number,BlockRequest>();
  private bytes:number=0;
  private closed:boolean=false;
  private folder:string;
  constructor(folder:string){if(folder===''){throw new Error('invalid folder');}this.folder=folder;}
  count():number{return this.active.size;}
  reservedBytes():number{return this.bytes;}
  issue(file:FileInfo,blockNo:number):BlockRequest {
    if(this.closed){throw new Error('session closed');}
    if(file.type!==0||file.deleted||file.invalid){throw new Error('file unavailable');}
    if(!Number.isInteger(blockNo)||blockNo<0||blockNo>=file.blocks.length){throw new Error('invalid block number');}
    const b=file.blocks[blockNo];
    if(b.hash.length!==32){throw new Error('invalid request hash');}
    if(this.active.size>=4||this.bytes+b.size>33554432){throw new Error('pending limit');}
    if(this.nextId>2147483647){throw new Error('request id exhausted');}
    const q:BlockRequest={id:this.nextId,folder:this.folder,name:file.name,offset:b.offset,size:b.size,hash:b.hash.slice(),fromTemporary:false,blockNo:blockNo};
    validateRequest(q);this.nextId++;this.active.set(q.id,copyRequest(q));this.bytes+=q.size;return q;
  }
  cancel(id:number):boolean {
    const q=this.active.get(id);if(q===undefined){return false;}this.active.delete(id);this.bytes-=q.size;return true;
  }
  accept(r:BlockResponse):MatchedBlock{
    if(this.closed){throw new Error('session closed');}
    validateResponse(r);const q=this.active.get(r.id);
    if(q===undefined){throw new Error('unmatched response');}
    if(r.code===0&&r.data.length!==q.size){throw new Error('response length mismatch');}
    this.cancel(r.id);return {request:copyRequest(q),response:r};
  }
  close():void {this.active.clear();this.bytes=0;this.closed=true;}
}
