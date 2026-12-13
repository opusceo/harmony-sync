import { util } from '@kit.ArkTS';
import { hex } from './BepCodec';

export const INDEX_LIMIT: number=2097152;
const WORD: number=4294967296;
const MAX_FILES: number=4096;
const MAX_BLOCKS: number=8192;
const MAX_COUNTERS: number=1024;
const MAX_TEXT: number=4096;
const EMPTY_HASH: string='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

interface Words { hi:number; lo:number; }
export interface Counter { id:string; value:string; }
export interface BlockInfo { offset:string; size:number; hash:Uint8Array; }
export interface FileInfo {
  name:string; type:number; size:string; permissions:number;
  modifiedS:string; modifiedNs:number; modifiedBy:string;
  deleted:boolean; invalid:boolean; noPermissions:boolean;
  version:Counter[]; sequence:string; blockSize:number;
  blocks:BlockInfo[]; symlinkTarget:string;
  // AC-ENC: FileInfo.encrypted (field 19) and FileInfo.encryption_trailer_size (field 1003). An entry that
  // carries either is counted and never transferable; both survive an encode/decode round trip, so a
  // snapshot can never launder an encrypted entry into an ordinary one.
  encrypted:Uint8Array; encryptionTrailerSize:number;
}
export interface FileIndex { folder:string; files:FileInfo[]; }

function words(hi:number,lo:number):Words {return {hi:hi,lo:lo};}
function negate(v:Words):Words {
  const lo=(WORD-v.lo)%WORD;
  return words((WORD-1-v.hi+(lo===0?1:0))%WORD,lo);
}
function parseDecimal(s:string,signed:boolean):Words {
  const neg=s.startsWith('-');
  const digits=neg?s.substring(1):s;
  if(!/^(0|[1-9][0-9]{0,19})$/.test(digits)||neg&&(!signed||digits==='0')){throw new Error('invalid integer');}
  let hi=0;let lo=0;
  for(let i=0;i<digits.length;i++){
    const t=lo*10+digits.charCodeAt(i)-48;
    hi=hi*10+Math.floor(t/WORD);lo=t%WORD;
    if(hi>=WORD){throw new Error('uint64 overflow');}
  }
  if(signed&&(hi>2147483648||hi===2147483648&&(!neg||lo!==0))){throw new Error('int64 overflow');}
  return neg?negate(words(hi,lo)):words(hi,lo);
}
function decimal(v:Words,signed:boolean):string {
  const neg=signed&&v.hi>=2147483648;
  const n=neg?negate(v):v;let hi=n.hi;let lo=n.lo;let s='';
  do{
    const remainder=hi%10*WORD+lo;
    s=(remainder%10).toString()+s;
    hi=Math.floor(hi/10);lo=Math.floor(remainder/10);
  }while(hi!==0||lo!==0);
  return neg?'-'+s:s;
}
function encoded(v:Words):Uint8Array {
  let hi=v.hi;let lo=v.lo;const out:number[]=[];
  while(hi!==0||lo>=128){
    out.push(lo%128+128);
    lo=Math.floor(lo/128)+(hi%128)*(WORD/128);hi=Math.floor(hi/128);
  }
  out.push(lo);return new Uint8Array(out);
}
function vu(n:number):Uint8Array {
  if(!Number.isInteger(n)||n<0||n>=WORD){throw new Error('uint32 overflow');}
  return encoded(words(0,n));
}
export class Reader {
  private p:number=0;
  private a:Uint8Array;
  constructor(a:Uint8Array){this.a=a;}
  done():boolean{return this.p===this.a.length;}
  take(n:number):Uint8Array {
    if(!Number.isInteger(n)||n<0||n>this.a.length-this.p){throw new Error('truncated field');}
    const out=this.a.slice(this.p,this.p+n);this.p+=n;return out;
  }
  word():Words {
    const digits:number[]=[];
    for(let i=0;i<10;i++){
      if(this.p>=this.a.length){throw new Error('truncated varint');}
      const b=this.a[this.p++];
      if(i===9&&b>1){throw new Error('uint64 overflow');}
      digits.push(b%128);
      if(b<128){
        let hi=0;let lo=0;
        for(let j=digits.length-1;j>=0;j--){
          const t=lo*128+digits[j];hi=hi*128+Math.floor(t/WORD);lo=t%WORD;
        }
        return words(hi,lo);
      }
    }
    throw new Error('uint64 overflow');
  }
  uint():number{const v=this.word();if(v.hi!==0){throw new Error('uint32 overflow');}return v.lo;}
  int64():string{return decimal(this.word(),true);}
  uint64():string{return decimal(this.word(),false);}
  bool():boolean{const v=this.word();return v.hi!==0||v.lo!==0;}
  tag():number{const n=this.uint();if(n<8){throw new Error('invalid field number');}return n;}
  bytes():Uint8Array{return this.take(this.uint());}
  text():string{
    const len=this.uint();if(len>MAX_TEXT){throw new Error('text limit');}
    const b=this.take(len);if(b.length===0){return '';}
    const s=util.TextDecoder.create('utf-8',{fatal:true,ignoreBOM:true}).decodeToString(b);
    if(hex(new util.TextEncoder().encodeInto(s))!==hex(b)){throw new Error('invalid UTF8');}
    return s;
  }
  skip(w:number):void{
    if(w===0){this.word();}else if(w===1){this.take(8);}else if(w===2){this.take(this.uint());}else if(w===5){this.take(4);}else{throw new Error('unsupported wire type');}
  }
}
export class Writer {
  private chunks:Uint8Array[]=[];
  private length:number=0;
  private limit:number;
  constructor(limit:number=INDEX_LIMIT){this.limit=limit;}
  private add(a:Uint8Array):void{
    if(a.length>this.limit-this.length){throw new Error('index byte limit');}
    this.chunks.push(a);this.length+=a.length;
  }
  integer(tag:number,s:string,signed:boolean=false):void{
    const v=parseDecimal(s,signed);
    if(v.hi===0&&v.lo===0){return;}
    this.add(vu(tag*8));this.add(encoded(v));
  }
  number(tag:number,n:number):void{
    if(!Number.isInteger(n)||n<0||n>=WORD){throw new Error('uint32 overflow');}
    this.integer(tag,n.toString());
  }
  bytes(tag:number,b:Uint8Array):void{
    if(b.length===0){return;}
    this.add(vu(tag*8+2));this.add(vu(b.length));this.add(b);
  }
  text(tag:number,s:string):void{
    if(s===''){return;}
    if(s.length>MAX_TEXT){throw new Error('text limit');}
    const b=new util.TextEncoder().encodeInto(s);if(b.length>MAX_TEXT){throw new Error('text limit');}
    this.bytes(tag,b);
  }
  finish():Uint8Array {
    const a=new Uint8Array(this.length);let p=0;
    for(let i=0;i<this.chunks.length;i++){a.set(this.chunks[i],p);p+=this.chunks[i].length;}
    return a;
  }
}
export function emptyFile(name:string):FileInfo {
  return {name:name,type:0,size:'0',permissions:0,modifiedS:'0',modifiedNs:0,modifiedBy:'0',
    deleted:false,invalid:false,noPermissions:false,version:[],sequence:'0',blockSize:0,blocks:[],symlinkTarget:'',
    encrypted:new Uint8Array(0),encryptionTrailerSize:0};
}
function nonnegative(s:string):void {
  const w=parseDecimal(s,true);if(w.hi>=2147483648){throw new Error('negative size or sequence');}
}
export function validPath(s:string):void {
  if(s===''||s.startsWith('/')||s.indexOf('\\')>=0||s.indexOf('\u0000')>=0||s.normalize('NFC')!==s||/^[A-Za-z]:/.test(s)){
    throw new Error('unsafe path');
  }
  const parts=s.split('/');
  for(let i=0;i<parts.length;i++){if(parts[i]===''||parts[i]==='.'||parts[i]==='..'){throw new Error('unsafe path');}}
}
function validateFile(f:FileInfo):void {
  validPath(f.name);
  if(f.type!==0&&f.type!==1&&f.type!==4){throw new Error('unsupported file type');}
  nonnegative(f.size);nonnegative(f.sequence);parseDecimal(f.modifiedS,true);parseDecimal(f.modifiedBy,false);
  if(!Number.isInteger(f.permissions)||f.permissions<0||f.permissions>=WORD){throw new Error('invalid permissions');}
  // Syncthing v1.27.2 emits 0 for no_permissions symlink metadata.
  // Never apply link permissions or materialize symlinks. Regular file rule stays strict.
  if(f.noPermissions&&f.permissions!==438&&!(f.type===4&&f.permissions===0)){throw new Error('invalid no_permissions');}
  if(!Number.isInteger(f.modifiedNs)||f.modifiedNs<0||f.modifiedNs>999999999){throw new Error('invalid nanoseconds');}
  if(f.version.length>MAX_COUNTERS){throw new Error('counter limit');}
  const ids=new Set<string>();
  for(let i=0;i<f.version.length;i++){
    const c=f.version[i];parseDecimal(c.id,false);parseDecimal(c.value,false);
    if(ids.has(c.id)){throw new Error('duplicate counter');}ids.add(c.id);
  }
  const blockSize=f.blockSize===0?131072:f.blockSize;
  if(![131072,262144,524288,1048576,2097152,4194304,8388608,16777216].includes(blockSize)){throw new Error('invalid block size');}
  if(f.blocks.length>MAX_BLOCKS){throw new Error('block limit');}
  if(f.type!==0){
    if(f.size!=='0'||f.blocks.length!==0){throw new Error('non-file data');}
  }
  if(f.type!==4&&f.symlinkTarget!==''){throw new Error('unexpected symlink target');}
  if(f.deleted&&f.blocks.length!==0){throw new Error('deleted has blocks');}
  if(f.type!==0||f.deleted){return;}
  if(f.invalid&&f.blocks.length===0){return;}
  let offset=0;
  for(let i=0;i<f.blocks.length;i++){
    const b=f.blocks[i];nonnegative(b.offset);
    if(b.offset!==offset.toString()){throw new Error('noncontiguous blocks');}
    if(b.hash.length!==32){throw new Error('invalid block hash');}
    if(!Number.isInteger(b.size)||b.size<0||b.size>blockSize){throw new Error('invalid block length');}
    if(b.size===0&&(f.blocks.length!==1||f.size!=='0'||hex(b.hash)!==EMPTY_HASH)){throw new Error('invalid empty block');}
    if(i<f.blocks.length-1&&b.size!==blockSize){throw new Error('short nonfinal block');}
    offset+=b.size;
  }
  if(f.size!==offset.toString()){throw new Error('file size mismatch');}
}
function validateIndex(index:FileIndex):void {
  if(index.folder===''||index.folder.indexOf('\u0000')>=0){throw new Error('invalid folder');}
  if(index.files.length>MAX_FILES){throw new Error('file limit');}
  const names=new Set<string>();
  for(let i=0;i<index.files.length;i++){
    const f=index.files[i];validateFile(f);if(names.has(f.name)){throw new Error('duplicate file');}names.add(f.name);
  }
}
function encodeCounter(c:Counter):Uint8Array {
  const w=new Writer();w.integer(1,c.id);w.integer(2,c.value);return w.finish();
}
function encodeVector(v:Counter[]):Uint8Array {
  const w=new Writer();
  for(let i=0;i<v.length;i++){
    const b=encodeCounter(v[i]);
    if(b.length===0){throw new Error('empty counter unsupported');}w.bytes(1,b);
  }
  return w.finish();
}
function encodeBlock(b:BlockInfo):Uint8Array {
  const w=new Writer();w.integer(1,b.offset,true);w.number(2,b.size);w.bytes(3,b.hash);return w.finish();
}
function encodeFile(f:FileInfo):Uint8Array {
  const w=new Writer();
  w.text(1,f.name);w.number(2,f.type);w.integer(3,f.size,true);w.number(4,f.permissions);
  w.integer(5,f.modifiedS,true);w.number(6,f.deleted?1:0);w.number(7,f.invalid?1:0);w.number(8,f.noPermissions?1:0);
  w.bytes(9,encodeVector(f.version));w.integer(10,f.sequence,true);w.number(11,f.modifiedNs);
  w.integer(12,f.modifiedBy);w.number(13,f.blockSize);
  for(let i=0;i<f.blocks.length;i++){w.bytes(16,encodeBlock(f.blocks[i]));}
  w.text(17,f.symlinkTarget);w.bytes(19,f.encrypted);w.number(1003,f.encryptionTrailerSize);return w.finish();
}
export function encodeIndex(index:FileIndex):Uint8Array {
  validateIndex(index);
  const w=new Writer();w.text(1,index.folder);for(let i=0;i<index.files.length;i++){w.bytes(2,encodeFile(index.files[i]));}
  return w.finish();
}
function readCounter(a:Uint8Array):Counter {
  const r=new Reader(a);const c:Counter={id:'0',value:'0'};
  while(!r.done()){const t=r.tag();if(t===8){c.id=r.uint64();}else if(t===16){c.value=r.uint64();}else{r.skip(t%8);}}return c;
}
function readVector(a:Uint8Array,into:Counter[]):void {
  const r=new Reader(a);
  while(!r.done()){const t=r.tag();if(t===10){if(into.length>=MAX_COUNTERS){throw new Error('counter limit');}into.push(readCounter(r.bytes()));}else{r.skip(t%8);}}
}
function readBlock(a:Uint8Array):BlockInfo {
  const r=new Reader(a);const b:BlockInfo={offset:'0',size:0,hash:new Uint8Array(0)};
  while(!r.done()){const t=r.tag();if(t===8){b.offset=r.int64();}else if(t===16){b.size=r.uint();}else if(t===26){b.hash=r.bytes();}else{r.skip(t%8);}}return b;
}
function readFile(a:Uint8Array):FileInfo {
  const r=new Reader(a);const f=emptyFile('');
  while(!r.done()){
    const t=r.tag();
    switch(t){
      case 10:f.name=r.text();break;
      case 16:f.type=r.uint();break;
      case 24:f.size=r.int64();break;
      case 32:f.permissions=r.uint();break;
      case 40:f.modifiedS=r.int64();break;
      case 48:f.deleted=r.bool();break;
      case 56:f.invalid=r.bool();break;
      case 64:f.noPermissions=r.bool();break;
      case 74:readVector(r.bytes(),f.version);break;
      case 80:f.sequence=r.int64();break;
      case 88:f.modifiedNs=r.uint();break;
      case 96:f.modifiedBy=r.uint64();break;
      case 104:f.blockSize=r.uint();break;
      case 130:if(f.blocks.length>=MAX_BLOCKS){throw new Error('block limit');}f.blocks.push(readBlock(r.bytes()));break;
      case 138:f.symlinkTarget=r.text();break;
      // AC-ENC: a repeated field never clears a marker. An entry that carries FileInfo.encrypted on the wire
      // stays marked whatever a later occurrence says, so the decoder keeps the strongest occurrence.
      case 154:{const b=r.bytes();if(b.length>f.encrypted.length){f.encrypted=b;}break;}
      case 8024:{const n=r.uint();if(n>f.encryptionTrailerSize){f.encryptionTrailerSize=n;}break;}
      default:r.skip(t%8);
    }
  }return f;
}
/**
 * AC-ENC: the single production predicate of transferability. An entry with a non-empty FileInfo.encrypted
 * or a non-zero encryption_trailer_size is never transferable, whatever else it looks like. The predicate
 * is total and fail-closed (F9): an entry whose markers cannot be read is not transferable and never throws,
 * so no caller can mistake an unreadable marker for an ordinary entry or for an unknown state.
 */
export function transferable(f:FileInfo):boolean {
  const encrypted:Uint8Array|undefined=f.encrypted;
  const trailer:number|undefined=f.encryptionTrailerSize;
  return encrypted instanceof Uint8Array && encrypted.length===0 && trailer===0;
}

/** Result of scanIndex: the counts of the frozen R018 AC-ENC contract. */
export class IndexScan {
  ok:boolean=false; category:string=''; files:number=0; supported:number=0; encrypted:number=0;
}

/**
 * AC-ENC: counts the entries of an Index body. This is IndexCodec.decodeIndex and nothing else: no second
 * decoder, no second reader. A body that is damaged is protocol_error, a body of another folder is
 * identity; both report zero entries, because nothing of it may be used.
 */
export function scanIndex(body:Uint8Array,expectedFolder:string):IndexScan {
  const s:IndexScan=new IndexScan();
  let index:FileIndex;
  try{index=decodeIndex(body,expectedFolder);}
  catch(e){
    const m:string=(e as Error).message;
    s.category=(m==='unexpected folder'||m==='invalid folder')?'identity':'protocol_error';
    return s;
  }
  s.files=index.files.length;
  for(let i=0;i<index.files.length;i++){if(!transferable(index.files[i])){s.encrypted++;}}
  s.supported=s.files-s.encrypted;s.ok=true;
  return s;
}

export function decodeIndex(a:Uint8Array,expectedFolder:string):FileIndex {
  if(a.length>INDEX_LIMIT){throw new Error('index byte limit');}
  const r=new Reader(a);const result:FileIndex={folder:'',files:[]};
  while(!r.done()){
    const t=r.tag();
    if(t===10){result.folder=r.text();}
    else if(t===18){if(result.files.length>=MAX_FILES){throw new Error('file limit');}result.files.push(readFile(r.bytes()));}
    else{r.skip(t%8);}
  }
  validateIndex(result);
  if(result.folder!==expectedFolder){throw new Error('unexpected folder');}
  return result;
}
