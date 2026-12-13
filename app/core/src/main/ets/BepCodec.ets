import { util } from '@kit.ArkTS';
import {
  decodeFrame, SessionState, Allocator, FrameResult, typeCap, NO_REQUEST,
  HEADER_MAX as FRAME_HEADER_MAX, BODY_MAX as FRAME_BODY_MAX,
  INDEX_MAX as FRAME_INDEX_MAX, RESPONSE_MAX as FRAME_RESPONSE_MAX
} from './outbound/FrameRules';

export const HELLO_MAX: number = 4096;
// The wire caps have one authority: outbound/FrameRules. These names stay for the existing importers.
export const HEADER_MAX: number = FRAME_HEADER_MAX;
export const BODY_MAX: number = FRAME_BODY_MAX;
const QUEUE_MAX: number = 262144;
export const INDEX_BODY_MAX: number=FRAME_INDEX_MAX;
export const RESPONSE_BODY_MAX:number=FRAME_RESPONSE_MAX;
function bodyLimit(type:number):number{return typeCap(type);}

// A refused frame. The message stays the reason the existing callers match; the category is the class
// (protocol_error, client_limit, ref_laxity) that the log and the telemetry must carry.
export class FrameError extends Error {
  readonly category:string;
  constructor(category:string,reason:string){super(reason);this.category=category;}
}

export interface Hello {
  deviceName: string;
  clientName: string;
  clientVersion: string;
}
export interface BepFrame {
  messageType: number;
  body: Uint8Array;
}
export function concat(a: Uint8Array,b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length+b.length);
  out.set(a,0); out.set(b,a.length); return out;
}
export function hex(a: Uint8Array): string {
  let s=''; for(let i=0;i<a.length;i++){s+=a[i].toString(16).padStart(2,'0');} return s;
}
export function unhex(s: string): Uint8Array {
  if(s.length%2!==0 || !/^[0-9a-f]*$/.test(s)){throw new Error('invalid hex');}
  const out=new Uint8Array(s.length/2);
  for(let i=0;i<out.length;i++){out[i]=parseInt(s.substring(i*2,i*2+2),16);} return out;
}
function u16(a: Uint8Array,p: number): number { return a[p]*256+a[p+1]; }
function u32(a: Uint8Array,p: number): number { return a[p]*16777216+a[p+1]*65536+a[p+2]*256+a[p+3]; }
function varint(n: number): Uint8Array {
  if(!Number.isInteger(n)||n<0||n>4294967295){throw new Error('invalid uint32');}
  const a: number[]=[];
  while(n>=128){a.push(n%128+128);n=Math.floor(n/128);}a.push(n);return new Uint8Array(a);
}
function stringField(tag: number,s: string): Uint8Array {
  if(s===''){return new Uint8Array(0);}
  const v: Uint8Array = new util.TextEncoder().encodeInto(s);
  return concat(concat(varint(tag*8+2),varint(v.length)),v);
}
class Reader {
  private p: number=0;
  private a: Uint8Array;
  constructor(a: Uint8Array){this.a=a;}
  done(): boolean {return this.p===this.a.length;}
  uint32(): number {
    let n=0;let factor=1;
    for(let i=0;i<5;i++){
      if(this.p>=this.a.length){throw new Error('truncated varint');}
      const b=this.a[this.p++];
      if(i===4 && b>15){throw new Error('uint32 overflow');}
      n+=(b%128)*factor;
      if(b<128){return n;}factor*=128;
    } throw new Error('overlong varint');
  }
  take(n:number): Uint8Array {
    if(n<0||n>this.a.length-this.p){throw new Error('truncated field');}
    const b=this.a.slice(this.p,this.p+n);this.p+=n;return b;
  }
  field(): number {
    const t=this.uint32();if(t<8){throw new Error('invalid field number');}return t;
  }
  text(): string {
    const b=this.take(this.uint32());
    if(b.length===0){return '';}
    const decoder=util.TextDecoder.create('utf-8',{fatal:true,ignoreBOM:true});
    const s=decoder.decodeToString(b);
    const check: Uint8Array=new util.TextEncoder().encodeInto(s);
    if(hex(check)!==hex(b)){throw new Error('invalid UTF8');}
    return s;
  }
  skip(wire:number):void {
    if(wire===0){
      for(let i=0;i<10;i++){
        const b=this.take(1)[0];if(i===9&&b>1){throw new Error('varint overflow');}
        if(b<128){return;}
      }throw new Error('overlong varint');
    }else if(wire===1){this.take(8);}
    else if(wire===2){this.take(this.uint32());}
    else if(wire===5){this.take(4);}
    else {throw new Error('unsupported wire type');}
  }
}
export function helloFrame(h: Hello): Uint8Array {
  const payload=concat(concat(stringField(1,h.deviceName),stringField(2,h.clientName)),stringField(3,h.clientVersion));
  if(payload.length>HELLO_MAX){throw new Error('hello too large');}
  const prefix=new Uint8Array([0x2e,0xa7,0xd9,0x0b,Math.floor(payload.length/256),payload.length%256]);
  return concat(prefix,payload);
}
function decodeHello(a: Uint8Array): Hello {
  const r=new Reader(a);const h: Hello={deviceName:'',clientName:'',clientVersion:''};
  while(!r.done()){
    const t=r.field();const field=Math.floor(t/8);const wire=t%8;
    if(field>=1&&field<=3&&wire===2){
      const s=r.text();if(field===1){h.deviceName=s;}else if(field===2){h.clientName=s;}else{h.clientVersion=s;}
    }else{r.skip(wire);}
  }return h;
}
export function frame(type:number,body:Uint8Array):Uint8Array {
  if(!Number.isInteger(type)||type<0||type>7||body.length>bodyLimit(type)){throw new Error('unsupported frame');}
  const h=type===0?new Uint8Array(0):concat(varint(8),varint(type));
  const len=body.length;
  return concat(concat(concat(new Uint8Array([0,h.length]),h),new Uint8Array([Math.floor(len/16777216),Math.floor(len/65536)%256,Math.floor(len/256)%256,len%256])),body);
}
export function closeBody(reason:string):Uint8Array {return stringField(1,reason);}
export function readClose(a:Uint8Array):string {
  const r=new Reader(a);let reason='';
  while(!r.done()){const t=r.field();if(t===10){reason=r.text();}else{r.skip(t%8);}}return reason;
}
export class Stream {
  private storage:Uint8Array=new Uint8Array(0);
  private start:number=0;
  private end:number=0;
  private pending():Uint8Array{return this.storage.subarray(this.start,this.end);}
  private consume(n:number):void{this.start+=n;if(this.start===this.end){this.start=0;this.end=0;this.storage=new Uint8Array(0);}}
  private helloRead:boolean=false;
  private authorized:boolean=false;
  private closed:boolean=false;
  // The decoder state of this session: the first known frame, the skip budget and the response bound.
  private frames:SessionState=new SessionState();
  private expected:number=NO_REQUEST;
  private memory:Allocator=new Allocator();
  push(a:Uint8Array):void {
    if(this.closed&&a.length>0){throw new Error('data after Close');}
    const limit=this.authorized?RESPONSE_BODY_MAX+QUEUE_MAX:QUEUE_MAX;
    const used=this.end-this.start;
    if(a.length>limit-used){throw new Error('queue limit');}
    if(a.length>this.storage.length-this.end){
      const size=Math.min(limit,Math.max(used+a.length,Math.max(4096,this.storage.length*2)));
      const b=new Uint8Array(size);b.set(this.pending());this.storage=b;this.start=0;this.end=used;
    }
    this.storage.set(a,this.end);this.end+=a.length;
  }
  nextHello():Hello|null {
    if(this.helloRead){throw new Error('duplicate Hello');}
    const a=this.pending();
    if(a.length<6){return null;}
    if(u32(a,0)!==0x2ea7d90b){throw new Error('bad Hello magic');}
    const n=u16(a,4);if(n>HELLO_MAX){throw new Error('Hello length limit');}
    if(a.length<6+n){return null;}
    const h=decodeHello(a.slice(6,6+n));
    this.consume(6+n);this.helloRead=true;return h;
  }
  authorize():void {
    if(!this.helloRead){throw new Error('Hello required');}
    this.authorized=true;
  }
  // The bound of the Response this session waits for: the size of the outstanding request plus the frame
  // overhead. Without an outstanding request a compressed Response is unsolicited and refused.
  expectResponse(max:number):void {
    if(!this.authorized){throw new Error('not authorized');}
    if(!Number.isInteger(max)||max<0||max>RESPONSE_BODY_MAX){throw new Error('invalid response bound');}
    this.expected=max;
  }
  expectNoResponse():void{this.expected=NO_REQUEST;}
  skippedFrames():number{return this.frames.skippedFrames;}
  skippedBytes():number{return this.frames.skippedBytes;}
  // The decoder is the single authority of a frame. This loop only consumes what it decided to consume,
  // skips what it skipped and returns what it decoded; a decoded body never aliases the accumulator.
  nextFrame():BepFrame|null {
    if(!this.authorized){throw new Error('not authorized');}
    if(this.closed){if(this.end-this.start>0){throw new Error('data after Close');}return null;}
    while(true){
      const r:FrameResult=decodeFrame(this.pending(),this.frames,this.expected,this.memory);
      if(r.kind==='incomplete'){return null;}
      if(r.kind==='error'){throw new FrameError(r.category,r.reason);}
      const body:Uint8Array=(r.body.buffer===this.storage.buffer)?r.body.slice():r.body;
      this.consume(r.consumed);
      if(r.kind==='skip'){continue;}
      const out:BepFrame={messageType:r.messageType,body:body};
      if(r.messageType===7){this.closed=true;if(this.end-this.start>0){throw new Error('data after Close');}}
      return out;
    }
  }
  finish():void {
    if(!this.helloRead||this.end-this.start!==0){throw new Error('truncated stream');}
  }
}

export function deviceID(hash:Uint8Array):string {
  if(hash.length!==32){throw new Error('device hash length');}
  const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let s='';let acc=0;let bits=0;
  for(let i=0;i<hash.length;i++){
    acc=acc*256+hash[i];bits+=8;
    while(bits>=5){bits-=5;const div=Math.pow(2,bits);s+=alphabet.charAt(Math.floor(acc/div));acc=acc%div;}
  }
  if(bits>0){s+=alphabet.charAt(acc*Math.pow(2,5-bits));}
  let raw='';
  for(let i=0;i<52;i+=13){
    const block=s.substring(i,i+13);let factor=1;let sum=0;
    for(let j=0;j<block.length;j++){const v=alphabet.indexOf(block.charAt(j))*factor;sum+=Math.floor(v/32)+v%32;factor=3-factor;}
    raw+=block+alphabet.charAt((32-sum%32)%32);
  }
  let out='';for(let i=0;i<56;i+=7){if(i>0){out+='-';}out+=raw.substring(i,i+7);}return out;
}
function bytesField(tag:number,b:Uint8Array):Uint8Array {
  return concat(concat(varint(tag*8+2),varint(b.length)),b);
}
export function clusterBody(local:Uint8Array,remote:Uint8Array,folderId:string='h008-lab',localName:string='Harmony H008 Lab',peerName:string='Linux H008 Lab',label:string='H008 Lab'):Uint8Array {
  if(local.length!==32||remote.length!==32||hex(local)===hex(remote)){throw new Error('bad device IDs');}
  const own=concat(bytesField(1,local),concat(stringField(2,localName),new Uint8Array([32,1])));
  const peer=concat(bytesField(1,remote),concat(stringField(2,peerName),new Uint8Array([32,1])));
  let folder=concat(stringField(1,folderId),stringField(2,label));
  folder=concat(folder,new Uint8Array([24,2]));
  folder=concat(concat(folder,bytesField(16,own)),bytesField(16,peer));
  return bytesField(1,folder);
}
// A verdict is a value of its own: the frozen acceptance suite of R018 imports it as a value.
export class ClusterVerdict {
  ok:boolean;
  category:string;
  constructor(ok:boolean,category:string){this.ok=ok;this.category=category;}
}
// R018 AC-F14: role 0/1/2 is informational. Identity, encryption and pause
// checks remain mandatory; Syncthing 2.1.2 omits the former read_only field.
export function checkCluster(body:Uint8Array,local:Uint8Array,remote:Uint8Array,folderId:string):ClusterVerdict {
  const folders:Uint8Array[]=[];
  try{
    const r=new Reader(body);
    while(!r.done()){
      const tag=r.field();
      if(tag===10){folders.push(r.take(r.uint32()));}
      else if(Math.floor(tag/8)===1){return new ClusterVerdict(false,'protocol_error');}
      else{r.skip(tag%8);}
    }
  }catch(e){return new ClusterVerdict(false,'protocol_error');}
  let id='';let mode=0;let stopped=0;let encrypted=false;const devices:string[]=[];
  if(folders.length===1){
    try{
      const f=new Reader(folders[0]);
      while(!f.done()){
        const tag=f.field();
        if(tag===10){id=f.text();}
        else if(tag===24){mode=f.uint32();}
        else if(tag===56){stopped=f.uint32();}
        else if(tag===130){
          const d=new Reader(f.take(f.uint32()));let dh='';
          while(!d.done()){
            const key=d.field();
            if(key===10){
              const digest=d.take(d.uint32());
              if(digest.length!==32||dh!==''){return new ClusterVerdict(false,'protocol_error');}
              dh=hex(digest);
            }else if(key===82){if(d.take(d.uint32()).length>0){encrypted=true;}}
            else{d.skip(key%8);}
          }
          if(dh===''||devices.indexOf(dh)>=0){return new ClusterVerdict(false,'protocol_error');}
          devices.push(dh);
        }else{f.skip(tag%8);}
      }
    }catch(e){return new ClusterVerdict(false,'protocol_error');}
  }
  if(folders.length!==1||id!==folderId){return new ClusterVerdict(false,'identity');}
  if(mode===3||encrypted){return new ClusterVerdict(false,'unsupported_encrypted');}
  if(stopped!==0){return new ClusterVerdict(false,'peer_paused');}
  if(devices.length!==2||devices.indexOf(hex(local))<0||devices.indexOf(hex(remote))<0||hex(local)===hex(remote)){
    return new ClusterVerdict(false,'identity');
  }
  return new ClusterVerdict(true,'');
}
export function verifyCluster(body:Uint8Array,local:Uint8Array,remote:Uint8Array,folderId:string='h008-lab'):void {
  const verdict=checkCluster(body,local,remote,folderId);
  if(!verdict.ok){throw new Error('unexpected cluster configuration: '+verdict.category);}
}
