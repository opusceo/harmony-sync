import { Hello, Stream, BepFrame, concat, hex, unhex, helloFrame, frame, closeBody, readClose } from '@harmonysync/core';
import { CLIENT_HEX, SERVER_HEX, UNICODE_HEX, LONG_HEX, EMPTY_HEX, CLUSTER_HEX, PING_HEX, CLOSE_HEX } from './BepFixtures';
function check(ok:boolean,label:string):void {if(!ok){throw new Error(label);}}
function fail(fn:()=>void,label:string):void {
  let rejected=false;try{fn();}catch(e){rejected=true;}check(rejected,label);
}
// H013.1b: the reason of a refused frame is part of the contract, so it is asserted, not just the refusal.
function failWith(fn:()=>void,expected:string,label:string):void {
  let message='';try{fn();}catch(e){message=(e as Error).message;}
  check(message===expected,label);
}
function ready():Stream{const s=new Stream();s.push(unhex(EMPTY_HEX));s.nextHello();s.authorize();return s;}
function afterCluster():Stream{const s=ready();s.push(unhex(CLUSTER_HEX));s.nextFrame();return s;}
export function runCodecTests():number{
  let count=0;
  const h:Hello={deviceName:'Harmony Lab',clientName:'harmony-sync',clientVersion:'0.0.1'};
  check(hex(helloFrame(h))===CLIENT_HEX,'client encoding');count++;
  check(hex(helloFrame({deviceName:'Příliš žluťoučký 🐱',clientName:'x',clientVersion:'1.0.0'}))===UNICODE_HEX,'UTF8 encoding');count++;
  check(hex(helloFrame({deviceName:'a'.repeat(130),clientName:'',clientVersion:''}))===LONG_HEX,'multi-byte length');count++;
  check(hex(helloFrame({deviceName:'',clientName:'',clientVersion:''}))===EMPTY_HEX,'defaults');count++;
  check(hex(frame(0,new Uint8Array(0)))===CLUSTER_HEX,'cluster');count++;
  check(hex(frame(6,new Uint8Array(0)))===PING_HEX,'ping');count++;
  check(hex(frame(7,closeBody('test complete')))===CLOSE_HEX,'close');count++;
  const message=unhex(SERVER_HEX);
  for(let i=0;i<=message.length;i++){
    const s=new Stream();s.push(message.slice(0,i));let decoded=s.nextHello();
    if(i<message.length){check(decoded===null,'premature hello');s.push(message.slice(i));decoded=s.nextHello();}
    check(decoded!==null&&decoded.deviceName==='Linux Lab'&&decoded.clientName==='bep-reference','split hello');s.finish();count++;
  }
  const all=unhex(EMPTY_HEX+CLUSTER_HEX+PING_HEX+CLOSE_HEX);
  for(let split=0;split<=all.length;split++){
    const s=new Stream();s.push(all.slice(0,split));let h0=s.nextHello();let got:number[]=[];
    if(h0!==null){s.authorize();let f=s.nextFrame();while(f!==null){got.push(f.messageType);if(f.messageType===7){check(readClose(f.body)==='test complete','close body');}f=s.nextFrame();}}
    s.push(all.slice(split));if(h0===null){h0=s.nextHello();check(h0!==null,'hello after split');s.authorize();}
    let f=s.nextFrame();while(f!==null){got.push(f.messageType);if(f.messageType===7){check(readClose(f.body)==='test complete','close body');}f=s.nextFrame();}
    check(got.join(',')==='0,6,7','fragment/coalesce');s.finish();count++;
  }
  const u=new Stream();u.push(unhex(UNICODE_HEX));const decoded=u.nextHello();check(decoded!==null&&decoded.deviceName==='Příliš žluťoučký 🐱','unicode decode');count++;
  const l=new Stream();l.push(unhex(LONG_HEX));const ld=l.nextHello();check(ld!==null&&ld.deviceName.length===130,'long decode');count++;
  const unknown=new Stream();unknown.push(unhex('2ea7d90b00052096012801'));check(unknown.nextHello()!==null,'skip unknown varints');count++;
  fail(()=>{const s=new Stream();s.push(unhex('00a7d90b0000'));s.nextHello();},'wrong magic');count++;
  fail(()=>{const s=new Stream();s.push(unhex('2ea7d90b8000'));s.nextHello();},'signed length');count++;
  fail(()=>{const s=new Stream();s.push(unhex('2ea7d90b1001'));s.nextHello();},'hello limit');count++;
  fail(()=>{const s=new Stream();s.push(unhex('2ea7d90b00020a80'));s.nextHello();},'truncated varint');count++;
  fail(()=>{const s=new Stream();s.push(unhex('2ea7d90b00030a02ff'));s.nextHello();},'truncated field');count++;
  fail(()=>{const s=new Stream();s.push(unhex('2ea7d90b00030a01ff'));s.nextHello();},'invalid utf8');count++;
  fail(()=>{const s=new Stream();s.push(unhex('2ea7d90b000100'));s.nextHello();},'zero tag');count++;
  fail(()=>{const s=new Stream();s.push(unhex('2ea7d90b00010a'));s.nextHello();},'missing field length');count++;
  fail(()=>{const s=new Stream();s.push(unhex('2ea7d90b00020a'));s.nextHello();s.finish();},'EOF hello');count++;
  fail(()=>{const s=new Stream();s.nextFrame();},'auth gate');count++;
  fail(()=>{const s=ready();s.push(unhex(PING_HEX));s.nextFrame();},'first message');count++;
  fail(()=>{const s=afterCluster();s.push(unhex('8000'));s.nextFrame();},'header limit');count++;
  fail(()=>{const s=afterCluster();s.push(unhex('000080000000'));s.nextFrame();},'signed body length');count++;
  fail(()=>{const s=afterCluster();s.push(unhex('000000010001'));s.nextFrame();},'body limit');count++;
  // H013.1b: an unknown type is skipped inside the session budget (I36) and the session survives it.
  {const s=afterCluster();s.push(unhex('0002080800000000'));const f=s.nextFrame();
   check(f===null&&s.skippedFrames()===1&&s.skippedBytes()===8,'unknown type is skipped');
   s.push(unhex(PING_HEX));const g=s.nextFrame();check(g!==null&&g.messageType===6,'session survives an unknown type');}count++;
  // H013.1b: LZ4 is decoded. A compressed frame that carries no block is still refused, with the decoder reason.
  failWith(()=>{const s=afterCluster();s.push(unhex('00040806100100000000'));s.nextFrame();},'compressed message too short','compressed message too short');count++;
  {const s=afterCluster();s.push(unhex('0004080610010000000700000002200801'));const f=s.nextFrame();
   check(f!==null&&f.messageType===6&&hex(f.body)==='0801','LZ4 decode');}count++;
  fail(()=>{const s=afterCluster();s.push(unhex('00010800000000'));s.nextFrame();},'malformed header');count++;
  fail(()=>{const s=afterCluster();s.push(unhex('00020807000000010a'));const f=s.nextFrame();if(f!==null){readClose(f.body);}},'malformed Close');count++;
  fail(()=>{const s=afterCluster();s.push(unhex(CLOSE_HEX+PING_HEX));s.nextFrame();},'data after Close');count++;
  fail(()=>{const s=afterCluster();s.push(unhex('00020806000000'));s.nextFrame();s.finish();},'truncated frame');count++;
  fail(()=>{const s=new Stream();s.push(new Uint8Array(262145));},'queue cap');count++;
  return count;
}
