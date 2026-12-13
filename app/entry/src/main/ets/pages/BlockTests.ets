import { encodeRequest, decodeRequest, encodeResponse, decodeResponse, BlockRequest, BlockResponse, PendingRequests, BLOCK_MAX, decodeIndex, emptyFile, FileInfo, hex, unhex, frame, Stream, RESPONSE_BODY_MAX } from '@harmonysync/core';
import { REQUEST, BOUNDARY, RESPONSE, ERROR, DEFAULT_ID } from './BlockFixtures';
import { FULL } from './IndexFixtures';
import { runAllIndexTests } from './IndexTests';
function check(ok:boolean,label:string):void {if(!ok){throw new Error(label);}}
function reject(fn:()=>void,reason:string):void {let got='';try{fn();}catch(e){const err=e as Error;got=err.message;}check(got===reason,'expected '+reason+' got '+got);}
function req():BlockRequest{return decodeRequest(unhex(REQUEST),'h008-lab');}
function resp(id:number,size:number=3,code:number=0):BlockResponse{return {id:id,data:new Uint8Array(size),code:code};}
function file():FileInfo{return decodeIndex(unhex(FULL),'h008-lab').files[0];}
function stream():Stream{const s=new Stream();s.push(unhex('2ea7d90b0000'));s.nextHello();s.authorize();s.push(frame(0,new Uint8Array(0)));s.nextFrame();return s;}
export function runBlockTests():number{
  let n=0;
  for(const v of [REQUEST,BOUNDARY]){check(hex(encodeRequest(decodeRequest(unhex(v),'h008-lab')))===v,'request reference');n++;}
  for(const v of [RESPONSE,ERROR,DEFAULT_ID]){check(hex(encodeResponse(decodeResponse(unhex(v))))===v,'response reference');n++;}
  const b=decodeRequest(unhex(BOUNDARY),'h008-lab');
  check(b.id=== -2147483648&&b.offset==='9223372036854775806'&&b.blockNo===2147483647&&b.fromTemporary,'exact boundary');n++;
  check(req().name==='docs/Příliš 🐱.bin'&&req().offset==='131072'&&req().hash.length===32,'request fields');n++;
  reject(()=>{decodeRequest(unhex(REQUEST),'other');},'unexpected folder');n++;
  reject(()=>{const q=req();q.name='../escape';encodeRequest(q);},'unsafe path');n++;
  reject(()=>{const q=req();q.folder='';encodeRequest(q);},'invalid folder');n++;
  reject(()=>{const q=req();q.id=2147483648;encodeRequest(q);},'int32 range');n++;
  reject(()=>{const q=req();q.offset='-1';encodeRequest(q);},'invalid offset');n++;
  reject(()=>{const q=req();q.offset='9223372036854775807';encodeRequest(q);},'offset overflow');n++;
  reject(()=>{const q=req();q.size=0;encodeRequest(q);},'block length limit');n++;
  reject(()=>{const q=req();q.size=BLOCK_MAX+1;encodeRequest(q);},'block length limit');n++;
  reject(()=>{const q=req();q.blockNo=-1;encodeRequest(q);},'invalid block number');n++;
  reject(()=>{const q=req();q.hash=new Uint8Array(31);encodeRequest(q);},'invalid request hash');n++;
  reject(()=>{decodeRequest(unhex(REQUEST+'80'),'h008-lab');},'truncated varint');n++;
  reject(()=>{decodeResponse(unhex('1204ff'));},'truncated field');n++;
  reject(()=>{decodeResponse(unhex('088080808008120178'));},'int32 range');n++;
  reject(()=>{decodeResponse(unhex('18ffffffffffffffffff01'));},'unknown response code');n++;
  reject(()=>{decodeResponse(unhex('1804'));},'unknown response code');n++;
  reject(()=>{decodeResponse(unhex(''));},'response data/code mismatch');n++;
  reject(()=>{decodeResponse(unhex('1201781801'));},'response data/code mismatch');n++;
  reject(()=>{encodeResponse(resp(1,BLOCK_MAX+1));},'block length limit');n++;
  reject(()=>{decodeResponse(new Uint8Array(RESPONSE_BODY_MAX+1));},'response byte limit');n++;
  check(hex(encodeResponse(decodeResponse(unhex(RESPONSE+'20ffffffffffffffffff01'))))===RESPONSE,'unknown field');n++;
  const p=new PendingRequests('h008-lab');const f=file();const q1=p.issue(f,0);const q2=p.issue(f,1);
  check(q1.id===1&&q2.id===2&&p.count()===2&&p.reservedBytes()===131075,'allocate');n++;
  q2.hash[0]=0;
  const m=p.accept(resp(q2.id));check(m.request.hash[0]===f.blocks[1].hash[0]&&p.count()===1,'out of order and copy');n++;
  reject(()=>{p.accept(resp(q2.id));},'unmatched response');n++;
  reject(()=>{p.accept(resp(999));},'unmatched response');n++;
  reject(()=>{p.accept(resp(q1.id));},'response length mismatch');n++;
  check(p.count()===1&&p.reservedBytes()===131072,'invalid response retains pending');n++;
  check(p.accept(resp(q1.id,0,2)).response.code===2&&p.count()===0,'error matched');n++;
  const q3=p.issue(f,1);check(p.cancel(q3.id)&&!p.cancel(q3.id),'cancel');n++;
  reject(()=>{p.accept(resp(q3.id));},'unmatched response');n++;
  const q4=p.issue(f,1);check(q4.id===4,'no reuse');n++;
  p.issue(f,1);p.issue(f,1);p.issue(f,1);reject(()=>{p.issue(f,1);},'pending limit');n++;
  p.close();check(p.count()===0&&p.reservedBytes()===0,'close clears');n++;
  reject(()=>{p.issue(f,1);},'session closed');n++;
  reject(()=>{p.accept(resp(q4.id));},'session closed');n++;
  const p2=new PendingRequests('h008-lab');const f2=file();f2.deleted=true;
  reject(()=>{p2.issue(f2,0);},'file unavailable');n++;
  reject(()=>{p2.issue(f,2);},'invalid block number');n++;
  const large=emptyFile('large');large.blocks.push({offset:'0',size:BLOCK_MAX,hash:new Uint8Array(32)});
  p2.issue(large,0);p2.issue(large,0);reject(()=>{p2.issue(large,0);},'pending limit');n++;p2.close();
  // Large response including full 16 MiB payload, segmented into 64 KiB chunks.
  for(const size of [131072,16777216]){
    const data=new Uint8Array(size);data[0]=7;data[size-1]=193;
    const wire=frame(4,encodeResponse({id:42,data:data,code:0}));
    const s=stream();
    for(let i=0;i<wire.length;i+=65536){s.push(wire.subarray(i,Math.min(wire.length,i+65536)));if(i+65536<wire.length){check(s.nextFrame()===null,'partial frame');}}
    const m=s.nextFrame();check(m!==null&&m.messageType===4,'response frame');
    if(m===null){throw new Error('missing response');}
    const r=decodeResponse(m.body);check(r.id===42&&r.data.length===size&&r.data[0]===7&&r.data[size-1]===193,'large data');s.finish();n++;
  }
  reject(()=>{frame(4,new Uint8Array(RESPONSE_BODY_MAX+1));},'unsupported frame');n++;
  reject(()=>{const s=stream();s.push(unhex('0002080401000041'));s.nextFrame();},'body length limit');n++;
  const s=stream();s.push(frame(3,encodeRequest(req())));const requestFrame=s.nextFrame();check(requestFrame!==null&&requestFrame.messageType===3,'request frame');n++;
  return n;
}
export function runAllBlockTests():string{
  const prev=runAllIndexTests();console.info('H0092_REGRESSION '+prev);
  return prev+' '+runBlockTests().toString();
}
