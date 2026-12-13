import { VerifiedRequests, VerifiedBlock, FileInfo, decodeIndex, emptyFile, BlockResponse, encodeResponse, decodeResponse, BLOCK_MAX, hex, unhex, frame, Stream } from '@harmonysync/core';
import { FULL } from './IndexFixtures';
import { runAllBlockTests } from './BlockTests';
import { HASH_128K, HASH_16M } from './IntegrityFixtures';
function check(ok:boolean,label:string):void{if(!ok){throw new Error(label);}}
async function rejects(p:Promise<VerifiedBlock>,reason:string):Promise<void>{
  let got='';try{await p;}catch(e){const err=e as Error;got=err.message;}
  check(got===reason,'expected '+reason+' got '+got);
}
function reject(fn:()=>void,reason:string):void{
  let got='';try{fn();}catch(e){const err=e as Error;got=err.message;}
  check(got===reason,'expected '+reason+' got '+got);
}
function file():FileInfo{return decodeIndex(unhex(FULL),'h008-lab').files[0];}
function tracker():VerifiedRequests{return new VerifiedRequests('h008-lab');}
function resp(id:number,data:Uint8Array,code:number=0):BlockResponse{return {id:id,data:data,code:code};}
function xyz():Uint8Array{return new Uint8Array([120,121,122]);}
function patterned(n:number):Uint8Array{
  const a=new Uint8Array(n);const tile=new Uint8Array(256);
  for(let i=0;i<256;i++){tile[i]=i;}
  for(let i=0;i<n;i+=256){a.set(tile.subarray(0,Math.min(256,n-i)),i);}
  return a;
}
function largeFile(n:number,hash:string):FileInfo{
  const f=emptyFile('large.bin');f.size=n.toString();f.blockSize=n;f.blocks.push({offset:'0',size:n,hash:unhex(hash)});return f;
}
export async function runIntegrityTests():Promise<number>{
  let n=0;
  const f=file();const t=tracker();const q=t.issue(f,1);
  const a=await t.accept(resp(q.id,xyz()));
  check(hex(a.bytes())==='78797a'&&a.request().id===q.id&&a.request().offset==='131072'&&a.request().name===f.name,'verified bytes and metadata');n++;
  check(t.count()===0&&t.reservedBytes()===0,'reservation released');n++;
  const copy=a.bytes();copy[0]=0;const meta=a.request();meta.hash[0]=0;meta.name='changed';
  check(hex(a.bytes())==='78797a'&&hex(a.request().hash)===hex(f.blocks[1].hash)&&a.request().name===f.name,'result defensive copies');n++;
  await rejects(t.accept(resp(q.id,xyz())),'unmatched response');n++;
  const q2=t.issue(f,1);await rejects(t.accept(resp(q2.id,new Uint8Array([120,121,123]))),'block hash mismatch');n++;
  check(t.count()===0&&t.reservedBytes()===0,'corruption consumed');n++;
  await rejects(t.accept(resp(q2.id,xyz())),'unmatched response');n++;
  const wrong=file();wrong.blocks[1].hash=new Uint8Array(32);
  const q3=t.issue(wrong,1);await rejects(t.accept(resp(q3.id,xyz())),'block hash mismatch');n++;
  const q4=t.issue(f,1);await rejects(t.accept(resp(q4.id,new Uint8Array([120,121]))),'response length mismatch');n++;
  check(t.count()===1&&t.reservedBytes()===3,'bad size retains pending');n++;
  check(hex((await t.accept(resp(q4.id,xyz()))).bytes())==='78797a','correct response after bad length');n++;
  for(let code=1;code<=3;code++){
    const qerr=t.issue(f,1);await rejects(t.accept(resp(qerr.id,new Uint8Array(0),code)),'remote error '+code.toString());
    check(t.count()===0,'error releases');n++;
  }
  await rejects(t.accept(resp(999,xyz())),'unmatched response');n++;
  const q5=t.issue(f,1);const q6=t.issue(f,1);
  check((await t.accept(resp(q6.id,xyz()))).request().id===q6.id,'out of order');n++;
  check((await t.accept(resp(q5.id,xyz()))).request().id===q5.id,'second out of order');n++;
  const q7=t.issue(f,1);const original=xyz();const promise=t.accept(resp(q7.id,original));
  original[0]=0;q7.hash[0]=0;f.blocks[1].hash[0]=0;
  check(t.count()===1&&t.reservedBytes()===3,'reservation during hash');n++;
  reject(()=>{t.issue(file(),1);},'verification busy');n++;
  await rejects(t.accept(resp(q7.id,xyz())),'verification busy');n++;
  check(hex((await promise).bytes())==='78797a','input and metadata snapshot');n++;
  check(t.count()===0,'reservation after hash');n++;
  const q8=t.issue(file(),1);const cancelPromise=t.accept(resp(q8.id,xyz()));
  check(t.cancel(q8.id)&&!t.cancel(q8.id),'cancel during hash');n++;
  await rejects(cancelPromise,'verification cancelled');n++;
  check(t.count()===0&&t.reservedBytes()===0,'cancel reservation released');n++;
  const q9=t.issue(file(),1);check(t.cancel(q9.id),'cancel pending');n++;
  await rejects(t.accept(resp(q9.id,xyz())),'unmatched response');n++;
  const q10=t.issue(file(),1);const closePromise=t.accept(resp(q10.id,xyz()));t.close();
  await rejects(closePromise,'session closed');n++;
  check(t.count()===0&&t.reservedBytes()===0,'close reservation released');n++;
  reject(()=>{t.issue(file(),1);},'session closed');n++;
  await rejects(t.accept(resp(q10.id,xyz())),'session closed');n++;
  const fresh=tracker();const next=fresh.issue(file(),1);
  check(next.id===1&&hex((await fresh.accept(resp(next.id,xyz()))).bytes())==='78797a','fresh session');n++;
  fresh.close();
  // Full SHA-256 verification after fragmented BEP framing for two block sizes.
  const sizes:number[]=[131072,BLOCK_MAX];const hashes:string[]=[HASH_128K,HASH_16M];
  for(let k=0;k<sizes.length;k++){
    const data=patterned(sizes[k]);const p=tracker();const r=p.issue(largeFile(data.length,hashes[k]),0);
    const wire=frame(4,encodeResponse(resp(r.id,data)));
    const s=new Stream();s.push(unhex('2ea7d90b0000'));s.nextHello();s.authorize();s.push(frame(0,new Uint8Array(0)));s.nextFrame();
    for(let i=0;i<wire.length;i+=65536){s.push(wire.subarray(i,Math.min(wire.length,i+65536)));}
    const msg=s.nextFrame();if(msg===null){throw new Error('missing frame');}
    const result=await p.accept(decodeResponse(msg.body));
    const received=result.bytes();check(received.length===data.length&&hex(result.request().hash)===hashes[k],'large verified');
    let different=0;for(let i=0;i<received.length;i++){different|=received[i]^data[i];}
    check(different===0,'large full byte equality');s.finish();n++;
    const bad=p.issue(largeFile(data.length,hashes[k]),0);data[Math.floor(data.length/2)]^=1;
    await rejects(p.accept(resp(bad.id,data)),'block hash mismatch');n++;
    p.close();
    console.info('H0093_SIZE PASS '+sizes[k].toString()+' bytes');
  }
  return n;
}
export async function runAllIntegrityTests():Promise<string>{
  const prev=runAllBlockTests();console.info('H0093_REGRESSION '+prev);
  return prev+' '+(await runIntegrityTests()).toString();
}
