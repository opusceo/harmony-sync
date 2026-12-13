import { SandboxAssembly, VerifiedRequests, VerifiedBlock, BlockRequest, FileInfo, decodeIndex, emptyFile, unhex, hex } from '@harmonysync/core';
import { fileIo } from '@kit.CoreFileKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { runAllIntegrityTests } from './IntegrityTests';
import { ASSEMBLY_INDEX, ASSEMBLY_SHA } from './AssemblyFixtures';
function check(ok:boolean,label:string):void{if(!ok){throw new Error(label);}}
async function rejects(p:Promise<void>,reason:string):Promise<void>{
  let got='';try{await p;}catch(e){const err=e as Error;got=err.message;}check(got===reason,'expected '+reason+' got '+got);
}
async function rejectCommit(a:SandboxAssembly,reason:string):Promise<void>{
  let got='';try{await a.commit();}catch(e){const err=e as Error;got=err.message;}check(got===reason,'expected '+reason+' got '+got);
}
async function rejectCreate(root:string,session:string,f:FileInfo,hash:string,reason:string):Promise<void>{
  let got='';try{await SandboxAssembly.create(root,session,'h008-lab',f,hash);}catch(e){const err=e as Error;got=err.message;}check(got===reason,'expected '+reason+' got '+got);
}
function manifest():FileInfo{return decodeIndex(unhex(ASSEMBLY_INDEX),'h008-lab').files[0];}
function payload(i:number):Uint8Array{
  if(i===2){return unhex('48303039342d66696e616c2d626c6f636b');}
  const b=new Uint8Array(131072);for(let n=0;n<b.length;n++){b[n]=i===0?n%256:255-n%256;}return b;
}
class MockBlock implements VerifiedBlock{
  private q:BlockRequest;private b:Uint8Array;
  constructor(q:BlockRequest,b:Uint8Array){this.q=q;this.b=b;}
  request():BlockRequest{return this.q;}
  bytes():Uint8Array{return this.b;}
}
async function block(f:FileInfo,i:number):Promise<VerifiedBlock>{
  const t=new VerifiedRequests('h008-lab');const q=t.issue(f,i);
  const b=await t.accept({id:q.id,data:payload(i),code:0});t.close();return b;
}
async function verifyDisk(path:string):Promise<void>{
  const f=await fileIo.open(path,fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.NOFOLLOW);
  try{
    const st=await fileIo.stat(f.fd);check(st.isFile()&&st.size===262161,'published size');
    const buf=new ArrayBuffer(st.size);let pos=0;
    while(pos<st.size){
      const temp=new ArrayBuffer(Math.min(65536,st.size-pos));
      const n=await fileIo.read(f.fd,temp,{offset:pos});
      check(n>0&&n<=temp.byteLength,'readback');new Uint8Array(buf).set(new Uint8Array(temp,0,n),pos);pos+=n;
    }
    const md=cryptoFramework.createMd('SHA256');await md.update({data:new Uint8Array(buf)});const out=await md.digest();
    check(hex(out.data)===ASSEMBLY_SHA,'published hash');
    const data=new Uint8Array(buf);let p=0;for(let i=0;i<3;i++){const b=payload(i);for(let j=0;j<b.length;j++){if(data[p++]!==b[j]){throw new Error('published bytes');}}}
  }finally{await fileIo.close(f);}
}
export async function runAssemblyTests(root:string):Promise<number>{
  let n=0;const tag='h010-'+Date.now().toString();
  const f=manifest();const one=await block(f,0);const two=await block(f,1);const three=await block(f,2);
  const session=tag+'-ok';const a=await SandboxAssembly.create(root,session,'h008-lab',f,ASSEMBLY_SHA);
  check(!a.complete()&&a.received()===0&&!(await fileIo.access(a.finalPath())),'not published');n++;
  await rejectCreate(root,session,manifest(),ASSEMBLY_SHA,'session exists');n++;
  await rejectCommit(a,'assembly incomplete');n++;
  // Caller mutating its original manifest cannot change transaction identity.
  f.name='different.bin';f.blocks[1].hash[0]^=1;
  await a.add(three);check(a.received()===17&&!a.complete(),'out of order tail');n++;
  await rejects(a.add(three),'duplicate block');n++;
  const wrong=two.request();wrong.name='other.bin';
  await rejects(a.add(new MockBlock(wrong,two.bytes())),'block target mismatch');n++;
  const wrongFolder=two.request();wrongFolder.folder='other';
  await rejects(a.add(new MockBlock(wrongFolder,two.bytes())),'block target mismatch');n++;
  const wrongNo=two.request();wrongNo.blockNo=99;
  await rejects(a.add(new MockBlock(wrongNo,two.bytes())),'block number mismatch');n++;
  const wrongOff=two.request();wrongOff.offset='0';
  await rejects(a.add(new MockBlock(wrongOff,two.bytes())),'block metadata mismatch');n++;
  const wrongHash=two.request();wrongHash.hash[0]^=1;
  await rejects(a.add(new MockBlock(wrongHash,two.bytes())),'block metadata mismatch');n++;
  await rejects(a.add(new MockBlock(two.request(),new Uint8Array(1))),'block metadata mismatch');n++;
  const corrupt=two.bytes();corrupt[500]^=1;
  await rejects(a.add(new MockBlock(two.request(),corrupt)),'assembly block hash mismatch');n++;
  check(a.received()===17&&!a.complete(),'invalid inputs do not advance');n++;
  await a.add(one);check(a.received()===131089&&!a.complete(),'first block');n++;
  await rejectCommit(a,'assembly incomplete');n++;
  await a.add(two);check(a.complete()&&a.received()===262161,'coverage');n++;
  check(!(await fileIo.access(a.finalPath())),'not published before commit');n++;
  const published=await a.commit();check(published===a.finalPath()&&!(await fileIo.access(root+'/'+session+'/.partial')),'rename');n++;
  await verifyDisk(published);n++;
  await rejects(a.add(one),'assembly not open');n++;
  await rejectCommit(a,'assembly not open');n++;
  await rejects(a.abort(),'already committed');n++;
  await fileIo.unlink(published);await fileIo.rmdir(root+'/'+session);
  // Controlled on-disk corruption after all blocks were accepted.
  const badSession=tag+'-tamper';const bad=await SandboxAssembly.create(root,badSession,'h008-lab',manifest(),ASSEMBLY_SHA);
  await bad.add(one);await bad.add(two);await bad.add(three);
  const fd=await fileIo.open(root+'/'+badSession+'/.partial',fileIo.OpenMode.READ_WRITE|fileIo.OpenMode.NOFOLLOW);
  try{const b=new Uint8Array([99]);check(await fileIo.write(fd.fd,b.buffer,{offset:100})===1,'tamper fixture');}finally{await fileIo.close(fd);}
  await rejectCommit(bad,'disk block hash mismatch');n++;
  check(!(await fileIo.access(bad.finalPath())),'corrupt not published');n++;
  await bad.abort();check(!(await fileIo.access(root+'/'+badSession)),'abort tampered');n++;
  const hashSession=tag+'-whole';const wrongWhole=await SandboxAssembly.create(root,hashSession,'h008-lab',manifest(),'0'.repeat(64));
  await wrongWhole.add(one);await wrongWhole.add(two);await wrongWhole.add(three);
  await rejectCommit(wrongWhole,'file hash mismatch');n++;
  await wrongWhole.abort();
  const partialSession=tag+'-partial';const partial=await SandboxAssembly.create(root,partialSession,'h008-lab',manifest(),ASSEMBLY_SHA);
  await partial.add(two);await partial.abort();await partial.abort();
  check(!(await fileIo.access(root+'/'+partialSession)),'partial cleanup');n++;
  await rejects(partial.add(one),'assembly not open');n++;
  const collisionSession=tag+'-collision';const collision=await SandboxAssembly.create(root,collisionSession,'h008-lab',manifest(),ASSEMBLY_SHA);
  await collision.add(one);await collision.add(two);await collision.add(three);
  const existing=await fileIo.open(collision.finalPath(),fileIo.OpenMode.CREATE|fileIo.OpenMode.READ_WRITE);
  try{check(await fileIo.write(existing.fd,'keep')===4,'collision fixture');}finally{await fileIo.close(existing);}
  await rejectCommit(collision,'destination exists');n++;
  const keep=await fileIo.open(collision.finalPath(),fileIo.OpenMode.READ_ONLY);
  try{const b=new ArrayBuffer(4);check(await fileIo.read(keep.fd,b,{offset:0})===4&&hex(new Uint8Array(b))==='6b656570','destination preserved');}finally{await fileIo.close(keep);}
  n++;await fileIo.unlink(collision.finalPath());await collision.abort();
  const invalid=manifest();invalid.name='../bad';
  await rejectCreate(root,tag+'-bad',invalid,ASSEMBLY_SHA,'unsafe path');n++;
  const nested=manifest();nested.name='dir/file';
  await rejectCreate(root,tag+'-nested',nested,ASSEMBLY_SHA,'leaf filename required');n++;
  const deleted=manifest();deleted.deleted=true;
  await rejectCreate(root,tag+'-deleted',deleted,ASSEMBLY_SHA,'file unavailable');n++;
  await rejectCreate(root,'../bad',manifest(),ASSEMBLY_SHA,'invalid session name');n++;
  await rejectCreate(root,tag+'-hash',manifest(),'bad','invalid file hash');n++;
  const zero=emptyFile('empty.bin');const emptySession=tag+'-empty';
  const empty=await SandboxAssembly.create(root,emptySession,'h008-lab',zero,'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  check(empty.complete()&&empty.received()===0,'empty coverage');n++;
  const emptyPath=await empty.commit();check((await fileIo.stat(emptyPath)).size===0,'empty committed');n++;
  await fileIo.unlink(emptyPath);await fileIo.rmdir(root+'/'+emptySession);
  console.info('H0101_DISK PASS file=262161 sha256='+ASSEMBLY_SHA+' empty=0');
  return n;
}
export async function runAllAssemblyTests(root:string):Promise<string>{
  const old=await runAllIntegrityTests();console.info('H0101_REGRESSION '+old);
  return old+' '+(await runAssemblyTests(root)).toString();
}
