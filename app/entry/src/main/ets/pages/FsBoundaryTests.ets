import { SandboxAssembly, emptyFile, FileInfo, unhex, verifyLocalBlock, LifecycleLease, FsBoundary, FsUncertainError, LiveCatalog, CatalogIntent, RecoveryReport, FileIndex } from '@harmonysync/core';
import { LabFsBoundary, LabLiveCatalog } from './LabBridge';
import { common } from '@kit.AbilityKit';
import { fileIo } from '@kit.CoreFileKit';
const FOLDER:string='h011a052-lab';
const ABC:string='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
function check(ok:boolean,label:string):void{if(!ok){throw new Error(label);}}
function fixture():FileInfo{
  const f=emptyFile('test.bin');f.size='3';f.blockSize=131072;f.sequence='1';
  f.blocks.push({offset:'0',size:3,hash:unhex(ABC)});return f;
}
export async function runFsRed(ctx:common.UIAbilityContext):Promise<void>{
  const root=ctx.filesDir+'/h011-a052-redroot-'+Date.now().toString();await fileIo.mkdir(root);const tag='h011-a052-red';
  const lease=await LifecycleLease.acquire(root);
  let unsafe=false;
  try{
    const f=fixture();
    const a=await SandboxAssembly.create(root,tag,FOLDER,f,ABC,false,'a'.repeat(64));
    // Controlled fixture change: a real missing-file open error during add.
    // Move, do not delete, the fixture partial to keep evidence.
    await fileIo.rename(root+'/'+tag+'/.partial',root+'/'+tag+'-held');
    let addRejected=false;
    try{await a.add(await verifyLocalBlock(FOLDER,f,0,unhex('616263')));}catch(e){addRejected=true;console.info('H011A052_NATIVE_OPEN_REJECT '+(e as Error).message);}
    check(addRejected,'native add must fail');
    let abortRejected=false;
    try{await a.abort();}catch(e){abortRejected=true;}
    check(abortRejected,'RED: unproven filesystem outcome allowed abort');unsafe=true;
    check(await fileIo.access(root+'/'+tag+'/.hs-owner'),'ownership evidence removed');
    console.info('H011A052_RED_CHECK PASS');
  }finally{await lease.finish(unsafe);}
}
export async function probeDirSync(ctx:common.UIAbilityContext):Promise<void>{
  const dir=ctx.filesDir+'/h011-a052-dirprobe-'+Date.now().toString();
  await fileIo.mkdir(dir);
  const fd=await fileIo.open(dir,fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.DIR|fileIo.OpenMode.NOFOLLOW);
  try{check((await fileIo.stat(fd.fd)).isDirectory(),'directory fd');await fileIo.fsync(fd.fd);}
  finally{await fileIo.close(fd);}
  console.info('H011A052_DIRSYNC PASS');
}

class Fault {
  private stage:string;private after:boolean;private skip:number;
  armed:boolean=false;fired:number=0;
  constructor(stage:string,after:boolean,skip:number=0){this.stage=stage;this.after=after;this.skip=skip;}
  fire(stage:string,after:boolean):void{
    if(!this.armed||stage!==this.stage||after!==this.after||this.fired!==0){return;}
    if(this.skip>0){this.skip--;return;}
    this.fired++;throw new Error('injected '+stage+(after?' after':' before'));
  }
}
interface Case {stage:string;after:boolean;action:string;skip:number;final:boolean;partialSize:number;}
function cases():Case[]{
  return [
    {stage:'write',after:false,action:'add',skip:0,final:false,partialSize:0},
    {stage:'write',after:true,action:'add',skip:0,final:false,partialSize:3},
    {stage:'close',after:false,action:'add',skip:1,final:false,partialSize:3},
    {stage:'close',after:true,action:'add',skip:1,final:false,partialSize:3},
    {stage:'read',after:false,action:'commit',skip:1,final:false,partialSize:3},
    {stage:'fsync',after:false,action:'commit',skip:0,final:false,partialSize:3},
    {stage:'fsync',after:true,action:'commit',skip:0,final:false,partialSize:3},
    {stage:'rename',after:false,action:'commit',skip:0,final:false,partialSize:3},
    {stage:'rename',after:true,action:'commit',skip:0,final:true,partialSize:-1},
    {stage:'directory-fsync',after:false,action:'commit',skip:0,final:true,partialSize:-1},
    {stage:'directory-fsync',after:true,action:'commit',skip:0,final:true,partialSize:-1},
    {stage:'unlink',after:false,action:'abort',skip:0,final:false,partialSize:3},
    {stage:'unlink',after:true,action:'abort',skip:0,final:false,partialSize:-1},
    {stage:'rmdir',after:false,action:'abort',skip:0,final:false,partialSize:-1},
    {stage:'rmdir',after:true,action:'abort',skip:0,final:false,partialSize:-1}
  ];
}
async function byteProof(path:string):Promise<void>{
  const fd=await fileIo.open(path,fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.NOFOLLOW);
  try{const b=new ArrayBuffer(3);check((await fileIo.stat(fd.fd)).size===3&&await fileIo.read(fd.fd,b,{offset:0})===3,'fixture size');const u=new Uint8Array(b);check(u[0]===97&&u[1]===98&&u[2]===99,'fixture bytes');}finally{await fileIo.close(fd);}
}
async function runCase(root:string,c:Case,i:number):Promise<number>{
  const dir=root+'/h011-a052-case-'+i.toString();
  await fileIo.mkdir(dir);
  const lease=await LifecycleLease.acquire(dir);
  const fault=new Fault(c.stage,c.after,c.skip);
  const io=new LabFsBoundary((stage:string,after:boolean)=>{fault.fire(stage,after);});
  const f=fixture();const block=await verifyLocalBlock(FOLDER,f,0,unhex('616263'));
  const tx='h011-a052-fixture';const base=dir+'/'+tx;
  const a=await SandboxAssembly.create(dir,tx,FOLDER,f,ABC,false,'b'.repeat(64),io);
  if(c.action!=='add'){await a.add(block);}
  fault.armed=true;
  let rejected=false;let stage='';
  try{if(c.action==='add'){await a.add(block);}else if(c.action==='commit'){await a.commit();}else{await a.abort();}}
  catch(e){rejected=e instanceof FsUncertainError;stage=rejected?(e as FsUncertainError).stage:(e as Error).message;}
  check(rejected&&fault.fired===1&&stage===c.stage,'typed fault '+c.stage+' '+stage);
  check(a.isUncertain(),'assembly not quarantined');
  let denied=false;try{await a.abort();}catch(e){denied=true;}check(denied,'abort after uncertainty');
  check(await fileIo.access(a.finalPath())===c.final,'final existence '+c.stage);
  if(c.final){await byteProof(a.finalPath());}
  const partial=base+'/.partial';
  if(c.partialSize<0){check(!(await fileIo.access(partial)),'partial unexpectedly present');}
  else{check((await fileIo.stat(partial)).size===c.partialSize,'partial size '+c.stage);if(c.partialSize===3){await byteProof(partial);}}
  const marker=base+'/.hs-owner';
  // Cleanup may already have removed the marker/directory; never recreate it.
  check(await fileIo.access(marker)===(c.stage!=='rmdir'),'marker outcome '+c.stage);
  await lease.finish(true);
  let blocked=false;try{const other=await LifecycleLease.acquire(dir);await other.finish();}catch(e){blocked=true;}
  check(blocked,'lease released during uncertainty');
  console.info('H011A052_CASE PASS stage='+c.stage+' after='+c.after.toString()+' action='+c.action+' final='+c.final.toString()+' partial='+c.partialSize.toString());
  return 7;
}
const DB:string='h0115-a052-recovery-v2.db';
const TX:string='h011-a052-recovery-v2';
async function assembled(c:LabLiveCatalog,root:string,tx:string,f:FileInfo):Promise<CatalogIntent>{
  const op=await c.beginOperation();
  try{
    const index:FileIndex={folder:FOLDER,files:[f]};
    const receipt=await c.recordIndex(index,new Uint8Array(32).fill(95),'synthetic A052',op);
    const t=await c.plan(root,receipt,tx,f,false,op);
    const a=await SandboxAssembly.create(root,tx,FOLDER,f,ABC,false,await c.owner(t,op));
    await c.transferring(t,op);
    const block=await verifyLocalBlock(FOLDER,f,0,unhex('616263'));
    await c.requested(t,0,1,op);
    await a.add(block);
    await c.written(t,0,1,op);
    // Mark assembled exactly as the production callback, then simulate process loss.
    const fault=new Error('fixture stop after assembled');
    try{await a.commit(async(hash:string)=>{await c.assembled(t,hash,op);throw fault;});}catch(e){check(a.isUncertain(),'assembled fixture not sealed');}
    check(await c.inspect('SELECT state FROM transfers WHERE id=?',[t.id])==='assembled','assembled state');
    return t;
  }finally{await c.endOperation(op);}
}
export async function runFsFaults(ctx:common.UIAbilityContext):Promise<void>{
  const root=ctx.filesDir+'/h011-a052-matrix-'+Date.now().toString();await fileIo.mkdir(root);
  let n=0;const matrix=cases();for(let i=0;i<matrix.length;i++){n+=await runCase(root,matrix[i],i);}
  // Native known corruption vs transient read in the actual catalog recovery path.
  const c=await LabLiveCatalog.open(ctx,DB);
  const bad=fixture();bad.name='bad.bin';
  const bt=await assembled(c,ctx.filesDir,TX+'-bad',bad);
  const fd=await fileIo.open(ctx.filesDir+'/'+bt.transaction+'/.partial',fileIo.OpenMode.READ_WRITE|fileIo.OpenMode.NOFOLLOW);
  try{const b=new Uint8Array([99]);check(await fileIo.write(fd.fd,b.buffer,{offset:0})===1,'corrupt fixture');await fileIo.fsync(fd.fd);}finally{await fileIo.close(fd);}
  const badReport=await c.recover();
  check(badReport.quarantined===1&&badReport.recovered===0&&!c.isUncertain(),'known corruption classification');n++;
  check(await c.inspect('SELECT state FROM transfers WHERE id=?',[bt.id])==='failed'&&await fileIo.access(ctx.filesDir+'/'+bt.transaction+'/.partial'),'corrupt evidence retained');n++;
  const t=await assembled(c,ctx.filesDir,TX,fixture());
  const fault=new Fault('read',false,2);fault.armed=true;
  const io=new LabFsBoundary((stage:string,after:boolean)=>{fault.fire(stage,after);});
  let rejected=false;try{await c.recover(io);}catch(e){rejected=true;}
  check(rejected&&fault.fired===1&&c.isUncertain(),'actual recovery transient fault quarantined');n++;
  check(await c.inspect('SELECT state FROM transfers WHERE id=?',[t.id])==='assembled','transient read kept intent');n++;
  await byteProof(ctx.filesDir+'/'+t.transaction+'/.partial');n++;
  check(!(await fileIo.access(ctx.filesDir+'/'+t.relativePath)),'transient read no publication');n++;
  let busy=false;try{const another=await LifecycleLease.acquire(ctx.filesDir);await another.finish();}catch(e){busy=true;}check(busy,'root locked on uncertain recovery');n++;
  await c.close();
  console.info('H011A052_DONE PASS '+n.toString());
}
export async function recoverFsFaults(ctx:common.UIAbilityContext):Promise<void>{
  const c=await LabLiveCatalog.open(ctx,DB);
  try{
    check(await c.inspect("SELECT count(*) FROM transfers WHERE state='assembled'")==='1','pending preserved after restart');
    const r=await c.recover();check(r.recovered===1&&r.valid===1&&r.quarantined===0,'restart recovery');
    const proof=await c.verifyLocal(FOLDER,'test.bin');check(proof.sha256===ABC,'restart digest');await byteProof(proof.path);
    const r2=await c.recover();check(r2.recovered===0&&r2.valid===1,'idempotent restart');
    check(await c.inspect('SELECT integrity_check FROM pragma_integrity_check')==='ok','DB integrity');
    console.info('H011A052_RESTART PASS 5');
  }finally{await c.close();}
}
