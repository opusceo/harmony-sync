import { FsBoundary, FsUncertainError, LiveCatalog, CatalogIntent, LifecycleLease, SandboxAssembly, emptyFile, FileInfo, FileIndex, verifyLocalBlock, unhex, hex } from '@harmonysync/core';
import { LabFsBoundary, LabLiveCatalog } from './LabBridge';
import { common } from '@kit.AbilityKit';
import { fileIo } from '@kit.CoreFileKit';

const FOLDER:string='h011-s4-lab';
const SHA:string='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
class Checks {
  n:number=0;
  test(ok:boolean,label:string):void{if(!ok){throw new Error(label);}this.n++;}
}
class Fault {
  stage:string;after:boolean;skip:number;armed:boolean=false;fired:number=0;
  constructor(stage:string,after:boolean,skip:number=0){this.stage=stage;this.after=after;this.skip=skip;}
  fire(stage:string,after:boolean):void{
    if(!this.armed||stage!==this.stage||after!==this.after||this.fired!==0){return;}
    if(this.skip>0){this.skip--;return;}
    this.fired++;throw new Error('injected '+stage);
  }
  boundary():FsBoundary{return new LabFsBoundary((stage:string,after:boolean)=>{this.fire(stage,after);});}
}
function fixture(name:string):FileInfo{
  const f=emptyFile(name);f.size='3';f.blockSize=131072;f.sequence='1';
  f.blocks.push({offset:'0',size:3,hash:unhex(SHA)});return f;
}
async function proof(path:string,q:Checks):Promise<void>{
  const fd=await fileIo.open(path,fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.NOFOLLOW);
  try{
    const buf=new ArrayBuffer(3);
    q.test((await fileIo.stat(fd.fd)).size===3,'file size');
    q.test(await fileIo.read(fd.fd,buf,{offset:0})===3&&hex(new Uint8Array(buf))==='616263','file bytes');
  }finally{await fileIo.close(fd);}
}
async function blocked(root:string):Promise<boolean>{
  try{const op=await LifecycleLease.acquire(root);await op.finish();return false;}catch(e){return true;}
}
export async function runS4Matrix(ctx:common.UIAbilityContext):Promise<void>{
  const q=new Checks();const run=Date.now().toString();
  const stages:string[]=['open','mkdir','list','lstat','access','stat'];
  for(let i=0;i<stages.length;i++){
    for(let j=0;j<2;j++){
      const root=ctx.filesDir+'/h011-s4-matrix-'+run+'-'+i.toString()+'-'+j.toString();
      await fileIo.mkdir(root);const op=await LifecycleLease.acquire(root);
      const f=fixture('sub/abc.bin');const fault=new Fault(stages[i],j===1);
      const a=await SandboxAssembly.create(root,'h011-s4-test',FOLDER,f,SHA,true,'c'.repeat(64),fault.boundary());
      await a.add(await verifyLocalBlock(FOLDER,f,0,unhex('616263')));
      fault.armed=true;
      let typed=false;try{await a.commit();}catch(e){typed=e instanceof FsUncertainError&&(e as FsUncertainError).stage===stages[i];}
      q.test(typed&&fault.fired===1&&a.isUncertain(),'typed '+stages[i]);
      let reject=false;try{await a.abort();}catch(e){reject=true;}
      q.test(reject,'abort refused');q.test(!(await fileIo.access(a.finalPath())),'no publication');
      await proof(root+'/h011-s4-test/.partial',q);
      q.test(await fileIo.access(root+'/h011-s4-test/.hs-owner'),'marker preserved');
      await op.finish(true);q.test(await blocked(root),'lease retained');
      console.info('H011S4_CASE PASS '+stages[i]+' after='+(j===1).toString());
    }
  }
  console.info('H011S4_MATRIX PASS '+q.n.toString());
}
function dbName(mode:string):string{return 'h0115-s4-'+mode+'-v1.db';}
function txName(mode:string):string{return 'h011-s4-'+mode+'-v1';}
async function stage(c:LabLiveCatalog,root:string,mode:string,q:Checks,op:LifecycleLease):Promise<CatalogIntent>{
  const f=fixture('sub/abc.bin');const index:FileIndex={folder:FOLDER,files:[f]};
  const receipt=await c.recordIndex(index,new Uint8Array(32).fill(98),'synthetic S4',op);
  const t=await c.plan(root,receipt,txName(mode),f,false,op);
  const a=await SandboxAssembly.create(root,t.transaction,FOLDER,f,SHA,true,await c.owner(t,op));
  await c.transferring(t,op);await c.requested(t,0,1,op);
  await a.add(await verifyLocalBlock(FOLDER,f,0,unhex('616263')));await c.written(t,0,1,op);
  if(mode==='rename'){
    try{await a.commit(async(hash:string)=>{await c.assembled(t,hash,op);throw new Error('stop after assembled');});}
    catch(e){q.test(a.isUncertain(),'sealed fixture');}
  }else{
    await a.commit(async(hash:string)=>{await c.assembled(t,hash,op);});await c.renamed(t,op);
    if(mode==='verify'){await c.publish(t,op);}
  }
  return t;
}
export async function runS4Catalog(ctx:common.UIAbilityContext,mode:string):Promise<void>{
  const q=new Checks();const root=ctx.filesDir;const c=await LabLiveCatalog.open(ctx,dbName(mode));
  q.test(await c.inspect('SELECT count(*) FROM transfers')==='0','fresh fixture');
  const op=await c.beginOperation();let t:CatalogIntent;
  try{t=await stage(c,root,mode,q,op);}finally{await c.endOperation(op);}
  const fault=mode==='publish'?new Fault('open',true,2):mode==='verify'?new Fault('stat',true,1):new Fault('rename',true);
  fault.armed=true;const io=fault.boundary();
  let typed=false;
  try{
    if(mode==='publish'){
      const op2=await c.beginOperation();
      try{await c.publish(t,op2,io);}finally{await c.endOperation(op2);}
    }else if(mode==='verify'){await c.verifyLocal(FOLDER,t.name,undefined,io);}
    else{await c.recover(io);}
  }catch(e){typed=e instanceof FsUncertainError&&(e as FsUncertainError).stage===fault.stage;}
  q.test(typed&&fault.fired===1,'typed actual catalog fault');
  q.test(c.isUncertain(),'catalog quarantined');
  const expected=mode==='publish'?'renamed':mode==='verify'?'committed':'assembled';
  q.test(await c.inspect('SELECT state FROM transfers')===expected,'durable state unchanged');
  q.test(await c.inspect('SELECT count(*) FROM local_files')===(mode==='verify'?'1':'0'),'pointer not prematurely published');
  if(mode==='verify'){q.test(await c.inspect('SELECT count(*) FROM local_files WHERE last_verified_ms IS NULL')==='1','verification cleared');}
  await proof(root+'/'+t.relativePath,q);
  q.test(!(await fileIo.access(root+'/'+t.transaction+'/.partial')),'rename happened exactly once');
  q.test(await fileIo.access(root+'/'+t.transaction+'/.hs-owner'),'owner retained');
  q.test(await blocked(root),'root lease retained');
  await c.close();
  console.info('H011S4_CATALOG PASS '+mode+' '+q.n.toString());
}
export async function restartS4Catalog(ctx:common.UIAbilityContext,mode:string):Promise<void>{
  const q=new Checks();const c=await LabLiveCatalog.open(ctx,dbName(mode));
  try{
    const r=await c.recover();
    q.test(r.recovered===(mode==='verify'?0:1)&&r.valid===1&&r.aborted===0&&r.quarantined===0,'recovery report');
    const p=await c.verifyLocal(FOLDER,'sub/abc.bin');
    q.test(p.sha256===SHA,'readback hash');await proof(p.path,q);
    q.test(await c.inspect("SELECT count(*) FROM transfers WHERE state='committed'")==='1','exactly one commit');
    q.test(await c.inspect('SELECT integrity_check FROM pragma_integrity_check')==='ok','integrity');
    const again=await c.recover();q.test(again.recovered===0&&again.valid===1,'idempotent recovery');
    console.info('H011S4_RESTART PASS '+mode+' '+q.n.toString());
  }finally{await c.close();}
}
