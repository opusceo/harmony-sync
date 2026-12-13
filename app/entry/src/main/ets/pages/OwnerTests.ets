import { LiveCatalog, CatalogIntent, RecoveryReport, LocalProof, SandboxAssembly, emptyFile, FileIndex, assertOwner, removeOwnedPartial, safeFilePath, LifecycleLease, LEASE_FILE } from '@harmonysync/core';
import { LabLiveCatalog } from './LabBridge';
import { common } from '@kit.AbilityKit';
import { fileIo } from '@kit.CoreFileKit';
function check(ok:boolean,label:string):void{if(!ok){throw new Error(label);}}
async function rejects<T>(p:Promise<T>):Promise<void>{let bad=false;try{await p;}catch(e){bad=true;}check(bad,'expected rejection');}
export async function runOwnerTests(ctx:common.UIAbilityContext):Promise<void>{
  const run=Date.now().toString();const root=ctx.filesDir;let n=0;
  console.info('H011A2_START run='+run);
  const lock=await LifecycleLease.acquire(root);
  await rejects<LifecycleLease>(LifecycleLease.acquire(root));n++;
  const raw=await fileIo.open(root+'/'+LEASE_FILE,fileIo.OpenMode.READ_WRITE|fileIo.OpenMode.NOFOLLOW);
  let nativeRejected=false;
  try{try{raw.tryLock(true);}catch(e){nativeRejected=true;}}finally{await fileIo.close(raw);}
  check(nativeRejected,'native independent lock handle contention');n++;
  await lock.finish();
  check(!lock.validFor(root),'finished lease invalid');n++;
  const again=await LifecycleLease.acquire(root);await again.finish();n++;

  const a=await LabLiveCatalog.open(ctx,'h0115-a2a-'+run+'.db');
  const b=await LabLiveCatalog.open(ctx,'h0115-a2b-'+run+'.db');
  try{
    const peer=new Uint8Array(32).fill(93);
    const f=emptyFile('a.txt');f.sequence='1';
    const g=emptyFile('b.txt');g.sequence='2';
    const index:FileIndex={folder:'h011a2-lab',files:[f,g]};
    let op=await a.beginOperation();
    const ar=await a.recordIndex(index,peer,'owner test',op);
    const shared='h011-a2-'+run+'-shared';
    const at=await a.plan(root,ar,shared,f,false,op);
    const ao=await a.owner(at,op);
    await rejects<LifecycleLease>(b.beginOperation());n++;
    await rejects<LifecycleLease>(a.beginOperation());n++;
    await rejects<RecoveryReport>(a.recover());n++;
    await a.endOperation(op);
    const bop=await b.beginOperation();
    const br=await b.recordIndex(index,peer,'owner test',bop);
    const bt=await b.plan(root,br,shared,f,false,bop);
    const bo=await b.owner(bt,bop);await b.endOperation(bop);
    op=await a.beginOperation();
    check(ao.length===64&&bo.length===64&&ao!==bo,'distinct owner tokens');n++;
    await rejects<CatalogIntent>(a.plan(root,ar,shared,g,false,op));n++;
    const assembly=await SandboxAssembly.create(root,shared,index.folder,f,undefined,false,ao);
    await assertOwner(root+'/'+shared,ao);n++;
    await rejects<SandboxAssembly>(SandboxAssembly.create(root,shared,index.folder,f,undefined,false,bo));n++;
    await rejects<void>(removeOwnedPartial(root+'/'+shared,f.name,bo));n++;
    await rejects<void>(removeOwnedPartial(root+'/'+shared,f.name));n++;
    const forged:CatalogIntent={id:at.id,generation:at.generation,transaction:at.transaction,folder:'foreign',name:at.name,relativePath:at.relativePath};
    await rejects<string>(a.owner(forged,op));n++;
    await rejects<void>(a.transferring(forged,op));n++;
    await rejects<RecoveryReport>(b.recover());n++;
    const stale=op;await a.endOperation(op);
    const report=await b.recover();
    op=await a.beginOperation();
    await rejects<void>(a.transferring(at,stale));n++;
    check(report.quarantined===1&&report.aborted===0,'foreign recovery rejected');n++;
    check(await fileIo.access(root+'/'+shared+'/.partial'),'foreign partial retained');n++;
    await assertOwner(root+'/'+shared,ao);n++;
    await a.transferring(at,op);
    await assembly.abort();await a.failed(at,op);
    check(!(await fileIo.access(root+'/'+shared)),'owned cleanup');n++;
    await rejects<CatalogIntent>(a.plan(root,ar,shared,g,false,op));n++;
    const legacy='h011-a2-'+run+'-foreign';
    const lt=await a.plan(root,ar,legacy,g,false,op);
    await fileIo.mkdir(root+'/'+legacy);
    const fd=await fileIo.open(root+'/'+legacy+'/.partial',fileIo.OpenMode.CREATE|fileIo.OpenMode.READ_WRITE|fileIo.OpenMode.NOFOLLOW);
    try{const bytes=new Uint8Array([19,37,55]);check(await fileIo.write(fd.fd,bytes.buffer)===3,'fixture write');}finally{await fileIo.close(fd);}
    await a.endOperation(op);
    const rr=await a.recover();
    op=await a.beginOperation();
    check(rr.quarantined===1&&rr.aborted===0,'unmarked recovery rejected');n++;
    check((await fileIo.stat(root+'/'+legacy+'/.partial')).size===3,'unmarked sentinel preserved');n++;
    const actual=await fileIo.open(root+'/'+legacy+'/.partial',fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.NOFOLLOW);
    try{const bytes=new ArrayBuffer(3);check(await fileIo.read(actual.fd,bytes)===3&&new Uint8Array(bytes)[1]===37,'sentinel bytes');n++;}finally{await fileIo.close(actual);}
    let reserved=false;try{safeFilePath('a/.hs-owner');}catch(e){reserved=true;}check(reserved,'reserved owner filename');n++;
    const finalTx='h011-a2-'+run+'-final';
    const ft=await a.plan(root,ar,finalTx,f,false,op);
    const fa=await SandboxAssembly.create(root,finalTx,index.folder,f,undefined,false,await a.owner(ft,op));
    await a.transferring(ft,op);
    await fa.commit(async (hash:string)=>{await a.assembled(ft,hash,op);});
    await a.renamed(ft,op);
    const wrongFolder:CatalogIntent={id:ft.id,generation:ft.generation,transaction:ft.transaction,folder:'foreign',name:ft.name,relativePath:ft.relativePath};
    const wrongName:CatalogIntent={id:ft.id,generation:ft.generation,transaction:ft.transaction,folder:ft.folder,name:'b.txt',relativePath:ft.relativePath};
    const wrongTx:CatalogIntent={id:ft.id,generation:ft.generation,transaction:'h011-wrong',folder:ft.folder,name:ft.name,relativePath:ft.relativePath};
    const wrongGen:CatalogIntent={id:ft.id,generation:ft.generation+1,transaction:ft.transaction,folder:ft.folder,name:ft.name,relativePath:ft.relativePath};
    await rejects<LocalProof>(a.publish(wrongFolder,op));n++;
    await rejects<LocalProof>(a.publish(wrongName,op));n++;
    await rejects<LocalProof>(a.publish(wrongTx,op));n++;
    await rejects<LocalProof>(a.publish(wrongGen,op));n++;
    check(await a.inspect('SELECT state FROM transfers WHERE id=?',[ft.id])==='renamed','forged publication unchanged');n++;
    check(await a.inspect('SELECT count(*) FROM local_files')==='0','forged publication no pointer');n++;
    const proof=await a.publish(ft,op);
    check(proof.size==='0'&&proof.sha256==='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855','valid publication');n++;
    check((await a.verifyLocal(index.folder,f.name,op)).sha256===proof.sha256,'valid readback');n++;
    // A successful durable assembled transition followed by an error before rename.
    const faultTx='h011-a2-'+run+'-seal';
    const st=await a.plan(root,ar,faultTx,g,false,op);
    const sa=await SandboxAssembly.create(root,faultTx,index.folder,g,undefined,false,await a.owner(st,op));
    await a.transferring(st,op);
    await rejects<string>(sa.commit(async (hash:string)=>{await a.assembled(st,hash,op);throw new Error('injected after assembled');}));n++;
    await rejects<void>(sa.abort());n++;
    await rejects<void>(a.failed(st,op));n++;
    check(await a.inspect('SELECT state FROM transfers WHERE id=?',[st.id])==='assembled','assembled intent retained');n++;
    check(await fileIo.access(root+'/'+faultTx+'/.partial'),'sealed partial retained');n++;
    await a.endOperation(op);
    const repaired=await a.recover();
    check(repaired.recovered===1&&repaired.valid===2,'assembled recovery');n++;
    op=await a.beginOperation();
    // Rename succeeded, but durable renamed acknowledgment is missing.
    const lostTx='h011-a2-'+run+'-lost';
    const lost=await a.plan(root,ar,lostTx,g,false,op);
    const la=await SandboxAssembly.create(root,lostTx,index.folder,g,undefined,false,await a.owner(lost,op));
    await a.transferring(lost,op);
    await la.commit(async (hash:string)=>{await a.assembled(lost,hash,op);});
    check(await a.inspect('SELECT state FROM transfers WHERE id=?',[lost.id])==='assembled'&&await fileIo.access(root+'/'+lost.relativePath),'rename without DB acknowledgment');n++;
    await a.endOperation(op);
    const recovered=await a.recover();
    check(recovered.recovered===1&&recovered.valid===2,'rename acknowledgment recovered');n++;
    check((await a.verifyLocal(index.folder,g.name)).transferId===lost.id,'new pointer after recovery');n++;
    const repeat=await a.recover();
    check(repeat.recovered===0&&repeat.aborted===0&&repeat.valid===2,'idempotent recovery');n++;
    console.info('H011A2_OWNER_DONE run='+run+' PASS '+n.toString());
  }finally{await b.close();await a.close();}
}

const CRASH_DB:string='h0115-a2-crash-20261201-v1.db';
const CRASH_TX:string='h011-a2-crash-20261201-v1';
export async function holdCrashLease(ctx:common.UIAbilityContext):Promise<void>{
  const c=await LabLiveCatalog.open(ctx,CRASH_DB);
  const op=await c.beginOperation();
  const f=emptyFile('crash-empty.bin');f.sequence='1';
  const index:FileIndex={folder:'h011a2-crash',files:[f]};
  check(await c.inspect('SELECT count(*) FROM transfers')==='0','crash fixture already used');
  const r=await c.recordIndex(index,new Uint8Array(32).fill(94),'crash fixture',op);
  const t=await c.plan(ctx.filesDir,r,CRASH_TX,f,false,op);
  const a=await SandboxAssembly.create(ctx.filesDir,CRASH_TX,index.folder,f,undefined,false,await c.owner(t,op));
  await c.transferring(t,op);
  await a.commit(async (hash:string)=>{
    await c.assembled(t,hash,op);
    console.info('H011A2_CRASH_READY state=assembled id='+t.id.toString());
    await new Promise<void>((resolve)=>{});
  });
}
export async function recoverCrashLease(ctx:common.UIAbilityContext):Promise<void>{
  const c=await LabLiveCatalog.open(ctx,CRASH_DB);
  try{
    check(await c.inspect('SELECT state FROM transfers')==='assembled','crash durable state');
    const r=await c.recover();
    check(r.recovered===1&&r.valid===1&&r.aborted===0,'crash recovery result');
    const proof=await c.verifyLocal('h011a2-crash','crash-empty.bin');
    check(proof.sha256==='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855','crash proof');
    const again=await c.recover();
    check(again.recovered===0&&again.valid===1,'crash recovery idempotent');
    console.info('H011A2_CRASH_DONE PASS sha256='+proof.sha256);
  }finally{await c.close();}
}
