import { SyncSession, SyncConfig, SyncResult, LiveCatalog, CatalogIntent, RecoveryReport, LifecycleLease, FileIndex } from '@harmonysync/core';
import { LabLiveCatalog, LabSyncSession } from './LabBridge';
import { fetchForProbe } from './FetchProbeSupport';
import { common } from '@kit.AbilityKit';
import { fileIo } from '@kit.CoreFileKit';

function check(ok:boolean,label:string):void{if(!ok){throw new Error(label);}}
const SHA:string='cfb427ca07b0ce67dba73af2ff0e8fc5e7a07382023c7de0bdae2f8740b795d8';
async function rejected<T>(p:Promise<T>,label:string):Promise<void>{
  let error='';try{await p;}catch(e){error=(e as Error).message;}
  check(error.indexOf('busy')>=0||error.indexOf('uncertain')>=0,label+' expected lifecycle rejection, got '+error);
  console.info('H011A03_REJECT '+label+' '+error);
}
export async function runLifecycleLive(ctx:common.UIAbilityContext,cfg:SyncConfig,competitor:SyncConfig):Promise<void>{
  const stamp=Date.now().toString();
  const root=ctx.filesDir;const tx='h011-a03-'+stamp;
  const a=await LabLiveCatalog.open(ctx,'h0115-a03-'+stamp+'.db');
  const b=await LabLiveCatalog.open(ctx,'h0115-a03-other-'+stamp+'.db');
  let n=0;let reached=false;
  try{
    const op=await a.beginOperation();
    try{
      const primary=new LabSyncSession(cfg,a,false,async(stage:string,t:CatalogIntent)=>{
        if(stage!=='block_db'||reached){return;}
        reached=true;
        check(await a.inspect('SELECT state FROM transfers WHERE id=?',[t.id])==='transferring','active durable state');n++;
        const partial=root+'/'+tx+'/.partial';
        check((await fileIo.stat(partial)).size===131072,'first block on disk');n++;
        await rejected<RecoveryReport>(a.recover(),'same catalog recovery');n++;
        await rejected<RecoveryReport>(b.recover(),'other catalog recovery');n++;
        await rejected<SyncResult>(fetchForProbe(new LabSyncSession(competitor,a,false,undefined,true),root,tx+'-resume','late.bin'),'competing resume');n++;
        await rejected<SyncResult>(fetchForProbe(new LabSyncSession(competitor,b),root,tx+'-other','late.bin'),'other catalog fetch');n++;
        await rejected<FileIndex>(new LabSyncSession(competitor,a,false,undefined,false,false,op).scan(),'same borrowed lease scan');n++;
        await rejected<SyncResult>(fetchForProbe(new LabSyncSession(competitor),root,tx+'-raw','late.bin'),'uncataloged fetch');n++;
        check(await a.inspect('SELECT count(*) FROM transfers')==='1'&&await b.inspect('SELECT count(*) FROM transfers')==='0','no competing DB mutations');n++;
        check(await a.inspect('SELECT state FROM transfers WHERE id=?',[t.id])==='transferring'&&(await fileIo.stat(partial)).size===131072,'original partial intact');n++;
        // Previously a catalogless scan bypassed the global lifecycle gate.
        await rejected<FileIndex>(new LabSyncSession(competitor).scan(),'uncataloged scan');n++;
      },false,false,op);
      const result=await fetchForProbe(primary,root,tx,'late.bin');
      check(reached&&primary.status()==='committed'&&result.sha256===SHA&&result.size==='262161','original transfer finished');n++;
      check((await a.verifyLocal(cfg.folder,'late.bin',op)).sha256===SHA,'independent readback');n++;
      check(await a.inspect('SELECT count(*) FROM transfers WHERE state=\'committed\'')==='1','exactly one committed');n++;
      check(!(await fileIo.access(root+'/'+tx+'-resume'))&&!(await fileIo.access(root+'/'+tx+'-other'))&&!(await fileIo.access(root+'/'+tx+'-raw')),'no competing directories');n++;
    }finally{await a.endOperation(op);}
    const report=await a.recover();
    check(report.recovered===0&&report.valid===1&&report.aborted===0,'recovery after session');n++;
    const next=await b.beginOperation();await b.endOperation(next);n++;
    console.info('H011A03_LIVE_DONE PASS '+n.toString());
  }finally{await b.close();await a.close();}
}

const LATE_DB:string='h0115-a03-late-v2.db';
const LATE_TX:string='h011-a03-late-v2';
export async function runNativeLate(ctx:common.UIAbilityContext,cfg:SyncConfig):Promise<void>{
  const root=ctx.filesDir;const a=await LabLiveCatalog.open(ctx,LATE_DB);
  check(await a.inspect('SELECT count(*) FROM transfers')==='0','fresh late fixture');
  let ackStarted=false;let ackDone=false;let n=0;
  let notify:()=>void=()=>{};
  const observed=new Promise<void>((resolve)=>{notify=resolve;});
  const s=new LabSyncSession(cfg,a,false,undefined,false,false,undefined,async(label:string):Promise<void>=>{
    if(label!=='send-3'){return;}
    ackStarted=true;
    await new Promise<void>((resolve)=>{setTimeout(resolve,6500);});
    ackDone=true;console.info('H011A03_ACK_RELEASED');notify();
  });
  const start=Date.now();let err='';
  try{await fetchForProbe(s,root,LATE_TX,'late.bin');}catch(e){err=(e as Error).message;}
  check(err==='native timeout send-3'&&ackStarted&&!ackDone,'native deadline '+err);n++;
  check(Date.now()-start<15000&&s.status()==='failed','terminal failed');n++;
  check(a.isUncertain(),'catalog quarantined');n++;
  check(await a.inspect('SELECT state FROM transfers')==='transferring','intent preserved');n++;
  check((await fileIo.stat(root+'/'+LATE_TX+'/.partial')).size===0,'no unverified bytes');n++;
  check(await a.inspect('SELECT count(*) FROM local_files')==='0','no published pointer');n++;
  await rejected<RecoveryReport>(a.recover(),'timeout recovery');n++;
  await rejected<FileIndex>(new LabSyncSession(cfg).scan(),'timeout scan');n++;
  console.info('H011A03_WAIT_LATE');await observed;console.info('H011A03_WAIT_LATE_DONE');
  check(ackDone&&s.status()==='failed','late acknowledgment inert');n++;
  console.info('H011A03_LATE_DB_CHECK');
  check(await a.inspect('SELECT state FROM transfers')==='transferring'&&(await fileIo.stat(root+'/'+LATE_TX+'/.partial')).size===0,'late result no mutation');n++;
  console.info('H011A03_LATE_FS_CHECK');
  check(!(await fileIo.access(root+'/'+LATE_TX+'/late.bin')),'late no publication');n++;
  console.info('H011A03_LATE_LOCK_CHECK');await rejected<LifecycleLease>(LifecycleLease.acquire(root),'timeout root lease');n++;
  console.info('H011A03_LATE_DONE PASS '+n.toString());
  await a.close();
}
export async function recoverNativeLate(ctx:common.UIAbilityContext):Promise<void>{
  const a=await LabLiveCatalog.open(ctx,LATE_DB);
  try{
    check(await a.inspect('SELECT state FROM transfers')==='transferring','restart intent');
    const r=await a.recover();
    check(r.recovered===0&&r.aborted===0&&r.valid===0&&r.quarantined===0,'preserve incomplete');
    check((await fileIo.stat(ctx.filesDir+'/'+LATE_TX+'/.partial')).size===0,'restart partial');
    check(await a.inspect('SELECT count(*) FROM local_files')==='0','restart not published');
    const r2=await a.recover();
    check(r2.aborted===0&&r2.recovered===0&&(await fileIo.access(ctx.filesDir+'/'+LATE_TX+'/.partial')),'repeat recovery still preserves');
    const folder=await a.inspect('SELECT folder_id FROM transfers');const nm=await a.inspect('SELECT name FROM transfers');
    const ident:CatalogIntent={id:Number(await a.inspect('SELECT id FROM transfers')),generation:Number(await a.inspect('SELECT session_gen FROM transfers')),transaction:LATE_TX,folder:folder,name:nm,relativePath:await a.inspect('SELECT target_path FROM transfers')};
    check(await a.discardIncomplete(ident),'explicit owned discard');
    check(await a.inspect('SELECT error_code FROM transfers')==='discarded_explicit','discard reason');
    check(!(await fileIo.access(ctx.filesDir+'/'+LATE_TX)),'cleanup confirmed');
    check(await a.inspect('SELECT integrity_check FROM pragma_integrity_check')==='ok','integrity');
    console.info('H011A03_LATE_RESTART PASS 7');
  }finally{await a.close();}
}
