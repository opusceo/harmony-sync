import { SyncSession, SyncConfig, SyncResult, SessionCancelledError, LiveCatalog, CatalogIntent, LifecycleLease } from '@harmonysync/core';
import { LabLiveCatalog, LabSyncSession } from './LabBridge';
import { fetchForProbe } from './FetchProbeSupport';
import { common } from '@kit.AbilityKit';
import { fileIo } from '@kit.CoreFileKit';
const SHA:string='cfb427ca07b0ce67dba73af2ff0e8fc5e7a07382023c7de0bdae2f8740b795d8';
export async function runCancelTest(ctx:common.UIAbilityContext,cfg:SyncConfig,mode:string):Promise<void>{
  const run=Date.now().toString();const root=ctx.filesDir;const tx='h011-a033-'+run;
  const c=await LabLiveCatalog.open(ctx,'h0115-a033-'+run+'.db');
  const late=mode==='assembled'||mode==='rename_disk'||mode==='committed';
  const keep=mode==='resume';
  const early=mode==='bind'||mode==='connect'||mode==='scan_index';
  let hits=0;let checks=0;let requested=false;let session:SyncSession|undefined=undefined;
  const check=(ok:boolean,label:string):void=>{if(!ok){throw new Error(label);}checks++;};
  const request=():void=>{
    const s=session;if(s===undefined){throw new Error('test session absent');}
    hits++;requested=s.cancel('synthetic '+mode);
    check(requested===!late,'cancel acceptance '+mode);
    check(!s.cancel('duplicate'),'duplicate cancel rejected');
  };
  const hook=async(stage:string,t:CatalogIntent):Promise<void>=>{
    if(stage!==(keep?'block_db':mode)){return;}
    request();
    let busy=false;try{const op=await LifecycleLease.acquire(root);await op.finish();}catch(e){busy=true;}
    check(busy,'lease held during cancel request');
  };
  const ack=async(label:string):Promise<void>=>{
    if(mode==='native'&&label==='send-3'&&hits===0){request();}
    if(mode==='native_pending'&&label==='send-3'&&hits===0){
      await new Promise<void>((resolve)=>{setTimeout(()=>{request();resolve();},250);});
      check(requested,'cancellation while ACK held');
    }
    if((mode==='bind'&&label==='bind')||(mode==='connect'&&label==='connect')){request();}
    if(mode==='scan_index'&&label==='send-1'){setTimeout(()=>{request();},250);}
    if(mode==='wait'&&label==='send-3'&&hits===0){
      setTimeout(()=>{request();},250);
    }
  };
  const s=new LabSyncSession(cfg,c,false,hook,keep,false,undefined,ack);session=s;
  check(!s.cancel('before start'),'inactive cancellation refused');
  let result:SyncResult|undefined=undefined;let typed=false;let err='';
  try{if(mode==='scan_index'){await s.scan();}else{result=await fetchForProbe(s,root,tx,'late.bin');}}
  catch(e){typed=e instanceof SessionCancelledError&&(e as SessionCancelledError).reason==='synthetic '+mode;err=(e as Error).message;}
  check(hits===1,'cancel requested once '+err);
  check(!s.cancel('after terminal'),'terminal cancellation refused');
  check(!s.diagnostics().restartRequired&&!c.isUncertain(),'normal cancel is not uncertain');
  if(late){
    check(result!==undefined&&result.sha256===SHA&&result.size==='262161','confirmed commit preserved');
    check(s.status()==='committed'&&!typed,'committed terminal');
    check(await c.inspect("SELECT count(*) FROM transfers WHERE state='committed'")==='1','one commit');
    check((await c.verifyLocal(cfg.folder,'late.bin')).sha256===SHA,'readback');
  }else{
    check(result===undefined&&typed&&s.status()==='cancelled','typed cancellation '+err);
    check(await c.inspect('SELECT count(*) FROM local_files')==='0','no published pointer');
    check(!(await fileIo.access(root+'/'+tx+'/late.bin')),'no final');
    if(early){
      check(await c.inspect('SELECT count(*) FROM transfers')==='0','no durable transfer');
      check(!(await fileIo.access(root+'/'+tx)),'no transaction directory');
    }else if(keep){
      check(await c.inspect("SELECT state FROM transfers")==='transferring','resume intent retained');
      check((await fileIo.stat(root+'/'+tx+'/.partial')).size===131072,'verified partial retained');
      const report=await c.recover();check(report.aborted===0&&report.recovered===0,'resume preserved after recovery');
    }else{
      check(await c.inspect("SELECT state FROM transfers")==='failed','terminal durable failure');
      check(!(await fileIo.access(root+'/'+tx)),'owned cleanup complete');
    }
  }
  const op=await c.beginOperation();await c.endOperation(op);
  check(await c.inspect('SELECT integrity_check FROM pragma_integrity_check')==='ok','integrity');
  await c.close();
  console.info('H011A033_DONE PASS mode='+mode+' checks='+checks.toString());
}

export async function runCancelLineage(ctx:common.UIAbilityContext,configs:SyncConfig[]):Promise<void>{
  const run=Date.now().toString();const root=ctx.filesDir;const base='h011-a033-chain-'+run;
  const c=await LabLiveCatalog.open(ctx,'h0115-a033-chain-'+run+'.db');
  let n=0;const check=(ok:boolean,label:string):void=>{if(!ok){throw new Error(label);}n++;};
  const stages:string[]=['block_db','planned','created'];
  const expected:string[]=['transferring','planned','planned'];
  try{
    for(let i=0;i<stages.length;i++){
      let current:SyncSession|undefined=undefined;
      const s=new LabSyncSession(configs[i],c,false,async(stage:string,t:CatalogIntent)=>{
        if(stage===stages[i]&&current!==undefined){check(current.cancel('lineage '+stage),'accepted lineage cancellation');}
      },true);
      current=s;let cancelled=false;
      try{await fetchForProbe(s,root,base+'-'+i.toString(),'late.bin');}catch(e){cancelled=e instanceof SessionCancelledError;}
      check(cancelled&&s.status()==='cancelled'&&!s.diagnostics().restartRequired,'normal lineage cancel');
      check(await c.inspect("SELECT state FROM transfers ORDER BY id DESC LIMIT 1")===expected[i],'lineage lost at '+stages[i]);
      check((await fileIo.stat(root+'/'+base+'-0/.partial')).size===131072,'ancestor retained');
      check(await c.inspect('SELECT count(*) FROM local_files')==='0','not published');
    }
    const finish=new LabSyncSession(configs[3],c,false,undefined,true);
    const result=await fetchForProbe(finish,root,base+'-3','late.bin');
    check(result.resumedBytes===131072&&result.networkBytes===131089,'ancestor reused');
    check(result.sha256===SHA&&finish.status()==='committed','commit hash');
    check(await c.inspect("SELECT count(*) FROM transfers WHERE state='aborted'")==='3','three superseded intents');
    check(await c.inspect('SELECT count(*) FROM resume_attempts WHERE same_manifest=1')==='3','immutable lineage');
    check(await c.inspect('SELECT count(*) FROM resumed_blocks WHERE source_transfer_id=(SELECT min(id) FROM transfers)')==='1','original ancestor source');
    check((await c.verifyLocal(configs[3].folder,'late.bin')).sha256===SHA,'readback');
    check(await c.inspect('SELECT integrity_check FROM pragma_integrity_check')==='ok','integrity');
    console.info('H011A033_LINEAGE PASS checks='+n.toString());
  }finally{await c.close();}
}
