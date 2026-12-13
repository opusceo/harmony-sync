import { SyncSession, SyncConfig, SyncResult, SessionCancelledError, LiveCatalog, CatalogIntent, ActiveTransferError, StaleDiscardError, DiscardRefusedError } from '@harmonysync/core';
import { LabLiveCatalog, LabSyncSession } from './LabBridge';
import { fetchForProbe } from './FetchProbeSupport';
import { common } from '@kit.AbilityKit';
import { fileIo } from '@kit.CoreFileKit';
const SHA:string='cfb427ca07b0ce67dba73af2ff0e8fc5e7a07382023c7de0bdae2f8740b795d8';
export async function runRecoveryPolicyRed(ctx:common.UIAbilityContext,configs:SyncConfig[]):Promise<void>{
  const root=ctx.filesDir;const tag='h011-a2f2-'+Date.now().toString();
  let n=0;const check=(ok:boolean,label:string):void=>{if(!ok){throw new Error(label);}n++;};
  for(let i=0;i<2;i++){
    const c=await LabLiveCatalog.open(ctx,'h0115-'+tag.substring(5)+'-'+i.toString()+'.db');
    const tx=tag+'-'+i.toString()+'-cancel';
    const next=tag+'-'+i.toString()+'-next';
    const partial=root+'/'+tx+'/.partial';
    try{
      let current:SyncSession|undefined=undefined;
      const s=new LabSyncSession(configs[i*2],c,false,async(stage:string,t:CatalogIntent)=>{
        if(stage==='block_db'&&current!==undefined){check(current.cancel('policy red'),'cancel admitted');}
      },true);
      current=s;let cancelled=false;
      try{await fetchForProbe(s,root,tx,'late.bin');}catch(e){cancelled=e instanceof SessionCancelledError&&(e as SessionCancelledError).reason==='policy red';}
      check(cancelled&&s.status()==='cancelled'&&!s.diagnostics().restartRequired,'normal typed cancel');
      check(await c.inspect("SELECT state FROM transfers")==='transferring','active head retained');
      check((await fileIo.stat(partial)).size===131072,'original partial');
      check(await c.inspect("SELECT count(*) FROM transfer_blocks WHERE state='written'")==='1','one written block');
      if(i===0){
        const r=await c.recover();
        check(r.aborted===1&&r.recovered===0&&r.quarantined===0,'default deletes active head');
        check(!(await fileIo.access(partial))&&!(await fileIo.access(root+'/'+tx)),'default removed owned partial and dir');
        check(await c.inspect("SELECT state FROM transfers")==='aborted','old row terminal');
        check(await c.inspect("SELECT error_code FROM transfers")==='recovery_incomplete','recovery reason');
        const finish=new LabSyncSession(configs[1],c,false,undefined,true);
        const result=await fetchForProbe(finish,root,next,'late.bin');
        check(result.sha256===SHA&&result.resumedBytes===0&&result.networkBytes===262161,'resume lost despite verified block');
        check(await c.inspect('SELECT count(*) FROM resume_attempts')==='0','lineage absent');
        check((await c.verifyLocal(configs[1].folder,'late.bin')).sha256===SHA,'readback');
        console.info('H011A2F2_RED_DEFAULT reproduced network='+result.networkBytes.toString()+' resumed='+result.resumedBytes.toString());
      }else{
        const r=await c.recover();
        check(r.aborted===0&&r.recovered===0&&r.quarantined===0,'preserve recovery');
        check((await fileIo.stat(partial)).size===131072,'preserved owned bytes');
        const finish=new LabSyncSession(configs[3],c,false);
        let err='';try{await fetchForProbe(finish,root,next,'late.bin');}catch(e){err=(e as Error).message;}
        check(err.length>0&&finish.status()==='failed'&&!finish.diagnostics().restartRequired&&!c.isUncertain(),'normal refusal');
        check(finish.failedPhase()==='index','refused before transfer '+err);
        check(await c.inspect("SELECT count(*) FROM transfers")==='1','no second transfer');
        check(await c.inspect("SELECT state FROM transfers")==='transferring','head unchanged');
        check(!(await fileIo.access(root+'/'+next)),'no second directory');
        check(await c.inspect('SELECT count(*) FROM local_files')==='0','no pointer');
        check((await fileIo.stat(partial)).size===131072,'original partial intact');
        console.info('H011A2F2_RED_PRESERVE reproduced msg='+err);
      }
      check(await c.inspect('SELECT integrity_check FROM pragma_integrity_check')==='ok','integrity');
    }finally{await c.close();}
  }
  console.info('H011A2F2_RED_DONE checks='+n.toString());
}

// A2-F2 green: startup recovery preserves owned unfinished attempts; discard is explicit;
// a non-resume request with an active attempt returns the typed ActiveTransferError.
export async function runRecoveryPolicyGreen(ctx:common.UIAbilityContext,configs:SyncConfig[]):Promise<void>{
  const root=ctx.filesDir;const tag='h011-a2f2g-'+Date.now().toString();
  let n=0;const check=(ok:boolean,label:string):void=>{if(!ok){throw new Error(label);}n++;};
  for(let i=0;i<2;i++){
    const dbName='h0115-'+tag.substring(5)+'-'+i.toString()+'.db';
    const c=await LabLiveCatalog.open(ctx,dbName);
    const idents:CatalogIntent[]=[];
    const tx=tag+'-'+i.toString()+'-cancel';
    const next=tag+'-'+i.toString()+'-next';
    const partial=root+'/'+tx+'/.partial';
    try{
      let current:SyncSession|undefined=undefined;
      const s=new LabSyncSession(configs[i*2],c,false,async(stage:string,t:CatalogIntent)=>{
        if(idents.length===0){idents.push(t);}
        if(stage==='block_db'&&current!==undefined){check(current.cancel('policy green'),'cancel admitted');}
      },true);
      current=s;let cancelled=false;
      try{await fetchForProbe(s,root,tx,'late.bin');}catch(e){cancelled=e instanceof SessionCancelledError;}
      check(cancelled&&s.status()==='cancelled'&&!s.diagnostics().restartRequired,'normal typed cancel');
      const r=await c.recover();
      check(r.aborted===0&&r.recovered===0&&r.quarantined===0,'default recovery preserves');
      check(await c.inspect("SELECT state FROM transfers")==='transferring','active head retained');
      check((await fileIo.stat(partial)).size===131072,'owned partial preserved');
      if(i===0){
        const finish=new LabSyncSession(configs[1],c,false,undefined,true);
        const result=await fetchForProbe(finish,root,next,'late.bin');
        check(result.sha256===SHA&&result.resumedBytes===131072&&result.networkBytes===131089,'resume continues after recovery');
        check(await c.inspect('SELECT count(*) FROM resume_attempts')==='1','lineage recorded');
        check((await c.verifyLocal(configs[1].folder,'late.bin')).sha256===SHA,'readback');
        // The superseded attempt (already replaced in its lineage) must never be
        // touched by a late explicit discard aimed at it, and the newer result
        // must stay exactly as committed.
        const superseded=idents[0];
        let staleSuperseded=false;try{await c.discardIncomplete(superseded);}catch(e){staleSuperseded=e instanceof StaleDiscardError;}
        check(staleSuperseded,'superseded identity is stale');
        check(await c.inspect('SELECT state FROM transfers WHERE id=?',[superseded.id])==='aborted'&&await c.inspect("SELECT COALESCE(error_code,'') FROM transfers WHERE id=?",[superseded.id])==='resume_superseded','superseded row unchanged');
        if(await fileIo.access(root+'/'+superseded.transaction+'/.partial')){check((await fileIo.stat(root+'/'+superseded.transaction+'/.partial')).size===131072,'superseded bytes untouched');}
        check((await c.verifyLocal(configs[1].folder,'late.bin')).sha256===SHA,'newer attempt untouched by stale discard');
      }else{
        const refused=new LabSyncSession(configs[3],c,false);
        let typed:ActiveTransferError|undefined=undefined;
        try{await fetchForProbe(refused,root,next,'late.bin');}catch(e){if(e instanceof ActiveTransferError){typed=e;}}
        check(typed!==undefined&&typed.state==='transferring'&&refused.status()==='failed'&&!refused.diagnostics().restartRequired&&!c.isUncertain(),'typed active refusal');
        check(await c.inspect("SELECT count(*) FROM transfers")==='1'&&!(await fileIo.access(root+'/'+next)),'refusal changed nothing');
        const old=idents[0];
        // A forged identity (wrong generation) is refused before any FS change.
        let stale=false;try{await c.discardIncomplete({id:old.id,generation:old.generation+1,transaction:old.transaction,folder:old.folder,name:old.name,relativePath:old.relativePath});}catch(e){stale=e instanceof StaleDiscardError;}
        check(stale&&(await fileIo.stat(partial)).size===131072&&await c.inspect("SELECT state FROM transfers")==='transferring','wrong generation refused untouched');
        // State left by a crash after the owned partial was unlinked, before the DB
        // terminal CAS (a real injected fault quarantines the process until restart,
        // so the post-crash state is produced directly): active row, no partial.
        await fileIo.unlink(partial);
        check(await c.inspect("SELECT state FROM transfers")==='transferring','row still active after interruption');
        const rr=await c.recover();
        check(rr.aborted===0&&rr.quarantined===0&&await c.inspect("SELECT state FROM transfers")==='transferring','restart recovery leaves it active');
        check(await c.discardIncomplete(old),'retry completes discard');
        check(!(await fileIo.access(root+'/'+tx)),'dir removed');
        check(await c.inspect("SELECT error_code FROM transfers")==='discarded_explicit','discard recorded');
        check(!(await c.discardIncomplete(old)),'repeat of same identity is a no-op');
        const fresh=new LabSyncSession(configs[4],c,false);
        const result=await fetchForProbe(fresh,root,next,'late.bin');
        check(result.sha256===SHA&&result.networkBytes===262161,'fresh transfer after discard');
        check(!(await c.discardIncomplete(old)),'late request for old identity is a no-op');
        const newId=Number(await c.inspect("SELECT id FROM transfers WHERE state='committed'"));
        let lateStale=false;try{await c.discardIncomplete({id:newId,generation:old.generation,transaction:old.transaction,folder:old.folder,name:old.name,relativePath:old.relativePath});}catch(e){lateStale=e instanceof StaleDiscardError;}
        check(lateStale,'request naming a newer attempt is stale');
        check((await c.verifyLocal(configs[4].folder,'late.bin')).sha256===SHA,'newer commit untouched');
        // A published attempt can never be discarded, even with a current identity.
        const committedId=Number(await c.inspect("SELECT id FROM transfers WHERE state='committed'"));
        const committedGen=Number(await c.inspect('SELECT session_gen FROM transfers WHERE id=?',[committedId]));
        const committedPath=await c.inspect('SELECT target_path FROM transfers WHERE id=?',[committedId]);
        let refusedCommitted=false;try{await c.discardIncomplete({id:committedId,generation:committedGen,transaction:next,folder:configs[4].folder,name:'late.bin',relativePath:committedPath});}catch(e){refusedCommitted=e instanceof DiscardRefusedError;}
        check(refusedCommitted&&!c.isUncertain(),'committed attempt refuses discard');
        check((await c.verifyLocal(configs[4].folder,'late.bin')).sha256===SHA,'refused discard left commit intact');
      }
      check(await c.inspect('SELECT integrity_check FROM pragma_integrity_check')==='ok','integrity');
    }finally{await c.close();}
  }
  console.info('H011A2F2_GREEN_DONE checks='+n.toString());
}
