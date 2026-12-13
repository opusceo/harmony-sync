import { SandboxAssembly, emptyFile, FileInfo, FileIndex, unhex, verifyLocalBlock, LiveCatalog, CatalogIntent, RecoveryReport, CatalogRecordError, CatalogStore, FsBoundary } from '@harmonysync/core';
import { LabFsBoundary, LabLiveCatalog } from './LabBridge';
import { common } from '@kit.AbilityKit';
import { fileIo } from '@kit.CoreFileKit';
import { relationalStore } from '@kit.ArkData';
// A2-F3 / M2: one damaged catalog record must not quarantine the catalog.
// Seed builds one catalog per case (valid transfer + one damaged record); each
// recover phase runs ONE case per process (a quarantine retains the root lease
// until restart), selected by a persisted counter, so a host restart loop shows
// whether the problem repeats.
const FOLDER:string='h011a2f3-lab';
const ABC:string='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
export const CASES:string[]=['receipt_missing','manifest_corrupt','identity_inconsistent','owner_missing','local_hash_mismatch','local_manifest_corrupt','fs_uncertain','path_invalid','receipt_other_device','pointer_path_corrupt'];
function fx(name:string):FileInfo{
  const f=emptyFile(name);f.size='3';f.blockSize=131072;f.sequence='1';f.blocks.push({offset:'0',size:3,hash:unhex(ABC)});return f;
}
async function build(c:LabLiveCatalog,root:string,tx:string,name:string,stage:string,peer:number):Promise<CatalogIntent>{
  const f=fx(name);const op=await c.beginOperation();
  try{
    const index:FileIndex={folder:FOLDER,files:[f]};
    const receipt=await c.recordIndex(index,new Uint8Array(32).fill(peer),'synthetic A2F3',op);
    const t=await c.plan(root,receipt,tx,f,false,op);
    const a=await SandboxAssembly.create(root,tx,FOLDER,f,ABC,false,await c.owner(t,op));
    await c.transferring(t,op);
    await c.requested(t,0,1,op);
    await a.add(await verifyLocalBlock(FOLDER,f,0,unhex('616263')));
    await c.written(t,0,1,op);
    if(stage==='transferring'){return t;}
    if(stage==='assembled'){
      try{await a.commit(async(hash:string)=>{await c.assembled(t,hash,op);throw new Error('fixture stop after assembled');});}catch(e){}
      return t;
    }
    await a.commit(async(hash:string)=>{await c.assembled(t,hash,op);});
    await c.renamed(t,op);await c.publish(t,op);return t;
  }finally{await c.endOperation(op);}
}
async function raw(ctx:common.UIAbilityContext,db:string,sqls:string[]):Promise<void>{
  const s=await CatalogStore.open(ctx,db);
  try{await s.transaction<void>(async(tx:relationalStore.Transaction)=>{for(let i=0;i<sqls.length;i++){await tx.execute(sqls[i]);}});}
  finally{await s.close();}
}
const NO_RECEIPT_DEL:string='DROP TRIGGER IF EXISTS immutable_transfer_receipts_delete';
const NO_MANIFEST_UPD:string='DROP TRIGGER IF EXISTS immutable_index_receipt_files_update';
function dbName(tag:string,k:number):string{return 'h0115-a2f3-'+tag+'-'+k.toString()+'.db';}
async function readFile(ctx:common.UIAbilityContext,n:string):Promise<string>{
  const p=ctx.filesDir+'/'+n;if(!(await fileIo.access(p))){return '';}
  const fd=await fileIo.open(p,fileIo.OpenMode.READ_ONLY);try{const b=new ArrayBuffer(64);const k=await fileIo.read(fd.fd,b);return String.fromCharCode(...new Uint8Array(b,0,k));}finally{await fileIo.close(fd);}
}
async function writeFile(ctx:common.UIAbilityContext,n:string,v:string):Promise<void>{
  const fd=await fileIo.open(ctx.filesDir+'/'+n,fileIo.OpenMode.CREATE|fileIo.OpenMode.READ_WRITE|fileIo.OpenMode.TRUNC);
  try{const b=new Uint8Array(v.length);for(let i=0;i<v.length;i++){b[i]=v.charCodeAt(i);}await fileIo.write(fd.fd,b.buffer);await fileIo.fsync(fd.fd);}finally{await fileIo.close(fd);}
}
export async function seedRecordIsolation(ctx:common.UIAbilityContext):Promise<void>{
  const root=ctx.filesDir;const tag=Date.now().toString();
  for(let k=0;k<CASES.length;k++){
    const name=dbName(tag,k);const pre='h011-a2f3-'+tag+'-'+k.toString();
    const c=await LabLiveCatalog.open(ctx,name);
    let otherReceipt=0;
    try{
      if(k===7){
        await build(c,root,pre+'-bad','bad.bin','assembled',12);   // bad record first (lower id)
        await build(c,root,pre+'-good','good.bin','assembled',11);
      }else if(k===8){
        await build(c,root,pre+'-good','good.bin','assembled',11);
        await build(c,root,pre+'-bad','bad.bin','assembled',12);
        const op=await c.beginOperation();
        const otherIndex:FileIndex={folder:FOLDER,files:[fx('bad.bin')]};
        try{otherReceipt=await c.recordIndex(otherIndex,new Uint8Array(32).fill(14),'other peer A2F3',op);}finally{await c.endOperation(op);}
      }else if(k===9){
        await build(c,root,pre+'-other','other.bin','committed',13);
        await build(c,root,pre+'-bad','bad.bin','committed',12);
        await build(c,root,pre+'-good','good.bin','assembled',11);
      }else{
        await build(c,root,pre+'-good','good.bin','assembled',11);
        if(k<4||k===6){await build(c,root,pre+'-bad','bad.bin','transferring',12);}
        else{await build(c,root,pre+'-bad','bad.bin','committed',12);}
      }
    }finally{await c.close();}
    const bad="(SELECT id FROM transfers WHERE name='bad.bin')";
    if(k===0){await raw(ctx,name,[NO_RECEIPT_DEL,'DELETE FROM transfer_receipts WHERE transfer_id='+bad]);}
    else if(k===1){await raw(ctx,name,[NO_MANIFEST_UPD,"UPDATE index_receipt_files SET manifest=x'0102' WHERE name='bad.bin'"]);}
    else if(k===2){await raw(ctx,name,['DROP TRIGGER IF EXISTS protect_transfer_identity',"UPDATE transfers SET target_path=tx_dir||'/other.bin' WHERE name='bad.bin'"]);}
    else if(k===3){await raw(ctx,name,['DROP TRIGGER IF EXISTS transfer_owner_no_delete','DELETE FROM transfer_owners WHERE transfer_id='+bad]);}
    else if(k===4){await raw(ctx,name,["UPDATE local_files SET sha256=randomblob(32) WHERE name='bad.bin'"]);}
    else if(k===7){await raw(ctx,name,['DROP TRIGGER IF EXISTS protect_transfer_identity',"UPDATE transfers SET target_path='not-a-transaction/bad.bin' WHERE name='bad.bin'"]);}
    else if(k===8){await raw(ctx,name,['DROP TRIGGER IF EXISTS immutable_transfer_receipts_update','UPDATE transfer_receipts SET receipt_id='+otherReceipt.toString()+' WHERE transfer_id='+bad]);}
    else if(k===9){await raw(ctx,name,["UPDATE local_files SET local_path='h011-nowhere/bad.bin' WHERE name='bad.bin'"]);}
    else if(k===5){await raw(ctx,name,[NO_MANIFEST_UPD,"UPDATE index_receipt_files SET manifest=x'0102' WHERE name='bad.bin'"]);}
    console.info('H011A2F3_SEEDED case='+k.toString()+' '+CASES[k]);
  }
  await writeFile(ctx,'a2f3.tag',tag);await writeFile(ctx,'a2f3.next','0');
  console.info('H011A2F3_SEED_DONE tag='+tag+' cases='+CASES.length.toString());
}
// Runs the next pending case (counter 0..2N-1: first pass, then second pass after restart).
export async function recoverRecordIsolation(ctx:common.UIAbilityContext):Promise<void>{
  const tag=await readFile(ctx,'a2f3.tag');const next=Number(await readFile(ctx,'a2f3.next'));
  const total=CASES.length*2;
  if(tag===''||!(next>=0)||next>=total){console.info('H011A2F3_NOTHING_TO_RUN');return;}
  await writeFile(ctx,'a2f3.next',(next+1).toString());
  const k=next%CASES.length;const pass=Math.floor(next/CASES.length)+1;const root=ctx.filesDir;
  const pre='h011-a2f3-'+tag+'-'+k.toString();
  let rep:RecoveryReport|undefined=undefined;let threw='';let uncertain=false;let c:LabLiveCatalog|undefined=undefined;
  try{
    c=await LabLiveCatalog.open(ctx,dbName(tag,k));
    // k=6, first pass: real filesystem uncertainty (no data damage) must still quarantine.
    let armed=k===6&&pass===1;
    const io=new LabFsBoundary((stage:string,after:boolean)=>{if(armed&&stage==='list'&&!after){armed=false;throw new Error('injected fs fault');}});
    let direct='';
    if(k===9){
      // Direct verification of the damaged pointer, before any startup recovery.
      try{await c.verifyLocal(FOLDER,'bad.bin');direct='none';}catch(e){direct=(e instanceof CatalogRecordError)?'record':'other';}
      direct+=' directUncertain='+(c.isUncertain()?'1':'0');
      if(!c.isUncertain()){direct+=' badVerified='+(await c.inspect("SELECT COALESCE(last_verified_ms,-1)>0 FROM local_files WHERE name='bad.bin'"))+' otherVerified='+(await c.inspect("SELECT COALESCE(last_verified_ms,-1)>0 FROM local_files WHERE name='other.bin'"));}
    }
    try{rep=await c.recover(io);}catch(e){threw=(e as Error).message.substring(0,80).replace(/ /g,'_');}
    uncertain=c.isUncertain();
    let line='H011A2F3_CASE case='+k.toString()+' name='+CASES[k]+' pass='+pass.toString()+' threw='+(threw===''?'no':threw)+' uncertain='+(uncertain?'1':'0')+(direct===''?'':' direct='+direct);
    if(rep!==undefined){line+=' recovered='+rep.recovered.toString()+' quarantined='+rep.quarantined.toString()+' valid='+rep.valid.toString()+' invalid='+rep.invalid.toString()+' aborted='+rep.aborted.toString();}
    if(!uncertain){
      line+=' bad='+await c.inspect("SELECT state||'/'||COALESCE(error_code,'') FROM transfers WHERE name='bad.bin'");
      line+=' good='+await c.inspect("SELECT state FROM transfers WHERE name='good.bin'");
      line+=' active='+await c.inspect("SELECT count(*) FROM transfers WHERE state IN ('planned','transferring','assembled','renamed')");
      line+=' integrity='+await c.inspect('SELECT integrity_check FROM pragma_integrity_check');
      let goodOk='no';try{goodOk=(await c.verifyLocal(FOLDER,'good.bin')).sha256===ABC?'yes':'bad';}catch(e){goodOk='err';}
      line+=' goodVerify='+goodOk;
    }
    line+=' badPartial='+((await fileIo.access(root+'/'+pre+'-bad/.partial'))?'1':'0')+' badFinal='+((await fileIo.access(root+'/'+pre+'-bad/bad.bin'))?'1':'0');
    console.info(line);
  }catch(e){console.error('H011A2F3_CASE_ERROR case='+k.toString()+' '+(e as Error).message);}
  finally{if(c!==undefined&&!c.isUncertain()){try{await c.close();}catch(e){}}}
}
