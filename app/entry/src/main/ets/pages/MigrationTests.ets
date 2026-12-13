import { LiveCatalog, CatalogIntent, LifecycleLease, FileInfo, FileIndex, emptyFile, encodeIndex, hex, unhex, CatalogUncertainError } from '@harmonysync/core';
import { LabCatalogStore, LabLiveCatalog } from './LabBridge';
import { common } from '@kit.AbilityKit';
import { relationalStore } from '@kit.ArkData';
import { fileIo } from '@kit.CoreFileKit';
import { LEGACY_LIVE_DDL } from './MigrationLegacyDDL';
const FOLDER:string='h011-a02-legacy';
const SHA:string='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
class Count {
  n:number=0;
  check(ok:boolean,label:string):void{if(!ok){throw new Error(label);}this.n++;}
}
async function writeBytes(path:string):Promise<void>{
  const fd=await fileIo.open(path,fileIo.OpenMode.CREATE|fileIo.OpenMode.READ_WRITE|fileIo.OpenMode.NOFOLLOW);
  try{const b=unhex('616263');if(await fileIo.write(fd.fd,b.buffer)!==3){throw new Error('fixture write');}await fileIo.fsync(fd.fd);}finally{await fileIo.close(fd);}
}
async function bytes(path:string,q:Count):Promise<void>{
  const fd=await fileIo.open(path,fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.NOFOLLOW);
  try{const b=new ArrayBuffer(3);q.check((await fileIo.stat(fd.fd)).size===3&&await fileIo.read(fd.fd,b)===3&&hex(new Uint8Array(b))==='616263','fixture bytes retained');}finally{await fileIo.close(fd);}
}
function fixture(name:string,seq:number):FileInfo{
  const f=emptyFile(name);f.size='3';f.sequence=seq.toString();f.blockSize=131072;f.blocks.push({offset:'0',size:3,hash:unhex(SHA)});return f;
}
async function oldCatalog(ctx:common.UIAbilityContext,dbName:string,tag:string,mode:string):Promise<string[]>{
  const db=await LabCatalogStore.open(ctx,dbName);
  const paths:string[]=[];
  try{
    await db.transaction<void>(async(tx:relationalStore.Transaction)=>{
      for(let i=0;i<LEGACY_LIVE_DDL.length;i++){await tx.execute(LEGACY_LIVE_DDL[i]);}
      await tx.execute("INSERT INTO schema_meta(key,value) VALUES ('live_catalog_version','1')");
      const peer=new Uint8Array(32);
      await tx.execute("INSERT INTO devices(device_id,short_id,cert_sha256,created_ms) VALUES(?,?,?,0)",[peer,'0',peer]);
      await tx.execute("INSERT INTO folders(folder_id,local_root) VALUES(?,'.')",[FOLDER]);
      await tx.execute("INSERT INTO folder_devices(folder_id,device_id) VALUES(?,?)",[FOLDER,peer]);
      const count=mode==='clean'?5:2;
      await tx.execute("INSERT INTO index_receipts(id,folder_id,device_id,observed_max_sequence,file_count,received_ms) VALUES(1,?,?,?,?,0)",[FOLDER,peer,count.toString(),count]);
      const states:string[]=['planned','transferring','assembled','renamed','committed'];
      for(let i=0;i<count;i++){
        const id=i+1;const name='legacy-'+id.toString()+'.bin';const f=fixture(name,id);
        const dir=tag+'-'+(mode==='dir'?0:i).toString();
        const part=mode==='partial'?tag+'-0/.partial':dir+'/.partial';
        const target=dir+'/'+name;
        await tx.execute("INSERT INTO remote_files(id,folder_id,device_id,name,type,size,block_size,modified_s,sequence) VALUES(?,?,?,?,0,'3',131072,'0',?)",[id,FOLDER,peer,name,f.sequence]);
        await tx.execute("INSERT INTO remote_file_blocks(file_id,idx,offset,size,hash) VALUES(?,0,'0',3,?)",[id,unhex(SHA)]);
        const ix:FileIndex={folder:FOLDER,files:[f]};
        await tx.execute("INSERT INTO index_receipt_files(receipt_id,name,file_id,manifest) VALUES(1,?,?,?)",[name,id,encodeIndex(ix)]);
        await tx.execute("INSERT INTO transfers(id,folder_id,name,device_id,file_id,version_snapshot,state,tx_dir,partial_path,target_path,session_gen,created_ms,updated_ms) VALUES(?,?,?,?,?,'[]','planned',?,?,?,1,0,0)",[id,FOLDER,name,peer,id,dir,part,target]);
        await tx.execute("INSERT INTO transfer_receipts(transfer_id,receipt_id,name) VALUES(?,1,?)",[id,name]);
        await tx.execute("INSERT INTO transfer_blocks(transfer_id,idx,state,updated_ms) VALUES(?,0,'pending',0)",[id]);
        if(mode==='clean'&&i>0){
          await tx.execute("UPDATE transfers SET state='transferring' WHERE id=?",[id]);
          await tx.execute("UPDATE transfer_blocks SET state='written',request_id=1 WHERE transfer_id=?",[id]);
          if(i>=2){
            await tx.execute("INSERT INTO transfer_hashes(transfer_id,sha256) VALUES(?,?)",[id,unhex(SHA)]);
            await tx.execute("UPDATE transfer_blocks SET state='verified' WHERE transfer_id=?",[id]);
            await tx.execute("UPDATE transfers SET state=? WHERE id=?",[states[i],id]);
            if(i===4){await tx.execute("INSERT INTO local_files(folder_id,name,local_path,size,sha256,source_file_id,version_snapshot,committed_ms,last_verified_ms) VALUES(?,?,?,'3',?,?,'[]',0,0)",[FOLDER,name,target,unhex(SHA),id]);}
          }
        }
        paths.push(ctx.filesDir+'/'+(mode==='clean'&&i>=3?target:part));
      }
    });
  }finally{await db.close();}
  for(let i=0;i<paths.length;i++){
    const path=paths[i];const dir=path.substring(0,path.lastIndexOf('/'));
    if(!(await fileIo.access(dir))){await fileIo.mkdir(dir);}
    if(!(await fileIo.access(path))){await writeBytes(path);}
  }
  return paths;
}
const INDICES:string="SELECT count(*) FROM sqlite_master WHERE name IN ('transfer_tx_dir_unique','transfer_partial_path_unique','transfer_owners','transfer_owner_identity','transfer_owner_no_update','transfer_owner_no_delete')";
async function collision(ctx:common.UIAbilityContext,tag:string,mode:string,q:Count):Promise<void>{
  const dbName='h0115-a02-'+tag+'-'+mode+'.db';const dir='h011-a02-'+tag+'-'+mode;
  const paths=await oldCatalog(ctx,dbName,dir,mode);
  const before=await LabCatalogStore.open(ctx,dbName);
  const snapshot=await before.scalar("SELECT group_concat(id||':'||state||':'||tx_dir||':'||partial_path||':'||target_path,';') FROM (SELECT * FROM transfers ORDER BY id)");
  q.check(await before.scalar(INDICES)==='0','old schema fixture');
  await before.close();
  let rejected=false;let uncertain=false;let error='';
  try{const c=await LabLiveCatalog.open(ctx,dbName);await c.close();}catch(e){rejected=true;uncertain=e instanceof CatalogUncertainError;error=(e as Error).message;}
  q.check(rejected&&!uncertain,'collision refused with confirmed rollback '+error);
  const reopened=await LabCatalogStore.open(ctx,dbName);
  try{
    q.check(await reopened.scalar(INDICES)==='0','all migration DDL rolled back');
    q.check(await reopened.scalar("SELECT group_concat(id||':'||state||':'||tx_dir||':'||partial_path||':'||target_path,';') FROM (SELECT * FROM transfers ORDER BY id)")===snapshot,'old identity preserved');
    q.check(await reopened.scalar('SELECT count(*) FROM transfer_receipts')==='2','receipts preserved');
    q.check(await reopened.scalar('SELECT count(*) FROM transfer_blocks')==='2','blocks preserved');
    q.check(await reopened.scalar('SELECT integrity_check FROM pragma_integrity_check')==='ok','integrity');
  }finally{await reopened.close();}
  await bytes(paths[0],q);
  const op=await LifecycleLease.acquire(ctx.filesDir);await op.finish();q.check(true,'normal lease release');
  console.info('H011A02_COLLISION PASS '+mode+' error='+error);
}
export async function runMigrationTests(ctx:common.UIAbilityContext,red:boolean):Promise<void>{
  const q=new Count();const tag=Date.now().toString();
  await collision(ctx,tag,'dir',q);await collision(ctx,tag,'partial',q);
  const name='h0115-a02-'+tag+'-clean.db';
  const paths=await oldCatalog(ctx,name,'h011-a02-'+tag+'-clean','clean');
  const c=await LabLiveCatalog.open(ctx,name);
  try{
    q.check(await c.inspect(INDICES)==='6','new ownership schema installed');
    q.check(await c.inspect('SELECT count(*) FROM transfer_owners')==='0','no fabricated ownership');
    q.check(await c.inspect('SELECT count(*) FROM transfers')==='5','history retained');
    const before=await c.verifyLocal(FOLDER,'legacy-5.bin');
    q.check(before.sha256===SHA&&before.size==='3','legacy committed read-only verification');
    const report=await c.recover();
    q.check(report.quarantined===4&&report.aborted===0&&report.recovered===0&&report.valid===1,'old intents quarantined');
    if(red){
      q.check(await c.inspect("SELECT count(*) FROM transfers WHERE state IN ('planned','transferring','assembled','renamed')")==='4','red active legacy rows');
      const repeat=await c.recover();q.check(repeat.quarantined===4,'red repeats indefinitely');
      const f=fixture('legacy-1.bin',1);const ix:FileIndex={folder:FOLDER,files:[f]};
      const op=await c.beginOperation();let denied=false;
      try{const receipt=await c.recordIndex(ix,new Uint8Array(32),'migration fixture',op);try{await c.plan(ctx.filesDir,receipt,'h011-a02-'+tag+'-red-new',f,true,op);}catch(e){denied=(e as Error).message.indexOf('ownership unprovable')>=0;}}finally{await c.endOperation(op);}
      q.check(denied,'legacy resume blocked');
      console.info('H011A02_RED_CONFIRMED checks='+q.n.toString());
      return;
    }
    q.check(await c.inspect("SELECT count(*) FROM transfers WHERE state='failed' AND error_code='legacy_unowned'")==='4','legacy terminal recorded');
    q.check(await c.inspect("SELECT count(*) FROM transfers WHERE state IN ('planned','transferring','assembled','renamed')")==='0','no active legacy blocker');
    q.check(await c.inspect("SELECT count(*) FROM transfers WHERE error_code='legacy_unowned' AND error_detail IN ('planned','transferring','assembled','renamed')")==='4','prior stage evidence');
    const repeat=await c.recover();q.check(repeat.quarantined===0&&repeat.valid===1&&repeat.recovered===0,'idempotent recovery');
    for(let i=0;i<paths.length;i++){await bytes(paths[i],q);}
    q.check(await c.inspect('SELECT count(*) FROM transfer_owners')==='0','no retroactive token');
    q.check(await c.inspect('SELECT count(*) FROM local_files')==='1','old committed pointer retained');
    const f=fixture('legacy-1.bin',1);const ix:FileIndex={folder:FOLDER,files:[f]};
    const op=await c.beginOperation();
    try{
      const receipt=await c.recordIndex(ix,new Uint8Array(32),'migration fixture',op);
      const next=await c.plan(ctx.filesDir,receipt,'h011-a02-'+tag+'-new',f,true,op);
      q.check((await c.owner(next,op)).length===64,'new intent owns fresh token');
      q.check((await c.resumeSources(next,op)).length===0,'legacy bytes never resumed');
      q.check(await c.inspect('SELECT count(*) FROM resume_attempts')==='0','no legacy lineage');
    }finally{await c.endOperation(op);}
    q.check(await c.inspect('SELECT integrity_check FROM pragma_integrity_check')==='ok','integrity');
    console.info('H011A02_GREEN PASS checks='+q.n.toString());
  }finally{await c.close();}
}
