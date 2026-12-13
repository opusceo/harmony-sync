import { unhex } from '@harmonysync/core';
import { LabCatalogStore } from './LabBridge';
import { common } from '@kit.AbilityKit';
import { relationalStore } from '@kit.ArkData';
const DB:string='h0112a-lab-v2.db';
const DEVICE:Uint8Array=new Uint8Array(32).fill(17);
const OTHER:Uint8Array=new Uint8Array(32).fill(34);
const DIGEST:string='59f410ae5e17962412e2aed4f815918f634932f2abf084f00bb638c4db017850';
const MAX_U:string='18446744073709551615';
const MAX_I:string='9223372036854775807';
let hold:relationalStore.Transaction|undefined=undefined;
let heldStore:LabCatalogStore|undefined=undefined;
function check(ok:boolean,label:string):void{if(!ok){throw new Error(label);}}
async function count(tx:relationalStore.Transaction,sql:string):Promise<number>{
  const rs=await tx.querySql(sql);
  try{check(rs.goToFirstRow(),'count row');return rs.getLong(0);}finally{rs.close();}
}
async function rejectSql(tx:relationalStore.Transaction,sql:string,args:relationalStore.ValueType[]):Promise<void>{
  let rejected=false;try{await tx.execute(sql,args);}catch(e){console.info('H0112A_CONSTRAINT '+(e as Error).message);rejected=true;}
  check(rejected,'constraint not enforced');
}
export async function prepareCatalog(ctx:common.UIAbilityContext):Promise<number>{
  const store=await LabCatalogStore.open(ctx,DB);let n=0;
  try{
    check(await store.scalar("SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('schema_meta','devices','folders','folder_devices','remote_index_state','remote_files','remote_file_versions','remote_file_blocks','local_files','transfers','transfer_blocks')")==='11','schema tables');n++;
    check(await store.scalar("SELECT value FROM schema_meta WHERE key='schema_version'")==='1','schema version');n++;
    const journal=await store.scalar('SELECT journal_mode FROM pragma_journal_mode');
    const sync=await store.scalar('SELECT synchronous FROM pragma_synchronous');
    const foreign=await store.scalar('SELECT foreign_keys FROM pragma_foreign_keys');
    console.info('H0112A_PRAGMA journal='+journal+' synchronous='+sync+' foreign_keys='+foreign);
    check(journal.toLowerCase()==='wal','WAL');n++;
    check(sync==='2'||sync==='3','FULL or EXTRA synchronous');n++;
    const fkProbe=await store.begin();
    try{
      const writerFK=await count(fkProbe,'SELECT foreign_keys FROM pragma_foreign_keys');
      console.info('H0112A_FK_WRITER '+writerFK.toString());
      await rejectSql(fkProbe,"INSERT INTO folder_devices(folder_id,device_id) VALUES(?,?)",['not-a-folder',OTHER]);n++;
    }finally{await fkProbe.rollback();}
    check(await store.scalar("SELECT count(*) FROM transfers")==='0','fresh lab required');n++;
    const tx=await store.begin();
    try{
      await tx.execute("INSERT INTO devices(device_id,short_id,name,cert_sha256,created_ms) VALUES(?,?,?,?,?)",[DEVICE,MAX_U,'Synthetic peer',DEVICE,1]);
      await tx.execute("INSERT INTO folders(folder_id,label,local_root) VALUES(?,?,?)",['h0112-test','Synthetic','h0112a']);
      await tx.execute("INSERT INTO folder_devices(folder_id,device_id) VALUES(?,?)",['h0112-test',DEVICE]);
      await tx.execute("INSERT INTO remote_index_state(folder_id,device_id,index_id,max_sequence,verified_ms) VALUES(?,?,?,?,?)",['h0112-test',DEVICE,MAX_U,MAX_I,1]);
      await tx.execute("INSERT INTO remote_files(id,folder_id,device_id,name,type,size,block_size,modified_s,modified_ns,modified_by,permissions,sequence,symlink_target) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",[1,'h0112-test',DEVICE,'synthetic.bin',0,'131072',131072,MAX_I,999999999,MAX_U,420,MAX_I,'']);
      await tx.execute("INSERT INTO remote_file_versions(file_id,short_id,value) VALUES(?,?,?)",[1,MAX_U,MAX_U]);
      await tx.execute("INSERT INTO remote_file_blocks(file_id,idx,offset,size,hash) VALUES(?,?,?,?,?)",[1,0,'0',131072,unhex(DIGEST)]);
      await tx.execute("INSERT INTO transfers(id,folder_id,name,device_id,file_id,version_snapshot,state,tx_dir,partial_path,target_path,session_gen,created_ms,updated_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",[1,'h0112-test','synthetic.bin',DEVICE,1,'[]','planned','h0112a-tx','h0112a-tx/.partial','h0112a-tx/synthetic.bin',7,1,1]);
      await tx.execute("INSERT INTO transfer_blocks(transfer_id,idx,state,updated_ms) VALUES(?,?,?,?)",[1,0,'pending',1]);
      check(await count(tx,"SELECT count(*) FROM transfers WHERE state='planned' AND session_gen=7")===1,'planned row');n++;
      await tx.commit();
    }catch(e){await tx.rollback();throw new Error((e as Error).message);}
    check(await store.scalar("SELECT index_id FROM remote_index_state")===MAX_U,'uint64 index');n++;
    check(await store.scalar("SELECT max_sequence FROM remote_index_state")===MAX_I,'int64 sequence');n++;
    check(await store.scalar("SELECT modified_s FROM remote_files")===MAX_I,'int64 mtime');n++;
    check(await store.scalar("SELECT value FROM remote_file_versions")===MAX_U,'uint64 version');n++;
    check(await store.scalar("SELECT typeof(index_id)||':'||typeof(max_sequence) FROM remote_index_state")==='text:text','text storage');n++;
    check(await store.scalar("SELECT lower(hex(hash)) FROM remote_file_blocks")===DIGEST,'blob round trip');n++;
    check(await store.scalar("SELECT count(*) FROM pragma_foreign_key_check")==='0','FK check');n++;
    const constraints=await store.begin();
    try{
      await rejectSql(constraints,"INSERT INTO folder_devices(folder_id,device_id) VALUES(?,?)",['not-a-folder',OTHER]);n++;
      await rejectSql(constraints,"INSERT INTO remote_file_blocks(file_id,idx,offset,size,hash) VALUES(?,?,?,?,?)",[1,1,'131072',1,new Uint8Array(31)]);n++;
      await rejectSql(constraints,"INSERT INTO transfers(id,folder_id,name,device_id,file_id,version_snapshot,state,target_path,session_gen,created_ms,updated_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?)",[2,'h0112-test','synthetic.bin',DEVICE,1,'[]','transferring','other',8,1,1]);n++;
      await rejectSql(constraints,"UPDATE transfers SET state='unknown' WHERE id=?",[1]);n++;
      await rejectSql(constraints,"UPDATE remote_file_blocks SET file_id=999 WHERE file_id=?",[1]);n++;
      await rejectSql(constraints,"DELETE FROM remote_files WHERE id=?",[1]);n++;
      await rejectSql(constraints,"UPDATE remote_files SET id=999 WHERE id=?",[1]);n++;
      await constraints.rollback();
    }catch(e){await constraints.rollback();throw new Error((e as Error).message);}
    const cas=await store.begin();
    try{
      await cas.execute("UPDATE transfers SET state='transferring',session_gen=8 WHERE id=1 AND state='planned' AND session_gen=7");
      check(await count(cas,"SELECT changes()")===1,'CAS current');n++;
      await cas.execute("UPDATE transfers SET state='committed' WHERE id=1 AND state='transferring' AND session_gen=7");
      check(await count(cas,"SELECT changes()")===0,'CAS stale');n++;
      check(await count(cas,"SELECT count(*) FROM transfers WHERE state='transferring' AND session_gen=8")===1,'CAS preserved');n++;
      await cas.commit();
    }catch(e){await cas.rollback();throw new Error((e as Error).message);}
    const rollback=await store.begin();
    await rollback.execute("UPDATE transfers SET state='failed' WHERE id=1");
    await rollback.execute("INSERT INTO schema_meta(key,value) VALUES('rolled_back','yes')");
    await rollback.rollback();
    check(await store.scalar("SELECT state FROM transfers WHERE id=1")==='transferring','rollback state');n++;
    check(await store.scalar("SELECT count(*) FROM schema_meta WHERE key='rolled_back'")==='0','rollback insert');n++;
    check(await store.scalar("SELECT count(*) FROM local_files")==='0','no unverified local entry');n++;
    console.info('H0112A_PREPARED PASS '+n.toString());
    hold=await store.begin();heldStore=store;
    await hold.execute("UPDATE transfers SET state='committed' WHERE id=1");
    await hold.execute("INSERT INTO schema_meta(key,value) VALUES('uncommitted_crash','yes')");
    check(await count(hold,"SELECT count(*) FROM transfers WHERE state='committed'")===1,'uncommitted visible in tx');
    console.info('H0112A_CRASH_READY');
    return n;
  }catch(e){if(hold===undefined){await store.close();}throw new Error((e as Error).message);}
}
export async function reopenCatalog(ctx:common.UIAbilityContext):Promise<number>{
  check(hold===undefined&&heldStore===undefined,'restart required');
  const db=await LabCatalogStore.open(ctx,DB);let n=0;
  try{
    check(await db.scalar("SELECT state FROM transfers WHERE id=1")==='transferring','uncommitted change lost');n++;
    check(await db.scalar("SELECT session_gen FROM transfers WHERE id=1")==='8','generation persisted');n++;
    check(await db.scalar("SELECT count(*) FROM schema_meta WHERE key='uncommitted_crash'")==='0','uncommitted insert lost');n++;
    check(await db.scalar("SELECT index_id FROM remote_index_state")===MAX_U,'remote id persisted');n++;
    check(await db.scalar("SELECT sequence FROM remote_files")===MAX_I,'sequence persisted');n++;
    check(await db.scalar("SELECT lower(hex(hash)) FROM remote_file_blocks")===DIGEST,'block persisted');n++;
    check(await db.scalar("SELECT value FROM remote_file_versions")===MAX_U,'version persisted');n++;
    check(await db.scalar("SELECT count(*) FROM local_files")==='0','no claimed publication');n++;
    check(await db.scalar("SELECT integrity_check FROM pragma_integrity_check")==='ok','sqlite integrity');n++;
    const tx=await db.begin();
    try{
      await tx.execute("UPDATE transfers SET state='aborted',updated_ms=2 WHERE id=1 AND state='transferring' AND session_gen=8");
      check(await count(tx,"SELECT changes()")===1,'recovery CAS');n++;
      await tx.commit();
    }catch(e){await tx.rollback();throw new Error((e as Error).message);}
    check(await db.scalar("SELECT state FROM transfers WHERE id=1")==='aborted','recovered terminal state');n++;
    console.info('H0112A_REOPEN PASS '+n.toString());
    return n;
  }finally{await db.close();}
}
