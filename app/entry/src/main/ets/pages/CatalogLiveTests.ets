import { LiveCatalog, CatalogIntent, LocalProof, emptyFile, FileInfo, FileIndex, unhex, hex, createOwner } from '@harmonysync/core';
import { LabLiveCatalog } from './LabBridge';
import { common } from '@kit.AbilityKit';
import { fileIo } from '@kit.CoreFileKit';

const ABC:string='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
const XYZ:string='3608bca1e44ea6c4d268eb6db02260269892c0b42b86bbf1e77a6fa16c3c9282';
function check(ok:boolean,label:string):void{if(!ok){throw new Error(label);}}
async function rejects<T>(p:Promise<T>,message?:string):Promise<void>{
  let rejected=false;let reason='';
  try{await p;}catch(e){rejected=true;reason=(e as Error).message;}
  check(rejected&&(message===undefined||reason===message),'expected rejection '+message+' got '+reason);
}
async function setBytes(path:string,b:Uint8Array,create:boolean):Promise<void>{
  const mode=fileIo.OpenMode.READ_WRITE|fileIo.OpenMode.NOFOLLOW|(create?fileIo.OpenMode.CREATE:0);
  const fd=await fileIo.open(path,mode);
  try{check(await fileIo.write(fd.fd,b.buffer,{offset:0})===b.length,'guard fixture write');await fileIo.fsync(fd.fd);}finally{await fileIo.close(fd);}
}
export async function auditCatalog(c:LabLiveCatalog):Promise<number>{
  let n=0;
  check(await c.inspect("SELECT count(*) FROM index_receipts WHERE folder_id='h011-lab'")==='10','ten index receipts');n++;
  check(await c.inspect("SELECT count(*) FROM index_receipts WHERE folder_id='h011-lab' AND file_count=3")==='10','all three metadata entries per receipt');n++;
  check(await c.inspect("SELECT count(*) FROM index_receipt_files")==='30','immutable receipt files');n++;
  check(await c.inspect("SELECT count(*) FROM remote_files WHERE folder_id='h011-lab'")==='3','remote catalog');n++;
  check(await c.inspect("SELECT count(*) FROM remote_index_state WHERE index_id='0' AND max_sequence='0'")==='1','delta withheld');n++;
  check(await c.inspect("SELECT count(*) FROM transfers")==='7','seven intents');n++;
  check(await c.inspect("SELECT count(*) FROM transfers WHERE state='committed'")==='7','seven committed');n++;
  check(await c.inspect("SELECT count(*) FROM transfer_receipts")==='7','snapshot association');n++;
  check(await c.inspect("SELECT count(*) FROM transfer_hashes")==='7','disk hash evidence');n++;
  check(await c.inspect("SELECT count(*) FROM local_files")==='3','three current local pointers');n++;
  check(await c.inspect("SELECT count(*) FROM transfer_blocks WHERE state<>'verified'")==='0','all blocks verified');n++;
  check(await c.inspect("SELECT count(*) FROM transfer_blocks WHERE request_id IS NOT NULL")==='7','seven nonempty block requests');n++;
  check(await c.inspect("SELECT count(*) FROM transfers WHERE name='absent.bin'")==='0','no missing-file intent');n++;
  check(await c.inspect("SELECT count(*) FROM pragma_foreign_key_check")==='0','base FK integrity');n++;
  check(await c.inspect('SELECT integrity_check FROM pragma_integrity_check')==='ok','SQLite integrity');n++;
  const names:string[]=['notes-ř.txt','sample-2026.bin','empty.dat'];
  for(let i=0;i<names.length;i++){
    const p=await c.verifyLocal('h011-lab',names[i]);console.info('H0112B_LOCAL '+p.name+' '+p.size+' '+p.sha256);n++;
  }
  console.info('H0112B_AUDIT PASS '+n.toString());return n;
}
export async function guardCatalog(ctx:common.UIAbilityContext):Promise<number>{
  const c=await LabLiveCatalog.open(ctx,'h0112b-guard-v1.db');let n=0;
  const op=await c.beginOperation();
  try{
    check(await c.inspect('SELECT count(*) FROM transfers')==='0','fresh guard lab');n++;
    const peer=new Uint8Array(32).fill(91);
    const old=emptyFile('guard.bin');old.size='3';old.blockSize=131072;old.sequence='1';
    old.version.push({id:'18446744073709551615',value:'1'});
    old.blocks.push({offset:'0',size:3,hash:unhex(ABC)});
    const first:FileIndex={folder:'h0112b-guard',files:[old]};
    const receipt=await c.recordIndex(first,peer,'Synthetic guard peer',op);
    const tx='h011-guard-'+Date.now().toString();
    const t=await c.plan(ctx.filesDir,receipt,tx,old,false,op);
    check(!(await fileIo.access(ctx.filesDir+'/'+tx)),'intent before directory');n++;
    check(await c.inspect("SELECT state FROM transfers") === 'planned','planned before disk');n++;
    await rejects<CatalogIntent>(c.plan(ctx.filesDir,receipt,tx+'-other',old,false,op));n++;
    const stale:CatalogIntent={id:t.id,generation:t.generation-1,transaction:t.transaction,folder:t.folder,name:t.name,relativePath:t.relativePath};
    await rejects<void>(c.transferring(stale,op),'catalog stale transition');n++;
    check(await c.inspect("SELECT state FROM transfers") === 'planned','stale no mutation');n++;
    const newer=emptyFile('guard.bin');newer.size='3';newer.blockSize=131072;newer.sequence='2';
    newer.version.push({id:'18446744073709551615',value:'2'});
    newer.blocks.push({offset:'0',size:3,hash:unhex(XYZ)});
    const next:FileIndex={folder:'h0112b-guard',files:[newer]};
    const nextReceipt=await c.recordIndex(next,peer,'Synthetic guard peer',op);
    const snapshot=await c.manifest(receipt,old.name);
    check(snapshot.sequence==='1'&&hex(snapshot.blocks[0].hash)===ABC&&snapshot.version[0].value==='1','old receipt unchanged');n++;
    const newest=await c.manifest(nextReceipt,old.name);
    check(newest.sequence==='2'&&hex(newest.blocks[0].hash)===XYZ&&newest.version[0].value==='2','new receipt separate');n++;
    check(await c.inspect('SELECT sequence FROM remote_files')==='2','latest observed metadata');n++;
    await rejects<LocalProof>(c.verifyLocal(t.folder,t.name,op),'local file not committed');n++;
    // Deliberately simulate a dishonest caller claiming an assembled/renamed
    // file. The final publication operation must still inspect disk bytes.
    await c.transferring(t,op);
    await rejects<void>(c.assembled(t,ABC,op),'catalog incomplete blocks');n++;
    await c.requested(t,0,1,op);await c.written(t,0,1,op);
    await c.assembled(t,ABC,op);await c.renamed(t,op);
    // A2 lease contract: the owned transaction directory must exist before a
    // publication is attempted. A missing directory is an uncertain filesystem
    // fault that quarantines the catalog, so that case is asserted separately
    // by guardQuarantine(); here the publication must fail on the missing
    // target file alone and must leave the catalog certain.
    await fileIo.mkdir(ctx.filesDir+'/'+tx);await createOwner(ctx.filesDir+'/'+tx,await c.owner(t,op));
    await rejects<LocalProof>(c.publish(t,op));n++;
    check(await c.inspect('SELECT count(*) FROM local_files')==='0'&&!c.isUncertain(),'missing target not published and catalog still certain');n++;
    check(await c.inspect('SELECT state FROM transfers')==='renamed','failed verification not committed');n++;
    const path=ctx.filesDir+'/'+t.relativePath;
    await setBytes(path,unhex('78797a'),true);
    await rejects<LocalProof>(c.publish(t,op),'catalog disk block mismatch');n++;
    check(await c.inspect('SELECT count(*) FROM local_files')==='0','corrupt target not published');n++;
    await setBytes(path,unhex('616263'),false);
    const proof=await c.publish(t,op);
    check(proof.sha256===ABC&&await c.inspect('SELECT state FROM transfers')==='committed','old immutable version verified');n++;
    check(await c.inspect("SELECT lower(hex(sha256)) FROM local_files")===ABC,'actual local digest');n++;
    await setBytes(path,unhex('78797a'),false);
    await rejects<LocalProof>(c.verifyLocal(t.folder,t.name,op),'catalog disk block mismatch');n++;
    check(await c.inspect('SELECT count(*) FROM local_files WHERE last_verified_ms IS NULL')==='1','corruption clears current verification');n++;
    await setBytes(path,unhex('616263'),false);
    check((await c.verifyLocal(t.folder,t.name,op)).sha256===ABC,'restored proof');n++;
    await fileIo.rename(path,ctx.filesDir+'/'+tx+'/held.bin');
    try{
      await rejects<LocalProof>(c.verifyLocal(t.folder,t.name,op));n++;
      check(await c.inspect('SELECT count(*) FROM local_files WHERE last_verified_ms IS NULL')==='1','missing clears verification');n++;
    }finally{await fileIo.rename(ctx.filesDir+'/'+tx+'/held.bin',path);}
    check((await c.verifyLocal(t.folder,t.name,op)).sha256===ABC,'restored target reverified');n++;
    console.info('H0112B_GUARDS PASS '+n.toString());return n;
  }finally{await c.endOperation(op);await c.close();}
}
// A2 quarantine contract. Publishing while the owned transaction directory is
// missing is an uncertain filesystem fault: the catalog must quarantine itself
// and refuse every further lease-carrying call instead of continuing quietly.
export async function guardQuarantine(ctx:common.UIAbilityContext):Promise<number>{
  const c=await LabLiveCatalog.open(ctx,'h0112b-quarantine-v1.db');let n=0;
  const op=await c.beginOperation();
  try{
    check(await c.inspect('SELECT count(*) FROM transfers')==='0','fresh quarantine lab');n++;
    const peer=new Uint8Array(32).fill(92);
    const old=emptyFile('guard.bin');old.size='3';old.blockSize=131072;old.sequence='1';
    old.version.push({id:'18446744073709551615',value:'1'});
    old.blocks.push({offset:'0',size:3,hash:unhex(ABC)});
    const first:FileIndex={folder:'h0112b-quarantine',files:[old]};
    const receipt=await c.recordIndex(first,peer,'Synthetic guard peer',op);
    const tx='h011-quarantine-'+Date.now().toString();
    const t=await c.plan(ctx.filesDir,receipt,tx,old,false,op);
    await c.transferring(t,op);await c.requested(t,0,1,op);await c.written(t,0,1,op);
    await c.assembled(t,ABC,op);await c.renamed(t,op);
    check(!(await fileIo.access(ctx.filesDir+'/'+tx)),'no transaction directory before publication');n++;
    await rejects<LocalProof>(c.publish(t,op));n++;
    check(c.isUncertain(),'publication without the owned directory quarantines the catalog');n++;
    await rejects<string>(c.owner(t,op),'catalog operation lease required');n++;
    check(await c.inspect('SELECT state FROM transfers')==='renamed','quarantine leaves the intent uncommitted');n++;
    console.info('H0112B_QUARANTINE PASS '+n.toString());return n;
  }finally{await c.endOperation(op);await c.close();}
}
