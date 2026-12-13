import { SessionRejectedError } from './SessionAdmission';
import { FsBoundary, FsUncertainError } from './FsBoundary';
import { common } from '@kit.AbilityKit';
import { relationalStore } from '@kit.ArkData';
import { fileIo } from '@kit.CoreFileKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { CatalogStore } from './CatalogStore';
import { LifecycleLease } from './LifecycleLease';
import { CatalogUncertainError } from './TransactionBoundary';
import { FileInfo, FileIndex, Counter, encodeIndex, decodeIndex, validPath, transferable } from './IndexCodec';
import { hex, unhex } from './BepCodec';
import { ASSEMBLY_MAX } from './SandboxAssembly';
import { LIVE_DDL } from './LiveCatalogDDL';
import { ReuseSource } from './LocalReuse';
import { safeFilePath, checkStoredPath, inspectOwnedTree, OwnedTree, prepareTarget, removeOwnedPartial, assertOwner, TreeProofError, syncPublicationTree } from './SafeTree';
import { CoreLog } from './CoreLog';

// Local laboratory seam; never derived from peer input.
export type LiveCatalogReserved = void;
export interface CatalogIntent {readonly id:number;readonly generation:number;readonly transaction:string;readonly folder:string;readonly name:string;readonly relativePath:string;}
function copyIntent(t:CatalogIntent):CatalogIntent{return {id:t.id,generation:t.generation,transaction:t.transaction,folder:t.folder,name:t.name,relativePath:t.relativePath};}
class DiskIntegrityError extends Error {}
// Provable local damage of ONE catalog record (missing/invalid receipt, manifest,
// identity or ownership evidence, inconsistent pointer). It is a property of the
// stored data, never of the database or filesystem, so it is isolated to the
// record instead of quarantining the catalog. Anything else stays uncertain.
export class CatalogRecordError extends Error {}
function recordRequire(ok:boolean,msg:string):void{if(!ok){throw new CatalogRecordError(msg);}}
// Typed refusal: the identity matched, but the tree is not an owned discardable
// attempt (e.g. the file was already published) — nothing was changed.
export class DiscardRefusedError extends Error {}
// The attempt the caller meant to discard is no longer the active one (superseded, finished or replaced).
export class StaleDiscardError extends Error {readonly transferId:number;constructor(id:number){super('discard request is stale');this.transferId=id;}}
// Typed refusal: a non-resume transfer was requested while an owned, unfinished
// attempt for the same file exists. The caller must resume or explicitly discard.
export class ResumeLineageLimitError extends Error {constructor(){super('resume lineage limit: explicit discard required');}}
const MAX_RESUME_LINKS:number=256;
export class ActiveTransferError extends Error {
  readonly transferId:number;readonly state:string;
  constructor(id:number,state:string){super('active transfer exists: resume or discard');this.transferId=id;this.state=state;}
}
export interface LocalProof {path:string;name:string;size:string;sha256:string;transferId:number;}
interface Snapshot {folder:string;file:FileInfo;fileId:number;peer:Uint8Array;}
interface TransferSnapshot {folder:string;file:FileInfo;relativePath:string;state:string;hash:string;generation:number;}
export interface ResumeSource {readonly id:number;readonly relativePath:string;readonly owner:string;}
export interface RecoveryReport {aborted:number;recovered:number;quarantined:number;valid:number;invalid:number;}
interface RecoveryRow {s:TransferSnapshot;t:CatalogIntent;owner:string|undefined;}
interface RecoveryLocal {folder:string;name:string;}
interface LocalRecord {id:number;relativePath:string;size:string;hash:string;}
type Args = relationalStore.ValueType[];
function require(ok:boolean,msg:string):void{if(!ok){throw new Error(msg);}}
async function scalar(tx:relationalStore.Transaction,sql:string,args:Args=[]):Promise<string>{
  const rs=await tx.querySql(sql,args);
  try{require(rs.goToFirstRow(),'catalog row missing');return rs.getString(0);}finally{rs.close();}
}
async function changes(tx:relationalStore.Transaction):Promise<void>{require(await scalar(tx,'SELECT changes()')==='1','catalog stale transition');}
function safeId(s:string):number{const n=Number(s);require(Number.isSafeInteger(n)&&n>0&&n.toString()===s,'catalog id range');return n;}
function cmp(a:string,b:string):number{return a.length!==b.length?a.length-b.length:(a<b?-1:a>b?1:0);}
function shortId(b:Uint8Array):string{
  require(b.length===32,'invalid device digest');
  let digits:number[]=[0];
  for(let i=0;i<8;i++){
    let carry=b[i];
    for(let j=0;j<digits.length;j++){const v=digits[j]*256+carry;digits[j]=v%10;carry=Math.floor(v/10);}
    while(carry>0){digits.push(carry%10);carry=Math.floor(carry/10);}
  }
  return digits.reverse().join('');
}
function version(f:FileInfo):string{
  const v:Counter[]=f.version.slice();v.sort((a:Counter,b:Counter)=>cmp(a.id,b.id));return JSON.stringify(v);
}
function txName(s:string):void{require(/^h011-[A-Za-z0-9-]{1,100}$/.test(s),'invalid catalog transaction');}
function leaf(s:string):void{safeFilePath(s);}
function relative(transaction:string,name:string):string{txName(transaction);leaf(name);return transaction+'/'+name;}
// Pure check of STORED path data: only the known pure validators are translated
// into "invalid data"; no DB or filesystem call is wrapped.
function validStored(transaction:string,name:string,path:string):boolean{
  try{return relative(transaction,name)===path;}catch(e){return false;}
}
function storedTransferable(f:FileInfo):boolean{
  try{requireServable(f);return transferable(f);}catch(e){return false;}
}
function decodeFile(b:Uint8Array,folder:string,name:string):FileInfo{
  // Decoding is pure: any failure is damage of the stored manifest bytes.
  let f:FileIndex;
  try{f=decodeIndex(b,folder);}catch(e){throw new CatalogRecordError('catalog manifest invalid: '+(e as Error).message);}
  recordRequire(f.files.length===1&&f.files[0].name===name,'catalog manifest mismatch');return f.files[0];
}
// Availability of a stored entry: leaf name, regular file, neither deleted nor invalid, within the assembly limit.
function requireServable(f:FileInfo):void{leaf(f.name);require(f.type===0&&!f.invalid&&!f.deleted&&Number(f.size)<=ASSEMBLY_MAX,'file unavailable');}
// AC-ENC (F2): the narrow defensive guard of the inbound catalog. An entry that can never be transferred is
// refused before anything is planned, reused, resumed, published or recovered. The decision is the one
// canonical predicate of IndexCodec; the recorded index keeps every entry, encrypted ones included.
function requireUnencrypted(f:FileInfo):void{if(!transferable(f)){throw new Error('unsupported encrypted entry');}}
async function sha(b:Uint8Array):Promise<string>{
  const md=cryptoFramework.createMd('SHA256');if(b.length>0){await md.update({data:b});}return hex((await md.digest()).data);
}
// Validate every block from the actual published file, independently of the
// caller's claimed whole-file digest. Only trusted app-private paths are used.
async function diskHash(root:string,path:string,f:FileInfo,partial:boolean=false,owner?:string,io:FsBoundary=new FsBoundary()):Promise<string>{
  await checkStoredPath(root,path,f.name,partial,owner,io);
  requireServable(f);
  const fd=await io.open(root+'/'+path,fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.NOFOLLOW);
  let closePrimary:Error|undefined=undefined;
  try{
    const stat=await io.stat(fd.fd);if(!stat.isFile()||stat.size.toString()!==f.size){throw new DiskIntegrityError('catalog disk size mismatch');}
    const whole=cryptoFramework.createMd('SHA256');
    for(let i=0;i<f.blocks.length;i++){
      const b=f.blocks[i];if(b.size===0){continue;}
      const data=new Uint8Array(b.size);let pos=0;
      while(pos<b.size){
        const buf=new ArrayBuffer(Math.min(65536,b.size-pos));
        const n=await io.read(fd.fd,buf,Number(b.offset)+pos);
        if(n<=0||n>buf.byteLength){throw new FsUncertainError('read','catalog short read');}
        data.set(new Uint8Array(buf,0,n),pos);pos+=n;
      }
      if(await sha(data)!==hex(b.hash)){throw new DiskIntegrityError('catalog disk block mismatch');}await whole.update({data:data});
    }
    return hex((await whole.digest()).data);
  }catch(e){closePrimary=e as Error;throw e as Error;}finally{await io.closeAfter(fd,closePrimary);}
}

export class LiveCatalog {
  protected db:CatalogStore;
  protected root:string;
  private busy:boolean=false;
  private starting:boolean=false;
  private releasing:boolean=false;
  private closed:boolean=false;
  private uncertain:boolean=false;
  private sessionBusy:boolean=false;
  private operation:LifecycleLease|undefined=undefined;
  protected async acquireLease():Promise<LifecycleLease>{
    return await LifecycleLease.acquire(this.root);
  }
  async beginOperation():Promise<LifecycleLease>{
    if(this.closed||this.isUncertain()||this.starting||this.releasing||this.busy||this.operation!==undefined){throw new SessionRejectedError('catalog lifecycle busy or quarantined');}
    this.starting=true;
    try{const op=await this.acquireLease();this.operation=op;return op;}
    finally{this.starting=false;}
  }
  private requireOperation(op?:LifecycleLease):void{
    require(!this.closed&&!this.isUncertain()&&!this.releasing&&op!==undefined&&op===this.operation&&op.validFor(this.root),'catalog operation lease required');
  }
  startSession(op:LifecycleLease):void{
    if(this.closed||this.isUncertain()||this.releasing||op===undefined||op!==this.operation||!op.validFor(this.root)){throw new SessionRejectedError('catalog operation lease required');}
    if(this.sessionBusy){throw new SessionRejectedError('catalog session busy');}this.sessionBusy=true;
  }
  endSession(op:LifecycleLease,uncertain:boolean=false):void{
    require(op===this.operation&&this.sessionBusy,'catalog session lease mismatch');
    this.sessionBusy=false;if(uncertain){this.uncertain=true;}
  }
  /** The version this catalog really carries, read from the database at this moment. */
  async schemaVersion(checkpoint?:()=>void):Promise<string>{
    require(!this.closed&&!this.isUncertain(),'catalog closed or quarantined');
    return await this.runTx<string>(async (tx:relationalStore.Transaction):Promise<string>=>
      await scalar(tx,"SELECT value FROM schema_meta WHERE key='live_catalog_version'"),'schema-version',checkpoint);
  }
  isUncertain():boolean{return this.uncertain||FsBoundary.hasUncertain();}
  quarantine():void{this.uncertain=true;}
  async endOperation(op:LifecycleLease,uncertain:boolean=false):Promise<void>{
    require(op===this.operation&&!this.busy&&!this.sessionBusy&&!this.releasing,'catalog operation release mismatch');
    this.releasing=true;
    if(uncertain){this.uncertain=true;}
    try{await op.finish(this.isUncertain());}
    catch(e){this.uncertain=true;throw e as Error;}
    finally{this.operation=undefined;this.releasing=false;}
  }
  protected constructor(db:CatalogStore,root:string){this.db=db;this.root=root;}
  static async open(ctx:common.UIAbilityContext,name:string,checkpoint?:()=>void):Promise<LiveCatalog>{
    return await LiveCatalog.openWithFactory<LiveCatalog>(ctx,name,(db:CatalogStore,root:string):LiveCatalog=>new LiveCatalog(db,root),undefined,checkpoint);
  }
  protected static async openWithFactory<T extends LiveCatalog>(
    ctx:common.UIAbilityContext,
    name:string,
    factory:(db:CatalogStore,root:string)=>T,
    openStore?:(ctx:common.UIAbilityContext,name:string,startup:LifecycleLease)=>Promise<CatalogStore>,
    checkpoint?:()=>void
  ):Promise<T>{
    require(/^[a-zA-Z0-9._-]{1,100}\.db$/.test(name)&&name.indexOf('..')<0,'invalid catalog database name');
    const startup=await LifecycleLease.acquire(ctx.filesDir);
    let uncertain=false;
    try{
    if(checkpoint!==undefined){checkpoint();}
    let db:CatalogStore;
    try{db=openStore!==undefined?await openStore(ctx,name,startup):await CatalogStore.open(ctx,name,startup,undefined,checkpoint);}
    catch(e){uncertain=e instanceof CatalogUncertainError;throw e as Error;}
    const cat=factory(db,ctx.filesDir);
    try{
      await cat.write<void>(async (tx:relationalStore.Transaction)=>{
        for(let i=0;i<LIVE_DDL.length;i++){if(checkpoint!==undefined){checkpoint();}await tx.execute(LIVE_DDL[i]);}
        if(checkpoint!==undefined){checkpoint();}
        await tx.execute("INSERT OR IGNORE INTO schema_meta(key,value) VALUES ('live_catalog_version','1')");
        if(checkpoint!==undefined){checkpoint();}
        require(await scalar(tx,"SELECT value FROM schema_meta WHERE key='live_catalog_version'")==='1','unsupported live catalog schema');
      },'',checkpoint);
      return cat;
    }catch(e){uncertain=cat.uncertain||db.isUncertain();if(!uncertain){try{await db.close();}catch(close){uncertain=true;}}throw e as Error;}
    }finally{await startup.finish(uncertain);}
  }
  protected async runTx<T>(fn:(tx:relationalStore.Transaction)=>Promise<T>,_label:string,checkpoint?:()=>void):Promise<T>{
    return await this.db.transaction<T>(fn,checkpoint);
  }
  private async write<T>(fn:(tx:relationalStore.Transaction)=>Promise<T>,label:string='',checkpoint?:()=>void):Promise<T>{
    require(!this.busy&&!this.closed&&!this.isUncertain(),'catalog busy or quarantined');this.busy=true;
    try{
      try{
        return await this.runTx<T>(fn,label,checkpoint);
      }
      catch(e){if(this.db.isUncertain()||e instanceof CatalogUncertainError){this.uncertain=true;}throw e as Error;}
    }finally{this.busy=false;}
  }
  async close():Promise<void>{
    require(!this.busy&&!this.starting&&!this.releasing&&this.operation===undefined&&!this.closed,'catalog lifecycle busy');
    if(this.isUncertain()){this.closed=true;return;}
    const closeLease=await this.beginOperation();
    try{await this.db.close();this.closed=true;}
    catch(e){this.uncertain=true;this.closed=true;throw e as Error;}
    finally{await this.endOperation(closeLease);}
  }
  // Record exactly one validated full-Index frame. Not a complete-folder proof:
  // IndexUpdate and the server's advertised max_sequence are not handled yet.
  async recordIndex(index:FileIndex,peer:Uint8Array,peerName:string,op?:LifecycleLease):Promise<number>{
    this.requireOperation(op);
    const snapshot=decodeIndex(encodeIndex(index),index.folder);
    const digest=peer.slice();const sid=shortId(digest);const folder=snapshot.folder;
    let max='0';for(let i=0;i<snapshot.files.length;i++){const seq=snapshot.files[i].sequence;if(cmp(seq,max)>0){max=seq;}}
    const now=Date.now();
    return await this.write<number>(async (tx:relationalStore.Transaction)=>{
      await tx.execute('INSERT OR IGNORE INTO devices(device_id,short_id,name,cert_sha256,created_ms,last_seen_ms) VALUES(?,?,?,?,?,?)',[digest,sid,peerName,digest,now,now]);
      require(await scalar(tx,'SELECT count(*) FROM devices WHERE device_id=? AND short_id=? AND cert_sha256=?',[digest,sid,digest])==='1','device identity collision');
      await tx.execute('UPDATE devices SET last_seen_ms=? WHERE device_id=?',[now,digest]);
      await tx.execute('INSERT OR IGNORE INTO folders(folder_id,label,local_root) VALUES(?,?,?)',[folder,folder,'.']);
      require(await scalar(tx,'SELECT local_root FROM folders WHERE folder_id=?',[folder])==='.','catalog root mismatch');
      await tx.execute('INSERT OR IGNORE INTO folder_devices(folder_id,device_id) VALUES(?,?)',[folder,digest]);
      await tx.execute("INSERT OR IGNORE INTO remote_index_state(folder_id,device_id,index_id,max_sequence,verified_ms) VALUES(?,?,'0','0',?)",[folder,digest,now]);
      await tx.execute("UPDATE remote_index_state SET index_id='0',max_sequence='0',verified_ms=? WHERE folder_id=? AND device_id=?",[now,folder,digest]);
      await tx.execute('INSERT INTO index_receipts(folder_id,device_id,observed_max_sequence,file_count,received_ms) VALUES(?,?,?,?,?)',[folder,digest,max,snapshot.files.length,now]);
      const receipt=safeId(await scalar(tx,'SELECT last_insert_rowid()'));
      for(let i=0;i<snapshot.files.length;i++){
        const f=snapshot.files[i];
        const values:Args=[f.type,f.size,f.blockSize===0?131072:f.blockSize,f.modifiedS,f.modifiedNs,f.modifiedBy,f.permissions,f.noPermissions?1:0,f.deleted?1:0,f.invalid?1:0,f.sequence,f.symlinkTarget,folder,digest,f.name];
        await tx.execute('INSERT OR IGNORE INTO remote_files(type,size,block_size,modified_s,modified_ns,modified_by,permissions,no_permissions,deleted,invalid,sequence,symlink_target,folder_id,device_id,name) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',values);
        await tx.execute('UPDATE remote_files SET type=?,size=?,block_size=?,modified_s=?,modified_ns=?,modified_by=?,permissions=?,no_permissions=?,deleted=?,invalid=?,sequence=?,symlink_target=? WHERE folder_id=? AND device_id=? AND name=?',values);
        const id=safeId(await scalar(tx,'SELECT id FROM remote_files WHERE folder_id=? AND device_id=? AND name=?',[folder,digest,f.name]));
        await tx.execute('DELETE FROM remote_file_versions WHERE file_id=?',[id]);
        await tx.execute('DELETE FROM remote_file_blocks WHERE file_id=?',[id]);
        for(let j=0;j<f.version.length;j++){const c=f.version[j];await tx.execute('INSERT INTO remote_file_versions(file_id,short_id,value) VALUES(?,?,?)',[id,c.id,c.value]);}
        for(let j=0;j<f.blocks.length;j++){const b=f.blocks[j];await tx.execute('INSERT INTO remote_file_blocks(file_id,idx,offset,size,hash) VALUES(?,?,?,?,?)',[id,j,b.offset,b.size,b.hash]);}
        const one:FileIndex={folder:folder,files:[f]};
        const bytes=encodeIndex(one);require(bytes.length<2000000,'catalog manifest row limit');
        await tx.execute('INSERT INTO index_receipt_files(receipt_id,name,file_id,manifest) VALUES(?,?,?,?)',[receipt,f.name,id,bytes]);
      }
      CoreLog.info('H0112B_INDEX receipt='+receipt.toString()+' files='+snapshot.files.length.toString()+' observed_max='+max+' delta=0');
      return receipt;
    });
  }
  private async receiptFile(tx:relationalStore.Transaction,receipt:number,name:string):Promise<Snapshot>{
    const rs=await tx.querySql('SELECT r.folder_id,r.device_id,f.file_id,f.manifest FROM index_receipts r JOIN index_receipt_files f ON r.id=f.receipt_id WHERE r.id=? AND f.name=?',[receipt,name]);
    try{
      require(rs.goToFirstRow(),'receipt file missing');
      const folder=rs.getString(0);
      return {folder:folder,peer:rs.getBlob(1).slice(),fileId:rs.getLong(2),file:decodeFile(rs.getBlob(3),folder,name)};
    }finally{rs.close();}
  }
  async plan(root:string,receipt:number,transaction:string,expected:FileInfo,resume:boolean=false,op?:LifecycleLease,io:FsBoundary=new FsBoundary()):Promise<CatalogIntent>{
    this.requireOperation(op);
    // F2: the entry of the caller is refused before any I/O and before any row is written.
    requireUnencrypted(expected);
    require(root===this.root,'catalog root mismatch');
    const path=relative(transaction,expected.name);
    const token=hex((await cryptoFramework.createRandom().generateRandom(32)).data);
    // F2-2: the existence check goes through the boundary; an unconfirmed listing is uncertain and quarantines (primary error kept).
    let existing:string[];
    try{existing=await io.list(this.root);}
    catch(e){this.quarantine();throw e as Error;}
    require(existing.indexOf(transaction)<0,'catalog transaction path exists');
    this.requireOperation(op);
    return await this.write<CatalogIntent>(async (tx:relationalStore.Transaction)=>{
      const s=await this.receiptFile(tx,receipt,expected.name);requireServable(s.file);requireUnencrypted(s.file);
      const a:FileIndex={folder:s.folder,files:[s.file]};const b:FileIndex={folder:s.folder,files:[expected]};
      require(hex(encodeIndex(a))===hex(encodeIndex(b)),'catalog selection mismatch');
      let prior=0;let same=0;let priorState='';
      const rows=await tx.querySql("SELECT id,state FROM transfers WHERE folder_id=? AND name=? AND state NOT IN ('committed','failed','aborted')",[s.folder,s.file.name]);
      try{if(rows.goToFirstRow()){prior=safeId(rows.getString(0));priorState=rows.getString(1);}}finally{rows.close();}
      if(prior!==0&&!resume){throw new ActiveTransferError(prior,priorState);}
      if(resume){
        if(priorState!=='planned'&&priorState!=='transferring'&&prior!==0){throw new ActiveTransferError(prior,priorState);}
        if(prior!==0){
          require(await scalar(tx,'SELECT count(*) FROM transfer_owners WHERE transfer_id=?',[prior])==='1','resume ownership unprovable');
          const old=await this.transferSnapshot(tx,prior);
          require(await scalar(tx,'SELECT count(*) FROM transfers WHERE id=? AND device_id=?',[prior,s.peer])==='1','resume peer mismatch');
          const oldIndex:FileIndex={folder:old.folder,files:[old.file]};
          same=hex(encodeIndex(oldIndex))===hex(encodeIndex(a))?1:0;
          // Refuse before superseding the current head; never silently truncate
          // reachable same-manifest history or extend an already bounded chain.
          if(same===1&&(await this.resumeChain(tx,prior)).length>=MAX_RESUME_LINKS){throw new ResumeLineageLimitError();}

          await tx.execute("UPDATE transfers SET state='aborted',error_code=?,updated_ms=? WHERE id=? AND state=? AND session_gen=? AND target_path=?",[same===1?'resume_superseded':'resume_version_changed',Date.now(),prior,old.state,old.generation,old.relativePath]);await changes(tx);
        }
      }
      const now=Date.now();const gen=now;
      await tx.execute("INSERT INTO transfers(folder_id,name,device_id,file_id,version_snapshot,state,tx_dir,partial_path,target_path,session_gen,created_ms,updated_ms) VALUES(?,?,?,?,?,'planned',?,?,?,?,?,?)",[s.folder,s.file.name,s.peer,s.fileId,version(s.file),transaction,transaction+'/.partial',path,gen,now,now]);
      const id=safeId(await scalar(tx,'SELECT last_insert_rowid()'));
      await tx.execute('INSERT INTO transfer_receipts(transfer_id,receipt_id,name) VALUES(?,?,?)',[id,receipt,s.file.name]);
      await tx.execute('INSERT INTO transfer_owners(transfer_id,token) VALUES(?,?)',[id,token]);
      if(prior!==0){await tx.execute('INSERT INTO resume_attempts(transfer_id,prior_id,same_manifest) VALUES(?,?,?)',[id,prior,same]);}
      for(let i=0;i<s.file.blocks.length;i++){await tx.execute("INSERT INTO transfer_blocks(transfer_id,idx,state,updated_ms) VALUES(?,?,'pending',?)",[id,i,now]);}
      return {id:id,generation:gen,transaction:transaction,folder:s.folder,name:s.file.name,relativePath:path};
    });
  }
  private async requireIntent(tx:relationalStore.Transaction,t:CatalogIntent):Promise<void>{
    recordRequire(validStored(t.transaction,t.name,t.relativePath),'catalog stale transition');
    recordRequire(await scalar(tx,'SELECT count(*) FROM transfers WHERE id=? AND session_gen=? AND folder_id=? AND name=? AND tx_dir=? AND partial_path=? AND target_path=?',[t.id,t.generation,t.folder,t.name,t.transaction,t.transaction+'/.partial',t.relativePath])==='1','catalog stale transition');
  }
  private async ownerIfKnown(t:CatalogIntent,op?:LifecycleLease):Promise<string|undefined>{
    this.requireOperation(op);t=copyIntent(t);
    return await this.write<string|undefined>(async (tx:relationalStore.Transaction)=>{
      await this.requireIntent(tx,t);
      const rows=await tx.querySql('SELECT token FROM transfer_owners WHERE transfer_id=?',[t.id]);
      try{if(!rows.goToFirstRow()){return undefined;}const token=rows.getString(0);recordRequire(/^[a-f0-9]{64}$/.test(token),'catalog owner invalid');return token;}finally{rows.close();}
    });
  }
  async owner(t:CatalogIntent,op?:LifecycleLease):Promise<string>{
    const token=await this.ownerIfKnown(t,op);
    if(token===undefined){throw new Error('catalog ownership unprovable');}
    return token;
  }
  private async transition(tx:relationalStore.Transaction,t:CatalogIntent,from:string,to:string):Promise<void>{
    await this.requireIntent(tx,t);
    await tx.execute('UPDATE transfers SET state=?,updated_ms=? WHERE id=? AND session_gen=? AND target_path=? AND state=?',[to,Date.now(),t.id,t.generation,t.relativePath,from]);await changes(tx);
  }
  async transferring(t:CatalogIntent,op?:LifecycleLease):Promise<void>{
    this.requireOperation(op);t=copyIntent(t);await this.write<void>(async (tx:relationalStore.Transaction)=>{await this.transition(tx,t,'planned','transferring');});}
  async requested(t:CatalogIntent,i:number,requestId:number,op?:LifecycleLease):Promise<void>{
    this.requireOperation(op);t=copyIntent(t);
    await this.write<void>(async (tx:relationalStore.Transaction)=>{
      await this.requireIntent(tx,t);
      await tx.execute("UPDATE transfer_blocks SET state='requested',request_id=?,updated_ms=? WHERE transfer_id=? AND idx=? AND state='pending' AND EXISTS (SELECT 1 FROM transfers WHERE id=? AND session_gen=? AND state='transferring' AND target_path=?)",[requestId,Date.now(),t.id,i,t.id,t.generation,t.relativePath]);await changes(tx);
    });
  }
  async written(t:CatalogIntent,i:number,requestId:number,op?:LifecycleLease):Promise<void>{
    this.requireOperation(op);t=copyIntent(t);
    await this.write<void>(async (tx:relationalStore.Transaction)=>{
      await this.requireIntent(tx,t);
      await tx.execute("UPDATE transfer_blocks SET state='written',updated_ms=? WHERE transfer_id=? AND idx=? AND request_id=? AND state='requested' AND EXISTS (SELECT 1 FROM transfers WHERE id=? AND session_gen=? AND state='transferring' AND target_path=?)",[Date.now(),t.id,i,requestId,t.id,t.generation,t.relativePath]);await changes(tx);
    },'written');
  }
  private async transferSnapshot(tx:relationalStore.Transaction,id:number):Promise<TransferSnapshot>{
    // The receipt must belong to this transfer's own folder, peer, file row and name.
    const rs=await tx.querySql("SELECT t.folder_id,t.name,t.target_path,t.state,t.session_gen,f.manifest,COALESCE(lower(hex(h.sha256)),''),t.version_snapshot FROM transfers t JOIN transfer_receipts tr ON t.id=tr.transfer_id AND tr.name=t.name JOIN index_receipts r ON r.id=tr.receipt_id AND r.folder_id=t.folder_id AND r.device_id=t.device_id JOIN index_receipt_files f ON tr.receipt_id=f.receipt_id AND f.name=t.name AND f.file_id=t.file_id LEFT JOIN transfer_hashes h ON t.id=h.transfer_id WHERE t.id=?",[id]);
    try{
      recordRequire(rs.goToFirstRow(),'transfer snapshot missing or receipt identity mismatch');const folder=rs.getString(0);const name=rs.getString(1);
      const file=decodeFile(rs.getBlob(5),folder,name);
      // F2: every path that serves, reuses, resumes, publishes, verifies or recovers a stored entry reads it
      // here. An encrypted manifest is refused with a row-local error, so no lease or recovery invariant
      // changes and the recorded evidence stays untouched.
      recordRequire(transferable(file),'transfer manifest not transferable');
      recordRequire(version(file)===rs.getString(7),'receipt version mismatch');
      return {folder:folder,file:file,relativePath:rs.getString(2),state:rs.getString(3),generation:rs.getLong(4),hash:rs.getString(6)};
    }finally{rs.close();}
  }
  async reuseSource(folder:string,name:string,peer:Uint8Array,op?:LifecycleLease):Promise<ReuseSource|undefined>{
    this.requireOperation(op);
    leaf(name);
    return await this.write<ReuseSource|undefined>(async (tx:relationalStore.Transaction)=>{
      const rs=await tx.querySql("SELECT t.id,l.local_path FROM local_files l JOIN transfers t ON t.folder_id=l.folder_id AND t.name=l.name AND t.target_path=l.local_path AND t.state='committed' WHERE l.folder_id=? AND l.name=? AND t.device_id=?",[folder,name,peer]);
      let id=0;let path='';
      try{if(!rs.goToFirstRow()){return undefined;}id=rs.getLong(0);path=rs.getString(1);}finally{rs.close();}
      const s=await this.transferSnapshot(tx,id);
      require(s.state==='committed'&&s.folder===folder&&s.file.name===name&&s.relativePath===path,'reuse catalog mismatch');
      requireServable(s.file);requireUnencrypted(s.file);
      return {transferId:id,relativePath:path,file:s.file};
    });
  }
  async invalidateReuseSource(folder:string,name:string,source:ReuseSource,op?:LifecycleLease):Promise<void>{
    this.requireOperation(op);
    await this.write<void>(async (tx:relationalStore.Transaction)=>{
      await tx.execute('UPDATE local_files SET last_verified_ms=NULL WHERE folder_id=? AND name=? AND local_path=?',[folder,name,source.relativePath]);
    });
  }
  async reused(t:CatalogIntent,i:number,source:ReuseSource,sourceIndex:number,op?:LifecycleLease):Promise<void>{
    this.requireOperation(op);t=copyIntent(t);
    await this.write<void>(async (tx:relationalStore.Transaction)=>{
      await this.requireIntent(tx,t);
      const target=await this.transferSnapshot(tx,t.id);const old=await this.transferSnapshot(tx,source.transferId);
      require(target.state==='transferring'&&target.generation===t.generation&&target.relativePath===t.relativePath&&old.state==='committed'&&old.folder===target.folder&&old.file.name===target.file.name&&old.relativePath===source.relativePath,'reuse identity mismatch');
      require(await scalar(tx,'SELECT count(*) FROM transfers a JOIN transfers b ON a.device_id=b.device_id WHERE a.id=? AND b.id=?',[t.id,source.transferId])==='1','reuse peer mismatch');
      require(Number.isInteger(i)&&i>=0&&i<target.file.blocks.length&&Number.isInteger(sourceIndex)&&sourceIndex>=0&&sourceIndex<old.file.blocks.length,'reuse block index');
      const a=target.file.blocks[i];const b=old.file.blocks[sourceIndex];
      require(a.size>0&&a.size===b.size&&hex(a.hash)===hex(b.hash),'reuse metadata mismatch');
      await tx.execute("UPDATE transfer_blocks SET state='written',updated_ms=? WHERE transfer_id=? AND idx=? AND state='pending' AND request_id IS NULL AND EXISTS (SELECT 1 FROM transfers WHERE id=? AND session_gen=? AND state='transferring')",[Date.now(),t.id,i,t.id,t.generation]);await changes(tx);
      await tx.execute('INSERT INTO reused_blocks(transfer_id,idx,source_transfer_id,source_idx,size,hash) VALUES(?,?,?,?,?,?)',[t.id,i,source.transferId,sourceIndex,a.size,a.hash]);
    });
  }
  private async resumeChain(tx:relationalStore.Transaction,id:number):Promise<number[]>{
    // One bounded recursive query, including one extra row to detect overflow.
    // The strictly descending immutable IDs make cycles invalid even if a DB
    // has been damaged. Do not cross a manifest-change edge.
    const rows=await tx.querySql("WITH RECURSIVE lineage(id,depth) AS (SELECT ?,0 UNION ALL SELECT a.prior_id,l.depth+1 FROM lineage l JOIN resume_attempts a ON a.transfer_id=l.id WHERE a.same_manifest=1 AND l.depth<=?) SELECT id FROM lineage WHERE depth>0 ORDER BY depth",[id,MAX_RESUME_LINKS]);
    const out:number[]=[];let current=id;
    try{while(rows.goToNextRow()){
      const prior=safeId(rows.getString(0));require(prior<current,'resume chain cycle');
      if(out.length>=MAX_RESUME_LINKS){throw new ResumeLineageLimitError();}
      out.push(prior);current=prior;
    }}finally{rows.close();}
    return out;
  }
  async resumeSources(t:CatalogIntent,op?:LifecycleLease,io:FsBoundary=new FsBoundary()):Promise<ResumeSource[]>{
    this.requireOperation(op);t=copyIntent(t);
    const candidates=await this.write<ResumeSource[]>(async (tx:relationalStore.Transaction)=>{
      await this.requireIntent(tx,t);
      const target=await this.transferSnapshot(tx,t.id);
      require(target.state==='planned'&&target.generation===t.generation&&target.relativePath===t.relativePath,'resume intent stale');
      const chain=await this.resumeChain(tx,t.id);const out:ResumeSource[]=[];
      for(let i=0;i<chain.length;i++){
        const s=await this.transferSnapshot(tx,chain[i]);
        require(s.state==='aborted'&&s.folder===target.folder&&s.file.name===target.file.name,'resume source identity');
        const parts=s.relativePath.split('/');
        require(parts.length>=2&&relative(parts[0],s.file.name)===s.relativePath,'resume source path');
        require(await scalar(tx,"SELECT count(*) FROM transfers WHERE id=? AND tx_dir=? AND partial_path=? AND error_code='resume_superseded'",[chain[i],parts[0],parts[0]+'/.partial'])==='1','resume source evidence');
        const token=await scalar(tx,"SELECT COALESCE((SELECT token FROM transfer_owners WHERE transfer_id=?),'')",[chain[i]]);
        if(token!==''){out.push({id:chain[i],relativePath:parts[0]+'/.partial',owner:token});}
      }
      return out;
    });
    const owned:ResumeSource[]=[];
    let roots:string[]=[];
    try{if(candidates.length>0){roots=await io.list(this.root);}}
    catch(e){this.quarantine();throw e as Error;}
    for(let i=0;i<candidates.length;i++){
      const src=candidates[i];const dir=src.relativePath.split('/')[0];
      try{
        if(roots.indexOf(dir)<0){continue;}
        await assertOwner(this.root+'/'+dir,src.owner,io);owned.push(src);
      }catch(e){if(!(e instanceof TreeProofError)){this.quarantine();throw e as Error;}}
    }
    this.requireOperation(op);return owned;
  }
  async resumed(t:CatalogIntent,i:number,source:ResumeSource,op?:LifecycleLease):Promise<void>{
    this.requireOperation(op);t=copyIntent(t);
    await this.write<void>(async (tx:relationalStore.Transaction)=>{
      await this.requireIntent(tx,t);
      const target=await this.transferSnapshot(tx,t.id);const old=await this.transferSnapshot(tx,source.id);
      require(target.state==='transferring'&&target.generation===t.generation&&target.relativePath===t.relativePath,'resume intent stale');
      const chain=await this.resumeChain(tx,t.id);
      require(chain.indexOf(source.id)>=0&&old.state==='aborted','resume source not in lineage');
      require(await scalar(tx,'SELECT count(*) FROM transfer_owners WHERE transfer_id=? AND token=?',[source.id,source.owner])==='1','resume source owner mismatch');
      const a:FileIndex={folder:target.folder,files:[target.file]};const b:FileIndex={folder:old.folder,files:[old.file]};
      require(hex(encodeIndex(a))===hex(encodeIndex(b))&&source.relativePath===old.relativePath.split('/')[0]+'/.partial','resume manifest mismatch');
      require(Number.isInteger(i)&&i>=0&&i<target.file.blocks.length&&target.file.blocks[i].size>0,'resume block index');
      const block=target.file.blocks[i];
      await tx.execute("UPDATE transfer_blocks SET state='written',updated_ms=? WHERE transfer_id=? AND idx=? AND state='pending' AND request_id IS NULL AND EXISTS (SELECT 1 FROM transfers WHERE id=? AND session_gen=? AND state='transferring')",[Date.now(),t.id,i,t.id,t.generation]);await changes(tx);
      await tx.execute('INSERT INTO resumed_blocks(transfer_id,idx,source_transfer_id,size,hash) VALUES(?,?,?,?,?)',[t.id,i,source.id,block.size,block.hash]);
    });
  }
  async assembled(t:CatalogIntent,hash:string,op?:LifecycleLease):Promise<void>{
    this.requireOperation(op);t=copyIntent(t);
    require(/^[a-f0-9]{64}$/.test(hash),'invalid assembly hash');
    await this.write<void>(async (tx:relationalStore.Transaction)=>{
      await this.requireIntent(tx,t);
      const s=await this.transferSnapshot(tx,t.id);
      require(s.state==='transferring'&&s.generation===t.generation&&s.relativePath===t.relativePath,'catalog stale assembly');
      let nonzero=0;for(let i=0;i<s.file.blocks.length;i++){if(s.file.blocks[i].size!==0){nonzero++;}}
      require(await scalar(tx,'SELECT count(*) FROM transfer_blocks WHERE transfer_id=?',[t.id])===s.file.blocks.length.toString(),'catalog block count');
      require(await scalar(tx,"SELECT count(*) FROM transfer_blocks WHERE transfer_id=? AND state='written'",[t.id])===nonzero.toString(),'catalog incomplete blocks');
      for(let i=0;i<s.file.blocks.length;i++){
        const state=s.file.blocks[i].size===0?'pending':'written';
        await tx.execute("UPDATE transfer_blocks SET state='verified',updated_ms=? WHERE transfer_id=? AND idx=? AND state=?",[Date.now(),t.id,i,state]);await changes(tx);
      }
      await tx.execute('INSERT INTO transfer_hashes(transfer_id,sha256) VALUES(?,?)',[t.id,unhex(hash)]);
      await this.transition(tx,t,'transferring','assembled');
    },'assembled');
  }
  async renamed(t:CatalogIntent,op?:LifecycleLease):Promise<void>{
    this.requireOperation(op);t=copyIntent(t);await this.write<void>(async (tx:relationalStore.Transaction)=>{await this.transition(tx,t,'assembled','renamed');},'renamed');}
  async publish(t:CatalogIntent,op?:LifecycleLease,io:FsBoundary=new FsBoundary()):Promise<LocalProof>{
    this.requireOperation(op);t=copyIntent(t);
    const s=await this.write<TransferSnapshot>(async (tx:relationalStore.Transaction)=>{return await this.transferSnapshot(tx,t.id);});
    require(s.state==='renamed'&&s.generation===t.generation&&s.relativePath===t.relativePath,'catalog publication state');
    const owner=await this.owner(t,op);let hash:string;
    try{await assertOwner(this.root+'/'+t.transaction,owner,io);hash=await diskHash(this.root,s.relativePath,s.file,false,owner,io);}
    catch(e){if(e instanceof FsUncertainError){this.quarantine();}throw e as Error;}
    if(hash!==s.hash){throw new DiskIntegrityError('catalog assembly hash mismatch');}
    this.requireOperation(op);
    await this.write<void>(async (tx:relationalStore.Transaction)=>{
      const fresh=await this.transferSnapshot(tx,t.id);
      require(fresh.state==='renamed'&&fresh.hash===hash&&fresh.relativePath===s.relativePath&&fresh.generation===t.generation,'catalog publication changed');
      require(await scalar(tx,"SELECT count(*) FROM local_files l JOIN transfers newer ON newer.target_path=l.local_path AND newer.folder_id=l.folder_id AND newer.name=l.name WHERE l.folder_id=? AND l.name=? AND newer.id>? AND newer.state='committed'",[s.folder,s.file.name,t.id])==='0','newer local commit exists');
      await this.transition(tx,t,'renamed','committed');
      const remoteId=safeId(await scalar(tx,'SELECT file_id FROM transfers WHERE id=?',[t.id]));
      const now=Date.now();
      await tx.execute('INSERT OR IGNORE INTO local_files(folder_id,name,local_path,size,sha256,source_file_id,version_snapshot,committed_ms,last_verified_ms) VALUES(?,?,?,?,?,?,?,?,?)',[s.folder,s.file.name,s.relativePath,s.file.size,unhex(hash),remoteId,version(s.file),now,now]);
      await tx.execute('UPDATE local_files SET local_path=?,size=?,sha256=?,source_file_id=?,version_snapshot=?,committed_ms=?,last_verified_ms=? WHERE folder_id=? AND name=?',[s.relativePath,s.file.size,unhex(hash),remoteId,version(s.file),now,now,s.folder,s.file.name]);await changes(tx);
    },'publish');
    CoreLog.info('H0112B_COMMIT transfer='+t.id.toString()+' name='+s.file.name+' size='+s.file.size+' sha256='+hash);
    return {path:this.root+'/'+s.relativePath,name:s.file.name,size:s.file.size,sha256:hash,transferId:t.id};
  }
  // Only for handled failures before rename and after successful owned cleanup.
  async failed(t:CatalogIntent,op?:LifecycleLease):Promise<void>{
    this.requireOperation(op);t=copyIntent(t);
    await this.write<void>(async (tx:relationalStore.Transaction)=>{
      await this.requireIntent(tx,t);
      await tx.execute("UPDATE transfers SET state='failed',error_code='transfer_failed',updated_ms=? WHERE id=? AND session_gen=? AND target_path=? AND state IN ('planned','transferring')",[Date.now(),t.id,t.generation,t.relativePath]);await changes(tx);
    });
  }
  async verifyLocal(folder:string,name:string,op?:LifecycleLease,io:FsBoundary=new FsBoundary()):Promise<LocalProof>{
    if(op!==undefined){this.requireOperation(op);return await this.verifyOwned(folder,name,op,io);}
    const own=await this.beginOperation();
    try{return await this.verifyOwned(folder,name,own,io);}finally{await this.endOperation(own);}
  }
  private async verifyOwned(folder:string,name:string,op:LifecycleLease,io:FsBoundary):Promise<LocalProof>{
    leaf(name);
    const found=await this.write<LocalRecord|undefined>(async (tx:relationalStore.Transaction)=>{
      const rs=await tx.querySql("SELECT t.id,l.local_path,l.size,lower(hex(l.sha256)) FROM local_files l JOIN transfers t ON l.folder_id=t.folder_id AND l.name=t.name AND l.local_path=t.target_path AND t.state='committed' WHERE l.folder_id=? AND l.name=?",[folder,name]);
      try{if(!rs.goToFirstRow()){return undefined;}return {id:rs.getLong(0),relativePath:rs.getString(1),size:rs.getString(2),hash:rs.getString(3)};}finally{rs.close();}
    });
    if(found===undefined){
      // A pointer that no committed transfer backs is damage of exactly this
      // (folder,name) pointer: clear its verification, touch nothing else.
      this.requireOperation(op);
      const exists=await this.write<boolean>(async (tx:relationalStore.Transaction)=>{
        await tx.execute('UPDATE local_files SET last_verified_ms=NULL WHERE folder_id=? AND name=?',[folder,name]);
        return (await scalar(tx,'SELECT count(*) FROM local_files WHERE folder_id=? AND name=?',[folder,name]))==='1';
      });
      throw new CatalogRecordError(exists?'local pointer not backed by a committed transfer':'local file not committed');
    }
    const rec:LocalRecord=found;
    try{
      const s=await this.write<TransferSnapshot>(async (tx:relationalStore.Transaction)=>{return await this.transferSnapshot(tx,rec.id);});
      recordRequire(s.state==='committed'&&s.folder===folder&&s.file.name===name&&s.relativePath===rec.relativePath&&s.hash===rec.hash&&s.file.size===rec.size,'local catalog mismatch');
      const identity:CatalogIntent={id:rec.id,generation:s.generation,transaction:s.relativePath.split('/')[0],folder:s.folder,name:s.file.name,relativePath:s.relativePath};
      const token=await this.ownerIfKnown(identity,op);
      const hash=await diskHash(this.root,rec.relativePath,s.file,false,token,io);
      if(hash!==rec.hash){throw new DiskIntegrityError('local hash mismatch');}
      this.requireOperation(op);
      await this.write<void>(async (tx:relationalStore.Transaction)=>{
        await tx.execute('UPDATE local_files SET last_verified_ms=? WHERE folder_id=? AND name=? AND local_path=?',[Date.now(),folder,name,rec.relativePath]);await changes(tx);
      });
      return {path:this.root+'/'+rec.relativePath,name:name,size:rec.size,sha256:hash,transferId:rec.id};
    }catch(e){
      // Classify first. Only proven row-local errors invalidate this exact pointer;
      // anything else (native, unknown, uncertain) quarantines and keeps the primary error.
      const local=e instanceof TreeProofError||e instanceof DiskIntegrityError||e instanceof CatalogRecordError;
      try{
        this.requireOperation(op);
        await this.write<void>(async (tx:relationalStore.Transaction)=>{await tx.execute('UPDATE local_files SET last_verified_ms=NULL WHERE folder_id=? AND name=? AND local_path=?',[folder,name,rec.relativePath]);});
      }catch(secondary){
        // Never let the invalidation mask the primary error; unknown state quarantines.
        this.uncertain=true;CoreLog.error('H011A2F3_INVALIDATE_FAILED '+(secondary as Error).message);
      }
      if(!local){this.uncertain=true;}
      throw e as Error;
    }
  }
  // Startup-only: exclusive ownership of the catalog, no active session.
  // Never deletes unfinished owned attempts; see discardIncomplete().
  async recover(io:FsBoundary=new FsBoundary()):Promise<RecoveryReport>{
    const op=await this.beginOperation();
    try{return await this.recoverOwned(op,io);}
    catch(e){this.uncertain=true;CoreLog.error('H011A2_RECOVERY_UNCERTAIN '+(e as Error).message);throw e as Error;}
    finally{await this.endOperation(op);}
  }
  private async recoverOwned(op:LifecycleLease,io:FsBoundary):Promise<RecoveryReport>{
    const ids=await this.write<number[]>(async (tx:relationalStore.Transaction)=>{
      const rs=await tx.querySql("SELECT id FROM transfers WHERE state IN ('planned','transferring','assembled','renamed') ORDER BY id");
      const out:number[]=[];try{while(rs.goToNextRow()){out.push(rs.getLong(0));}}finally{rs.close();}return out;
    });
    let aborted=0;let recovered=0;let quarantined=0;
    for(let i=0;i<ids.length;i++){
      const r=await this.recoverRow(ids[i],op,io);
      if(r===1){recovered++;}else if(r===2){quarantined++;}
    }
    const locals=await this.write<RecoveryLocal[]>(async (tx:relationalStore.Transaction)=>{
      await tx.execute('UPDATE local_files SET last_verified_ms=NULL');
      const rs=await tx.querySql('SELECT folder_id,name FROM local_files ORDER BY folder_id,name');
      const out:RecoveryLocal[]=[];try{while(rs.goToNextRow()){out.push({folder:rs.getString(0),name:rs.getString(1)});}}finally{rs.close();}return out;
    });
    let valid=0;let invalid=0;
    for(let i=0;i<locals.length;i++){
      try{await this.verifyLocal(locals[i].folder,locals[i].name,op,io);valid++;}
      catch(e){
        // Only proven row-local errors count as an invalid pointer; verifyOwned has already
        // quarantined and preserved the primary error for anything else.
        if(this.uncertain||!(e instanceof TreeProofError||e instanceof DiskIntegrityError||e instanceof CatalogRecordError)){this.uncertain=true;throw e as Error;}
        invalid++;CoreLog.warn('H0112C_LOCAL_INVALID '+(e as Error).message);
      }
    }
    return {aborted:aborted,recovered:recovered,quarantined:quarantined,valid:valid,invalid:invalid};
  }
  private async loadRecoveryRow(id:number,op:LifecycleLease):Promise<RecoveryRow>{
      const s=await this.write<TransferSnapshot>(async (tx:relationalStore.Transaction)=>{return await this.transferSnapshot(tx,id);});
      const parts=s.relativePath.split('/');
      recordRequire(parts.length>=2&&validStored(parts[0],s.file.name,s.relativePath),'recovery path mismatch');
      recordRequire(storedTransferable(s.file),'recovery manifest not transferable');
      const t:CatalogIntent={id:id,generation:s.generation,transaction:parts[0],folder:s.folder,name:s.file.name,relativePath:s.relativePath};
      recordRequire((await this.db.transaction<string>(async (tx:relationalStore.Transaction):Promise<string>=>await scalar(tx,"SELECT count(*) FROM transfers WHERE id=? AND tx_dir=? AND partial_path=? AND target_path=?",[t.id,t.transaction,t.transaction+'/.partial',t.relativePath])))==='1','recovery intent paths');
      const owner=await this.ownerIfKnown(t,op);
      return {s:s,t:t,owner:owner};
  }
  // 0 preserved, 1 recovered, 2 terminalized (quarantined row). Record damage proven
  // before any filesystem access isolates only this row; later (filesystem or
  // database) failures still propagate and quarantine the catalog.
  private async recoverRow(id:number,op:LifecycleLease,io:FsBoundary):Promise<number>{
    let row:RecoveryRow;
    try{row=await this.loadRecoveryRow(id,op);
    }catch(e){
      if(!(e instanceof CatalogRecordError)){throw e as Error;}
      await this.recordInvalid(id,(e as Error).message);return 2;
    }
    const s=row.s;const t=row.t;const owner=row.owner;
      if(owner===undefined){
        // A pre-ownership intent cannot authorize a filesystem operation.
        // Terminalize only its catalog row, preserving original identity and
        // stage; no token, filesystem traversal, deletion or promotion.
        await this.write<void>(async (tx:relationalStore.Transaction)=>{
          await this.requireIntent(tx,t);
          await tx.execute("UPDATE transfers SET state='failed',error_code='legacy_unowned',error_detail=state,updated_ms=? WHERE id=? AND session_gen=? AND target_path=? AND state=? AND NOT EXISTS (SELECT 1 FROM transfer_owners WHERE transfer_id=?)",[Date.now(),t.id,t.generation,t.relativePath,s.state,t.id]);await changes(tx);
        });
        return 2;
      }
      const dir=this.root+'/'+t.transaction;
      const roots=await io.list(this.root);
      const exists=roots.indexOf(t.transaction)>=0;
      let tree:OwnedTree={partial:false,final:false,parents:[]};
      if(exists){
        try{tree=await inspectOwnedTree(dir,t.name,owner,false,io);}
        catch(e){if(!(e instanceof TreeProofError)){throw e as Error;}await this.recoveryTerminal(t,s.state,'failed','recovery_unsafe_tree');return 2;}
      }
      const partial=tree.partial;const final=tree.final;
      if(s.state==='planned'||s.state==='transferring'){
        if(final||tree.parents.length!==0){await this.recoveryTerminal(t,s.state,'failed','recovery_unexpected_target');return 2;}
        // Owned unfinished attempts and their partial bytes are preserved for resume.
        return 0;
      }
      if((await this.db.transaction<string>(async (tx:relationalStore.Transaction):Promise<string>=>await scalar(tx,"SELECT count(*) FROM local_files l JOIN transfers newer ON newer.target_path=l.local_path AND newer.folder_id=l.folder_id AND newer.name=l.name WHERE l.folder_id=? AND l.name=? AND newer.id>? AND newer.state='committed'",[t.folder,t.name,t.id])))!=='0'){
        await this.recoveryTerminal(t,s.state,'failed','recovery_newer_commit');return 2;
      }
      if(!exists||(!partial&&!final)||s.state==='renamed'&&!final){
        await this.recoveryTerminal(t,s.state,'failed','recovery_missing_target');return 2;
      }
      const candidate=final?t.relativePath:t.transaction+'/.partial';
      try{
        const st=await io.lstat(this.root+'/'+candidate);
        if(!st.isFile()||st.isSymbolicLink()){throw new TreeProofError('recovery unsafe file');}
        if(!/^[a-f0-9]{64}$/.test(s.hash)){throw new DiskIntegrityError('recovery missing hash');}
        if(await diskHash(this.root,candidate,s.file,!final,owner,io)!==s.hash){throw new DiskIntegrityError('recovery hash mismatch');}
      }catch(e){
        // Keep suspect bytes for diagnosis. DB/rename failures below are
        // not treated as corruption: they leave a recoverable intent.
        if(!(e instanceof TreeProofError)&&!(e instanceof DiskIntegrityError)){throw e as Error;}
        await this.recoveryTerminal(t,s.state,'failed','recovery_verification_failed');return 2;
      }
      if(!final){
        await prepareTarget(dir,t.name,owner,io);
        require(!(await io.access(this.root+'/'+t.relativePath)),'recovery target appeared');
        await io.rename(this.root+'/'+candidate,this.root+'/'+t.relativePath);
      }
      await syncPublicationTree(dir,t.name,io);
      if(s.state==='assembled'){await this.renamed(t,op);}
      await this.publish(t,op,io);return 1;
  }
  // Terminalize only the catalog row of a provably damaged record: no token use,
  // no filesystem traversal, deletion, rename or publication; identity columns and
  // evidence tables are untouched, the prior stage is kept in error_detail.
  private async recordInvalid(id:number,reason:string):Promise<void>{
    await this.write<void>(async (tx:relationalStore.Transaction)=>{
      await tx.execute("UPDATE transfers SET state='failed',error_code='recovery_record_invalid',error_detail=state||': '||?,updated_ms=? WHERE id=? AND state IN ('planned','transferring','assembled','renamed')",[reason.substring(0,100),Date.now(),id]);await changes(tx);
    });
    CoreLog.warn('H011A2F3_RECORD_INVALID id='+id.toString()+' '+reason);
  }
  // Explicit discard of one unfinished attempt, bound to the immutable identity
  // (id, generation, paths) the caller was shown. The identity is verified under
  // the lifecycle lease before any filesystem change. Outcomes, all without a
  // mutation on the refusal paths: StaleDiscardError when the identity no longer
  // names the current attempt, DiscardRefusedError when it names an attempt that
  // is not an unfinished byte producer (published/assembled/failed/superseded),
  // false when this exact attempt was already discarded, true after removal.
  // Order is filesystem first, then DB terminal CAS: an interruption in between
  // leaves the same active row with a partial/dir that is missing or
  // half-removed, and repeating the call completes it idempotently.
  async discardIncomplete(t:CatalogIntent,io:FsBoundary=new FsBoundary()):Promise<boolean>{
    t=copyIntent(t);
    const op=await this.beginOperation();
    try{return await this.discardOwned(t,op,io);}
    catch(e){if(!(e instanceof TreeProofError)&&!(e instanceof DiscardRefusedError)&&!(e instanceof StaleDiscardError)){this.uncertain=true;CoreLog.error('H011A2_DISCARD_UNCERTAIN '+(e as Error).message);}throw e as Error;}
    finally{await this.endOperation(op);}
  }
  private async discardOwned(t:CatalogIntent,op:LifecycleLease,io:FsBoundary):Promise<boolean>{
    leaf(t.name);require(t.relativePath===relative(t.transaction,t.name),'discard path mismatch');
    const verdict=await this.write<string>(async (tx:relationalStore.Transaction)=>{
      const rs=await tx.querySql("SELECT state,COALESCE(error_code,'') FROM transfers WHERE id=? AND session_gen=? AND folder_id=? AND name=? AND tx_dir=? AND partial_path=? AND target_path=?",[t.id,t.generation,t.folder,t.name,t.transaction,t.transaction+'/.partial',t.relativePath]);
      try{
        if(!rs.goToFirstRow()){return 'stale';}
        const st=rs.getString(0);const code=rs.getString(1);
        if(st==='planned'||st==='transferring'){return st;}
        // An aborted attempt is no longer the current one: already discarded is a
        // no-op, superseded/other abort is stale. A still-current attempt that is
        // not an unfinished byte producer (assembled/renamed/committed/failed) is a
        // typed refusal, never a terminalisation.
        if(st==='aborted'){return code==='discarded_explicit'?'done':'stale';}
        return 'refused';
      }finally{rs.close();}
    });
    if(verdict==='done'){return false;}
    if(verdict==='refused'){throw new DiscardRefusedError('discard target is not an unfinished attempt');}
    if(verdict==='stale'){throw new StaleDiscardError(t.id);}
    const owner=await this.ownerIfKnown(t,op);
    if(owner===undefined){throw new DiscardRefusedError('discard ownership unprovable');}
    const exists=(await io.list(this.root)).indexOf(t.transaction)>=0;
    if(exists){
      const dir=this.root+'/'+t.transaction;
      // removeOwnedPartial unlinks the owner marker before it removes the directory, so a crash or a lost
      // acknowledgement between those two steps leaves an EMPTY directory without a marker. It holds no data
      // and nothing to prove: finish its removal so that repeating the discard completes (C-DISC).
      // Anything non-empty still has to prove ownership below.
      if((await io.list(dir)).length===0){
        await io.rmdir(dir);
        await io.syncDirectory(this.root);
      }else{
        const tree=await inspectOwnedTree(dir,t.name,owner,false,io);
        if(tree.final||tree.parents.length!==0){throw new DiscardRefusedError('discard unexpected target');}
        await removeOwnedPartial(dir,t.name,owner,io);
      }
    }
    await this.recoveryTerminal(t,verdict,'aborted','discarded_explicit');
    return true;
  }
  private async recoveryTerminal(t:CatalogIntent,from:string,to:string,reason:string):Promise<void>{
    await this.write<void>(async (tx:relationalStore.Transaction)=>{
      await tx.execute('UPDATE transfers SET state=?,error_code=?,updated_ms=? WHERE id=? AND state=? AND session_gen=? AND target_path=?',[to,reason,Date.now(),t.id,from,t.generation,t.relativePath]);await changes(tx);
    });
  }
  async manifest(receipt:number,name:string):Promise<FileInfo>{
    return await this.write<FileInfo>(async (tx:relationalStore.Transaction)=>{return (await this.receiptFile(tx,receipt,name)).file;});
  }
}
