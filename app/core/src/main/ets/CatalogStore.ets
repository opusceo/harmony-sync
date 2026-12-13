import { common } from '@kit.AbilityKit';
import { relationalStore } from '@kit.ArkData';
import { DDL } from './CatalogDDL';
import { LifecycleLease } from './LifecycleLease';
import { CatalogRows, CatalogTx, CatalogUncertainError, NativeTransactionDriver, runCatalogTransaction, SqlInt64, SqlValue, TransactionDriver } from './TransactionBoundary';
import Native from 'libhscatalog.so';

import { fileIo } from '@kit.CoreFileKit';

interface CatalogAsyncReply {
  changes?:number;
  columns?:string[];
  rows?:SqlValue[][];
  closed?:boolean;
  value?:number;
  version?:string;
  sourceId?:string;
}


/**
 * The schema a catalog store initializes. The inbound catalog keeps its own DDL and its own version key;
 * a second database file uses the same runner with its own DDL and its own version key. The runner itself
 * is never duplicated: this is the only place that creates schema objects and writes a version row.
 */
export interface CatalogSchema {
  readonly ddl:string[];
  readonly versionKey:string;
  readonly version:string;
  /**
   * Optional guard that runs inside the initialization transaction, before the first DDL statement and
   * before the version row is written. A refusal rolls the whole transaction back, so a refused database
   * is left exactly as it was.
   */
  readonly guard?:(tx:relationalStore.Transaction,checkpoint?:()=>void)=>Promise<void>;
  /**
   * Optional verification that runs inside the initialization transaction, after every DDL statement and
   * after the version row was written. A refusal rolls the whole transaction back, so a database whose
   * structure is not the structure of this schema is left exactly as it was.
   */
  readonly verify?:(tx:relationalStore.Transaction,checkpoint?:()=>void)=>Promise<void>;
}
const INBOUND_SCHEMA:CatalogSchema={ddl:DDL,versionKey:'schema_version',version:'1'};
export class CatalogStore {
  private static retained:CatalogStore[]=[];
  protected db:relationalStore.RdbStore;
  private uncertain:boolean=false;
  private closed:boolean=false;
  protected constructor(db:relationalStore.RdbStore){this.db=db;}
  static async open(ctx:common.UIAbilityContext,name:string,borrowed?:LifecycleLease,schema:CatalogSchema=INBOUND_SCHEMA,checkpoint?:()=>void):Promise<CatalogStore>{
    return await CatalogStore.openWithFactory<CatalogStore>(ctx,name,(db:relationalStore.RdbStore):CatalogStore=>new CatalogStore(db),borrowed,schema,checkpoint);
  }
  protected static async openWithFactory<T extends CatalogStore>(ctx:common.UIAbilityContext,name:string,factory:(db:relationalStore.RdbStore)=>T,borrowed?:LifecycleLease,schema:CatalogSchema=INBOUND_SCHEMA,checkpoint?:()=>void):Promise<T>{
    if(!/^[a-zA-Z0-9._-]{1,100}\.db$/.test(name)||name.indexOf('..')>=0){throw new Error('invalid catalog database name');}
    const lease=borrowed===undefined?await LifecycleLease.acquire(ctx.filesDir):borrowed;
    if(!lease.validFor(ctx.filesDir)){throw new Error('catalog startup lease required');}
    let unsafe=false;
    let store:T|undefined=undefined;
    try{
      if(checkpoint!==undefined){checkpoint();}
      const options:relationalStore.StoreConfig={name:name,securityLevel:relationalStore.SecurityLevel.S2,allowRebuild:false};
      let db:relationalStore.RdbStore;
      try{db=await relationalStore.getRdbStore(ctx,options);}
      catch(e){unsafe=true;throw new CatalogUncertainError('open');}
      const created=factory(db);store=created;
      if(checkpoint!==undefined){checkpoint();}
      try{await db.executeSql('PRAGMA foreign_keys = ON');}
      catch(e){created.quarantine();throw new CatalogUncertainError('configuration');}
      if(checkpoint!==undefined){checkpoint();}
      await created.transaction<void>(async (tx:relationalStore.Transaction)=>{
        if(checkpoint!==undefined){checkpoint();}
        if(schema.guard!==undefined){await schema.guard(tx,checkpoint);}
        if(checkpoint!==undefined){checkpoint();}
        for(let i=0;i<schema.ddl.length;i++){if(checkpoint!==undefined){checkpoint();}await tx.execute(schema.ddl[i]);}
        if(checkpoint!==undefined){checkpoint();}
        await tx.execute('INSERT OR IGNORE INTO schema_meta(key,value) VALUES (?,?)',[schema.versionKey,schema.version]);
        if(checkpoint!==undefined){checkpoint();}
        const rows=await tx.querySql('SELECT value FROM schema_meta WHERE key=?',[schema.versionKey]);
        try{if(!rows.goToFirstRow()||rows.getString(0)!==schema.version){throw new Error('unsupported schema version');}}finally{rows.close();}
        if(checkpoint!==undefined){checkpoint();}
        if(schema.verify!==undefined){await schema.verify(tx,checkpoint);}
        if(checkpoint!==undefined){checkpoint();}
      },checkpoint);
      if(checkpoint!==undefined){checkpoint();}
      return created;
    }catch(e){
      if(store!==undefined){
        unsafe=unsafe||store.isUncertain();
        if(!unsafe){try{await store.close();}catch(close){unsafe=true;}}
      }
      if(unsafe){throw e instanceof CatalogUncertainError?e:new CatalogUncertainError('startup');}
      throw e as Error;
    }finally{if(borrowed===undefined){await lease.finish(unsafe);}}
  }
  isUncertain():boolean{return this.uncertain;}
  quarantine():void{if(!this.uncertain){this.uncertain=true;CatalogStore.retained.push(this);}}
  protected check():void{if(this.closed||this.uncertain){throw new Error('catalog store closed or quarantined');}}
  async transaction<T>(body:(tx:relationalStore.Transaction)=>Promise<T>,checkpoint?:()=>void):Promise<T>{
    this.check();
    return await runCatalogTransaction<relationalStore.Transaction,T>(new NativeTransactionDriver(()=>this.openTx()),body,()=>{this.quarantine();},checkpoint);
  }
  protected async openTx():Promise<relationalStore.Transaction>{
    this.check();
    return await this.db.createTransaction({transactionType:relationalStore.TransactionType.IMMEDIATE});
  }
  async close():Promise<void>{
    this.check();this.closed=true;
    try{await this.db.close();}
    catch(e){this.quarantine();throw new CatalogUncertainError('close');}
  }
}

/** Schema descriptor for the native outbound store: same runner contract, CatalogTx surface. */
export interface OutboundCatalogSchema {
  readonly ddl:string[];
  readonly versionKey:string;
  readonly version:string;
  readonly guard?:(tx:CatalogTx,checkpoint?:()=>void)=>Promise<void>;
  readonly verify?:(tx:CatalogTx,checkpoint?:()=>void)=>Promise<void>;
}

/** The outbound store surface SendCatalog programs against (native async backend). */
export interface OutboundDb {
  transaction<T>(body:(tx:CatalogTx)=>Promise<T>,checkpoint?:()=>void):Promise<T>;
  close():Promise<void>;
  isUncertain():boolean;
}

const CATALOG_ENGINE_VERSION:string='3.55.0';
const CATALOG_CALL_TIMEOUT_MS:number=30000;

interface CatalogErrLike {
  code: Object;
  message: string;
}

// Classifies one candidate catalogue path without following links:
// 'file' (regular file), 'symlink', 'other' (non-regular), 'missing', 'inaccessible'.
function catalogPathState(path:string):string{
  try{
    const st=fileIo.lstatSync(path);
    if(st.isSymbolicLink()){return 'symlink';}
    if(!st.isFile()){return 'other';}
    return 'file';
  }catch(e){
    const err=e as CatalogErrLike;
    const code=err!==undefined&&err!==null?String(err.code):'';
    const message=err!==undefined&&err!==null&&err.message!==undefined?err.message:'';
    if(code==='13900002'||code==='ENOENT'||message.toLowerCase().indexOf('no such file')>=0){return 'missing';}
    return 'inaccessible';
  }
}

function catalogErrText(e:Object):string{
  const err=e as Error;
  return err!==undefined&&err!==null&&err.message!==undefined?err.message:'SQLITE_ERROR';
}

class NativeCatalogRows implements CatalogRows {
  private rows:SqlValue[][];
  private index:number=-1;
  constructor(rows:SqlValue[][]){this.rows=rows;}
  goToFirstRow():boolean{this.index=0;return this.rows.length>0;}
  goToNextRow():boolean{this.index=this.index+1;return this.index<this.rows.length;}
  private cell(col:number):SqlValue{
    const row:SqlValue[]=this.rows[this.index];
    if(row===undefined||col<0||col>=row.length){return null;}
    return row[col];
  }
  getString(col:number):string{
    const v:SqlValue=this.cell(col);
    if(v===null){return '';}
    if(typeof v==='string'){return v;}
    if(typeof v==='number'){return String(v);}
    const obj=v as SqlInt64;
    if(obj!==undefined&&obj!==null&&obj.int64!==undefined){return obj.int64;}
    return '';
  }
  getLong(col:number):number{
    const v:SqlValue=this.cell(col);
    if(v===null){return 0;}
    if(typeof v==='number'){return v;}
    if(typeof v==='string'){return NativeCatalogRows.parseLong(v);}
    const obj=v as SqlInt64;
    if(obj!==undefined&&obj!==null&&obj.int64!==undefined){return NativeCatalogRows.parseLong(obj.int64);}
    return 0;
  }
  // Exact: an integer outside the JS safe range is refused, never silently rounded.
  private static parseLong(text:string):number{
    let digits:string=text;
    let negative:boolean=false;
    if(digits.startsWith('-')){negative=true;digits=digits.substring(1);}
    if(digits.length===0){throw new Error('PRECISION_LOST');}
    for(let i=0;i<digits.length;i++){
      const c:number=digits.charCodeAt(i);
      if(c<48||c>57){throw new Error('PRECISION_LOST');}
    }
    let core:string=digits;
    while(core.length>1&&core.charAt(0)==='0'){core=core.substring(1);}
    const limit:string='9007199254740991';
    if(core.length>limit.length||(core.length===limit.length&&core>limit)){throw new Error('PRECISION_LOST');}
    return Number(text);
  }
  getBlob(col:number):Uint8Array{
    const v:SqlValue=this.cell(col);
    if(v instanceof Uint8Array){return v.slice();}
    return new Uint8Array(0);
  }
  close():void{this.rows=[];}
}

class NativeCatalogTx implements CatalogTx {
  private store:NativeCatalogStore;
  private token:number;
  private alive:boolean=true;
  constructor(store:NativeCatalogStore,token:number){this.store=store;this.token=token;}
  kill():void{this.alive=false;}
  tokenValue():number{return this.token;}
  private requireAlive():void{if(!this.alive){throw new Error('TX_CLOSED');}}
  async execute(sql:string,args?:SqlValue[]):Promise<void>{
    this.requireAlive();
    await this.store.callOp('exec',this.token,sql,args===undefined?[]:args);
  }
  async querySql(sql:string,args?:SqlValue[]):Promise<CatalogRows>{
    this.requireAlive();
    const data:CatalogAsyncReply=await this.store.callOp('query',this.token,sql,args===undefined?[]:args);
    const rows:SqlValue[][]=data.rows!==undefined?data.rows:[];
    return new NativeCatalogRows(rows);
  }
  async commit():Promise<void>{await this.store.endTx(this,true);}
  async rollback():Promise<void>{await this.store.endTx(this,false);}
}

class NativeTxDriver implements TransactionDriver<NativeCatalogTx> {
  private store:NativeCatalogStore;
  constructor(store:NativeCatalogStore){this.store=store;}
  async open():Promise<NativeCatalogTx>{return await this.store.beginTx();}
  async commit(tx:NativeCatalogTx):Promise<void>{await this.store.endTx(tx,true);}
  async rollback(tx:NativeCatalogTx):Promise<void>{await this.store.endTx(tx,false);}
}

/**
 * Outbound catalog store over the native SQLite backend (D5 phase B). Operations run as
 * serialized async native work off the UI thread on the one owned connection; a reply timeout
 * or an UNCERTAIN report poisons the store (retained, never reused) — a timeout is never read as
 * a confirmed end of the native effect, and the connection is closed only after a confirmed close.
 */
export class NativeCatalogStore implements OutboundDb {
  private static retainedStores:NativeCatalogStore[]=[];
  private connId:number=-1;
  private txCounter:number=0;
  private uncertainFlag:boolean=false;
  private closedFlag:boolean=false;

  private constructor(){}

  static async open(ctx:common.UIAbilityContext,name:string,borrowed:LifecycleLease,schema:OutboundCatalogSchema,checkpoint?:()=>void):Promise<NativeCatalogStore>{
    if(!/^[a-zA-Z0-9._-]{1,100}\.db$/.test(name)||name.indexOf('..')>=0){throw new Error('invalid catalog database name');}
    if(!borrowed.validFor(ctx.filesDir)){throw new Error('catalog startup lease required');}
    const store:NativeCatalogStore=new NativeCatalogStore();
    let unsafe=false;
    try{
      if(checkpoint!==undefined){checkpoint();}
      const path:string=NativeCatalogStore.resolvePath(ctx,name);
      store.connId=Native.create();
      if(checkpoint!==undefined){checkpoint();}
      const opened:CatalogAsyncReply=await store.callOp('open',0,path,[]);
      if(opened.version!==CATALOG_ENGINE_VERSION){
        await store.closeConfirmed();
        throw new Error('unsupported catalog engine');
      }
      if(checkpoint!==undefined){checkpoint();}
      await store.transaction<void>(async (tx:CatalogTx)=>{
        if(checkpoint!==undefined){checkpoint();}
        if(schema.guard!==undefined){await schema.guard(tx,checkpoint);}
        if(checkpoint!==undefined){checkpoint();}
        for(let i=0;i<schema.ddl.length;i++){if(checkpoint!==undefined){checkpoint();}await tx.execute(schema.ddl[i]);}
        if(checkpoint!==undefined){checkpoint();}
        await tx.execute('INSERT OR IGNORE INTO schema_meta(key,value) VALUES (?,?)',[schema.versionKey,schema.version]);
        if(checkpoint!==undefined){checkpoint();}
        const rows:CatalogRows=await tx.querySql('SELECT value FROM schema_meta WHERE key=?',[schema.versionKey]);
        try{if(!rows.goToFirstRow()||rows.getString(0)!==schema.version){throw new Error('unsupported schema version');}}finally{rows.close();}
        if(checkpoint!==undefined){checkpoint();}
        if(schema.verify!==undefined){await schema.verify(tx,checkpoint);}
        if(checkpoint!==undefined){checkpoint();}
      },checkpoint);
      if(checkpoint!==undefined){checkpoint();}
      return store;
    }catch(e){
      unsafe=unsafe||store.uncertainFlag;
      if(!unsafe){
        try{unsafe=!(await store.closeConfirmed());}
        catch(closeError){unsafe=true;}
      }
      if(unsafe){
        NativeCatalogStore.retainedStores.push(store);
        throw e instanceof CatalogUncertainError?e:new CatalogUncertainError('startup',e as Error);
      }
      throw e as Error;
    }
  }

  // One authoritative path (the context database directory). Anything else that looks like an
  // existing catalogue — in the files or cache directory, duplicated, a symlink, a non-regular
  // file, or an inaccessible entry — is rejected before anything is opened or created: no
  // substitute empty catalogue, no silent adoption, no search by guessing. Only a completely
  // absent catalogue is a first initialization at the authoritative path.
  private static resolvePath(ctx:common.UIAbilityContext,name:string):string{
    const databaseDir:string=ctx.databaseDir;
    const base:string=databaseDir&&databaseDir.length>0?databaseDir:ctx.filesDir;
    if(base===undefined||base===null||base.length===0){throw new Error('CATALOG_PATH_UNAVAILABLE');}
    const primary:string=base+'/'+name;
    const primaryState:string=catalogPathState(primary);
    if(primaryState==='symlink'||primaryState==='other'){throw new Error('CATALOG_PATH_UNSAFE');}
    if(primaryState==='inaccessible'){throw new Error('CATALOG_PATH_INACCESSIBLE');}
    const legacyDirs:string[]=[];
    if(ctx.filesDir&&ctx.filesDir.length>0&&ctx.filesDir!==base){legacyDirs.push(ctx.filesDir);}
    if(ctx.cacheDir&&ctx.cacheDir.length>0&&ctx.cacheDir!==base){legacyDirs.push(ctx.cacheDir);}
    let legacyState:string='missing';
    for(const d of legacyDirs){
      const state:string=catalogPathState(d+'/'+name);
      if(state!=='missing'){legacyState=state;break;}
    }
    if(primaryState==='file'){
      if(legacyState!=='missing'){throw new Error('CATALOG_PATH_AMBIGUOUS');}
      return primary;
    }
    if(legacyState==='symlink'||legacyState==='other'){throw new Error('CATALOG_PATH_UNSAFE');}
    if(legacyState==='inaccessible'){throw new Error('CATALOG_PATH_INACCESSIBLE');}
    if(legacyState==='file'){throw new Error('CATALOG_PATH_AMBIGUOUS');}
    try{fileIo.mkdirSync(base,true);}catch(e){/* directory may already exist */}
    const after:string=catalogPathState(primary);
    if(after==='file'){return primary;}
    if(after==='symlink'||after==='other'){throw new Error('CATALOG_PATH_UNSAFE');}
    if(after==='inaccessible'){throw new Error('CATALOG_PATH_INACCESSIBLE');}
    // Still missing: usable only when the base really is an existing directory.
    let isDirectory:boolean=false;
    try{
      isDirectory=fileIo.lstatSync(base).isDirectory();
    }catch(e){
      isDirectory=false;
    }
    if(!isDirectory){throw new Error('CATALOG_PATH_INACCESSIBLE');}
    return primary;
  }

  private poison():void{
    this.uncertainFlag=true;
  }

  async callOp(op:string,token:number,arg:string,params:SqlValue[],timeoutMs:number=CATALOG_CALL_TIMEOUT_MS):Promise<CatalogAsyncReply>{
    if(this.uncertainFlag){throw new Error('UNCERTAIN');}
    if(this.connId<0){throw new Error('CLOSED');}
    let nativePromise:Promise<CatalogAsyncReply>;
    try{
      nativePromise=Native.asyncOp(this.connId,op,token,arg,params);
    }catch(e){
      const code:string=catalogErrText(e);
      if(code==='UNCERTAIN'){this.poison();}
      throw new Error(code);
    }
    return await new Promise<CatalogAsyncReply>((resolve:(v:CatalogAsyncReply)=>void,reject:(e:Error)=>void):void=>{
      let settled:boolean=false;
      const timer:number=setTimeout(():void=>{
        if(!settled){
          settled=true;
          this.poison();
          reject(new Error('UNCERTAIN'));
        }
      },timeoutMs);
      nativePromise.then((v:CatalogAsyncReply):void=>{
        if(!settled){
          settled=true;
          clearTimeout(timer);
          resolve(v);
        }
      },(e:Object):void=>{
        if(!settled){
          settled=true;
          clearTimeout(timer);
          const code:string=catalogErrText(e);
          if(code==='UNCERTAIN'){this.poison();}
          reject(new Error(code));
        }
      });
    });
  }

  async beginTx():Promise<NativeCatalogTx>{
    const token:number=++this.txCounter;
    await this.callOp('begin',token,'',[]);
    return new NativeCatalogTx(this,token);
  }

  async endTx(tx:NativeCatalogTx,commitIt:boolean):Promise<void>{
    const token:number=tx.tokenValue();
    tx.kill();
    await this.callOp(commitIt?'commit':'rollback',token,'',[]);
  }

  private async closeConfirmed():Promise<boolean>{
    if(this.uncertainFlag){return false;}
    if(this.connId<0){return true;}
    let closed:boolean=false;
    try{
      const reply:CatalogAsyncReply=await this.callOp('close',0,'',[]);
      closed=reply.closed===true;
    }catch(e){
      return false;
    }
    if(!closed){this.poison();return false;}
    this.closedFlag=true;
    this.connId=-1;
    return true;
  }

  isUncertain():boolean{return this.uncertainFlag;}

  async transaction<T>(body:(tx:CatalogTx)=>Promise<T>,checkpoint?:()=>void):Promise<T>{
    if(this.closedFlag||this.uncertainFlag){throw new Error('catalog store closed or quarantined');}
    return await runCatalogTransaction<NativeCatalogTx,T>(new NativeTxDriver(this),body,():void=>{this.poison();},checkpoint);
  }

  async close():Promise<void>{
    if(this.closedFlag){return;}
    if(this.uncertainFlag){throw new CatalogUncertainError('close');}
    const ok:boolean=await this.closeConfirmed();
    if(!ok){throw new CatalogUncertainError('close');}
  }
}
