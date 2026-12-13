import { relationalStore } from '@kit.ArkData';

export class CatalogUncertainError extends Error {
  readonly stage:string;
  readonly primary:Error|undefined=undefined;
  readonly secondary:Error|undefined=undefined;
  constructor(stage:string,primary?:Error,secondary?:Error){super('catalog '+stage+' uncertain');this.stage=stage;this.primary=primary;this.secondary=secondary;}
}

/**
 * One SQL value crossing the catalog boundary. Integers beyond the JS safe range travel as
 * {int64: "<decimal>"} so nothing is ever silently rounded (the native backend rejects unsafe
 * numbers and out-of-range int64 strings instead of guessing).
 */
export interface SqlInt64 { int64:string; }
export type SqlValue = null | number | string | Uint8Array | SqlInt64;

/** Materialized rows of one query, already detached from the native statement. */
export interface CatalogRows {
  goToFirstRow():boolean;
  goToNextRow():boolean;
  getString(col:number):string;
  getLong(col:number):number;
  getBlob(col:number):Uint8Array;
  close():void;
}

/**
 * The one transaction surface both catalog backends implement (the native worker backend and, for
 * the inbound catalog, the platform relationalStore transaction, which satisfies it structurally).
 * No code may cast between the two: every consumer programs against this interface only.
 */
export interface CatalogTx {
  execute(sql:string,args?:SqlValue[]):Promise<void>;
  querySql(sql:string,args?:SqlValue[]):Promise<CatalogRows>;
  commit():Promise<void>;
  rollback():Promise<void>;
}

export interface TransactionDriver<Tx> {
  open():Promise<Tx>;
  commit(tx:Tx):Promise<void>;
  rollback(tx:Tx):Promise<void>;
}
export class NativeTransactionDriver implements TransactionDriver<relationalStore.Transaction> {
  private start:()=>Promise<relationalStore.Transaction>;
  constructor(start:()=>Promise<relationalStore.Transaction>){this.start=start;}
  async open():Promise<relationalStore.Transaction>{return await this.start();}
  async commit(tx:relationalStore.Transaction):Promise<void>{await tx.commit();}
  async rollback(tx:relationalStore.Transaction):Promise<void>{await tx.rollback();}
}
// Retain native objects after uncertain completion until process restart.
// Never retry commit, and never issue rollback on a possibly committed handle.
const retained:object[]=[];
export async function runCatalogTransaction<Tx,T>(driver:TransactionDriver<Tx>,body:(tx:Tx)=>Promise<T>,quarantine:()=>void,checkpoint?:()=>void):Promise<T>{
  if(checkpoint!==undefined){checkpoint();}
  let tx:Tx;
  try{tx=await driver.open();}
  catch(e){quarantine();throw new CatalogUncertainError('transaction begin',e as Error);}
  let value:T;
  try{if(checkpoint!==undefined){checkpoint();}value=await body(tx);if(checkpoint!==undefined){checkpoint();}}
  catch(e){
    try{await driver.rollback(tx);}
    catch(rollback){retained.push(tx as object);quarantine();throw new CatalogUncertainError('rollback',e as Error,rollback as Error);}
    throw e as Error;
  }
  try{await driver.commit(tx);}
  catch(e){retained.push(tx as object);quarantine();throw new CatalogUncertainError('commit',e as Error);}
  return value;
}
