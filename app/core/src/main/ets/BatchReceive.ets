import { SyncSession, SyncConfig, SyncResult, FetchTerminal, FetchOutcome } from './SyncSession';
import { LiveCatalog } from './LiveCatalog';
import { ReceivePlan, planBatch } from './BatchPlan';
import { CoreLog } from './CoreLog';
export interface BatchResult {plan:ReceivePlan;files:SyncResult[];networkBytes:number;reusedBytes:number;resumedBytes:number;}
export class BatchFetchError extends Error {
  readonly terminal:FetchTerminal;readonly completed:BatchResult;
  constructor(terminal:FetchTerminal,completed:BatchResult){super(terminal.cause===undefined?'batch restart required':terminal.cause.message);this.terminal=terminal;this.completed=completed;}
}
export async function receiveBatch(root:string,tag:string,config:SyncConfig,catalog:LiveCatalog):Promise<BatchResult>{
  if(!/^h011-[A-Za-z0-9-]{1,75}$/.test(tag)){throw new Error('batch tag invalid');}
  const op=await catalog.beginOperation();
  let primary:Error|undefined=undefined;
  try{
  const scan=new SyncSession(config,catalog,false,false,false,op);
  const plan=planBatch(await scan.scan());
  CoreLog.info('H0115_PLAN files='+plan.files.length.toString()+' dirs='+plan.directories.toString()+' skipped='+plan.skipped.toString()+' bytes='+plan.bytes.toString());
  const out:BatchResult={plan:plan,files:[],networkBytes:0,reusedBytes:0,resumedBytes:0};
  for(let i=0;i<plan.files.length;i++){
    const f=plan.files[i];
    // New authenticated connection and fresh index per file. Stop at first
    // error; already published files remain committed, no batch-wide rollback.
    const s=new SyncSession(config,catalog,true,true,true,op);
    const terminal=await s.fetch(root,tag+'-'+i.toString(),f.name,f);
    if(terminal.outcome!==FetchOutcome.Committed||terminal.result===undefined){throw new BatchFetchError(terminal,out);}
    const result:SyncResult=terminal.result;
    out.files.push(result);out.networkBytes+=result.networkBytes;out.reusedBytes+=result.reusedBytes;out.resumedBytes+=result.resumedBytes;
    CoreLog.info('H0115_FILE '+result.name+' size='+result.size+' sha256='+result.sha256+' network='+result.networkBytes.toString()+' reuse='+result.reusedBytes.toString()+' resume='+result.resumedBytes.toString());
    if(terminal.restartRequired){throw new BatchFetchError(terminal,out);}
  }
  return out;
  }catch(e){primary=e as Error;throw primary;}
  finally{
    try{await catalog.endOperation(op);}
    catch(e){
      catalog.quarantine();
      if(primary===undefined){throw e as Error;}
      CoreLog.error('H011F4_BATCH_TEARDOWN '+(e as Error).message);
    }
  }
}
