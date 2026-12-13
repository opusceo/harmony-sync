import { SyncSession, SyncConfig, SyncResult, LiveCatalog, LifecycleLease } from '@harmonysync/core';
import { LabLiveCatalog, LabSyncSession } from './LabBridge';
import { fetchForProbe } from './FetchProbeSupport';
import { common } from '@kit.AbilityKit';
import { fileIo } from '@kit.CoreFileKit';
const SHA:string='cfb427ca07b0ce67dba73af2ff0e8fc5e7a07382023c7de0bdae2f8740b795d8';
export async function runTeardownTest(ctx:common.UIAbilityContext,cfg:SyncConfig,absent:boolean,closeFault:boolean=false):Promise<void>{
  const stamp=Date.now().toString();
  const c=await LabLiveCatalog.open(ctx,'h0115-b1-'+stamp+'.db');
  const tx='h011-b1-'+stamp;
  let calls=0;let checks=0;
  const check=(ok:boolean,label:string):void=>{if(!ok){throw new Error(label);}checks++;};
  const closeHook=async(label:string):Promise<void>=>{if(closeFault&&label==='close'){calls++;throw new Error('injected close acknowledgment failure');}};
  const releaseHook=async():Promise<void>=>{if(!closeFault){calls++;throw new Error('injected before lease close');}};
  const s=new LabSyncSession(cfg,c,false,undefined,false,false,undefined,closeHook,releaseHook);
  let result:SyncResult|undefined=undefined;let failure='';
  try{result=await fetchForProbe(s,ctx.filesDir,tx,absent?'absent.bin':'late.bin');}catch(e){failure=(e as Error).message;}
  const d=s.diagnostics();
  check(calls===1,'secondary invoked exactly once');
  check(d.restartRequired&&SyncSession.isQuarantined()&&c.isUncertain(),'quarantine exposed');
  check(d.issues.length===1&&d.issues[0].phase===(closeFault?'socket-close':'lease-release'),'separate secondary error');
  check(d.issues[0].error.message.indexOf(closeFault?'injected close acknowledgment failure':'lifecycle release uncertain')>=0,'secondary cause');
  if(absent){
    check(result===undefined&&failure==='file not indexed','original primary failure preserved '+failure);
    check(s.status()==='failed'&&s.failedPhase()==='index','failed phase preserved');
    check(await c.inspect("SELECT count(*) FROM transfers")==='0','no transfer');
    check(!(await fileIo.access(ctx.filesDir+'/'+tx)),'no transaction directory');
  }else{
    check(result!==undefined&&result.sha256===SHA&&result.size==='262161'&&failure==='','confirmed result preserved '+failure);
    check(s.status()==='committed'&&s.failedPhase()==='','committed state preserved');
    check(await c.inspect("SELECT count(*) FROM transfers WHERE state='committed'")==='1','durable commit');
    check(await c.inspect("SELECT count(*) FROM local_files")==='1','durable pointer');
    check((await fileIo.stat(ctx.filesDir+'/'+tx+'/late.bin')).size===262161,'published bytes');
  }
  let blocked=false;
  try{const lock=await LifecycleLease.acquire(ctx.filesDir);await lock.finish();}catch(e){blocked=true;}
  check(blocked,'root lease retained');
  let denied=false;try{await new LabSyncSession(cfg).scan();}catch(e){denied=(e as Error).message.indexOf('restart required')>=0;}
  check(denied,'subsequent session rejected');
  await c.close();
  console.info('H011B1_DONE PASS checks='+checks.toString()+' absent='+absent.toString()+' close='+closeFault.toString());
}
