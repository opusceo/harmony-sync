import { LifecycleLease, CatalogUncertainError, TransactionDriver, runCatalogTransaction } from '@harmonysync/core';
import { LabCatalogStore } from './LabBridge';
import { common } from '@kit.AbilityKit';
import { relationalStore } from '@kit.ArkData';
import { fileIo } from '@kit.CoreFileKit';

const PREFIX:string='h0115-a051-v1-';
const MODES:string[]=['begin-ack','commit-before','commit-ack','rollback-before','rollback-ack'];
function check(ok:boolean,label:string):void{if(!ok){throw new Error(label);}}
const retainedDrivers:FaultDriver[]=[];
class FaultDriver implements TransactionDriver {
  private store:LabCatalogStore;
  private mode:string;
  private held:relationalStore.Transaction|undefined=undefined;
  begins:number=0;commits:number=0;rollbacks:number=0;
  constructor(store:LabCatalogStore,mode:string){this.store=store;this.mode=mode;}
  async open():Promise<relationalStore.Transaction>{
    this.begins++;
    const tx=await this.store.begin();this.held=tx;
    if(this.mode==='begin-ack'){throw new Error('injected lost begin acknowledgment');}
    return tx;
  }
  async commit(tx:relationalStore.Transaction):Promise<void>{
    this.commits++;
    if(this.mode==='commit-before'){throw new Error('injected before commit');}
    await tx.commit();
    if(this.mode==='commit-ack'){throw new Error('injected lost commit acknowledgment');}
  }
  async rollback(tx:relationalStore.Transaction):Promise<void>{
    this.rollbacks++;
    if(this.mode==='rollback-before'){throw new Error('injected before rollback');}
    await tx.rollback();
    if(this.mode==='rollback-ack'){throw new Error('injected lost rollback acknowledgment');}
  }
}
async function rejected(p:Promise<LifecycleLease>):Promise<boolean>{try{const lease=await p;await lease.finish();return false;}catch(e){return true;}}
export async function runBoundaryTests(ctx:common.UIAbilityContext):Promise<void>{
  let n=0;
  const control=await LabCatalogStore.open(ctx,PREFIX+'control.db');
  try{
    check(await control.scalar("SELECT count(*) FROM schema_meta WHERE key='a051-control'")==='0','fresh control');
    let failed=false;
    try{await control.transaction<void>(async(tx:relationalStore.Transaction)=>{
      await tx.execute("INSERT INTO schema_meta(key,value) VALUES ('a051-control','first')");
      await tx.execute("INSERT INTO schema_meta(key,value) VALUES ('schema_version','duplicate')");
    });}catch(e){failed=true;check(!(e instanceof CatalogUncertainError),'known constraint failure misclassified');}
    check(failed&&!control.isUncertain(),'native SQL failure safely rolled back');n++;
    check(await control.scalar("SELECT count(*) FROM schema_meta WHERE key='a051-control'")==='0','native rollback atomic');n++;
    await control.transaction<void>(async(tx:relationalStore.Transaction)=>{await tx.execute("INSERT INTO schema_meta(key,value) VALUES ('a051-control','committed')");});
    check(await control.scalar("SELECT value FROM schema_meta WHERE key='a051-control'")==='committed','confirmed commit after safe rollback');n++;
  }finally{await control.close();}
  for(let i=0;i<MODES.length;i++){
    const mode=MODES[i];const store=await LabCatalogStore.open(ctx,PREFIX+mode+'.db');
    check(await store.scalar("SELECT count(*) FROM schema_meta WHERE key='a051-probe'")==='0','fresh isolated fixture');
    const root=ctx.filesDir+'/h011-a051-v1-'+mode;
    await fileIo.mkdir(root);
    const lease=await LifecycleLease.acquire(root);
    const driver=new FaultDriver(store,mode);retainedDrivers.push(driver);
    let unknown=false;let bodyCalls=0;let stage='';
    try{
      await runCatalogTransaction<void>(driver,async(tx:relationalStore.Transaction)=>{
        bodyCalls++;
        await tx.execute("INSERT INTO schema_meta(key,value) VALUES ('a051-probe',?)",[mode]);
        if(mode.startsWith('rollback')){throw new Error('injected body rejection');}
      },()=>{unknown=true;store.quarantine();});
      throw new Error('expected boundary uncertainty');
    }catch(e){check(e instanceof CatalogUncertainError,'wrong uncertainty class '+mode);stage=(e as CatalogUncertainError).stage;}
    check(unknown&&store.isUncertain(),'store quarantined '+mode);n++;
    check(driver.begins===1&&bodyCalls===(mode==='begin-ack'?0:1),'begin/body once '+mode);n++;
    check(driver.commits===(mode.startsWith('commit')?1:0)&&driver.rollbacks===(mode.startsWith('rollback')?1:0),'no blind retry/rollback '+mode);n++;
    check(stage===(mode==='begin-ack'?'transaction begin':mode.startsWith('commit')?'commit':'rollback'),'uncertainty stage '+mode);n++;
    let storeRejected=false;try{await store.scalar("SELECT count(*) FROM schema_meta");}catch(e){storeRejected=true;}check(storeRejected,'quarantine blocks DB calls '+mode);n++;
    await lease.finish(unknown);
    check(await rejected(LifecycleLease.acquire(root)),'lease retained '+mode);n++;
    console.info('H011A051_FAULT PASS mode='+mode+' stage='+stage);
  }
  console.info('H011A051_BEFORE PASS '+n.toString());
}
export async function reopenBoundaryTests(ctx:common.UIAbilityContext):Promise<void>{
  let n=0;
  for(let i=0;i<MODES.length;i++){
    const mode=MODES[i];const root=ctx.filesDir+'/h011-a051-v1-'+mode;
    const lease=await LifecycleLease.acquire(root);n++;
    const store=await LabCatalogStore.open(ctx,PREFIX+mode+'.db');
    try{
      const expected=mode==='commit-ack'?'1':'0';
      check(await store.scalar("SELECT count(*) FROM schema_meta WHERE key='a051-probe'")===expected,'durable outcome '+mode);n++;
      if(mode==='commit-ack'){check(await store.scalar("SELECT value FROM schema_meta WHERE key='a051-probe'")===mode,'exactly one committed record');n++;}
      check(await store.scalar('SELECT integrity_check FROM pragma_integrity_check')==='ok','integrity '+mode);n++;
      console.info('H011A051_REOPEN PASS mode='+mode+' committed='+expected);
    }finally{await store.close();await lease.finish();}
  }
  console.info('H011A051_AFTER PASS '+n.toString());
}
