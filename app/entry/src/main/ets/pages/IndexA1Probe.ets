import { hex, SyncSession, SyncConfig, SyncResult, IndexReport, FileIndex } from '@harmonysync/core';
import { fetchForProbe } from './FetchProbeSupport';
import { common } from '@kit.AbilityKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { fileIo } from '@kit.CoreFileKit';
import { runAllAssemblyTests } from './AssemblyTests';
import { runTreeTests } from './TreeTests';
import { runIndexAssemblyTests } from './IndexAssemblyTests';
import { runOwnerTests, holdCrashLease, recoverCrashLease } from './OwnerTests';
import { runBoundaryTests, reopenBoundaryTests } from './TransactionBoundaryTests';
import { runFsRed, probeDirSync, runFsFaults, recoverFsFaults } from './FsBoundaryTests';
import { runLifecycleLive, runNativeLate, recoverNativeLate } from './LifecycleLiveTests';
import { runReviewA052Tests } from './ReviewA052Tests';
import { runTeardownTest } from './TeardownTests';
import { runS4Matrix, runS4Catalog, restartS4Catalog } from './S4Tests';
import { runCancelTest, runCancelLineage } from './CancelTests';
import { runMigrationTests } from './MigrationTests';
import { runStorageGrowth } from './StorageGrowthTests';
import { seedRecordIsolation, recoverRecordIsolation } from './RecordIsolationTests';
import { runRecoveryPolicyRed, runRecoveryPolicyGreen } from './RecoveryPolicyTests';

const FOLDER:string='h011a1-lab';
const LATE_SHA:string='cfb427ca07b0ce67dba73af2ff0e8fc5e7a07382023c7de0bdae2f8740b795d8';
interface LiveCase { id:string; port:number; op:string; name:string; expect:string; entries:number; messages:number; sha:string; size:string; pin:boolean; }
function lc(id:string,port:number,op:string,name:string,expect:string,entries:number,messages:number,sha:string,size:string,pin:boolean):LiveCase{
  return {id:id,port:port,op:op,name:name,expect:expect,entries:entries,messages:messages,sha:sha,size:size,pin:pin};
}
function cases():LiveCase[]{
  const b:number=18820;
  return [
    lc('c01-single',b+0,'scan','','',3,1,'','',false),
    lc('c02-split-fetch',b+1,'fetch','late.bin','',2,2,LATE_SHA,'262161',false),
    lc('c03-multi-update',b+2,'scan','','',6,4,'','',false),
    lc('c04-absent',b+3,'fetch','absent.bin','file not indexed',0,0,'','',false),
    lc('c05-tail-silent',b+4,'fetch','a','index incomplete',0,0,'','',false),
    lc('c06-tail-closed',b+5,'fetch','a','index incomplete',0,0,'','',false),
    lc('c07-tail-delayed',b+6,'scan','','',4,2,'','',false),
    lc('c08-dup-conflict',b+7,'scan','','index invalid: sequence order',0,0,'','',false),
    lc('c09-seq-regress',b+8,'scan','','index invalid: sequence order',0,0,'','',false),
    lc('c10-zero-index-id',b+9,'scan','','index unprovable',0,0,'','',false),
    lc('c11-zero-max-empty',b+10,'scan','','',0,1,'','',false),
    lc('c11b-zero-max-absent',b+11,'fetch','x','file not indexed',0,0,'','',false),
    lc('c12-update-first',b+12,'scan','','index invalid: IndexUpdate before Index',0,0,'','',false),
    lc('c13-other-folder',b+13,'scan','','index invalid: unexpected folder',0,0,'','',false),
    lc('c14-message-limit',b+14,'scan','','index limit: message count',0,0,'','',false),
    lc('c15-wrong-pin',b+15,'scan','','server certificate rejected',0,0,'','',true),
    lc('c16-corrupt-block',b+16,'fetch','late.bin','block hash mismatch',0,0,'','',false),
    lc('c17-live-update-during-transfer',b+17,'fetch','late.bin','',2,2,LATE_SHA,'262161',false)
  ];
}
@Component
export struct IndexA1Probe {
  @State status:string='H011-A1 ready';
  @State busy:boolean=false;
  private async raw(name:string):Promise<Uint8Array>{
    const ctx=this.getUIContext().getHostContext() as common.UIAbilityContext;
    return await ctx.resourceManager.getRawFileContent('h008-test/'+name);
  }
  private async pem(name:string):Promise<string>{const b=await this.raw(name);let s='';for(let i=0;i<b.length;i++){s+=String.fromCharCode(b[i]);}return s;}
  private async sha(b:Uint8Array):Promise<Uint8Array>{const md=cryptoFramework.createMd('SHA256');await md.update({data:b});const d=await md.digest();return d.data;}
  private async fileHash(path:string,size:string):Promise<string>{
    const fd=await fileIo.open(path,fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.NOFOLLOW);
    try{
      const st=await fileIo.stat(fd.fd);if(!st.isFile()||st.size.toString()!==size){throw new Error('test readback size');}
      const md=cryptoFramework.createMd('SHA256');let pos=0;
      while(pos<st.size){const buf=new ArrayBuffer(Math.min(65536,st.size-pos));const n=await fileIo.read(fd.fd,buf,{offset:pos});if(n<=0||n>buf.byteLength){throw new Error('test readback short');}await md.update({data:new Uint8Array(buf.slice(0,n))});pos+=n;}
      return hex((await md.digest()).data);
    }finally{await fileIo.close(fd);}
  }
  private async config(port:number,folder:string,wrongPin:boolean):Promise<SyncConfig>{
    const pin:Uint8Array=wrongPin?await this.sha(await this.raw('trusted.pem')):await this.sha(await this.raw('server.der'));
    return {address:'10.0.2.2',port:port,folder:folder,localName:'Harmony A1 Lab',peerName:'Linux A1 Lab',ca:await this.pem('trusted.pem'),clientCert:await this.pem('client.pem'),clientKey:await this.pem('client.key'),localDigest:await this.sha(await this.raw('client.der')),peerDigest:pin};
  }
  private async exists(path:string):Promise<boolean>{try{return await fileIo.access(path);}catch(e){return false;}}
  private async runCase(run:string,root:string,c:LiveCase):Promise<boolean>{
    const tx='h011-a1-'+c.id.substring(0,3)+'-'+Date.now().toString();
    const started=Date.now();let outcome='';let ok=false;let detail='';
    let report:IndexReport|undefined=undefined;
    try{
      const cfg=await this.config(c.port,FOLDER,c.pin);
      const s=new SyncSession(cfg);
      let failure='';let result:SyncResult|undefined=undefined;let index:FileIndex|undefined=undefined;
      try{
        if(c.op==='scan'){index=await s.scan();}else{result=await fetchForProbe(s,root,tx,c.name);}
      }catch(e){failure=(e as Error).message;}
      report=s.indexSummary();
      const ms=Date.now()-started;
      if(c.expect===''){
        if(failure!==''){throw new Error('unexpected failure: '+failure);}
        if(c.op==='scan'){
          if(index===undefined||index.files.length!==c.entries){throw new Error('entries '+(index===undefined?'none':index.files.length.toString())+' expected '+c.entries.toString());}
        }else{
          if(result===undefined){throw new Error('no result');}
          const h=await this.fileHash(result.path,c.size);
          if(h!==c.sha||result.sha256!==c.sha||result.size!==c.size){throw new Error('file proof '+h);}
        }
        if(report===undefined||report.messages!==c.messages||!report.complete){throw new Error('report '+JSON.stringify(report));}
        detail='messages='+report.messages.toString()+' entries='+report.entries.toString()+' last='+report.lastSequence+' max='+report.maxSequence;
        ok=true;
      }else{
        if(failure===''){throw new Error('expected failure '+c.expect);}
        if(failure.indexOf(c.expect)!==0&&failure.indexOf(c.expect)<0){throw new Error('wrong failure: '+failure);}
        // A refused/incomplete index must never leave transaction state or a file.
        if(await this.exists(root+'/'+tx)){throw new Error('transaction directory left behind');}
        detail='error='+failure+(report===undefined?'':' last='+report.lastSequence+' max='+report.maxSequence+' messages='+report.messages.toString());
        ok=true;
      }
      outcome=detail+' ms='+ms.toString();
    }catch(e){outcome=(e as Error).message;ok=false;}
    console.info('H011A1_CASE run='+run+' id='+c.id+' '+(ok?'PASS':'FAIL')+' '+outcome);
    return ok;
  }
  private async live():Promise<void>{
    const run=Date.now().toString();
    const ctx=this.getUIContext().getHostContext() as common.UIAbilityContext;
    console.info('H011A1_START run='+run+' mode=live');
    const list=cases();let pass=0;
    for(let i=0;i<list.length;i++){if(await this.runCase(run,ctx.filesDir,list[i])){pass++;}}
    console.info('H011A1_LIVE_DONE run='+run+' '+(pass===list.length?'PASS':'FAIL')+' '+pass.toString()+'/'+list.length.toString());
  }
  // Real Syncthing with a folder large enough that Syncthing splits the initial index.
  private async real():Promise<void>{
    const run=Date.now().toString();
    const ctx=this.getUIContext().getHostContext() as common.UIAbilityContext;
    console.info('H011A1_START run='+run+' mode=real');
    const cfg=await this.config(18788,'h011a1-real',false);
    const scan=new SyncSession(cfg);
    const index=await scan.scan();
    const r=scan.indexSummary();
    if(r===undefined||!r.complete||r.messages<2||index.files.length!==r.entries){throw new Error('real index report '+JSON.stringify(r));}
    console.info('H011A1_REAL_SCAN run='+run+' messages='+r.messages.toString()+' entries='+r.entries.toString()+' last='+r.lastSequence+' max='+r.maxSequence+' index_id='+r.indexId);
    const tx='h011-a1-real-'+Date.now().toString();
    const s=new SyncSession(cfg);
    const res=await fetchForProbe(s,ctx.filesDir,tx,'zz-late.bin');
    const h=await this.fileHash(res.path,res.size);
    if(h!==res.sha256){throw new Error('real readback');}
    console.info('H011A1_REAL_FETCH run='+run+' name=zz-late.bin size='+res.size+' sha256='+res.sha256+' sequence='+res.sequence);
    const gone=new SyncSession(cfg);let failure='';
    try{await fetchForProbe(gone,ctx.filesDir,'h011-a1-absent-'+Date.now().toString(),'absent-forever.bin');}catch(e){failure=(e as Error).message;}
    if(failure!=='file not indexed'){throw new Error('absent result '+failure);}
    const g=gone.indexSummary();
    console.info('H011A1_REAL_ABSENT run='+run+' error='+failure+' messages='+(g===undefined?'?':g.messages.toString()));
    console.info('H011A1_REAL_DONE run='+run+' PASS');
  }
  private async units(): Promise<void>{
    const run=Date.now().toString();
    const ctx=this.getUIContext().getHostContext() as common.UIAbilityContext;
    console.info('H011A1_START run='+run+' mode=unit');
    const prev=await runAllAssemblyTests(ctx.filesDir);console.info('H011A1_REGRESSION run='+run+' '+prev);
    const tree=await runTreeTests(ctx.filesDir);
    const n=runIndexAssemblyTests();
    console.info('H011A1_UNIT run='+run+' PASS a1='+n.toString()+' tree='+tree.toString());
  }
  private async go(mode:number):Promise<void>{
    if(this.busy){return;}this.busy=true;
    try{
      if(mode===40||mode===41){const c3=this.getUIContext().getHostContext() as common.UIAbilityContext;if(mode===40){await seedRecordIsolation(c3);}else{await recoverRecordIsolation(c3);}}else if(mode===0){await this.units();}else if(mode===1){await this.live();}else if(mode===2){await this.real();}else{const ctx=this.getUIContext().getHostContext() as common.UIAbilityContext;if(mode===3){await runOwnerTests(ctx);}else if(mode===4){await holdCrashLease(ctx);}else if(mode===5){await recoverCrashLease(ctx);}else if(mode===6){await runBoundaryTests(ctx);}else if(mode===7){await reopenBoundaryTests(ctx);}else if(mode===8){await runFsRed(ctx);}else if(mode===9){await probeDirSync(ctx);}else if(mode===10){await runFsFaults(ctx);}else if(mode===11){await recoverFsFaults(ctx);}else if(mode===12){await runLifecycleLive(ctx,await this.config(18850,FOLDER,false),await this.config(18851,FOLDER,false));}else if(mode===13){await runNativeLate(ctx,await this.config(18852,FOLDER,false));}else if(mode===14){await recoverNativeLate(ctx);}else if(mode===15){await runReviewA052Tests(ctx);}else if(mode===16){await runTeardownTest(ctx,await this.config(18853,FOLDER,false),false);}else if(mode===17){await runTeardownTest(ctx,await this.config(18854,FOLDER,false),true);}else if(mode===18){await runTeardownTest(ctx,await this.config(18855,FOLDER,false),false,true);}else if(mode===19){await runS4Matrix(ctx);}else if(mode===20){await runS4Catalog(ctx,'publish');}else if(mode===21){await restartS4Catalog(ctx,'publish');}else if(mode===22){await runS4Catalog(ctx,'verify');}else if(mode===23){await restartS4Catalog(ctx,'verify');}else if(mode===24){await runS4Catalog(ctx,'rename');}else if(mode===25){await restartS4Catalog(ctx,'rename');}else if(mode===26){const cases:string[]=['planned','created','block_disk','block_db','native','wait','resume','assembled','rename_disk','committed','bind','connect','scan_index','native_pending'];for(let i=0;i<cases.length;i++){await runCancelTest(ctx,await this.config(18856+i,FOLDER,false),cases[i]);}console.info('H011A033_MATRIX PASS');}else if(mode===27){const cfgs:SyncConfig[]=[];for(let i=0;i<4;i++){cfgs.push(await this.config(18870+i,FOLDER,false));}await runCancelLineage(ctx,cfgs);}else if(mode===28||mode===29){await runMigrationTests(ctx,mode===28);}else if(mode===30){const cfgs:SyncConfig[]=[];for(let i=0;i<20;i++){cfgs.push(await this.config(18900+i,FOLDER,false));}await runStorageGrowth(ctx,cfgs);}else{const cfgs:SyncConfig[]=[];for(let i=0;i<(mode===32?5:4);i++){cfgs.push(await this.config(18920+i,FOLDER,false));}if(mode===31){await runRecoveryPolicyRed(ctx,cfgs);}else{await runRecoveryPolicyGreen(ctx,cfgs);}}}
      this.status='H011-A1 finished';
    }catch(e){this.status='H011-A1 FAIL';console.error('H011A1_FAIL '+(e as Error).message+' '+(e as Error).stack);}
    finally{this.busy=false;}
  }
  build(){
    Scroll(){Column({space:4}){
      Text(this.status).fontSize(16)
      Button('A2F3 seed').enabled(!this.busy).onClick(()=>{this.go(40);})
      Button('A2F3 recover').enabled(!this.busy).onClick(()=>{this.go(41);})
      Button('A2F2 recovery green').enabled(!this.busy).onClick(()=>{this.go(32);})
      Button('A06 storage growth').enabled(!this.busy).onClick(()=>{this.go(30);})
      Button('A02 migration red').enabled(!this.busy).onClick(()=>{this.go(28);})
      Button('A02 migration green').enabled(!this.busy).onClick(()=>{this.go(29);})
      Button('A033 lineage').enabled(!this.busy).onClick(()=>{this.go(27);})
      Button('A033 cancel matrix').enabled(!this.busy).onClick(()=>{this.go(26);})
      Button('A03 live').enabled(!this.busy).onClick(()=>{this.go(12);})
      Button('Run A1 unit tests').enabled(!this.busy).onClick(()=>{this.go(0);})
      Button('Run A2 owner tests').enabled(!this.busy).onClick(()=>{this.go(3);})
      Button('S4 matrix').enabled(!this.busy).onClick(()=>{this.go(19);})
      Button('S4 publish').enabled(!this.busy).onClick(()=>{this.go(20);})
      Button('S4 publish restart').enabled(!this.busy).onClick(()=>{this.go(21);})
      Button('S4 verify').enabled(!this.busy).onClick(()=>{this.go(22);})
      Button('S4 verify restart').enabled(!this.busy).onClick(()=>{this.go(23);})
      Button('S4 rename').enabled(!this.busy).onClick(()=>{this.go(24);})
      Button('S4 rename restart').enabled(!this.busy).onClick(()=>{this.go(25);})
      Button('B1 committed').enabled(!this.busy).onClick(()=>{this.go(16);})
      Button('B1 failed').enabled(!this.busy).onClick(()=>{this.go(17);})
      Button('B1 close').enabled(!this.busy).onClick(()=>{this.go(18);})
      Button('Review A052').enabled(!this.busy).onClick(()=>{this.go(15);})
      Button('A03 late').enabled(!this.busy).onClick(()=>{this.go(13);})
      Button('A03 restart').enabled(!this.busy).onClick(()=>{this.go(14);})
      Button('A052 faults').enabled(!this.busy).onClick(()=>{this.go(10);})
      Button('A052 restart').enabled(!this.busy).onClick(()=>{this.go(11);})
      Button('A052 native red').enabled(!this.busy).onClick(()=>{this.go(8);})
      Button('A052 dir sync').enabled(!this.busy).onClick(()=>{this.go(9);})
      Button('Run A051 faults').enabled(!this.busy).onClick(()=>{this.go(6);})
      Button('Verify A051 restart').enabled(!this.busy).onClick(()=>{this.go(7);})
      Button('Hold A2 crash lease').enabled(!this.busy).onClick(()=>{this.go(4);})
      Button('Recover A2 crash lease').enabled(!this.busy).onClick(()=>{this.go(5);})
      Button('Run A1 live matrix').enabled(!this.busy).onClick(()=>{this.go(1);})
      Button('Run A1 real Syncthing').enabled(!this.busy).onClick(()=>{this.go(2);})
    }.padding(12)}
  }
}
