import { hex, SyncSession, SyncConfig, SyncResult, LiveCatalog, LocalProof, CatalogIntent, receiveBatch } from '@harmonysync/core';
import { LabLiveCatalog, LabSyncSession } from './LabBridge';
import { fetchForProbe } from './FetchProbeSupport';
import { common } from '@kit.AbilityKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { fileIo } from '@kit.CoreFileKit';
import { runAllAssemblyTests } from './AssemblyTests';
import { runTreeTests } from './TreeTests';
@Component
export struct MultiFileProbe {
  @State status:string='H011.5 ready';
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
      while(pos<st.size){const buf=new ArrayBuffer(Math.min(65536,st.size-pos));const n=await fileIo.read(fd.fd,buf,{offset:pos});if(n<=0||n>buf.byteLength){throw new Error('test readback short');}await md.update({data:new Uint8Array(buf,0,n)});pos+=n;}
      return hex((await md.digest()).data);
    }finally{await fileIo.close(fd);}
  }
  private async flip(path:string):Promise<void>{
    const fd=await fileIo.open(path,fileIo.OpenMode.READ_WRITE|fileIo.OpenMode.NOFOLLOW);
    try{
      const b=new ArrayBuffer(1);if(await fileIo.read(fd.fd,b,{offset:0})!==1){throw new Error('test flip read');}
      new Uint8Array(b)[0]^=1;
      if(await fileIo.write(fd.fd,b,{offset:0})!==1){throw new Error('test flip write');}
      await fileIo.fsync(fd.fd);
    }finally{await fileIo.close(fd);}
  }
  private async run(mode:number):Promise<void>{
    if(this.busy){return;}this.busy=true;
    let opened:LabLiveCatalog|undefined=undefined;
    try{
      const ctx=this.getUIContext().getHostContext() as common.UIAbilityContext;
      const folder='h0115-lab';
      const name='alpha/deep/žluť.bin';
      const expected='05b705b9a0366525d07764040f3ae321b19f7092719f9a551d5a54e75aeed435';
      const names:string[]=["alpha/deep/žluť.bin", "alpha/same.txt", "beta/empty.dat", "beta/same.txt", "root.txt"];
      const hashes:string[]=["05b705b9a0366525d07764040f3ae321b19f7092719f9a551d5a54e75aeed435", "eaaae9934738139808dbfc480e5492db9fcf9d7bd1bfa54b291ac6f7997a3ef6", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "1e6f53bf8c3e3704ca99c5e692d8745b54ed7ec0d83064484a5fb1ce6c7355a8", "36c3ddea51c168dc6d992ff2dac0f1e2ef591c00543528bd8782b41195bf1895"];
      const sizes:string[]=["262161", "15", "0", "14", "11"];
      const c:SyncConfig={address:'10.0.2.2',port:18788,folder:folder,localName:'Harmony H0115 Lab',peerName:'Linux H0115 Lab',ca:await this.pem('trusted.pem'),clientCert:await this.pem('client.pem'),clientKey:await this.pem('client.key'),localDigest:await this.sha(await this.raw('client.der')),peerDigest:await this.sha(await this.raw('server.der'))};
      if(mode===0||mode===3){
        const cat=await LabLiveCatalog.open(ctx,'h0115-batch-v1.db');opened=cat;
        if(mode===0){
          if(await cat.inspect('SELECT count(*) FROM transfers')!=='0'){throw new Error('fresh batch required');}
          const prev=await runAllAssemblyTests(ctx.filesDir);console.info('H0115_REGRESSION '+prev);
          const n=await runTreeTests(ctx.filesDir);
          const result=await receiveBatch(ctx.filesDir,'h011-batch-'+Date.now().toString(),c,cat);
          if(result.files.length!==5||result.plan.directories!==4||result.plan.skipped!==1||result.plan.bytes!==262201||result.networkBytes!==262201||result.resumedBytes!==0||result.reusedBytes!==0){throw new Error('batch totals mismatch');}
        }
        if(await cat.inspect("SELECT count(*) FROM transfers WHERE state='committed'")!=='5'||await cat.inspect('SELECT count(*) FROM transfers')!=='5'||await cat.inspect('SELECT count(*) FROM local_files')!=='5'||await cat.inspect('SELECT count(*) FROM index_receipts')!=='6'){throw new Error('batch catalog totals');}
        if(await cat.inspect('SELECT count(*) FROM remote_files WHERE type=1')!=='4'||await cat.inspect('SELECT count(*) FROM remote_files WHERE type=4')!=='1'){throw new Error('directory/link metadata');}
        if(mode===3){
          const recovery=await cat.recover();
          if(recovery.valid!==5||recovery.invalid!==0||recovery.recovered!==0||recovery.aborted!==0||recovery.quarantined!==0){throw new Error('batch recovery');}
        }
        for(let i=0;i<names.length;i++){
          const proof=await cat.verifyLocal(folder,names[i]);
          if(proof.sha256!==hashes[i]||proof.size!==sizes[i]||!proof.path.endsWith('/'+names[i])||await this.fileHash(proof.path,proof.size)!==proof.sha256){throw new Error('file proof '+names[i]);}
          console.info('H0115_PROOF '+names[i]+' size='+proof.size+' sha256='+proof.sha256);
        }
        if(await cat.inspect('SELECT integrity_check FROM pragma_integrity_check')!=='ok'){throw new Error('catalog integrity');}
        console.info(mode===0?'H0115_BATCH PASS files=5 dirs=4 skipped=1':'H0115_AUDIT PASS files=5');
        this.status='H011.5 batch verified';return;
      }
      const cat=await LabLiveCatalog.open(ctx,'h0115-recovery-v1.db');opened=cat;
      if(mode===4){
        const recovery=await cat.recover();
        if(recovery.recovered!==1||recovery.valid!==1||recovery.invalid!==0||recovery.quarantined!==0||recovery.aborted!==0){throw new Error('nested recovery report '+JSON.stringify(recovery));}
        const proof=await cat.verifyLocal(folder,name);
        if(proof.sha256!==expected||proof.transferId!==2||!proof.path.endsWith('/'+name)||await this.fileHash(proof.path,'262161')!==expected){throw new Error('nested recovery proof');}
        if(await cat.inspect("SELECT count(*) FROM resumed_blocks WHERE transfer_id=2 AND source_transfer_id=1")!=='1'||await cat.inspect("SELECT count(*) FROM transfer_blocks WHERE transfer_id=2 AND request_id IS NOT NULL")!=='2'||await cat.inspect("SELECT count(*) FROM transfers WHERE id=1 AND state='aborted'")!=='1'){throw new Error('nested resume evidence');}
        const again=await cat.recover();if(again.recovered!==0||again.valid!==1){throw new Error('recovery not idempotent');}
        console.info('H0115_RECOVERY PASS '+name+' sha256='+expected+' resumed=131072 network=131089');
        this.status='H011.5 recovery verified';return;
      }
      const total=Number(await cat.inspect('SELECT count(*) FROM transfers'));
      if(total!==mode-1){throw new Error('unexpected crash phase');}
      const report=await cat.recover();
      if(report.aborted!==0||report.recovered!==0||report.invalid!==0||report.quarantined!==0){throw new Error('unexpected resume report');}
      const hook=async (point:string,t:CatalogIntent):Promise<void>=>{
        if(mode===1&&point==='block_disk'){
          console.info('H0115_CRASH_READY phase=1 id='+t.id.toString()+' stage=block_disk');
          await new Promise<void>((resolve)=>{});
        }
        if(mode===2&&point==='assembled'){
          // Create precisely the first intended parent to simulate a process
          // interruption during parent preparation. Production recovery must
          // safely complete the remaining directory chain before rename.
          if(await cat.inspect('SELECT count(*) FROM resumed_blocks WHERE transfer_id=2')!=='1'){throw new Error('nested resume absent');}
          await fileIo.mkdir(ctx.filesDir+'/'+t.transaction+'/alpha');
          console.info('H0115_CRASH_READY phase=2 id='+t.id.toString()+' stage=assembled_parent');
          await new Promise<void>((resolve)=>{});
        }
      };
      const session=new LabSyncSession(c,cat,false,hook,true,true);
      await fetchForProbe(session,ctx.filesDir,'h011-nested-crash-'+Date.now().toString(),name);
      throw new Error('expected force-stop checkpoint');
    }catch(e){this.status='H011.5 FAIL';console.error('H0115_FAIL '+(e as Error).message+' '+(e as Error).stack);}
    finally{try{if(opened!==undefined){await opened.close();}}finally{this.busy=false;}}
  }
  build(){
    Column({space:12}){
      Text(this.status).fontSize(16)
      Button('Run multi-file batch').enabled(!this.busy).onClick(()=>{this.run(0);})
      Button('Crash nested transfer').enabled(!this.busy).onClick(()=>{this.run(1);})
      Button('Resume nested transfer').enabled(!this.busy).onClick(()=>{this.run(2);})
      Button('Audit multi-file batch').enabled(!this.busy).onClick(()=>{this.run(3);})
      Button('Recover nested target').enabled(!this.busy).onClick(()=>{this.run(4);})
    }.padding(12)
  }
}
