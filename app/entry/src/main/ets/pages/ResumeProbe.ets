import { hex, SyncSession, SyncConfig, SyncResult, LiveCatalog, LocalProof, CatalogIntent } from '@harmonysync/core';
import { LabLiveCatalog, LabSyncSession } from './LabBridge';
import { fetchForProbe } from './FetchProbeSupport';
import { common } from '@kit.AbilityKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { fileIo } from '@kit.CoreFileKit';
import { runAllAssemblyTests } from './AssemblyTests';
@Component
export struct ResumeProbe {
  @Prop dbName:string='h0114-resume-v1.db';
  @State status:string='H011.4 ready';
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
  private async run(audit:boolean):Promise<void>{
    if(this.busy){return;}this.busy=true;
    let opened:LabLiveCatalog|undefined=undefined;
    try{
      const ctx=this.getUIContext().getHostContext() as common.UIAbilityContext;
      const catalog=await LabLiveCatalog.open(ctx,this.dbName);opened=catalog;
      const folder='h0114-lab';const name='reuse.bin';
      const total=Number(await catalog.inspect('SELECT count(*) FROM transfers'));
      const h1='17aa01730cb61c920101bd10c76a7c2867e0cb3bd05d82df830f867eb87239e9';
      const h2='10f9ea838e0cd99351f2b2231d2072a3b54462a981f5aa004c8affeb8d95d5e9';
      if(audit){
        if(total!==9||await catalog.inspect("SELECT count(*) FROM transfers WHERE state='committed'")!=='4'||await catalog.inspect("SELECT count(*) FROM transfers WHERE state='aborted'")!=='5'){throw new Error('terminal history');}
        if(await catalog.inspect('SELECT count(*) FROM resume_attempts')!=='5'||await catalog.inspect('SELECT count(*) FROM resume_attempts WHERE same_manifest=0')!=='1'||await catalog.inspect('SELECT count(*) FROM resumed_blocks')!=='2'){throw new Error('resume history');}
        if(await catalog.inspect('SELECT count(*) FROM resumed_blocks WHERE transfer_id=7 AND source_transfer_id=5')!=='1'){throw new Error('ancestor provenance');}
        const report=await catalog.recover();
        if(report.aborted!==0||report.recovered!==0||report.quarantined!==0||report.valid!==1||report.invalid!==0){throw new Error('final recovery');}
        const latest=await catalog.verifyLocal(folder,name);
        if(latest.transferId!==9||latest.sha256!==h2){throw new Error('new version pointer');}
        for(let i=0;i<3;i++){
          const id:number=[2,4,7][i];
          const path=await catalog.inspect('SELECT target_path FROM transfers WHERE id=?',[id]);
          if(await this.fileHash(ctx.filesDir+'/'+path,'393216')!==h1){throw new Error('prior file overwritten');}
        }
        if(await catalog.inspect('SELECT integrity_check FROM pragma_integrity_check')!=='ok'){throw new Error('database integrity');}
        console.info('H0114_AUDIT PASS committed=4 aborted=5 resumed=2 ancestor=5 latest=9');
        this.status='H011.4 audit PASS';return;
      }
      const phase=total;
      if(phase<0||phase>=9){throw new Error('unexpected phase');}
      const report=await catalog.recover();
      if(report.aborted!==0||report.recovered!==0||report.quarantined!==0||report.invalid!==0){throw new Error('unexpected recovery report');}
      if(phase===0){
        const prev=await runAllAssemblyTests(ctx.filesDir);console.info('H0114_REGRESSION '+prev);
      }
      const c:SyncConfig={address:'10.0.2.2',port:18788,folder:folder,localName:'Harmony H0114 Lab',peerName:'Linux H0114 Lab',ca:await this.pem('trusted.pem'),clientCert:await this.pem('client.pem'),clientKey:await this.pem('client.key'),localDigest:await this.sha(await this.raw('client.der')),peerDigest:await this.sha(await this.raw('server.der'))};
      const stops:string[]=['block_disk','','block_db','','block_db','planned','','block_db',''];
      const stop=stops[phase];
      const hook=async (point:string,t:CatalogIntent):Promise<void>=>{
        if(point!==stop){return;}
        if(t.id!==phase+1){throw new Error('unexpected attempt id');}
        if(phase===2){await this.flip(ctx.filesDir+'/'+t.transaction+'/.partial');}
        const dbState=await catalog.inspect('SELECT state FROM transfers WHERE id=?',[t.id]);
        const blockState=await catalog.inspect('SELECT state FROM transfer_blocks WHERE transfer_id=? AND idx=0',[t.id]);
        if(phase===0&&blockState!=='requested'||phase===5&&dbState!=='planned'||(phase===2||phase===4||phase===7)&&blockState!=='written'){throw new Error('unexpected crash boundary');}
        console.info('H0114_CRASH_READY phase='+phase.toString()+' id='+t.id.toString()+' stage='+point+' block='+blockState);
        await new Promise<void>((resolve)=>{});
      };
      const session=new LabSyncSession(c,catalog,false,hook,true);
      const result=await fetchForProbe(session,ctx.filesDir,'h011-resume-'+Date.now().toString()+'-'+phase.toString(),name);
      const resumed=(phase===1||phase===6)?131072:0;
      const expected=phase===8?h2:h1;
      if(stop!==''||result.sha256!==expected||result.networkBytes!==393216-resumed||result.resumedBytes!==resumed||result.resumedBlocks!==resumed/131072||result.reusedBytes!==0){throw new Error('unexpected resume counts '+JSON.stringify(result));}
      const proof=await catalog.verifyLocal(folder,name);
      if(proof.transferId!==phase+1||proof.sha256!==expected||await this.fileHash(proof.path,'393216')!==expected){throw new Error('readback');}
      const prior=phase;
      const old:CatalogIntent={id:prior,generation:Number(await catalog.inspect('SELECT session_gen FROM transfers WHERE id=?',[prior])),transaction:await catalog.inspect('SELECT tx_dir FROM transfers WHERE id=?',[prior]),folder:folder,name:name,relativePath:await catalog.inspect('SELECT target_path FROM transfers WHERE id=?',[prior])};
      let rejected=false;try{await catalog.written(old,0,1);}catch(e){rejected=true;}
      if(!rejected||await catalog.inspect('SELECT state FROM transfers WHERE id=?',[prior])!=='aborted'){throw new Error('stale attempt changed');}
      console.info('H0114_RESULT phase='+phase.toString()+' network='+result.networkBytes.toString()+' resumed='+result.resumedBytes.toString()+' sha256='+result.sha256);
      this.status='H011.4 phase '+phase.toString()+' PASS';console.info('H0114_DONE PASS phase='+phase.toString());
    }catch(e){this.status='H011.4 FAIL';console.error('H0114_FAIL '+(e as Error).message+' '+(e as Error).stack);}
    finally{try{if(opened!==undefined){await opened.close();}}finally{this.busy=false;}}
  }
  build(){
    Column({space:12}){
      Text(this.status).fontSize(16)
      Button('Run resume phase').enabled(!this.busy).onClick(()=>{this.run(false);})
      Button('Audit resume state').enabled(!this.busy).onClick(()=>{this.run(true);})
    }.padding(12)
  }
}
