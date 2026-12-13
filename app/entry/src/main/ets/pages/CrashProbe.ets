import { hex, SyncSession, SyncConfig, SyncResult, LiveCatalog, LocalProof, CatalogIntent } from '@harmonysync/core';
import { LabLiveCatalog, LabSyncSession } from './LabBridge';
import { fetchForProbe } from './FetchProbeSupport';
import { common } from '@kit.AbilityKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { fileIo } from '@kit.CoreFileKit';
import { runAllAssemblyTests } from './AssemblyTests';
@Component
export struct CrashProbe {
  @State status:string='H011.2c ready';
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
  private async run(reopen:boolean):Promise<void>{
    if(this.busy){return;}this.busy=true;
    let opened:LabLiveCatalog|undefined=undefined;
    try{
      const ctx=this.getUIContext().getHostContext() as common.UIAbilityContext;
      const catalog=await LabLiveCatalog.open(ctx,'h0112c-crash-v1.db');opened=catalog;
      const folder='h0113-lab';const name='reuse.bin';
      const total=Number(await catalog.inspect('SELECT count(*) FROM transfers'));
      const stages:string[]=['baseline','planned','created','block_disk','block_db','assembled','rename_disk','renamed','committed','assembled_bad','renamed_bad','committed_missing'];
      const expected:string[]=['committed','aborted','aborted','aborted','aborted','committed','committed','committed','committed','failed','failed','committed'];
      const hash='17aa01730cb61c920101bd10c76a7c2867e0cb3bd05d82df830f867eb87239e9';
      if(reopen){
        const phase=total-1;const stage=stages[phase];
        if(phase<1||phase>=stages.length){throw new Error('unexpected recovery phase');}
        const before=await catalog.inspect('SELECT state FROM transfers WHERE id=?',[total]);
        const path=await catalog.inspect('SELECT target_path FROM transfers WHERE id=?',[total]);
        const tx=await catalog.inspect('SELECT tx_dir FROM transfers WHERE id=?',[total]);
        const gen=Number(await catalog.inspect('SELECT session_gen FROM transfers WHERE id=?',[total]));
        const expectedBefore:string[]=['committed','planned','planned','transferring','transferring','assembled','assembled','renamed','committed','assembled','renamed','committed'];
        if(before!==expectedBefore[phase]){throw new Error('unexpected durable state '+before);}
        const result=await catalog.recover();
        if(!(await fileIo.access(ctx.filesDir+'/h011-crash-unowned-v1'))){throw new Error('unowned sentinel removed');}
        const abort=phase>=1&&phase<=4;
        const recovered=phase>=5&&phase<=7;
        const bad=phase===9||phase===10;
        if(result.aborted!==0||result.recovered!==(recovered?1:0)||result.quarantined!==(bad?1:0)||result.valid!==(phase===11?0:1)||result.invalid!==(phase===11?1:0)){throw new Error('recovery report mismatch '+JSON.stringify(result));}
        if(abort){
          // Startup recovery preserves owned unfinished attempts; discard is explicit.
          if(await catalog.inspect('SELECT state FROM transfers WHERE id=?',[total])!==before){throw new Error('startup recovery changed unfinished attempt');}
          if(!(await catalog.discardIncomplete({id:total,generation:gen,transaction:tx,folder:folder,name:name,relativePath:path}))){throw new Error('explicit discard found nothing');}
        }
        const actual=await catalog.inspect('SELECT state FROM transfers WHERE id=?',[total]);
        if(actual!==expected[phase]){throw new Error('recovery state mismatch '+actual);}
        const target=ctx.filesDir+'/'+path;
        if(abort&&await fileIo.access(ctx.filesDir+'/'+tx)){throw new Error('aborted directory retained');}
        if(phase===9&&!(await fileIo.access(ctx.filesDir+'/'+tx+'/.partial'))){throw new Error('suspect partial deleted');}
        if(phase===10&&!(await fileIo.access(target))){throw new Error('suspect target deleted');}
        if(bad){
          const suspect=phase===9?ctx.filesDir+'/'+tx+'/.partial':target;
          if(await this.fileHash(suspect,'393216')===hash){throw new Error('corruption not preserved');}
          if(await catalog.inspect('SELECT count(*) FROM local_files WHERE local_path=?',[path])!=='0'){throw new Error('suspect published');}
        }
        if(phase===11){
          if(await catalog.inspect('SELECT count(*) FROM local_files WHERE last_verified_ms IS NULL')!=='1'){throw new Error('missing committed proof not invalidated');}
          let rejected=false;try{await catalog.verifyLocal(folder,name);}catch(e){rejected=true;}
          if(!rejected){throw new Error('missing committed file accepted');}
          await fileIo.rename(target+'.held',target);
        }
        const proof=await catalog.verifyLocal(folder,name);
        if(proof.sha256!==hash||proof.size!=='393216'||((recovered||phase===8||phase===11)?proof.transferId!==total:proof.transferId===total)){throw new Error('current pointer mismatch');}
        if(await this.fileHash(proof.path,proof.size)!==hash){throw new Error('current file mismatch');}
        const old=await catalog.inspect('SELECT target_path FROM transfers WHERE id=1');
        if(await this.fileHash(ctx.filesDir+'/'+old,'393216')!==hash){throw new Error('baseline overwritten');}
        // Recovery must be idempotent and reject a late result on terminal state.
        const again=await catalog.recover();
        if(again.aborted!==0||again.recovered!==0||again.quarantined!==0||again.valid!==1||again.invalid!==0){throw new Error('recovery not idempotent');}
        const stale:CatalogIntent={id:total,generation:gen,transaction:tx,folder:folder,name:name,relativePath:path};
        let rejected=false;try{await catalog.written(stale,0,1);}catch(e){rejected=true;}
        if(!rejected||await catalog.inspect('SELECT state FROM transfers WHERE id=?',[total])!==actual){throw new Error('late result accepted');}
        if(await catalog.inspect("SELECT count(*) FROM transfers WHERE state IN ('planned','transferring','assembled','renamed')")!=='0'){throw new Error('nonterminal intent remains');}
        if(await catalog.inspect('SELECT integrity_check FROM pragma_integrity_check')!=='ok'){throw new Error('database integrity');}
        console.info('H0112C_RECOVER PASS phase='+phase.toString()+' stage='+stage+' before='+before+' after='+actual+' aborted='+result.aborted.toString()+' recovered='+result.recovered.toString()+' quarantined='+result.quarantined.toString()+' invalid='+result.invalid.toString()+' pointer='+proof.transferId.toString());
        this.status='H011.2c recovered '+stage;return;
      }
      const phase=total;
      if(phase>=stages.length){throw new Error('lab complete');}
      if(await catalog.inspect("SELECT count(*) FROM transfers WHERE state IN ('planned','transferring','assembled','renamed')")!=='0'){throw new Error('recovery required first');}
      if(phase===0){
        const prev=await runAllAssemblyTests(ctx.filesDir);console.info('H0112C_REGRESSION '+prev);
        // Unknown directory is a sentinel; recovery must never delete it.
        const sentinel=ctx.filesDir+'/h011-crash-unowned-v1';
        if(await fileIo.access(sentinel)){throw new Error('sentinel exists');}
        await fileIo.mkdir(sentinel);
      }else{
        const proof=await catalog.verifyLocal(folder,name);if(proof.sha256!==hash){throw new Error('prior file not valid');}
      }
      const c:SyncConfig={address:'10.0.2.2',port:18788,folder:folder,localName:'Harmony H0113 Lab',peerName:'Linux H0113 Lab',ca:await this.pem('trusted.pem'),clientCert:await this.pem('client.pem'),clientKey:await this.pem('client.key'),localDigest:await this.sha(await this.raw('client.der')),peerDigest:await this.sha(await this.raw('server.der'))};
      const stage=stages[phase];const stop=stage==='assembled_bad'?'assembled':stage==='renamed_bad'?'renamed':stage==='committed_missing'?'committed':stage;
      const hook=async (point:string,t:CatalogIntent):Promise<void>=>{
        if(point!==stop){return;}
        if(t.id!==phase+1){throw new Error('unexpected intent id');}
        if(stage==='assembled_bad'){await this.flip(ctx.filesDir+'/'+t.transaction+'/.partial');}
        if(stage==='renamed_bad'){await this.flip(ctx.filesDir+'/'+t.relativePath);}
        if(stage==='committed_missing'){await fileIo.rename(ctx.filesDir+'/'+t.relativePath,ctx.filesDir+'/'+t.relativePath+'.held');}
        console.info('H0112C_CRASH_READY phase='+phase.toString()+' stage='+stage+' id='+t.id.toString());
        // External runner kills this process while no DB transaction is open.
        await new Promise<void>((resolve)=>{});
      };
      const session=new LabSyncSession(c,catalog,false,hook);
      const result=await fetchForProbe(session,ctx.filesDir,'h011-crash-'+Date.now().toString()+'-'+phase.toString(),name);
      if(phase!==0||result.sha256!==hash||result.networkBytes!==393216){throw new Error('unexpected completion');}
      const proof=await catalog.verifyLocal(folder,name);
      if(proof.sha256!==hash||proof.transferId!==1){throw new Error('baseline proof');}
      console.info('H0112C_BASELINE PASS '+proof.sha256);
      this.status='Baseline PASS';
    }catch(e){this.status='H011.2c FAIL';console.error('H0112C_FAIL '+(e as Error).message+' '+(e as Error).stack);}
    finally{try{if(opened!==undefined){await opened.close();}}finally{this.busy=false;}}
  }
  build(){
    Column({space:12}){
      Text(this.status).fontSize(16)
      Button('Run crash phase').enabled(!this.busy).onClick(()=>{this.run(false);})
      Button('Recover crash phase').enabled(!this.busy).onClick(()=>{this.run(true);})
    }.padding(12)
  }
}
