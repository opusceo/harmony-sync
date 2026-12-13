import { hex, SyncSession, SyncConfig, SyncResult, LiveCatalog, LocalProof } from '@harmonysync/core';
import { LabLiveCatalog } from './LabBridge';
import { fetchForProbe } from './FetchProbeSupport';
import { common } from '@kit.AbilityKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { fileIo } from '@kit.CoreFileKit';
import { runAllAssemblyTests } from './AssemblyTests';
@Component
export struct ReuseProbe {
  @State status:string='H011.3 ready';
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
      const catalog=await LabLiveCatalog.open(ctx,'h0113-reuse-v1.db');opened=catalog;
      const folder='h0113-lab';const name='reuse.bin';
      const phase=Number(await catalog.inspect("SELECT count(*) FROM transfers WHERE state='committed'"))+1;
      if(reopen){
        if(phase!==6){throw new Error('expected five completed transfers');}
        const proof=await catalog.verifyLocal(folder,name);
        if(await catalog.inspect('SELECT count(*) FROM reused_blocks')!=='7'||await catalog.inspect("SELECT count(*) FROM transfer_blocks WHERE request_id IS NOT NULL")!=='8'){throw new Error('restart evidence count');}
        if(await catalog.inspect('SELECT count(DISTINCT version_snapshot) FROM transfers')!=='2'){throw new Error('remote version history');}
        if(await catalog.inspect("SELECT count(*) FROM transfers WHERE state<>'committed'")!=='0'||await catalog.inspect("SELECT count(*) FROM remote_index_state WHERE index_id='0' AND max_sequence='0'")!=='1'){throw new Error('restart catalog state');}
        console.info('H0113_RESTART PASS '+proof.size+' '+proof.sha256);
        this.status='H011.3 restart PASS';return;
      }
      if(phase<1||phase>5||await catalog.inspect('SELECT count(*) FROM transfers')!==(phase-1).toString()){throw new Error('unexpected lab phase');}
      if(phase===1){const prev=await runAllAssemblyTests(ctx.filesDir);console.info('H0113_REGRESSION '+prev);}
      const c:SyncConfig={address:'10.0.2.2',port:18788,folder:folder,localName:'Harmony H0113 Lab',peerName:'Linux H0113 Lab',ca:await this.pem('trusted.pem'),clientCert:await this.pem('client.pem'),clientKey:await this.pem('client.key'),localDigest:await this.sha(await this.raw('client.der')),peerDigest:await this.sha(await this.raw('server.der'))};
      let old:LocalProof|undefined=undefined;let flipped=false;let hidden=false;
      if(phase>1){old=await catalog.verifyLocal(folder,name);}
      try{
        if(old!==undefined&&phase===4){await this.flip(old.path);flipped=true;console.info('H0113_INJECT corrupt first byte');}
        if(old!==undefined&&phase===5){if(await fileIo.access(old.path+'.held')){throw new Error('test held collision');}await fileIo.rename(old.path,old.path+'.held');hidden=true;console.info('H0113_INJECT missing source');}
        const session=new SyncSession(c,catalog,true);
        const result=await fetchForProbe(session,ctx.filesDir,'h011-reuse-'+Date.now().toString()+'-'+phase.toString(),name);
        const expectedNetwork:number[]=[393216,131072,0,131072,393216];
        const expectedReuse:number[]=[0,262144,393216,262144,0];
        if(session.status()!=='committed'||result.size!=='393216'||result.networkBytes!==expectedNetwork[phase-1]||result.reusedBytes!==expectedReuse[phase-1]||result.blocks!==3||result.reusedBlocks!==expectedReuse[phase-1]/131072){throw new Error('phase byte counts mismatch '+result.networkBytes.toString()+' '+result.reusedBytes.toString());}
        const proof=await catalog.verifyLocal(folder,name);
        if(proof.path!==result.path||proof.sha256!==result.sha256||await this.fileHash(result.path,result.size)!==result.sha256){throw new Error('readback mismatch');}
        if(old!==undefined&&old.path===result.path){throw new Error('previous file overwritten');}
        console.info('H0113_RESULT phase='+phase.toString()+' size='+result.size+' network='+result.networkBytes.toString()+' reuse='+result.reusedBytes.toString()+' sha256='+result.sha256+' sequence='+result.sequence);
      }finally{
        if(old!==undefined){
          if(flipped){await this.flip(old.path);}
          if(hidden){await fileIo.rename(old.path+'.held',old.path);}
          if(await this.fileHash(old.path,old.size)!==old.sha256){throw new Error('old copy changed');}
          console.info('H0113_PREVIOUS PASS phase='+phase.toString()+' sha256='+old.sha256);
        }
      }
      this.status='H011.3 phase '+phase.toString()+' PASS';console.info('H0113_DONE PASS phase='+phase.toString());
    }catch(e){this.status='H011.3 FAIL';console.error('H0113_FAIL '+(e as Error).message+' '+(e as Error).stack);}
    finally{try{if(opened!==undefined){await opened.close();}}finally{this.busy=false;}}
  }
  build(){
    Column({space:12}){
      Text(this.status).fontSize(16)
      Button('Run H011.3 transfer').enabled(!this.busy).onClick(()=>{this.run(false);})
      Button('Verify H011.3 restart').enabled(!this.busy).onClick(()=>{this.run(true);})
    }.padding(12)
  }
}
