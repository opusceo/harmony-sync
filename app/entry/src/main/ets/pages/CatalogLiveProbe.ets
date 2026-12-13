import { hex, SyncSession, SyncConfig, SyncResult, LiveCatalog } from '@harmonysync/core';
import { LabLiveCatalog } from './LabBridge';
import { fetchForProbe } from './FetchProbeSupport';
import { common } from '@kit.AbilityKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { fileIo } from '@kit.CoreFileKit';
import { runAllAssemblyTests } from './AssemblyTests';
import { auditCatalog, guardCatalog, guardQuarantine } from './CatalogLiveTests';
@Component
export struct CatalogLiveProbe {
  @State status:string='H011.2b ready';
  @State busy:boolean=false;
  private async raw(name:string):Promise<Uint8Array>{
    const ctx=this.getUIContext().getHostContext() as common.UIAbilityContext;
    return await ctx.resourceManager.getRawFileContent('h008-test/'+name);
  }
  private async pem(name:string):Promise<string>{const b=await this.raw(name);let s='';for(let i=0;i<b.length;i++){s+=String.fromCharCode(b[i]);}return s;}
  private async sha(b:Uint8Array):Promise<Uint8Array>{const md=cryptoFramework.createMd('SHA256');await md.update({data:b});const d=await md.digest();return d.data;}
  private async readback(r:SyncResult):Promise<string>{
    const fd=await fileIo.open(r.path,fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.NOFOLLOW);
    try{
      const st=await fileIo.stat(fd.fd);if(!st.isFile()||st.size.toString()!==r.size){throw new Error('readback size');}
      const md=cryptoFramework.createMd('SHA256');let pos=0;
      while(pos<st.size){const buf=new ArrayBuffer(Math.min(65536,st.size-pos));const n=await fileIo.read(fd.fd,buf,{offset:pos});if(n<=0||n>buf.byteLength){throw new Error('readback short');}await md.update({data:new Uint8Array(buf,0,n)});pos+=n;}
      const d=await md.digest();return hex(d.data);
    }finally{await fileIo.close(fd);}
  }
  private async run(reopen:boolean):Promise<void>{
    if(this.busy){return;}this.busy=true;
    let opened:LabLiveCatalog|undefined=undefined;
    try{
      const ctx=this.getUIContext().getHostContext() as common.UIAbilityContext;
      const catalog=await LabLiveCatalog.open(ctx,'h0112b-live-v1.db');opened=catalog;
      if(reopen){const n=await auditCatalog(catalog);this.status='H011.2b restart PASS '+n.toString();console.info('H0112B_RESTART PASS '+n.toString());return;}
      if(await catalog.inspect('SELECT count(*) FROM index_receipts')!=='0'){throw new Error('fresh live catalog required');}
      const old=await runAllAssemblyTests(ctx.filesDir);console.info('H0112B_REGRESSION '+old);
      const c:SyncConfig={address:'10.0.2.2',port:18788,folder:'h011-lab',localName:'Harmony H011 Lab',peerName:'Linux H011 Lab',ca:await this.pem('trusted.pem'),clientCert:await this.pem('client.pem'),clientKey:await this.pem('client.key'),localDigest:await this.sha(await this.raw('client.der')),peerDigest:await this.sha(await this.raw('server.der'))};
      const stamp=Date.now().toString();
      const names:string[]=['absent.bin','notes-ř.txt','sample-2026.bin','empty.dat','absent.bin','sample-2026.bin','notes-ř.txt','empty.dat','absent.bin'];
      for(let i=0;i<names.length;i++){
        const s=new SyncSession(c,catalog);const tx='h011-'+stamp+'-b-'+i.toString();
        console.info('H0112B_CASE_START '+i.toString()+' '+names[i]);
        if(names[i]==='absent.bin'){
          let err='';try{await fetchForProbe(s,ctx.filesDir,tx,names[i]);}catch(e){err=(e as Error).message;}
          if(err!=='file not indexed'||s.status()!=='failed'||await fileIo.access(ctx.filesDir+'/'+tx)){throw new Error('missing file case '+i.toString()+' '+err);}
          console.info('H0112B_MISSING PASS '+i.toString());
        }else{
          const r=await fetchForProbe(s,ctx.filesDir,tx,names[i]);
          if(s.status()!=='committed'||await this.readback(r)!==r.sha256){throw new Error('committed readback mismatch');}
          console.info('H0112B_FILE '+r.name+' '+r.size+' '+r.sha256+' blocks='+r.blocks.toString());
          let err='';try{await fetchForProbe(s,ctx.filesDir,tx+'-reuse',names[i]);}catch(e){err=(e as Error).message;}
          if(err!=='session already used'){throw new Error('reuse accepted');}
        }
        console.info('H0112B_CASE_PASS '+i.toString());
      }
      const stalled:SyncConfig={address:c.address,port:18789,folder:c.folder,localName:c.localName,peerName:c.peerName,ca:c.ca,clientCert:c.clientCert,clientKey:c.clientKey,localDigest:c.localDigest,peerDigest:c.peerDigest};
      const stuck=new SyncSession(stalled,catalog);let reason='';const start=Date.now();
      try{await fetchForProbe(stuck,ctx.filesDir,'h011-'+stamp+'-stall','notes-ř.txt');}catch(e){reason=(e as Error).message;}
      const elapsed=Date.now()-start;
      if(reason!=='receive deadline'||stuck.status()!=='failed'||elapsed<14000||elapsed>23000||await fileIo.access(ctx.filesDir+'/h011-'+stamp+'-stall')){throw new Error('stall case '+reason+' '+elapsed.toString());}
      console.info('H0112B_STALL PASS elapsed_ms='+elapsed.toString());
      const recovery=new SyncSession(c,catalog);const result=await fetchForProbe(recovery,ctx.filesDir,'h011-'+stamp+'-after-stall','notes-ř.txt');
      if(recovery.status()!=='committed'||await this.readback(result)!==result.sha256){throw new Error('recovery readback');}
      console.info('H0112B_FILE '+result.name+' '+result.size+' '+result.sha256+' blocks='+result.blocks.toString());
      console.info('H0112B_RECOVERY PASS');
      const audit=await auditCatalog(catalog);const guards=await guardCatalog(ctx);
      await guardQuarantine(ctx);
      this.status='H011.2b live PASS 11/11';console.info('H0112B_DONE PASS 11/11 audit='+audit.toString()+' guards='+guards.toString());
    }catch(e){this.status='H011.2b FAIL';console.error('H0112B_FAIL '+(e as Error).message+' '+(e as Error).stack);}
    finally{try{if(opened!==undefined){await opened.close();}}finally{this.busy=false;}}
  }
  build(){
    Column({space:12}){
      Text(this.status).fontSize(16)
      Button('Run H011.2b catalog sync').enabled(!this.busy).onClick(()=>{this.run(false);})
      Button('Verify H011.2b restart').enabled(!this.busy).onClick(()=>{this.run(true);})
    }.padding(12)
  }
}
