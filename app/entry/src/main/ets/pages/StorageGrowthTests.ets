import { LiveCatalog, LocalProof, SyncSession, SyncConfig, SyncResult, SessionCancelledError, CatalogIntent, hex } from '@harmonysync/core';
import { LabLiveCatalog, LabSyncSession } from './LabBridge';
import { fetchForProbe } from './FetchProbeSupport';
import { common } from '@kit.AbilityKit';
import { fileIo, statfs } from '@kit.CoreFileKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
const SHA:string='cfb427ca07b0ce67dba73af2ff0e8fc5e7a07382023c7de0bdae2f8740b795d8';
interface Sample {
  phase:string;step:number;receipts:number;manifests:number;manifestBytes:number;transfers:number;committed:number;aborted:number;active:number;pointers:number;pages:number;pageSize:number;dbLogicalBytes:number;payloadBytes:number;markerBytes:number;directories:number;networkBytes:number;reusedBytes:number;resumedBytes:number;freeBytes:number;
}
async function hashFile(path:string):Promise<string>{
  const fd=await fileIo.open(path,fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.NOFOLLOW);
  try{
    const st=await fileIo.stat(fd.fd);const md=cryptoFramework.createMd('SHA256');let offset=0;
    while(offset<st.size){
      const b=new ArrayBuffer(Math.min(65536,st.size-offset));const n=await fileIo.read(fd.fd,b,{offset:offset});
      if(n<=0||n>b.byteLength){throw new Error('growth hash short read');}
      await md.update({data:new Uint8Array(b.slice(0,n))});offset+=n;
    }
    return hex((await md.digest()).data);
  }finally{await fileIo.close(fd);}
}
export async function runStorageGrowth(ctx:common.UIAbilityContext,configs:SyncConfig[]):Promise<void>{
  const run=Date.now().toString();const root=ctx.filesDir;const prefix='h011-a06-'+run+'-';
  const c=await LabLiveCatalog.open(ctx,'h0115-a06-'+run+'.db');
  const paths:string[]=[];const partials:string[]=[];let checks=0;let network=0;let reused=0;let resumed=0;
  const check=(ok:boolean,label:string):void=>{if(!ok){throw new Error(label);}checks++;};
  const scalar=async(sql:string):Promise<number>=>{
    const v=Number(await c.inspect(sql));if(!Number.isSafeInteger(v)||v<0){throw new Error('invalid growth counter');}return v;
  };
  const measure=async(phase:string,step:number):Promise<void>=>{
    const entries=await fileIo.listFile(root);let payload=0;let markers=0;let dirs=0;
    for(let i=0;i<entries.length;i++){
      const n=entries[i];if(!n.startsWith(prefix)){continue;}
      const path=root+'/'+n;const st=await fileIo.lstat(path);
      if(!st.isDirectory()||st.isSymbolicLink()){throw new Error('growth fixture tree');}dirs++;
      const children=await fileIo.listFile(path);
      for(let j=0;j<children.length;j++){
        const name=children[j];const f=await fileIo.lstat(path+'/'+name);
        if(!f.isFile()||f.isSymbolicLink()){throw new Error('growth fixture child');}
        if(name==='.hs-owner'){markers+=f.size;}
        else if(name==='late.bin'||name==='.partial'){payload+=f.size;}
        else{throw new Error('unexpected growth fixture child');}
      }
    }
    const pages=await scalar('SELECT page_count FROM pragma_page_count');
    const pageSize=await scalar('SELECT page_size FROM pragma_page_size');
    const sample:Sample={phase:phase,step:step,receipts:await scalar('SELECT count(*) FROM index_receipts'),manifests:await scalar('SELECT count(*) FROM index_receipt_files'),manifestBytes:await scalar('SELECT coalesce(sum(length(manifest)),0) FROM index_receipt_files'),transfers:await scalar('SELECT count(*) FROM transfers'),committed:await scalar("SELECT count(*) FROM transfers WHERE state='committed'"),aborted:await scalar("SELECT count(*) FROM transfers WHERE state='aborted'"),active:await scalar("SELECT count(*) FROM transfers WHERE state IN ('planned','transferring','assembled','renamed')"),pointers:await scalar('SELECT count(*) FROM local_files'),pages:pages,pageSize:pageSize,dbLogicalBytes:pages*pageSize,payloadBytes:payload,markerBytes:markers,directories:dirs,networkBytes:network,reusedBytes:reused,resumedBytes:resumed,freeBytes:await statfs.getFreeSize(root)};
    console.info('H011A06_SAMPLE '+JSON.stringify(sample));
  };
  try{
    check(configs.length===20,'fixture session count');
    check(await statfs.getFreeSize(root)>64*1024*1024,'lab free-space guard');
    await measure('baseline',0);
    for(let i=0;i<8;i++){
      const index=await new LabSyncSession(configs[i],c).scan();
      check(index.files.length===1&&index.files[0].name==='late.bin'&&index.files[0].size==='262161','unchanged scan');
      await measure('scan',i+1);
    }
    for(let i=0;i<8;i++){
      const s=new LabSyncSession(configs[8+i],c,true);
      const result=await fetchForProbe(s,root,prefix+'copy-'+i.toString(),'late.bin');
      network+=result.networkBytes;reused+=result.reusedBytes;resumed+=result.resumedBytes;
      check(result.sha256===SHA&&result.size==='262161','unchanged committed hash');
      check(result.networkBytes===(i===0?262161:0)&&result.reusedBytes===(i===0?0:262161),'reuse network expectation');
      paths.push(result.path);
      check((await fileIo.stat(result.path)).size===262161,'distinct full logical copy');
      check((await c.verifyLocal(configs[8+i].folder,'late.bin')).path===result.path,'latest pointer');
      await measure('receive',i+1);
    }
    // A separate name would require a distinct peer manifest; instead keep
    // old committed pointer and exercise resume without local reuse.
    for(let i=0;i<3;i++){
      const tx=prefix+'partial-'+i.toString();
      let current:SyncSession|undefined=undefined;
      const s=new LabSyncSession(configs[16+i],c,false,async(stage:string,t:CatalogIntent)=>{
        if(stage==='block_db'&&current!==undefined){check(current.cancel('growth fixture'),'cancel accepted');}
      },true);
      current=s;let cancelled=false;try{await fetchForProbe(s,root,tx,'late.bin');}catch(e){cancelled=e instanceof SessionCancelledError;}
      check(cancelled&&s.status()==='cancelled'&&!s.diagnostics().restartRequired,'normal cancelled retry');
      const path=root+'/'+tx+'/.partial';check((await fileIo.stat(path)).size===131072,'retained partial');
      partials.push(path);
      // Aborted attempt metrics are observed by host; no terminal SyncResult.
      await measure('cancel',i+1);
    }
    const final=new LabSyncSession(configs[19],c,false,undefined,true);
    const result=await fetchForProbe(final,root,prefix+'resume-final','late.bin');
    network+=result.networkBytes;resumed+=result.resumedBytes;reused+=result.reusedBytes;
    check(result.networkBytes===131089&&result.resumedBytes===131072&&result.sha256===SHA,'final resumed hash and bytes');
    paths.push(result.path);
    await measure('resume',1);
    for(let i=0;i<paths.length;i++){check(await hashFile(paths[i])===SHA,'all committed copies unchanged');}
    for(let i=0;i<partials.length;i++){check((await fileIo.stat(partials[i])).size===131072,'all superseded partials retained');}
    check(await c.inspect('SELECT count(*) FROM index_receipts')==='20','receipt count');
    check(await c.inspect('SELECT count(*) FROM index_receipt_files')==='20','manifest count');
    check(await c.inspect("SELECT count(*) FROM transfers WHERE state='committed'")==='9','nine commits');
    check(await c.inspect("SELECT count(*) FROM transfers WHERE state='aborted'")==='3','three aborted attempts');
    check(await c.inspect('SELECT count(*) FROM local_files')==='1','single current pointer');
    check((await c.verifyLocal(configs[19].folder,'late.bin')).path===result.path,'current pointer final');
    check(await c.inspect('SELECT integrity_check FROM pragma_integrity_check')==='ok','integrity');
    const rr=await c.recover();
    check(rr.valid===1&&rr.recovered===0&&rr.aborted===0,'recovery does not delete superseded evidence');
    await measure('audit',1);
    console.info('H011A06_DONE PASS checks='+checks.toString());
  }finally{await c.close();}
}
