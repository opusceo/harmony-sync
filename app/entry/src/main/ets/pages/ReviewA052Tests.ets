import { FsBoundary, FsUncertainError, LifecycleLease, LiveCatalog, ResumeSource, SandboxAssembly, readPartialBlock, TreeProofError, emptyFile, FileIndex, verifyLocalBlock, unhex, hex } from '@harmonysync/core';
import { LabFsBoundary, LabLiveCatalog } from './LabBridge';
import { common } from '@kit.AbilityKit';
import { fileIo } from '@kit.CoreFileKit';

export async function runReviewA052Tests(ctx:common.UIAbilityContext):Promise<void>{
  let n=0;
  const check=(ok:boolean,label:string):void=>{if(!ok){throw new Error(label);}n++;};
  const root=ctx.filesDir;const run=Date.now().toString();
  const scratch=root+'/h011-review-slice-'+run;
  const io=new LabFsBoundary();
  const lease=await LifecycleLease.acquire(root);
  try{
    const f=await io.open(scratch,fileIo.OpenMode.CREATE|fileIo.OpenMode.READ_WRITE|fileIo.OpenMode.NOFOLLOW);
    try{
      const data=new Uint8Array([33,97,98,99,44]);
      await io.write(f.fd,data.subarray(1,4),0);
      check((await io.stat(f.fd)).size===3,'subarray write exact length');
      const buf=new ArrayBuffer(3);
      check(await io.read(f.fd,buf,0)===3&&hex(new Uint8Array(buf))==='616263','subarray write exact bytes');
      await io.sync(f.fd);
    }finally{await io.close(f);}
  }finally{await lease.finish();}
  const c=await LabLiveCatalog.open(ctx,'h0115-review-'+run+'.db');
  const op=await c.beginOperation();
  const f=emptyFile('abc.bin');f.size='3';f.blockSize=131072;f.sequence='1';
  const sha='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
  f.blocks.push({offset:'0',size:3,hash:unhex(sha)});
  const folder='h011-review';
  const index:FileIndex={folder:folder,files:[f]};
  try{
    const receipt=await c.recordIndex(index,new Uint8Array(32).fill(96),'synthetic review',op);
    const prior=await c.plan(root,receipt,'h011-review-'+run+'-prior',f,false,op);
    const owner=await c.owner(prior,op);
    const a=await SandboxAssembly.create(root,prior.transaction,folder,f,sha,false,owner);
    await c.transferring(prior,op);
    await c.requested(prior,0,1,op);
    await a.add(await verifyLocalBlock(folder,f,0,unhex('616263')));
    await c.written(prior,0,1,op);
    const next=await c.plan(root,receipt,'h011-review-'+run+'-next',f,true,op);
    const sources=await c.resumeSources(next,op);
    check(sources.length===1&&sources[0].owner===owner&&sources[0].id===prior.id,'catalog-bound owner');
    const source=sources[0];
    const block=await readPartialBlock(root,folder,source.relativePath,f,0,source.owner);
    check(block!==undefined&&hex(block.bytes())==='616263','owned marker and bytes verified');
    let wrong=false;
    const foreign=(owner==='0'.repeat(64)?'1':'0').repeat(64);
    try{await readPartialBlock(root,folder,source.relativePath,f,0,foreign);}
    catch(e){wrong=e instanceof TreeProofError;}
    check(wrong,'foreign token rejected');
    const marker=root+'/'+prior.transaction+'/.hs-owner';
    const extra=root+'/'+prior.transaction+'/sentinel';
    const x=await io.open(extra,fileIo.OpenMode.CREATE|fileIo.OpenMode.READ_WRITE|fileIo.OpenMode.NOFOLLOW);
    try{await io.write(x.fd,new Uint8Array([19]),0);}finally{await io.close(x);}
    let unknown=false;
    try{await readPartialBlock(root,folder,source.relativePath,f,0,source.owner);}
    catch(e){unknown=e instanceof TreeProofError;}
    check(unknown&&await fileIo.access(extra),'foreign entry retained and refused');
    await fileIo.unlink(extra);
    let fsTyped=false;
    const fault=new LabFsBoundary((stage:string,after:boolean)=>{if(stage==='read'&&!after){throw new Error('injected owner read failure');}});
    try{await readPartialBlock(root,folder,source.relativePath,f,0,source.owner,fault);}
    catch(e){fsTyped=e instanceof FsUncertainError&&(e as FsUncertainError).stage==='read';}
    check(fsTyped,'partial read preserves typed uncertainty');
    // Fault injected at the actual catalog resume source selection boundary.
    let catalogTyped=false;
    try{await c.resumeSources(next,op,fault);}
    catch(e){catalogTyped=e instanceof FsUncertainError&&(e as FsUncertainError).stage==='read';}
    check(catalogTyped&&c.isUncertain(),'resume source uncertainty quarantines catalog');
    check(await c.inspect('SELECT state FROM transfers WHERE id=?',[next.id])==='planned','target intent retained');
    check(await c.inspect('SELECT state FROM transfers WHERE id=?',[prior.id])==='aborted','prior immutable state');
    check(await fileIo.access(marker)&&(await fileIo.stat(root+'/'+source.relativePath)).size===3,'prior evidence retained');
  }finally{await c.endOperation(op);}
  let blocked=false;
  try{const other=await LifecycleLease.acquire(root);await other.finish();}catch(e){blocked=true;}
  check(blocked,'root lease retained after uncertain source read');
  await c.close();
  console.info('H011REVIEW_DONE PASS '+n.toString());
}
