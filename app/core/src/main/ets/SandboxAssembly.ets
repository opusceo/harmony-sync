import { fileIo } from '@kit.CoreFileKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { FileInfo, FileIndex, encodeIndex, decodeIndex } from './IndexCodec';
import { VerifiedBlock } from './BlockIntegrity';
import { hex } from './BepCodec';
import { safeFilePath, assertDirectory, prepareTarget, removeOwnedPartial, createOwner, assertOwner, syncPublicationTree } from './SafeTree';

import { CatalogUncertainError } from './TransactionBoundary';
import { FsBoundary, FsUncertainError } from './FsBoundary';

export const ASSEMBLY_MAX:number=33554432;
const PART:string='.partial';
async function digest(data:Uint8Array):Promise<string>{
  const md=cryptoFramework.createMd('SHA256');
  if(data.length!==0){await md.update({data:data});}
  const out=await md.digest();return hex(out.data);
}
async function readExact(fd:number,offset:number,n:number,io:FsBoundary):Promise<Uint8Array>{
  const result=new Uint8Array(n);let done=0;
  while(done<n){
    const buf=new ArrayBuffer(Math.min(65536,n-done));
    const count=await io.read(fd,buf,offset+done);
    if(count<=0||count>buf.byteLength){throw new FsUncertainError('read','short disk read');}
    result.set(new Uint8Array(buf,0,count),done);done+=count;
  }
  return result;
}
// All root paths supplied only by trusted app code (ctx.filesDir).
// A new private transaction directory has one writer. No existing target update.
export class SandboxAssembly {
  private folder:string;
  private manifest:FileInfo;
  private expected:string|undefined;
  private actual:string='';
  private dir:string;
  private owner:string|undefined;
  private seen:boolean[]=[];
  private written:number=0;
  private busy:boolean=false;
  private state:string='open';
  private io:FsBoundary;
  private constructor(dir:string,folder:string,f:FileInfo,expected:string|undefined,owner:string|undefined,io:FsBoundary){
    this.dir=dir;this.folder=folder;this.manifest=f;this.expected=expected;this.owner=owner;this.io=io;
    for(let i=0;i<f.blocks.length;i++){this.seen.push(f.blocks[i].size===0);}
  }
  static async create(root:string,session:string,folder:string,input:FileInfo,expected?:string,nested:boolean=false,owner?:string,io:FsBoundary=new FsBoundary()):Promise<SandboxAssembly>{
    if(!/^h01[01]-[A-Za-z0-9-]{1,100}$/.test(session)){throw new Error('invalid session name');}
    if(expected!==undefined&&!/^[a-f0-9]{64}$/.test(expected)){throw new Error('invalid file hash');}
    if(input.type!==0||input.invalid||input.deleted){throw new Error('file unavailable');}
    const index:FileIndex={folder:folder,files:[input]};
    const f=decodeIndex(encodeIndex(index),folder).files[0];
    if(!nested&&(f.name.indexOf('/')>=0||f.name===PART)){throw new Error('leaf filename required');}
    safeFilePath(f.name);
    const size=Number(f.size);
    if(!Number.isSafeInteger(size)||size<0||size>ASSEMBLY_MAX){throw new Error('assembly size limit');}
    const dir=root+'/'+session;
    if((await io.list(root)).indexOf(session)>=0){throw new Error('session exists');}
    try{
      await io.mkdir(dir);
      if(owner!==undefined){await createOwner(dir,owner,io);}
      const handle=await io.open(dir+'/'+PART,fileIo.OpenMode.CREATE|fileIo.OpenMode.READ_WRITE|fileIo.OpenMode.NOFOLLOW);
      let closePrimary:Error|undefined=undefined;
      try{
        const st=await io.stat(handle.fd);
        if(!st.isFile()||st.size!==0){throw new Error('temporary file not empty');}
        await io.sync(handle.fd);
      }catch(e){closePrimary=e as Error;throw e as Error;}finally{await io.closeAfter(handle,closePrimary);}
      await io.syncDirectory(dir);
      await io.syncDirectory(root);
    }catch(e){if(e instanceof FsUncertainError){throw e as Error;}throw new FsUncertainError('create',(e as Error).message);}
    return new SandboxAssembly(dir,folder,f,expected,owner,io);
  }
  isUncertain():boolean{return this.state==='uncertain'||this.state==='sealing';}

  committedHash():string{if(this.state!=='committed'){throw new Error('not committed');}return this.actual;}
  received():number{return this.written;}
  complete():boolean{return this.seen.every((b:boolean)=>b);}
  finalPath():string{return this.dir+'/'+this.manifest.name;}
  private start():void{
    if(this.state!=='open'){throw new Error('assembly not open');}
    if(this.busy){throw new Error('assembly busy');}
    this.busy=true;
  }
  async add(block:VerifiedBlock):Promise<void>{
    this.start();let writing=false;
    try{
      // VerifiedBlock is an interface, not a security capability: independently
      // check the snapshot and every field against the immutable manifest.
      const q=block.request();const data=block.bytes().slice();
      if(q.folder!==this.folder||q.name!==this.manifest.name){throw new Error('block target mismatch');}
      const i=q.blockNo;
      if(!Number.isInteger(i)||i<0||i>=this.seen.length){throw new Error('block number mismatch');}
      if(this.seen[i]){throw new Error('duplicate block');}
      const b=this.manifest.blocks[i];
      if(q.offset!==b.offset||q.size!==b.size||data.length!==b.size||hex(q.hash)!==hex(b.hash)){throw new Error('block metadata mismatch');}
      if(await digest(data)!==hex(b.hash)){throw new Error('assembly block hash mismatch');}
      writing=true;
      await assertDirectory(this.dir,this.io);if(this.owner!==undefined){await assertOwner(this.dir,this.owner,this.io);}
      const fd=await this.io.open(this.dir+'/'+PART,fileIo.OpenMode.READ_WRITE|fileIo.OpenMode.NOFOLLOW);
      let closePrimary:Error|undefined=undefined;
      try{
        const st=await this.io.stat(fd.fd);if(!st.isFile()){throw new Error('temporary not regular file');}
        await this.io.write(fd.fd,data,Number(b.offset));
      }catch(e){closePrimary=e as Error;throw e as Error;}finally{await this.io.closeAfter(fd,closePrimary);}
      this.seen[i]=true;this.written+=data.length;
    }catch(e){if(writing){this.state='uncertain';if(!(e instanceof FsUncertainError)){throw new FsUncertainError('write',(e as Error).message);}}throw e as Error;}
    finally{this.busy=false;}
  }
  async commit(beforeRename?:(hash:string)=>Promise<void>):Promise<string>{
    this.start();
    try{
      if(!this.complete()||this.written!==Number(this.manifest.size)){throw new Error('assembly incomplete');}
      if(await this.io.access(this.finalPath())){throw new Error('destination exists');}
      await assertDirectory(this.dir,this.io);if(this.owner!==undefined){await assertOwner(this.dir,this.owner,this.io);}
      // Verify on-disk bytes, not just the previously accepted network buffer.
      const fd=await this.io.open(this.dir+'/'+PART,fileIo.OpenMode.READ_WRITE|fileIo.OpenMode.NOFOLLOW);
      let closePrimary:Error|undefined=undefined;
      try{
        const stat=await this.io.stat(fd.fd);
        if(!stat.isFile()||stat.size!==Number(this.manifest.size)){throw new Error('disk size mismatch');}
        const md=cryptoFramework.createMd('SHA256');
        for(let i=0;i<this.manifest.blocks.length;i++){
          const b=this.manifest.blocks[i];
          if(b.size===0){continue;}
          const data=await readExact(fd.fd,Number(b.offset),b.size,this.io);
          if(await digest(data)!==hex(b.hash)){throw new Error('disk block hash mismatch');}
          await md.update({data:data});
        }
        const result=await md.digest();
        this.actual=hex(result.data);
        if(this.expected!==undefined&&this.actual!==this.expected){throw new Error('file hash mismatch');}
        await this.io.sync(fd.fd);
      }catch(e){closePrimary=e as Error;throw e as Error;}finally{await this.io.closeAfter(fd,closePrimary);}
      this.state='sealing';
      if(beforeRename!==undefined){await beforeRename(this.actual);}
      await prepareTarget(this.dir,this.manifest.name,this.owner,this.io);
      // Same-directory rename in an exclusively owned private directory.
      // No guarantee against another writer racing this check.
      if(await this.io.access(this.finalPath())){throw new Error('destination exists');}
      await this.io.rename(this.dir+'/'+PART,this.finalPath());
      await syncPublicationTree(this.dir,this.manifest.name,this.io);
      this.state='committed';return this.finalPath();
    }catch(e){if(e instanceof FsUncertainError||this.state==='sealing'){this.state='uncertain';if(!(e instanceof FsUncertainError)&&!(e instanceof CatalogUncertainError)){throw new FsUncertainError('publication',(e as Error).message);}}throw e as Error;}finally{this.busy=false;}
  }
  async abort():Promise<void>{
    if(this.busy){throw new Error('assembly busy');}
    if(this.state==='committed'){throw new Error('already committed');}
    if(this.isUncertain()){throw new Error('assembly outcome uncertain; recovery required');}
    if(this.state==='aborted'){return;}
    this.busy=true;
    try{
      await removeOwnedPartial(this.dir,this.manifest.name,this.owner,this.io);this.state='aborted';
    }catch(e){this.state='uncertain';if(e instanceof FsUncertainError){throw e as Error;}throw new FsUncertainError('cleanup',(e as Error).message);}finally{this.busy=false;}
  }
}
