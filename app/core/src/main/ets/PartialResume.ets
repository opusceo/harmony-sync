import { fileIo } from '@kit.CoreFileKit';
import { FileInfo } from './IndexCodec';
import { VerifiedBlock, verifyLocalBlock } from './BlockIntegrity';
import { checkStoredPath, TreeProofError } from './SafeTree';
import { FsBoundary, FsUncertainError } from './FsBoundary';
// A catalog-linked source is usable only under the current lifecycle lease,
// with its immutable ownership token and a freshly verified block hash.
export async function readPartialBlock(root:string,folder:string,path:string,file:FileInfo,index:number,owner:string,io:FsBoundary=new FsBoundary()):Promise<VerifiedBlock|undefined>{
  if(!/^[a-f0-9]{64}$/.test(owner)){throw new TreeProofError('invalid partial owner');}
  const b=file.blocks[index];if(b.size===0){return undefined;}
  await checkStoredPath(root,path,file.name,true,owner,io);
  const st=await io.lstat(root+'/'+path);
  if(!st.isFile()||st.isSymbolicLink()||st.size>Number(file.size)){throw new TreeProofError('unsafe partial file');}
  const offset=Number(b.offset);if(st.size<offset+b.size){return undefined;}
  const fd=await io.open(root+'/'+path,fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.NOFOLLOW);
  let closePrimary:Error|undefined=undefined;
  try{
    const opened=await io.stat(fd.fd);
    if(!opened.isFile()||opened.size>Number(file.size)){throw new TreeProofError('unsafe opened partial');}
    if(opened.size<offset+b.size){return undefined;}
    const data=new Uint8Array(b.size);let pos=0;
    while(pos<data.length){
      const buf=new ArrayBuffer(Math.min(65536,data.length-pos));
      const n=await io.read(fd.fd,buf,offset+pos);
      if(n<=0||n>buf.byteLength){throw new FsUncertainError('read','short partial read');}
      data.set(new Uint8Array(buf,0,n),pos);pos+=n;
    }
    return await verifyLocalBlock(folder,file,index,data);
  }catch(e){closePrimary=e as Error;throw e as Error;}finally{await io.closeAfter(fd,closePrimary);}
}
