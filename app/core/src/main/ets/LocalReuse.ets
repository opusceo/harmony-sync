import { fileIo } from '@kit.CoreFileKit';
import { FsBoundary, FsUncertainError } from './FsBoundary';
import { FileInfo, validPath } from './IndexCodec';
import { hex } from './BepCodec';
import { checkStoredPath } from './SafeTree';
import { VerifiedBlock, verifyLocalBlock } from './BlockIntegrity';
export interface ReuseSource {transferId:number;relativePath:string;file:FileInfo;}
export interface ReusedBlock {sourceIndex:number;block:VerifiedBlock;}
export async function readReusableBlock(root:string,folder:string,source:ReuseSource,target:FileInfo,index:number,io:FsBoundary=new FsBoundary()):Promise<ReusedBlock|undefined>{
  const b=target.blocks[index];if(b.size===0){return undefined;}
  const wanted=hex(b.hash);let found=-1;
  for(let i=0;i<source.file.blocks.length;i++){
    const old=source.file.blocks[i];
    if(old.size===b.size&&hex(old.hash)===wanted){found=i;break;}
  }
  if(found<0){return undefined;}
  const path=source.relativePath;
  if(source.file.name!==target.name){throw new Error('invalid reuse source path');}
  await checkStoredPath(root,path,source.file.name,false,undefined,io);
  const fd=await io.open(root+'/'+path,fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.NOFOLLOW);
  let closePrimary:Error|undefined=undefined;
  try{
    const st=await io.stat(fd.fd);
    if(!st.isFile()||st.size.toString()!==source.file.size){throw new Error('reuse source size mismatch');}
    const data=new Uint8Array(b.size);let pos=0;const offset=Number(source.file.blocks[found].offset);
    while(pos<data.length){
      const buf=new ArrayBuffer(Math.min(65536,data.length-pos));
      const n=await io.read(fd.fd,buf,offset+pos);
      if(n<=0||n>buf.byteLength){throw new FsUncertainError('read','short reusable block read');}
      data.set(new Uint8Array(buf,0,n),pos);pos+=n;
    }
    const block=await verifyLocalBlock(folder,target,index,data);
    return {sourceIndex:found,block:block};
  }catch(e){closePrimary=e as Error;throw e as Error;}finally{await io.closeAfter(fd,closePrimary);}
}
