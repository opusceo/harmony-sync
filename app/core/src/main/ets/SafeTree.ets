import { fileIo } from '@kit.CoreFileKit';
import { FsBoundary, FsUncertainError } from './FsBoundary';
import { validPath } from './IndexCodec';

export const OWNER_MARKER:string='.hs-owner';
export class TreeProofError extends Error {}
function validOwner(owner:string):void{
  if(!/^[a-f0-9]{64}$/.test(owner)){throw new Error('invalid ownership token');}
}
export async function assertOwner(dir:string,owner:string,io:FsBoundary=new FsBoundary()):Promise<void>{
  validOwner(owner);await assertDirectory(dir,io);
  const marker=dir+'/'+OWNER_MARKER;
  if((await io.list(dir)).indexOf(OWNER_MARKER)<0){throw new TreeProofError('transaction owner missing');}
  await assertRegular(marker,io);
  const fd=await io.open(marker,fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.NOFOLLOW);
  let closePrimary:Error|undefined=undefined;
  try{
    const st=await io.stat(fd.fd);
    if(!st.isFile()||st.size!==64){throw new TreeProofError('transaction owner mismatch');}
    const buf=new ArrayBuffer(64);
    if(await io.read(fd.fd,buf,0)!==64){throw new FsUncertainError('read','short owner marker');}
    const bytes=new Uint8Array(buf);let actual='';
    for(let i=0;i<bytes.length;i++){actual+=String.fromCharCode(bytes[i]);}
    if(actual!==owner){throw new TreeProofError('transaction owner mismatch');}
  }catch(e){closePrimary=e as Error;throw e as Error;}finally{await io.closeAfter(fd,closePrimary);}
}
// Only called after a successful mkdir in the owning operation.
export async function createOwner(dir:string,owner:string,io:FsBoundary=new FsBoundary()):Promise<void>{
  validOwner(owner);await assertDirectory(dir,io);
  if((await io.list(dir)).length!==0){throw new Error('transaction not empty');}
  const marker=dir+'/'+OWNER_MARKER;
  const fd=await io.open(marker,fileIo.OpenMode.CREATE|fileIo.OpenMode.READ_WRITE|fileIo.OpenMode.NOFOLLOW);
  let closePrimary:Error|undefined=undefined;
  try{
    const st=await io.stat(fd.fd);
    if(!st.isFile()||st.size!==0){throw new Error('transaction owner exists');}
    const bytes=new Uint8Array(64);
    for(let i=0;i<64;i++){bytes[i]=owner.charCodeAt(i);}
    await io.write(fd.fd,bytes,0);
    await io.sync(fd.fd);
  }catch(e){closePrimary=e as Error;throw e as Error;}finally{await io.closeAfter(fd,closePrimary);}
  await assertOwner(dir,owner,io);
}
export interface OwnedTree {partial:boolean;final:boolean;parents:string[];}
// Conservative receive-side limits. BEP metadata may include other valid names;
// we refuse these for local publication rather than rewriting the name.
export function safeFilePath(name:string):string[]{
  validPath(name);
  const parts=name.split('/');
  if(parts.length>16||name.length>512){throw new Error('local path limit');}
  for(let i=0;i<parts.length;i++){
    const s=parts[i];
    if(s==='.partial'||s===OWNER_MARKER||s.length>80||/[\u0000-\u001f\u007f:]/.test(s)){throw new Error('reserved or unsafe local component');}
  }
  return parts;
}
export async function assertDirectory(path:string,io:FsBoundary=new FsBoundary()):Promise<void>{
  const st=await io.lstat(path);
  if(!st.isDirectory()||st.isSymbolicLink()){throw new TreeProofError('unsafe directory');}
}
async function assertRegular(path:string,io:FsBoundary=new FsBoundary()):Promise<void>{
  const st=await io.lstat(path);
  if(!st.isFile()||st.isSymbolicLink()){throw new TreeProofError('unsafe regular file');}
}
// Only one expected directory chain and .partial may exist in a transaction.
// Never follow a symlink, never recursively delete an unknown child.
export async function inspectOwnedTree(dir:string,name:string,owner?:string,readOnly:boolean=false,io:FsBoundary=new FsBoundary()):Promise<OwnedTree>{
  const parts=safeFilePath(name);
  const out:OwnedTree={partial:false,final:false,parents:[]};
  if(owner!==undefined){await assertOwner(dir,owner,io);}
  let current=dir;
  for(let i=0;i<parts.length;i++){
    await assertDirectory(current,io);
    const entries=await io.list(current);
    for(let j=0;j<entries.length;j++){
      const n=entries[j];
      if(i===0&&n===OWNER_MARKER){if(owner===undefined&&!readOnly){throw new TreeProofError('transaction ownership required');}await assertRegular(dir+'/'+OWNER_MARKER,io);}
      else if(i===0&&n==='.partial'){await assertRegular(dir+'/.partial',io);out.partial=true;}
      else if(n!==parts[i]){throw new TreeProofError('unexpected transaction entry');}
    }
    if(entries.indexOf(parts[i])<0){break;}
    current+='/'+parts[i];
    if(i===parts.length-1){await assertRegular(current,io);out.final=true;}
    else{await assertDirectory(current,io);out.parents.push(current);}
  }
  if(out.partial&&out.final){throw new TreeProofError('partial and final coexist');}
  return out;
}
export async function prepareTarget(dir:string,name:string,owner?:string,io:FsBoundary=new FsBoundary()):Promise<void>{
  const parts=safeFilePath(name);const before=await inspectOwnedTree(dir,name,owner,false,io);
  if(!before.partial||before.final){throw new TreeProofError('destination exists or partial missing');}
  let current=dir;
  for(let i=0;i<parts.length-1;i++){
    current+='/'+parts[i];
    if(i>=before.parents.length){await io.mkdir(current);}
    await assertDirectory(current,io);
  }
  const after=await inspectOwnedTree(dir,name,owner,false,io);
  if(!after.partial||after.final||after.parents.length!==parts.length-1){throw new TreeProofError('unsafe publication tree');}
}
export async function removeOwnedPartial(dir:string,name:string,owner?:string,io:FsBoundary=new FsBoundary()):Promise<void>{
  const tree=await inspectOwnedTree(dir,name,owner,false,io);
  if(tree.final){throw new TreeProofError('destination exists');}
  if(tree.partial){await io.unlink(dir+'/.partial');}
  for(let i=tree.parents.length-1;i>=0;i--){await io.rmdir(tree.parents[i]);}
  if(owner!==undefined){await assertOwner(dir,owner,io);await io.unlink(dir+'/'+OWNER_MARKER);}
  await io.rmdir(dir);
  await io.syncDirectory(dir.substring(0,dir.lastIndexOf('/')));
}
export async function checkStoredPath(root:string,path:string,name:string,partial:boolean=false,owner?:string,io:FsBoundary=new FsBoundary()):Promise<void>{
  safeFilePath(name);const first=path.split('/')[0];
  if(!/^h011-[A-Za-z0-9-]{1,100}$/.test(first)||path!==first+'/'+(partial?'.partial':name)){throw new TreeProofError('catalog path mismatch');}
  if((await io.list(root)).indexOf(first)<0){throw new TreeProofError('catalog file missing');}
  const tree=await inspectOwnedTree(root+'/'+first,name,owner,owner===undefined,io);
  if(partial?!tree.partial:!tree.final){throw new TreeProofError('catalog file missing');}
}

export async function syncPublicationTree(dir:string,name:string,io:FsBoundary=new FsBoundary()):Promise<void>{
  const parts=safeFilePath(name);let parent=dir;
  const dirs:string[]=[dir];
  for(let i=0;i<parts.length-1;i++){parent+='/'+parts[i];dirs.push(parent);}
  for(let i=dirs.length-1;i>=0;i--){await io.syncDirectory(dirs[i]);}
  await io.syncDirectory(dir.substring(0,dir.lastIndexOf('/')));
}
