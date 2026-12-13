import { FileInfo, FileIndex, encodeIndex, decodeIndex, transferable } from './IndexCodec';
import { safeFilePath } from './SafeTree';
import { ASSEMBLY_MAX } from './SandboxAssembly';
export interface ReceivePlan {files:FileInfo[];directories:number;skipped:number;unsupported:number;bytes:number;}
export function planBatch(index:FileIndex):ReceivePlan{
  const snapshot=decodeIndex(encodeIndex(index),index.folder);
  if(snapshot.files.length>256){throw new Error('batch entry limit');}
  const entries=new Map<string,FileInfo>();
  for(let i=0;i<snapshot.files.length;i++){
    const f=snapshot.files[i];safeFilePath(f.name);if(transferable(f)){entries.set(f.name,f);}
  }
  const out:ReceivePlan={files:[],directories:0,skipped:0,unsupported:0,bytes:0};
  for(let i=0;i<snapshot.files.length;i++){
    const f=snapshot.files[i];
    // AC-ENC: an encrypted entry is never planned, and it never becomes a verified ancestor either.
    if(!transferable(f)){out.unsupported++;continue;}
    if(f.deleted||f.invalid){out.skipped++;continue;}
    const parts=safeFilePath(f.name);let prefix='';
    for(let j=0;j<parts.length-1;j++){
      prefix+=(j===0?'':'/')+parts[j];
      const ancestor=entries.get(prefix);
      if(ancestor===undefined||ancestor.type!==1||ancestor.deleted||ancestor.invalid){throw new Error('unverified directory ancestor');}
    }
    if(f.type===1){out.directories++;continue;}
    if(f.type!==0){out.skipped++;continue;}
    const size=Number(f.size);
    if(!Number.isSafeInteger(size)||size>ASSEMBLY_MAX){throw new Error('batch file size limit');}
    out.files.push(f);out.bytes+=size;
    if(out.files.length>32||out.bytes>67108864){throw new Error('batch transfer limit');}
  }
  out.files.sort((a:FileInfo,b:FileInfo)=>a.name<b.name?-1:a.name>b.name?1:0);
  return out;
}
