import { fileIo } from '@kit.CoreFileKit';
import { util } from '@kit.ArkTS';
import { FsBoundary } from '../FsBoundary';

/**
 * H013.2 P2: the version anchor of one outbound catalog. A small text file in the application files directory (ctx.filesDir, name
 * '<catalog>.version-anchor'); the catalog database itself lives where the relational store puts it (on the device the application
 * database directory, a DIFFERENT directory; in the host harness the same one). The anchor records, for every (local device, folder), the instance id of the catalog and the last reserved
 * epoch with its phase ('reserved' before the database transaction, 'committed' after it). It exists to detect what the database
 * cannot see about itself: a catalog that was deleted, replaced by an older copy or by another catalog. The catalog compares the two
 * before every reservation and before every publication (SendCatalog); any disagreement is version_state_lost.
 *
 * Writes go through FsBoundary (D9a budgets, fail-closed): a temporary file, fsync, rename, fsync of the directory. A crash leaves the
 * old text or the new one. Anything that does not parse exactly is CORRUPT (never repaired here). The anchor and the catalog restored
 * TOGETHER from an older consistent copy cannot be told apart from the real state: that limit is documented (RESULT-P2), not hidden.
 */
export const VERSION_ANCHOR_SUFFIX:string='.version-anchor';
const MAGIC:string='harmony-sync-version-anchor 1';
const END:string='end';

export type AnchorPhase = 'reserved' | 'committed';

/**
 * P2-M02: the one maximum epoch (2^53-1): exact in a Number, within SQLite INTEGER and a BEP uint64. The parser, the assignment
 * (SendCatalog, version_epoch_exhausted) and the database CHECKs of OutboundDDL use this same value.
 */
export const MAX_EPOCH:number=9007199254740991;
export function isEpoch(text:string):boolean {
  return /^[1-9][0-9]{0,15}$/.test(text)&&Number(text)<=MAX_EPOCH;
}

export class AnchorEntry {
  instanceId:string='';
  deviceHex:string='';
  folderHex:string='';
  epoch:number=0;
  phase:string='';
}

export class AnchorCorruptError extends Error {
  constructor(why:string){super('version anchor corrupt: '+why);}
}

function hexOf(bytes:Uint8Array):string {
  let out:string='';
  for(let i=0;i<bytes.length;i++){out+=(bytes[i]<16?'0':'')+bytes[i].toString(16);}
  return out;
}

export function deviceHexOf(device:Uint8Array):string {return hexOf(device);}

export function folderHexOf(folderId:string):string {return hexOf(new util.TextEncoder().encodeInto(folderId));}

/** BEP short ID of a device: the first 64 bits of its 32-byte device ID, big-endian, as an exact decimal (no Number holds it). */
export function shortIdOf(device:Uint8Array):string {
  if(device.length!==32){throw new Error('device id length');}
  const work:number[]=[];
  for(let i=0;i<8;i++){work.push(device[i]);}
  let digits:string='';
  let nonzero:boolean=work.some((b:number):boolean=>b!==0);
  while(nonzero){
    let rem:number=0;nonzero=false;
    for(let i=0;i<work.length;i++){
      const cur:number=rem*256+work[i];
      work[i]=Math.floor(cur/10);rem=cur%10;
      if(work[i]!==0){nonzero=true;}
    }
    digits=rem.toString()+digits;
  }
  return digits.length===0?'0':digits;
}

/** The version vector of a file of this device: exactly one counter, {short id of this device, value}. */
export function versionJsonOf(shortId:string,value:number):string {
  return '[{"id":"'+shortId+'","value":"'+value.toString()+'"}]';
}

export function formatAnchor(entries:AnchorEntry[]):string {
  const lines:string[]=[];
  for(const e of entries){
    lines.push(['e',e.instanceId,e.deviceHex,e.folderHex,e.epoch.toString(),e.phase].join(' '));
  }
  lines.sort();
  return MAGIC+'\n'+lines.join('\n')+(lines.length>0?'\n':'')+END+' '+lines.length.toString()+'\n';
}

export function parseAnchor(text:string):AnchorEntry[] {
  const lines:string[]=text.split('\n');
  if(lines.length<3||lines[0]!==MAGIC||lines[lines.length-1]!==''){throw new AnchorCorruptError('shape');}
  const tail:string[]=lines[lines.length-2].split(' ');
  if(tail.length!==2||tail[0]!==END||tail[1]!==(lines.length-3).toString()){throw new AnchorCorruptError('end');}
  const out:AnchorEntry[]=[];
  const keys:Set<string>=new Set<string>();
  for(let i=1;i<lines.length-2;i++){
    const c:string[]=lines[i].split(' ');
    if(c.length!==6||c[0]!=='e'||!/^[0-9a-f]{32}$/.test(c[1])||!/^[0-9a-f]{64}$/.test(c[2])||!/^([0-9a-f]{2}){1,1024}$/.test(c[3])||
      !isEpoch(c[4])||(c[5]!=='reserved'&&c[5]!=='committed')){throw new AnchorCorruptError('entry');}
    const key:string=c[2]+' '+c[3];
    if(keys.has(key)){throw new AnchorCorruptError('duplicate');}
    keys.add(key);
    const e:AnchorEntry=new AnchorEntry();
    e.instanceId=c[1];e.deviceHex=c[2];e.folderHex=c[3];e.epoch=Number(c[4]);e.phase=c[5];
    out.push(e);
  }
  return out;
}

/** The anchor file of a catalog. read() is undefined only when the file does not exist; any other failure throws. */
export class VersionAnchorFile {
  private dir:string;
  private path:string;
  private temp:string;
  private io:FsBoundary=new FsBoundary();

  constructor(dir:string,catalogName:string){
    this.dir=dir;this.path=dir+'/'+catalogName+VERSION_ANCHOR_SUFFIX;this.temp=this.path+'.tmp';
  }

  async read(checkpoint?:()=>void):Promise<AnchorEntry[]|undefined>{
    if(checkpoint!==undefined){checkpoint();}
    if(!(await this.io.access(this.path))){if(checkpoint!==undefined){checkpoint();}return undefined;}
    if(checkpoint!==undefined){checkpoint();}
    const st:fileIo.Stat=await this.io.statPath(this.path);
    if(checkpoint!==undefined){checkpoint();}
    if(!(st.size>0)||st.size>1048576){throw new AnchorCorruptError('size');}
    const buf:ArrayBuffer=new ArrayBuffer(st.size);
    const file:fileIo.File=await this.io.open(this.path,fileIo.OpenMode.READ_ONLY);
    let n:number=0;
    let primary:Error|undefined=undefined;
    try{if(checkpoint!==undefined){checkpoint();}n=await this.io.read(file.fd,buf,0);if(checkpoint!==undefined){checkpoint();}}
    catch(e){primary=e as Error;throw e as Error;}
    finally{await this.io.closeAfter(file,primary);}
    if(n!==st.size){throw new AnchorCorruptError('short read');}
    let text:string='';
    try{text=util.TextDecoder.create('utf-8',{fatal:true,ignoreBOM:true}).decodeToString(new Uint8Array(buf));}
    catch(e){throw new AnchorCorruptError('encoding');}
    return parseAnchor(text);
  }

  async write(entries:AnchorEntry[]):Promise<void>{
    const bytes:Uint8Array=new util.TextEncoder().encodeInto(formatAnchor(entries));
    const file:fileIo.File=await this.io.open(this.temp,fileIo.OpenMode.CREATE|fileIo.OpenMode.TRUNC|fileIo.OpenMode.READ_WRITE);
    let primary:Error|undefined=undefined;
    try{await this.io.write(file.fd,bytes,0);await this.io.sync(file.fd);}
    catch(e){primary=e as Error;throw e as Error;}
    finally{await this.io.closeAfter(file,primary);}
    await this.io.rename(this.temp,this.path);
    await this.io.syncDirectory(this.dir);
  }
}
