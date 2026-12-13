import { hex } from './BepCodec';
import { Reader, FileIndex, FileInfo, decodeIndex, transferable } from './IndexCodec';

// H011-A1: the first Index message is NOT automatically the complete remote
// index. BEP lets a sender split its initial index into Index + IndexUpdate
// messages. Completeness is only proven when the highest received sequence
// reaches the max_sequence announced for the peer in its ClusterConfig.
// We never announce a delta position ourselves, so every connection starts
// from a full index. Delta index exchange is NOT implemented or advertised.

export const INDEX_MAX_MESSAGES: number = 64;
export const INDEX_MAX_BYTES: number = 8388608;
export const INDEX_MAX_ENTRIES: number = 4096;

export interface PeerAnnouncement { indexId:string; maxSequence:string; }
export interface IndexReport {
  messages:number; entries:number; bytes:number; lastSequence:string; maxSequence:string; indexId:string;
  // AC-ENC: sequenceComplete is the sequence proof alone. complete is the completeness verdict of the view:
  // an entry that must never become transferable makes the view incomplete, never a success.
  sequenceComplete:boolean; complete:boolean; unsupportedEntries:number;
}

function isDecimal(s:string):boolean { return /^(0|[1-9][0-9]{0,18})$/.test(s); }
// Compare non-negative decimal strings exactly (no Number precision loss).
export function cmpDec(a:string,b:string):number {
  if(a.length!==b.length){return a.length<b.length?-1:1;}
  return a<b?-1:(a>b?1:0);
}

// Reads the peer's own device entry in its ClusterConfig. Structure of the
// cluster (folder, devices, pause state, ...) is verified separately by
// verifyCluster; this only extracts the exact 64-bit announcement.
export function readAnnouncement(body:Uint8Array,peer:Uint8Array,folderId:string):PeerAnnouncement {
  const want=hex(peer);const r=new Reader(body);
  let found:PeerAnnouncement|undefined=undefined;
  while(!r.done()){
    const t=r.tag();
    if(t!==10){r.skip(t%8);continue;}
    const f=new Reader(r.bytes());let id='';
    const devices:Uint8Array[]=[];
    while(!f.done()){
      const k=f.tag();
      if(k===10){id=f.text();}
      else if(k===130){devices.push(f.bytes());}
      else{f.skip(k%8);}
    }
    if(id!==folderId){continue;}
    for(let i=0;i<devices.length;i++){
      const d=new Reader(devices[i]);let dh='';let seq='';let idx='';let seenSeq=false;let seenIdx=false;
      while(!d.done()){
        const v=d.tag();
        if(v===10){dh=hex(d.bytes());}
        else if(v===48){if(seenSeq){throw new Error('duplicate max_sequence');}seenSeq=true;seq=d.int64();}
        else if(v===64){if(seenIdx){throw new Error('duplicate index_id');}seenIdx=true;idx=d.uint64();}
        else{d.skip(v%8);}
      }
      if(dh!==want){continue;}
      if(found!==undefined){throw new Error('duplicate peer entry');}
      if(seq===''){seq='0';}if(idx===''){idx='0';}
      if(!isDecimal(seq)){throw new Error('invalid max_sequence');}
      found={indexId:idx,maxSequence:seq};
    }
  }
  if(found===undefined){throw new Error('peer announcement missing');}
  return found;
}

export class InitialIndex {
  private folder:string;
  private ann:PeerAnnouncement;
  private entries:Map<string,FileInfo>=new Map<string,FileInfo>();
  private messages:number=0;
  private bytes:number=0;
  private last:string='0';
  private sawIndex:boolean=false;
  private done:boolean=false;
  constructor(folder:string,ann:PeerAnnouncement){
    if(folder===''){throw new Error('index invalid: folder');}
    if(!isDecimal(ann.maxSequence)||!/^[0-9]{1,20}$/.test(ann.indexId)){throw new Error('index invalid: announcement');}
    // A non-zero max_sequence without a non-zero index_id gives no ordering
    // guarantee (BEP only requires sequence order for non-zero index IDs), so
    // completeness cannot be proven. Fail closed.
    if(ann.maxSequence!=='0'&&ann.indexId==='0'){throw new Error('index unprovable: zero index_id with max_sequence '+ann.maxSequence);}
    this.folder=folder;this.ann={indexId:ann.indexId,maxSequence:ann.maxSequence};
  }
  isComplete():boolean{return this.done;}
  // type: 1 Index, 2 IndexUpdate. Any other type must be handled by the caller.
  accept(type:number,body:Uint8Array):void {
    if(this.done){throw new Error('index invalid: message after completion');}
    if(type!==1&&type!==2){throw new Error('index invalid: unexpected message type');}
    if(type===1&&this.sawIndex){throw new Error('index invalid: second Index');}
    // We announced no index for the peer, so IndexUpdate may not come first.
    if(type===2&&!this.sawIndex){throw new Error('index invalid: IndexUpdate before Index');}
    if(this.messages>=INDEX_MAX_MESSAGES){throw new Error('index limit: message count');}
    if(body.length>INDEX_MAX_BYTES-this.bytes){throw new Error('index limit: total bytes');}
    const msg:FileIndex=decodeIndex(body,this.folder);
    let prev=this.last;const staged:FileInfo[]=[];
    for(let i=0;i<msg.files.length;i++){
      const f=msg.files[i];
      if(cmpDec(f.sequence,'1')<0){throw new Error('index invalid: sequence missing');}
      if(cmpDec(f.sequence,prev)<=0){throw new Error('index invalid: sequence order '+f.sequence+' after '+prev);}
      prev=f.sequence;staged.push(f);
    }
    if(this.ann.maxSequence==='0'&&staged.length!==0){throw new Error('index invalid: entries with announced max_sequence 0');}
    let added=0;
    for(let i=0;i<staged.length;i++){if(!this.entries.has(staged[i].name)){added++;}}
    if(this.entries.size+added>INDEX_MAX_ENTRIES){throw new Error('index limit: entries');}
    for(let i=0;i<staged.length;i++){this.entries.set(staged[i].name,staged[i]);}
    // Commit only after the whole message validated; a refused message changes nothing.
    this.messages++;this.bytes+=body.length;this.sawIndex=true;this.last=prev;
    if(this.ann.maxSequence==='0'){this.done=true;return;}
    if(cmpDec(this.last,this.ann.maxSequence)>=0){this.done=true;}
  }
  report():IndexReport {
    let unsupported:number=0;
    this.entries.forEach((f:FileInfo)=>{if(!transferable(f)){unsupported++;}});
    return {messages:this.messages,entries:this.entries.size,bytes:this.bytes,lastSequence:this.last,
      maxSequence:this.ann.maxSequence,indexId:this.ann.indexId,
      sequenceComplete:this.done,complete:this.done&&unsupported===0,
      unsupportedEntries:unsupported};
  }
  // Only a proven-complete index may be used to decide that a file is absent.
  result():FileIndex {
    if(!this.done){throw new Error('index incomplete: last sequence '+this.last+' of '+this.ann.maxSequence);}
    const files:FileInfo[]=[];
    this.entries.forEach((f:FileInfo)=>{files.push(f);});
    files.sort((a:FileInfo,b:FileInfo)=>cmpDec(a.sequence,b.sequence));
    return {folder:this.folder,files:files};
  }
}
