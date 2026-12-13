import { FileInfo, FileIndex, Writer, emptyFile, encodeIndex, InitialIndex, PeerAnnouncement, readAnnouncement, INDEX_MAX_BYTES } from '@harmonysync/core';

function check(ok:boolean,label:string):void {if(!ok){throw new Error('A1 unit: '+label);}}
const FOLDER:string='a1-lab';
function dev(fill:number):Uint8Array{const a=new Uint8Array(32);a.fill(fill);return a;}
function file(name:string,seq:string):FileInfo{const f=emptyFile(name);f.sequence=seq;return f;}
function msg(folder:string,files:FileInfo[]):Uint8Array{const i:FileIndex={folder:folder,files:files};return encodeIndex(i);}
function device(id:Uint8Array,max:string,idx:string,dupMax:boolean=false):Uint8Array{
  const w=new Writer();w.bytes(1,id);w.integer(6,max,true);if(dupMax){w.integer(6,max,true);}w.integer(8,idx);return w.finish();
}
function cluster(folder:string,devices:Uint8Array[]):Uint8Array{
  const f=new Writer();f.text(1,folder);for(let i=0;i<devices.length;i++){f.bytes(16,devices[i]);}
  const w=new Writer();w.bytes(1,f.finish());return w.finish();
}
function ann(max:string,idx:string):PeerAnnouncement{return {indexId:idx,maxSequence:max};}
function rejects(fn:()=>void,part:string,label:string):void {
  let text='';let bad=false;try{fn();}catch(e){bad=true;text=(e as Error).message;}
  check(bad,'expected rejection '+label);check(text.indexOf(part)>=0,label+' reason: '+text);
}
export function runIndexAssemblyTests():number {
  let n=0;
  const peer=dev(2);const local=dev(1);
  // ClusterConfig announcement: exact 64-bit values, only the peer's own entry.
  let a=readAnnouncement(cluster(FOLDER,[device(local,'7','5'),device(peer,'9223372036854775807','18446744073709551615')]),peer,FOLDER);
  check(a.maxSequence==='9223372036854775807'&&a.indexId==='18446744073709551615','64-bit announcement');n++;
  a=readAnnouncement(cluster(FOLDER,[device(peer,'0','0')]),peer,FOLDER);
  check(a.maxSequence==='0'&&a.indexId==='0','absent/zero fields');n++;
  rejects(()=>{readAnnouncement(cluster(FOLDER,[device(local,'7','5')]),peer,FOLDER);},'missing','peer entry missing');n++;
  rejects(()=>{readAnnouncement(cluster('other',[device(peer,'7','5')]),peer,FOLDER);},'missing','other folder ignored');n++;
  rejects(()=>{readAnnouncement(cluster(FOLDER,[device(peer,'7','5',true)]),peer,FOLDER);},'duplicate max_sequence','duplicate max_sequence');n++;
  rejects(()=>{readAnnouncement(cluster(FOLDER,[device(peer,'7','5'),device(peer,'7','5')]),peer,FOLDER);},'duplicate peer','duplicate peer entry');n++;
  rejects(()=>{readAnnouncement(cluster(FOLDER,[device(peer,'-5','5')]),peer,FOLDER);},'invalid','negative max_sequence');n++;

  // Single complete Index.
  let g=new InitialIndex(FOLDER,ann('3','11'));
  g.accept(1,msg(FOLDER,[file('a',"1"),file('b','2'),file('c','3')]));
  check(g.isComplete()&&g.result().files.length===3&&g.report().messages===1,'single complete');n++;
  // Split Index + IndexUpdate: not complete until max_sequence reached.
  g=new InitialIndex(FOLDER,ann('4','11'));
  g.accept(1,msg(FOLDER,[file('a','1'),file('b','2')]));
  check(!g.isComplete(),'incomplete after first Index');n++;
  rejects(()=>{g.result();},'index incomplete','result of incomplete index refused');n++;
  g.accept(2,msg(FOLDER,[file('late.bin','3'),file('z','4')]));
  check(g.isComplete()&&g.result().files.length===4,'split complete');n++;
  let found=false;const all=g.result().files;for(let i=0;i<all.length;i++){if(all[i].name==='late.bin'){found=true;}}
  check(found,'file only in later message');n++;
  // Many updates, ordered by sequence in the result.
  g=new InitialIndex(FOLDER,ann('6','11'));
  g.accept(1,msg(FOLDER,[file('a','1')]));g.accept(2,msg(FOLDER,[file('b','2'),file('c','3')]));g.accept(2,msg(FOLDER,[file('d','4')]));g.accept(2,msg(FOLDER,[file('e','5'),file('f','6')]));
  check(g.isComplete()&&g.report().messages===4&&g.result().files[5].name==='f','multiple updates');n++;
  // Truly absent file only after a proven-complete index.
  let absent=true;const r6=g.result().files;for(let i=0;i<r6.length;i++){if(r6[i].name==='absent.bin'){absent=false;}}
  check(absent&&g.isComplete(),'absent after complete');n++;
  // Exact comparison of large sequences (no Number rounding) and numeric (not lexical) order.
  g=new InitialIndex(FOLDER,ann('9223372036854775807','11'));
  g.accept(1,msg(FOLDER,[file('a','9'),file('b','10'),file('c','9007199254740993')]));
  check(!g.isComplete(),'beyond 2^53 not complete');n++;
  g.accept(2,msg(FOLDER,[file('d','9223372036854775807')]));check(g.isComplete(),'int64 max reached');n++;
  g=new InitialIndex(FOLDER,ann('9007199254740993','11'));
  g.accept(1,msg(FOLDER,[file('a','9007199254740992')]));check(!g.isComplete(),'2^53+1 distinguished from 2^53');n++;
  // Sequence above announcement (peer changed after ClusterConfig) still completes.
  g=new InitialIndex(FOLDER,ann('2','11'));g.accept(1,msg(FOLDER,[file('a','1'),file('b','5')]));check(g.isComplete(),'sequence beyond announced max');n++;
  // Later message may supersede an entry only with a higher sequence.
  g=new InitialIndex(FOLDER,ann('3','11'));
  g.accept(1,msg(FOLDER,[file('a','1')]));g.accept(2,msg(FOLDER,[file('a','2'),file('b','3')]));
  check(g.result().files.length===2&&g.result().files[0].sequence==='2','newer entry wins');n++;
  // Conflicting/duplicate/disordered metadata.
  rejects(()=>{const x=new InitialIndex(FOLDER,ann('5','11'));x.accept(1,msg(FOLDER,[file('a','1'),file('b','2')]));x.accept(2,msg(FOLDER,[file('a','2')]));},'sequence order','same sequence replayed');n++;
  rejects(()=>{const x=new InitialIndex(FOLDER,ann('5','11'));x.accept(1,msg(FOLDER,[file('a','3')]));x.accept(2,msg(FOLDER,[file('b','2')]));},'sequence order','sequence regression across messages');n++;
  rejects(()=>{const x=new InitialIndex(FOLDER,ann('5','11'));x.accept(1,msg(FOLDER,[file('a','3'),file('b','2')]));},'sequence order','descending within message');n++;
  rejects(()=>{const x=new InitialIndex(FOLDER,ann('5','11'));x.accept(1,msg(FOLDER,[file('a','2'),file('b','2')]));},'sequence order','equal sequences in one message');n++;
  rejects(()=>{const x=new InitialIndex(FOLDER,ann('5','11'));x.accept(1,msg(FOLDER,[file('a','0')]));},'sequence missing','zero sequence');n++;
  rejects(()=>{const x=new InitialIndex(FOLDER,ann('5','11'));x.accept(1,msg(FOLDER,[file('a','1'),file('a','2')]));},'duplicate','duplicate name in one message');n++;
  // Message order and kind.
  rejects(()=>{const x=new InitialIndex(FOLDER,ann('5','11'));x.accept(2,msg(FOLDER,[file('a','1')]));},'before Index','IndexUpdate before Index');n++;
  rejects(()=>{const x=new InitialIndex(FOLDER,ann('5','11'));x.accept(1,msg(FOLDER,[file('a','1')]));x.accept(1,msg(FOLDER,[file('b','2')]));},'second Index','second Index');n++;
  rejects(()=>{const x=new InitialIndex(FOLDER,ann('1','11'));x.accept(1,msg(FOLDER,[file('a','1')]));x.accept(2,msg(FOLDER,[file('b','2')]));},'after completion','message after completion');n++;
  rejects(()=>{const x=new InitialIndex(FOLDER,ann('5','11'));x.accept(4,new Uint8Array(0));},'unexpected message type','Response as index');n++;
  rejects(()=>{const x=new InitialIndex(FOLDER,ann('5','11'));x.accept(1,msg('other',[file('a','1')]));},'unexpected folder','other folder index');n++;
  rejects(()=>{const x=new InitialIndex(FOLDER,ann('5','11'));x.accept(1,msg(FOLDER,[file('a','1')]));x.accept(2,msg('other',[file('b','2')]));},'unexpected folder','other folder update');n++;
  // Zero max_sequence: empty Index is complete; contradictions are refused.
  g=new InitialIndex(FOLDER,ann('0','0'));g.accept(1,msg(FOLDER,[]));check(g.isComplete()&&g.result().files.length===0,'empty index complete');n++;
  rejects(()=>{const x=new InitialIndex(FOLDER,ann('0','11'));x.accept(1,msg(FOLDER,[file('a','1')]));},'max_sequence 0','entries with zero max_sequence');n++;
  rejects(()=>{const x=new InitialIndex(FOLDER,ann('0','0'));x.accept(2,msg(FOLDER,[]));},'before Index','zero max_sequence IndexUpdate first');n++;
  // Unknown or unprovable epoch.
  rejects(()=>{new InitialIndex(FOLDER,ann('5','0'));},'unprovable','zero index_id with max_sequence');n++;
  rejects(()=>{new InitialIndex(FOLDER,ann('-1','11'));},'announcement','negative announcement');n++;
  rejects(()=>{new InitialIndex('',ann('1','11'));},'folder','empty folder');n++;
  // Limits.
  rejects(()=>{const x=new InitialIndex(FOLDER,ann('1000','11'));for(let i=1;i<=65;i++){x.accept(i===1?1:2,msg(FOLDER,[file('f'+i.toString(),i.toString())]));}},'message count','message count limit');n++;
  rejects(()=>{const x=new InitialIndex(FOLDER,ann('99999','11'));let s=1;for(let m=0;m<5;m++){const fs:FileInfo[]=[];for(let i=0;i<1000;i++){fs.push(file('f'+s.toString(),s.toString()));s++;}x.accept(m===0?1:2,msg(FOLDER,fs));}},'entries','entry limit');n++;
  rejects(()=>{const x=new InitialIndex(FOLDER,ann('5','11'));x.accept(1,new Uint8Array(INDEX_MAX_BYTES+1));},'total bytes','cumulative byte limit');n++;
  // A failed message must not change the accumulated state.
  g=new InitialIndex(FOLDER,ann('3','11'));g.accept(1,msg(FOLDER,[file('a','1')]));
  let refused=false;try{g.accept(2,msg(FOLDER,[file('b','2'),file('c','2')]));}catch(e){refused=true;}
  check(refused&&g.report().entries===1&&g.report().lastSequence==='1','state unchanged after refused message');n++;
  g.accept(2,msg(FOLDER,[file('b','2'),file('c','3')]));check(g.isComplete(),'recovers with valid message');n++;
  return n;
}
