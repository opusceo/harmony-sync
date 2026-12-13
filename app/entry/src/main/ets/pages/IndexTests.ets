import { FileInfo, FileIndex, emptyFile, encodeIndex, decodeIndex, INDEX_LIMIT, concat, hex, unhex, frame, Stream } from '@harmonysync/core';
import { FULL, EMPTY_BLOCK, EMPTY_INDEX, BOUNDARY } from './IndexFixtures';
import { runCodecTests } from './BepTests';
function check(ok:boolean,label:string):void{if(!ok){throw new Error(label);}}
function reject(fn:()=>void,reason:string):void{
  let got='';try{fn();}catch(e){const err=e as Error;got=err.message;}
  check(got===reason,'expected '+reason+' got '+got);
}
function read(s:string):FileIndex{return decodeIndex(unhex(s),'h008-lab');}
function fresh():FileIndex{return read(FULL);}
export function runIndexTests():number{
  let n=0;
  const vectors:string[]=[FULL,EMPTY_BLOCK,EMPTY_INDEX,BOUNDARY];
  for(let i=0;i<vectors.length;i++){
    console.info('H0091_VECTOR '+i.toString());check(hex(encodeIndex(read(vectors[i])))===vectors[i],'reference roundtrip '+i.toString());n++;
  }
  const index=fresh();const f=index.files[0];
  check(index.files.length===6&&f.name==='docs/Příliš 🐱.bin'&&f.size==='131075','name,size');n++;
  check(f.modifiedS==='-123'&&f.modifiedNs===999999999&&f.modifiedBy==='18446744073709551615'&&f.sequence==='9223372036854775807','full precision');n++;
  check(f.version.length===2&&f.version[0].id==='18446744073709551615'&&f.version[0].value==='9007199254740993'&&f.version[1].value==='2','vector precision');n++;
  check(f.blocks.length===2&&f.blocks[0].offset==='0'&&f.blocks[0].size===131072&&f.blocks[1].offset==='131072'&&f.blocks[1].size===3&&f.blocks[1].hash.length===32,'block layout');n++;
  check(index.files[1].type===1&&index.files[2].deleted&&index.files[3].invalid&&index.files[4].type===4&&index.files[4].symlinkTarget==='../target'&&index.files[5].noPermissions,'metadata flags');n++;
  check(read(BOUNDARY).files[0].modifiedS==='-9223372036854775808','min int64');n++;
  check(read(EMPTY_BLOCK).files[0].blocks.length===1&&read(EMPTY_INDEX).files.length===0,'empty representations');n++;
  // Future fields with all supported wire types; skip without numeric precision loss.
  const unknown=unhex(EMPTY_INDEX+'18ffffffffffffffffff012100000000000000002a036162633500000000');
  check(hex(encodeIndex(decodeIndex(unknown,'h008-lab')))===EMPTY_INDEX,'unknown fields');n++;
  reject(()=>{decodeIndex(unhex(EMPTY_INDEX),'wrong');},'unexpected folder');n++;
  reject(()=>{read(EMPTY_INDEX+'12ff');},'truncated varint');n++;
  reject(()=>{read(EMPTY_INDEX+'12030a02ff');},'truncated field');n++;
  reject(()=>{read(EMPTY_INDEX+'18ffffffffffffffffff02');},'uint64 overflow');n++;
  reject(()=>{read('00');},'invalid field number');n++;
  reject(()=>{read(EMPTY_INDEX+'1b');},'unsupported wire type');n++;
  reject(()=>{const a=fresh();a.files[0].name='../escape';encodeIndex(a);},'unsafe path');n++;
  reject(()=>{const a=fresh();a.files[0].name='/absolute';encodeIndex(a);},'unsafe path');n++;
  reject(()=>{const a=fresh();a.files[0].name='a//b';encodeIndex(a);},'unsafe path');n++;
  reject(()=>{const a=fresh();a.files[0].name='a\\b';encodeIndex(a);},'unsafe path');n++;
  reject(()=>{const a=fresh();a.files[0].name='C:bad';encodeIndex(a);},'unsafe path');n++;
  reject(()=>{const a=fresh();a.files[0].name='a\u0000b';encodeIndex(a);},'unsafe path');n++;
  reject(()=>{const a=fresh();a.files[0].name='e\u0301';encodeIndex(a);},'unsafe path');n++;
  reject(()=>{const a=fresh();a.files[0].size='-1';encodeIndex(a);},'negative size or sequence');n++;
  reject(()=>{const a=fresh();a.files[0].sequence='9223372036854775808';encodeIndex(a);},'int64 overflow');n++;
  reject(()=>{const a=fresh();a.files[0].modifiedS='-9223372036854775809';encodeIndex(a);},'int64 overflow');n++;
  reject(()=>{const a=fresh();a.files[0].modifiedBy='18446744073709551616';encodeIndex(a);},'uint64 overflow');n++;
  reject(()=>{const a=fresh();a.files[0].modifiedNs=1000000000;encodeIndex(a);},'invalid nanoseconds');n++;
  reject(()=>{const a=fresh();a.files[0].type=2;encodeIndex(a);},'unsupported file type');n++;
  reject(()=>{const a=fresh();a.files[0].blockSize=65536;encodeIndex(a);},'invalid block size');n++;
  reject(()=>{const a=fresh();a.files[0].blocks[1].offset='131073';encodeIndex(a);},'noncontiguous blocks');n++;
  reject(()=>{const a=fresh();a.files[0].blocks[0].hash=new Uint8Array(31);encodeIndex(a);},'invalid block hash');n++;
  reject(()=>{const a=fresh();a.files[0].blocks[0].size=3;encodeIndex(a);},'short nonfinal block');n++;
  reject(()=>{const a=fresh();a.files[0].blocks[1].size=131073;encodeIndex(a);},'invalid block length');n++;
  reject(()=>{const a=fresh();a.files[0].size='131076';encodeIndex(a);},'file size mismatch');n++;
  reject(()=>{const a=fresh();a.files[0].deleted=true;encodeIndex(a);},'deleted has blocks');n++;
  reject(()=>{const a=fresh();a.files[0].type=1;encodeIndex(a);},'non-file data');n++;
  reject(()=>{const a=fresh();a.files[0].symlinkTarget='x';encodeIndex(a);},'unexpected symlink target');n++;
  reject(()=>{const a=fresh();a.files[0].noPermissions=true;encodeIndex(a);},'invalid no_permissions');n++;
  reject(()=>{const a=fresh();a.files[0].version.push(a.files[0].version[0]);encodeIndex(a);},'duplicate counter');n++;
  reject(()=>{const a=fresh();a.files.push(a.files[0]);encodeIndex(a);},'duplicate file');n++;
  reject(()=>{const a=read(EMPTY_BLOCK);a.files[0].blocks[0].hash=new Uint8Array(32);encodeIndex(a);},'invalid empty block');n++;
  reject(()=>{decodeIndex(new Uint8Array(INDEX_LIMIT+1),'h008-lab');},'index byte limit');n++;
  // Check larger Index and IndexUpdate frame transport, with a real encoded >64 KiB index.
  const big:FileIndex={folder:'h008-lab',files:[]};
  for(let i=0;i<1800;i++){big.files.push(emptyFile('dir/'+i.toString()+'-'+('x'.repeat(40))+'.txt'));}
  const bytes=encodeIndex(big);check(bytes.length>65536&&decodeIndex(bytes,'h008-lab').files.length===1800,'large index');n++;
  for(let type=1;type<=2;type++){
    const s=new Stream();s.push(unhex('2ea7d90b0000'));s.nextHello();s.authorize();s.push(frame(0,new Uint8Array(0)));s.nextFrame();
    const wire=frame(type,bytes);
    for(let i=0;i<wire.length;i+=4093){s.push(wire.slice(i,Math.min(wire.length,i+4093)));}
    const msg=s.nextFrame();check(msg!==null&&msg.messageType===type&&decodeIndex(msg.body,'h008-lab').files.length===1800,'large frame');s.finish();n++;
  }
  reject(()=>{frame(1,new Uint8Array(INDEX_LIMIT+1));},'unsupported frame');n++;
  return n;
}
export function runAllIndexTests():string{
  const old=runCodecTests();console.info('H0091_REGRESSION '+old.toString());return old.toString()+' '+runIndexTests().toString();
}
