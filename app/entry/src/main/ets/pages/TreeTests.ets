import { FileIndex, FileInfo, emptyFile, safeFilePath, prepareTarget, inspectOwnedTree, removeOwnedPartial, planBatch, SandboxAssembly } from '@harmonysync/core';
import { fileIo } from '@kit.CoreFileKit';
const EMPTY:string='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
function check(ok:boolean,label:string):void{if(!ok){throw new Error(label);}}
function dir(name:string):FileInfo{const f=emptyFile(name);f.type=1;return f;}
function link(name:string):FileInfo{const f=emptyFile(name);f.type=4;f.noPermissions=true;f.symlinkTarget='../sentinel';return f;}
function expectPath(name:string):void{let rejected=false;try{safeFilePath(name);}catch(e){rejected=true;}check(rejected,'unsafe name accepted '+name);}
function expectPlan(files:FileInfo[]):void{let rejected=false;try{planBatch({folder:'guard',files:files});}catch(e){rejected=true;}check(rejected,'unsafe plan accepted');}
async function reject<T>(p:Promise<T>):Promise<void>{let bad=false;try{await p;}catch(e){bad=true;}check(bad,'expected rejection');}
async function touch(path:string):Promise<void>{const fd=await fileIo.open(path,fileIo.OpenMode.CREATE|fileIo.OpenMode.READ_WRITE|fileIo.OpenMode.NOFOLLOW);await fileIo.close(fd);}
export async function runTreeTests(root:string):Promise<number>{
  let n=0;const bad:string[]=['../escape','/absolute','a/../../b','a//b','a/./b','a\\b','a/\u0000b','a/.partial','a/.partial/x','C:/x','a/C:x','a/\u0001x','a/e\u0301','x'.repeat(81),'a/'.repeat(16)+'f'];
  for(let i=0;i<bad.length;i++){expectPath(bad[i]);n++;}
  check(safeFilePath('Fotky/žluťoučký/stejné.txt').length===3,'valid path');n++;
  const gone=dir('a');gone.deleted=true;
  const invalid=dir('a');invalid.invalid=true;
  expectPlan([emptyFile('a/b')]);n++;
  expectPlan([emptyFile('a'),emptyFile('a/b')]);n++;
  expectPlan([link('a'),emptyFile('a/b')]);n++;
  expectPlan([gone,emptyFile('a/b')]);n++;
  expectPlan([invalid,emptyFile('a/b')]);n++;
  expectPlan([dir('a'),emptyFile('a/x'),emptyFile('a/x')]);n++;
  expectPlan([dir('.partial'),emptyFile('.partial/x')]);n++;
  const tomb=emptyFile('gone');tomb.deleted=true;
  const plan=planBatch({folder:'guard',files:[emptyFile('b/x'),dir('b'),dir('a'),emptyFile('a/x'),link('z'),tomb]});
  check(plan.files.length===2&&plan.files[0].name==='a/x'&&plan.files[1].name==='b/x'&&plan.skipped===2&&plan.directories===2,'plan order and skips');n++;
  const badLink=link('badlink');badLink.permissions=420;expectPlan([badLink]);n++;
  const tooMany:FileInfo[]=[];for(let i=0;i<33;i++){tooMany.push(emptyFile('file-'+i.toString()));}expectPlan(tooMany);n++;
  const tag='h011-tree-'+Date.now().toString();
  const base=root+'/'+tag;
  const name='a/b/empty.dat';
  const a=await SandboxAssembly.create(root,tag,'guard',emptyFile(name),EMPTY,true);
  check(!(await fileIo.access(base+'/a')),'no early target parent');n++;
  await fileIo.mkdir(base+'/a');
  const prepared=await inspectOwnedTree(base,name);check(prepared.partial&&!prepared.final&&prepared.parents.length===1,'partial parent recovery');n++;
  const path=await a.commit();
  check(path===base+'/'+name&&(await fileIo.stat(path)).size===0&&!(await fileIo.access(base+'/.partial')),'nested empty publication');n++;
  await fileIo.unlink(path);await fileIo.rmdir(base+'/a/b');await fileIo.rmdir(base+'/a');await fileIo.rmdir(base);
  const badDir=base+'-unsafe';const outside=base+'-outside';
  await fileIo.mkdir(badDir);await fileIo.mkdir(outside);await touch(badDir+'/.partial');await touch(outside+'/sentinel');
  try{
    await fileIo.symlink(outside,badDir+'/a');
    await reject<void>(prepareTarget(badDir,name));n++;
    await reject<void>(removeOwnedPartial(badDir,name));n++;
    check(await fileIo.access(outside+'/sentinel')&&!(await fileIo.access(outside+'/b')),'symlink sentinel');n++;
    await fileIo.unlink(badDir+'/a');
    await touch(badDir+'/unknown');
    await reject<void>(removeOwnedPartial(badDir,name));n++;
    check(await fileIo.access(badDir+'/unknown')&&await fileIo.access(badDir+'/.partial'),'unknown retained');n++;
    await fileIo.unlink(badDir+'/unknown');
    await fileIo.mkdir(badDir+'/a');
    await removeOwnedPartial(badDir,name);
    check(!(await fileIo.access(badDir))&&await fileIo.access(outside+'/sentinel'),'only owned cleanup');n++;
  }finally{await fileIo.unlink(outside+'/sentinel');await fileIo.rmdir(outside);}
  console.info('H0115_TREE PASS '+n.toString());return n;
}
