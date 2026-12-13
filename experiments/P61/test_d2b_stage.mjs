// Real EntryAbility, only platform and lifecycle seam replaced. Separate process per invocation.
import {readFileSync,writeFileSync,mkdtempSync} from 'node:fs';
import {tmpdir} from 'node:os';import {join} from 'node:path';import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
let ready=0;const lifecycle={attach:()=>({}),stageReady:()=>ready++,stageLost:()=>{},detach:()=>{},foreground:()=>{},background:()=>{}};
globalThis.__stage={UIAbility:class {},LocalStorage:class {setOrCreate(){}},processAbilityLifecycle:()=>lifecycle,PRODUCTION_BACKUP_ENABLED:false};
const src=readFileSync('app/entry_prod/src/main/ets/entryability/EntryAbility.ets','utf8').replace(/import\s*\{[^}]*\}\s*from\s*'[^']+';/gs,'');
const file=join(mkdtempSync(join(tmpdir(),'d2b-stage-')),'entry.ts');writeFileSync(file,`const {UIAbility,LocalStorage,processAbilityLifecycle,PRODUCTION_BACKUP_ENABLED}=globalThis.__stage;\n`+src);
const Entry=(await import(pathToFileURL(file).href)).default;
const e=new Entry();e.onCreate({},{});let a,b;const stage=cb=>({loadContent(_p,_s,f){cb(f)}});
e.onWindowStageCreate(stage(f=>a=f));a({code:9});assert.equal(ready,0,'failed load reported ready');
e.onWindowStageCreate(stage(f=>a=f));e.onWindowStageCreate(stage(f=>b=f));a({code:0});assert.equal(ready,0,'old stage reported ready');b({code:0});assert.equal(ready,1,'current stage did not report success');
e.onWindowStageCreate(stage(f=>a=f));e.onDestroy();a({code:0});assert.equal(ready,1,'destroyed stage reported ready');
console.log('PASS D1-18 failed, replaced, successful and destroyed stage');
