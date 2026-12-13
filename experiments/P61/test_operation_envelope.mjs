// B0 isolated host model. Native completion is explicitly signalled; Promise resolution is not proof.
import { mkdtempSync, copyFileSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join,resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
const d=mkdtempSync(join(tmpdir(),'p61-b0-'));
copyFileSync(resolve('app/core/src/main/ets/ProcessOwner.ets'),join(d,'ProcessOwner.ts'));
writeFileSync(join(d,'OperationEnvelope.ts'),readFileSync(resolve('app/core/src/main/ets/OperationEnvelope.ets'),'utf8').replace(
 "import { AbilityToken, EffectKind, OperationToken, OwnerOperation, ProcessOwner } from './ProcessOwner';",
 "import { ProcessOwner } from './ProcessOwner.ts';\nimport type { AbilityToken, EffectKind, OperationToken, OwnerOperation } from './ProcessOwner.ts';"));
const url=pathToFileURL(join(d,'OperationEnvelope.ts')).href,ownerUrl=pathToFileURL(join(d,'ProcessOwner.ts')).href;
const head=`import assert from 'node:assert/strict';const {OperationEnvelope,shutdownAdapterCertain}=await import(process.argv[1]);
const {getOrCreateProcessOwner}=await import(process.argv[2]);const o=getOrCreateProcessOwner(),a=o.attachAbility();assert.equal(o.checked(o.beginVerification(a)),true);
let cancelled=0,notified=0;const ref={id:'resource'},e=new OperationEnvelope(o,a,()=>notified++);`;
const cases={
 'drain waits actual native completion':`
const t=e.begin(process.argv[3],()=>cancelled++,[ref]).ticket;assert.ok(t);const n=e.beginNative(t,process.argv[4]);assert.ok(n);
const closing=o.detachAbility(a); assert.ok(closing); let ended=false;const draining=e.drain().then(x=>{ended=true;return x;});await Promise.resolve();
assert.equal(cancelled,1);assert.equal(e.begin('SCAN',()=>{},[]).code,'CLOSING');assert.equal(e.beginNative(t,process.argv[4]),undefined);
await Promise.resolve('js settled'); assert.equal(e.finish(t,'CERTAIN'),false);assert.equal(ended,false);const b=o.attachAbility();assert.equal(o.tryBegin(b,'SCAN').code,'ABILITY_INACTIVE');
assert.equal(e.nativeFinished(t,n,'CERTAIN'),true);assert.equal(e.finish(t,'CERTAIN'),true);assert.equal(await draining,true);
assert.equal(o.finishClosing(closing),true);assert.equal(o.snapshot().state,'CHECKING');assert.equal(notified,1);assert.equal(o.finishClosing(closing),false);
assert.equal(e.nativeFinished(t,n,'CERTAIN'),false);assert.equal(e.finish(t,'CERTAIN'),false);`,
 'deadline uncertainty keeps references':`
const t=e.begin('CHOOSE',()=>cancelled++,[ref]).ticket;const n=e.beginNative(t,'PERSIST');const closing=o.detachAbility(a);assert.ok(closing);const p=e.drain();
assert.equal(e.nativeFinished(t,n,'UNCERTAIN'),true);assert.equal(await p,false);assert.equal(o.snapshot().state,'QUARANTINED');
assert.equal(e.retainedCount(),1);assert.equal(e.finish(t,'CERTAIN'),false);assert.equal(o.finishClosing(closing),false);
assert.equal(e.nativeFinished(t,n,'CERTAIN'),true);assert.equal(e.finish(t,'CERTAIN'),false);assert.equal(e.retainedCount(),1);`,
 'uncertain before drain returns without waiting':`
const t=e.begin('CHOOSE',()=>cancelled++,[ref]).ticket;const n=e.beginNative(t,'PERSIST');
assert.equal(e.nativeFinished(t,n,'UNCERTAIN'),true);assert.equal(o.snapshot().state,'QUARANTINED');
assert.equal(await Promise.race([e.drain(),new Promise(r=>setTimeout(()=>r('hung'),100))]),false);
assert.equal(e.retainedCount(),1);assert.equal(o.snapshot().state,'QUARANTINED');
const b=o.attachAbility();assert.equal(o.tryBegin(b,'SCAN').code,'QUARANTINED');
assert.equal(e.nativeFinished(t,n,'CERTAIN'),true);assert.equal(e.finish(t,'CERTAIN'),false);assert.equal(e.retainedCount(),1);`,
 'synchronous cancel completion':`
let t; t=e.begin('SCAN',()=>{assert.equal(e.finish(t,'CERTAIN'),true)},[ref]).ticket;
const closing=o.detachAbility(a);assert.ok(closing);assert.equal(await e.drain(),true);assert.equal(o.finishClosing(closing),true);`,
 'reentrant notification retains new work':`
let next;let r;const second={id:'new'};r=new OperationEnvelope(o,a,()=>{next=r.begin('SCAN',()=>{},[second]).ticket;});
const first=r.begin('SCAN',()=>{},[ref]).ticket;assert.ok(first);assert.equal(r.finish(first,'CERTAIN'),true);
assert.ok(next);assert.equal(r.retainedCount(),1);assert.ok(r.beginNative(next,'CONNECT'));assert.equal(r.finish(first,'CERTAIN'),false);`,
 'notification failure is not certain completion':`
const r=new OperationEnvelope(o,a,()=>{throw Error('notify');});const t=r.begin('SCAN',()=>{},[ref]).ticket;
assert.equal(r.finish(t,'CERTAIN'),false);assert.equal(o.snapshot().state,'QUARANTINED');`,
 'external quarantine retains operation references':`
const t=e.begin('SCAN',()=>cancelled++,[ref]).ticket;assert.ok(t);o.quarantine();
assert.equal(e.finish(t,'CERTAIN'),false);assert.equal(e.retainedCount(),1);assert.equal(o.snapshot().state,'QUARANTINED');`,
 'stale generic callback cannot quarantine successor':`
const t=e.begin('SCAN',()=>{},[ref]).ticket;assert.equal(e.finish(t,'CERTAIN'),true);
const closing=o.detachAbility(a);assert.equal(await e.drain(),true);assert.equal(o.finishClosing(closing),true);
const b=o.attachAbility();assert.equal(o.checked(o.beginVerification(b)),true);e.quarantine();assert.equal(o.snapshot().state,'READY');`,
 'tracked native uncertainty remains global':`
const t=e.begin('SCAN',()=>{},[ref]).ticket;const n=e.beginNative(t,'CONNECT');o.detachAbility(a);const drain=e.drain();
assert.equal(e.nativeFinished(t,n,'UNCERTAIN'),true);assert.equal(await drain,false);assert.equal(o.snapshot().state,'QUARANTINED');`,
 'adapter promise is not proof':`
const snap=(state,restart=false)=>({state,restartRequired:restart,busy:false,catalog:{uncertain:restart,retainedLeases:0,fsOverdue:false}});
assert.equal(await shutdownAdapterCertain({shutdown:async()=>{},snapshot:()=>snap('DEGRADED_QUARANTINE',true)}),false);
assert.equal(await shutdownAdapterCertain({shutdown:async()=>{},snapshot:()=>snap('CLOSED')}),true);
assert.equal(await shutdownAdapterCertain({shutdown:async()=>{throw Error('x')},snapshot:()=>snap('CLOSED')}),false);`
};
for(const [name,body] of Object.entries(cases)){
 const pairs=name==='drain waits actual native completion'?[['IDENTITY_WRITE','WRITE_IDENTITY'],['PAIR','CONNECT'],['ENROLL','CONNECT'],['CHOOSE','SELECT_FOLDER'],['CHOOSE','PERSIST']]:[['SCAN','CONNECT']];
 for(const [kind,effect] of pairs){const r=spawnSync(process.execPath,['--input-type=module','-e',head+body,url,ownerUrl,kind,effect],{encoding:'utf8'});assert.equal(r.status,0,name+' '+kind+' '+effect+' '+r.stderr);console.log('PASS '+name+' '+kind+' '+effect);}
}
