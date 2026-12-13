// Independent-process host checks of closing, initialization and quarantine failure paths.
import { mkdtempSync, copyFileSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join,resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
const d=mkdtempSync(join(tmpdir(),'p61-b1-fail-'));
copyFileSync(resolve('app/core/src/main/ets/ProcessOwner.ets'),join(d,'ProcessOwner.ts'));
writeFileSync(join(d,'IdentityAdmission.ts'),"export class IdentityAdmissionError extends Error {}\n");
writeFileSync(join(d,'OperationEnvelope.ts'),readFileSync(resolve('app/core/src/main/ets/OperationEnvelope.ets'),'utf8').replace(
 "import { AbilityToken, EffectKind, OperationToken, OwnerOperation, ProcessOwner } from './ProcessOwner';", "import type { AbilityToken, EffectKind, OperationToken, OwnerOperation, ProcessOwner } from './ProcessOwner.ts';"));
writeFileSync(join(d,'AbilityLifecycle.ts'),readFileSync(resolve('app/core/src/main/ets/AbilityLifecycle.ets'),'utf8').replace(
 "import { AbilityToken, ClosingToken, ProcessOwner, getOrCreateProcessOwner } from './ProcessOwner';",
 "import { ProcessOwner, getOrCreateProcessOwner } from './ProcessOwner.ts';\nimport type { AbilityToken, ClosingToken } from './ProcessOwner.ts';").replace(
 "import { EnvelopeTicket, OperationEnvelope } from './OperationEnvelope';", "import { OperationEnvelope } from './OperationEnvelope.ts';\nimport type { EnvelopeTicket } from './OperationEnvelope.ts';").replace("from './IdentityStore'", "from './IdentityAdmission.ts'"));
const url=pathToFileURL(join(d,'AbilityLifecycle.ts')).href;
const header=`import assert from 'node:assert/strict';const {processAbilityLifecycle}=await import(process.argv[1]);
const life=processAbilityLifecycle(),turn=()=>new Promise(r=>setImmediate(r)); let calls=0,stops=0,ready=0;
const attach=(svc)=>{const a=life.attach({create(){calls++;return svc;},ready(){ready++;}});life.stageReady(a);life.foreground(a);return a;};`;
const cases={
 'uncertain shutdown blocks takeover':`const a=attach({initialize:async()=>({ok:true,uncertain:false}),shutdown:async()=>{stops++;return false;}});await turn();await turn();assert.equal(ready,1);life.detach(a);await turn();await turn();assert.equal(stops,1);assert.equal(life.state(),'QUARANTINED');assert.equal(life.retainedCount(),1);assert.equal(life.clientCount(),0);attach({initialize:async()=>({ok:true,uncertain:false}),shutdown:async()=>true});await turn();assert.equal(calls,1);`,
 'uncertain initialization still permits teardown':`const a=attach({initialize:async()=>({ok:false,uncertain:true}),shutdown:async()=>{stops++;return true;}});await turn();await turn();assert.equal(life.state(),'QUARANTINED');assert.equal(ready,0);life.detach(a);await turn();await turn();assert.equal(stops,1);assert.equal(life.state(),'QUARANTINED');`,
 'manual retry after confirmed failure':`let attempts=0;const a=attach({initialize:async()=>({ok:++attempts>1,uncertain:false}),shutdown:async()=>true});await turn();await turn();assert.equal(life.state(),'CHECKING');assert.equal(attempts,1);assert.equal(life.requestCheck(a),true);await turn();await turn();assert.equal(attempts,2);assert.equal(ready,1);assert.equal(life.state(),'READY');`,
 'manual retry rejects active or quarantined work':`let resolve;const first=new Promise(r=>resolve=r);const a=attach({initialize:()=>first,shutdown:async()=>true});await turn();assert.equal(life.requestCheck(a),false);resolve({ok:false,uncertain:true});await turn();await turn();assert.equal(life.state(),'QUARANTINED');assert.equal(life.requestCheck(a),false);`,
 'certain initialization failure is not quarantine':`attach({initialize:async()=>({ok:false,uncertain:false}),shutdown:async()=>true});await turn();await turn();assert.equal(life.state(),'CHECKING');assert.equal(ready,0);assert.equal(calls,1);`,
 'late init after background needs new verification':`let resolve;const first=new Promise(r=>resolve=r);let checks=0;const a=attach({initialize:()=>++checks===1?first:Promise.resolve({ok:true,uncertain:false}),shutdown:async()=>true});await turn();life.background(a);life.foreground(a);resolve({ok:true,uncertain:false});await turn();await turn();assert.equal(checks,2);assert.equal(ready,1);assert.equal(life.state(),'READY');`
};
for(const [name,body] of Object.entries(cases)){const r=spawnSync(process.execPath,['--input-type=module','-e',header+body,url],{encoding:'utf8'});assert.equal(r.status,0,name+' '+r.stderr);console.log('PASS '+name);}
