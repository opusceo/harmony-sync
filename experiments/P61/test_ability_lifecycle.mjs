// B1 host-only model: lifecycle races with deterministic deferred operations.
import { mkdtempSync, copyFileSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import assert from 'node:assert/strict';
import { loadCore } from '../H017-1/host_load.mjs';
const d=mkdtempSync(join(tmpdir(),'p61-b1-'));
copyFileSync(resolve('app/core/src/main/ets/ProcessOwner.ets'),join(d,'ProcessOwner.ts'));
writeFileSync(join(d,'IdentityAdmission.ts'),"export class IdentityAdmissionError extends Error {}\n");
writeFileSync(join(d,'OperationEnvelope.ts'),readFileSync(resolve('app/core/src/main/ets/OperationEnvelope.ets'),'utf8').replace(
 "import { AbilityToken, EffectKind, OperationToken, OwnerOperation, ProcessOwner } from './ProcessOwner';", "import type { AbilityToken, EffectKind, OperationToken, OwnerOperation, ProcessOwner } from './ProcessOwner.ts';"));
const src=readFileSync(resolve('app/core/src/main/ets/AbilityLifecycle.ets'),'utf8').replace(
 "import { AbilityToken, ClosingToken, ProcessOwner, getOrCreateProcessOwner } from './ProcessOwner';",
 "import { ProcessOwner, getOrCreateProcessOwner } from './ProcessOwner.ts';\nimport type { AbilityToken, ClosingToken } from './ProcessOwner.ts';").replace(
 "import { EnvelopeTicket, OperationEnvelope } from './OperationEnvelope';", "import { OperationEnvelope } from './OperationEnvelope.ts';\nimport type { EnvelopeTicket } from './OperationEnvelope.ts';");
writeFileSync(join(d,'AbilityLifecycle.ts'),src.replace("from './IdentityStore'", "from './IdentityAdmission.ts'"));
const {processAbilityLifecycle}=await import(pathToFileURL(join(d,'AbilityLifecycle.ts')).href);
const {getOrCreateProcessOwner}=await import(pathToFileURL(join(d,'ProcessOwner.ts')).href);
const gate=()=>{let resolve;const promise=new Promise(r=>resolve=r);return {promise,resolve};};
const turn=()=>new Promise(r=>setImmediate(r));
const init=gate(), close=gate(); let created=0, oldReady=0, newReady=0, closed=0;
let initializationEnvelope,initializationTicket;
const services={initialize:(ticket)=>{initializationTicket=ticket;return init.promise;},shutdown:()=>{closed++;return close.promise;}};
const life=processAbilityLifecycle();
const a=life.attach({create(envelope){initializationEnvelope=envelope;created++;return services;},ready(){oldReady++;}});
life.stageReady(a); await turn(); assert.equal(created,0,'stage alone cannot activate');
life.foreground(a); await turn(); assert.equal(created,1);
assert.ok(initializationEnvelope && initializationTicket && initializationEnvelope.authorized(initializationTicket,'READ_IDENTITY'),'initialization uses borrowed owner ticket');
const b=life.attach({create(){created++;return {initialize:async()=>({ok:true,uncertain:false}),shutdown:async()=>true};},ready(){newReady++;}});
life.stageReady(b); life.foreground(b); life.background(b);
life.detach(a); init.resolve({ok:true,uncertain:false}); await turn();
assert.equal(oldReady,0); assert.equal(closed,1); assert.equal(created,1);
close.resolve(true); await turn(); await turn();
assert.equal(created,1,'background waiting Ability must not activate');
life.foreground(b); await turn(); await turn();
assert.equal(created,2); assert.equal(newReady,1); assert.equal(life.state(),'READY');
life.detach(a); await turn(); assert.equal(life.state(),'READY','stale detach cannot close new service');
assert.equal(life.clientCount(),1,'destroyed client must be removed');
const owner=getOrCreateProcessOwner(); const op=owner.tryBegin(life.ability,'IDENTITY_WRITE').token; assert.ok(op);
assert.equal(owner.end(op,'CERTAIN'),true); assert.equal(life.state(),'CHECKING');
life.operationEnded(); await turn(); await turn(); assert.equal(newReady,2,'completion triggers actual recheck'); assert.equal(life.state(),'READY');
assert.equal(life.requestCheck(a),false,'stale attachment requested check');
assert.equal(life.requestCheck(b),true,'manual check refused');await turn();await turn();assert.equal(newReady,3,'manual check did not run actual initialization');
assert.equal(life.stateFor(a),'CLOSING','old attachment inherited current state');
assert.equal(life.stateFor(b),'READY');owner.quarantine();assert.equal(life.stateFor(b),'QUARANTINED');
console.log('P6.1-B1 lifecycle host checks passed');
const m=await loadCore(['AbilityLifecycle.ets','OperationEnvelope.ets','ProcessOwner.ets','IdentityStore.ets','PeerStore.ets']);
const realLife=m.AbilityLifecycle.processAbilityLifecycle(), realOwner=m.ProcessOwner.getOrCreateProcessOwner();
let reads=0,realReady=0,realIdentity,realPeer;
const idFile={async read(){reads++;return undefined},async write(){throw Error('unexpected write')},async remove(){throw Error('unexpected remove')}};
const peerFile={async read(){reads++;return undefined},async write(){throw Error('unexpected write')},async remove(){throw Error('unexpected remove')}};
const realAttachment=realLife.attach({create(envelope){
  const runner={async run(_effect,work){return {certain:true,ok:true,value:await work()}}};
  realIdentity=new m.IdentityStore.IdentityStore(idFile,async()=>new Uint8Array(32),async()=>'',async()=>({}),{envelope,runner});
  const port={owns:e=>e===envelope,async readPeer(t){assert.equal(envelope.authorized(t,'READ_CONFIG'),true);return {certain:true,ok:true,value:await peerFile.read()}}};
  realPeer=new m.PeerStore.PeerStore(peerFile,async()=>new Uint8Array(32),{envelope,port});
  return {async initialize(ticket){assert.equal(realOwner.snapshot().state,'BUSY');assert.equal((await realIdentity.loadBorrowed(ticket)).state,'EMPTY');assert.equal((await realPeer.loadBorrowed(ticket)).state,'EMPTY');assert.equal(realOwner.snapshot().state,'BUSY');return {ok:true,uncertain:false}},async shutdown(){return true}};
},ready(){realReady++}});
realLife.stageReady(realAttachment);realLife.foreground(realAttachment);await turn();await turn();
assert.equal(reads,2);assert.equal(realReady,1);assert.equal(realLife.state(),'READY');
console.log('PASS INITIALIZE borrows one ticket for actual identity and peer stores with known absence');
