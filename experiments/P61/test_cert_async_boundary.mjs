// Actual IdentityStore and NativeIdentity with instrumented certificate kit; not native platform proof.
import { loadCore } from '../H017-1/host_load.mjs';
import assert from 'node:assert/strict';
const gate=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b});return {promise,resolve,reject};};
const tick=()=>new Promise(r=>setImmediate(r));
const rec={v:1,certPem:'-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----',keyPem:'test'};
async function setup(){
 let started=false,cryptoCalls=0;const g=gate();
 globalThis.__p61Cert={EncodingFormat:{FORMAT_PEM:0},createX509Cert(){started=true;return g.promise;}};
 globalThis.__p61Crypto=new Proxy({}, {get(){cryptoCalls++;throw Error('unexpected crypto');}});
 const shims={__shim_arkts:`export const util={TextEncoder:class{encodeInto(s){return new TextEncoder().encode(s);}},Base64Helper:class{decodeSync(s){return new Uint8Array(Buffer.from(s,'base64'));}}};`,__shim_cryptoarchitecturekit:`export const cryptoFramework=globalThis.__p61Crypto;`,__shim_devicecertificatekit:`export const cert=globalThis.__p61Cert;`,__shim_corefilekit:`export const fileIo={accessSync:()=>true,readTextSync:()=>globalThis.__p61Record};`};
 const m=await loadCore(['IdentityStore.ets','NativeIdentity.ets','OperationEnvelope.ets','ProcessOwner.ets'],shims);
 const owner=m.ProcessOwner.getOrCreateProcessOwner(),ability=owner.attachAbility();assert.equal(owner.checked(owner.beginVerification(ability)),true);
 const env=new m.OperationEnvelope.OperationEnvelope(owner,ability,()=>{});
 globalThis.__p61Record=JSON.stringify(rec);
 const store=m.NativeIdentity.createNativeIdentityStore(env,'/identity');
 return {store,owner,ability,env,g,started:()=>started,cryptoCalls:()=>cryptoCalls};
}
{
 const x=await setup();const p=x.store.load();while(!x.started())await tick();const close=x.owner.detachAbility(x.ability);assert.ok(close);let ended=false;const drain=x.env.drain().then(v=>{ended=true;return v});await tick();assert.equal(ended,false);
 x.g.resolve({});await assert.rejects(p);assert.equal(await drain,true);assert.equal(x.cryptoCalls(),0);assert.equal(x.owner.finishClosing(close),true);
 console.log('PASS cancellation awaits certificate completion and prevents subsequent crypto');
}
{
 const x=await setup();const p=x.store.load();while(!x.started())await tick();x.g.reject(Error('native failure'));await assert.rejects(p,/IDENTITY_UNCERTAIN/);assert.equal(x.owner.snapshot().state,'QUARANTINED');assert.equal(x.env.retainedCount(),1);assert.equal(x.cryptoCalls(),0);
 console.log('PASS certificate native failure propagates uncertainty');
}
{
 const x=await setup();const p=x.store.load();while(!x.started())await tick();const t=x.env.ticket,n=x.env.calls[0];assert.ok(t&&n);assert.equal(x.env.nativeFinished(t,n,'UNCERTAIN'),true);assert.equal(await x.env.drain(),false);x.g.resolve({});await assert.rejects(p,/IDENTITY_UNCERTAIN/);assert.equal(x.env.retainedCount(),1);assert.equal(x.cryptoCalls(),0);assert.equal(x.owner.snapshot().state,'QUARANTINED');
 console.log('PASS late certificate completion does not restore authorization');
}
