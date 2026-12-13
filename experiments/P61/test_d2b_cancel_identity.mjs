// Real AbilityLifecycle, IdentityStore and NativeIdentityPort; platform certificate parser is a controlled host seam.
import {loadCore} from '../H017-1/host_load.mjs';import assert from 'node:assert/strict';
let resolve,started=false;const certGate=new Promise(r=>resolve=r);const tick=()=>new Promise(r=>setImmediate(r));
globalThis.__d2bCert={EncodingFormat:{FORMAT_PEM:0},createX509Cert(){started=true;return certGate}};
globalThis.__d2bPresent=true;
globalThis.__d2bRecord=JSON.stringify({v:1,certPem:'-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----',keyPem:'test'});
const shims={__shim_arkts:`export const util={TextEncoder:class{encodeInto(s){return new TextEncoder().encode(s);}},Base64Helper:class{decodeSync(s){return new Uint8Array(Buffer.from(s,'base64'));}}};`,__shim_cryptoarchitecturekit:`export const cryptoFramework={};`,__shim_devicecertificatekit:`export const cert=globalThis.__d2bCert;`,__shim_corefilekit:`export const fileIo={accessSync:()=>globalThis.__d2bPresent,readTextSync:()=>globalThis.__d2bRecord};`};
const m=await loadCore(['AbilityLifecycle.ets','IdentityStore.ets','NativeIdentity.ets','OperationEnvelope.ets','ProcessOwner.ets'],shims);
const life=m.AbilityLifecycle.processAbilityLifecycle();let checks=0,ready=0;
const attachment=life.attach({create(env){const store=m.NativeIdentity.createNativeIdentityStore(env,'/identity');return {async initialize(ticket){checks++;await store.loadBorrowed(ticket);return {ok:true,uncertain:false}},async shutdown(){return true}}},ready(){ready++}});
life.stageReady(attachment);life.foreground(attachment);while(!started)await tick();life.background(attachment);resolve({});await tick();await tick();
assert.equal(life.state(),'CHECKING','confirmed cancellation caused quarantine');globalThis.__d2bPresent=false;life.foreground(attachment);await tick();await tick();assert.equal(checks,2,'fresh check did not start');assert.equal(ready,1);assert.equal(life.state(),'READY');
console.log('PASS cancellation of real identity initialization allows new epoch');
