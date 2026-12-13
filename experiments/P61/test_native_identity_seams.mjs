// Real NativeIdentity with instrumented host kit seams: no native platform claims.
import { loadCore } from '../H017-1/host_load.mjs';
import assert from 'node:assert/strict';
const gate=()=>{let resolve;const promise=new Promise(r=>resolve=r);return {promise,resolve};};
let h={};globalThis.__identityHost=()=>h;
const kit={
 __shim_arkts:`export const util={Base64Helper:class{decodeSync(s){return new Uint8Array(Buffer.from(s,'base64'));}},TextEncoder:class{encodeInto(s){return new TextEncoder().encode(s);}}};`,
 __shim_cryptoarchitecturekit:`export const cryptoFramework=new Proxy({}, {get(_t,k){return globalThis.__identityHost().crypto[k];}});`,
 __shim_devicecertificatekit:`export const cert=new Proxy({}, {get(_t,k){return globalThis.__identityHost().cert[k];}});`,
 __shim_corefilekit:`export const fileIo=new Proxy({}, {get(_t,k){return globalThis.__identityHost().io[k];}});`,
};
const M=await loadCore(['NativeIdentity.ets'],kit);const N=M.NativeIdentity;const {IdentityAdmissionError,IdentityUncertainError}=M.IdentityStore;
const pem='-----BEGIN CERTIFICATE-----\n'+Buffer.concat([Buffer.from([0x30]),Buffer.alloc(63)]).toString('base64')+'\n-----END CERTIFICATE-----';
let valid=true;const checkpoint=()=>{if(!valid)throw new IdentityAdmissionError('OWNER_CANCELLED');};
{
 let next=0;h={crypto:{createMd:()=>({updateSync:()=>{valid=false;},digestSync:()=>{next++;return {data:new Uint8Array(32)};}})}};
 await assert.rejects(N.nativeCertDigest(pem,checkpoint),IdentityAdmissionError);assert.equal(next,0);valid=true;
}
{
 let encoded=0;h={crypto:{createAsyKeyGenerator:()=>({generateKeyPairSync:()=>{valid=false;return {pubKey:{getEncoded(){encoded++;return {data:new Uint8Array()}}},priKey:{getEncoded(){encoded++;return {data:new Uint8Array()}}}};}})}};
 await assert.rejects(N.nativeGenerateIdentity(checkpoint),IdentityAdmissionError);assert.equal(encoded,0);valid=true;
}
{
 const g=gate();h={cert:{EncodingFormat:{FORMAT_PEM:0},createX509Cert:()=>g.promise}};
 const p=N.nativeCheckIdentity({certPem:pem,keyPem:'x'},checkpoint);valid=false;g.resolve({});await assert.rejects(p,IdentityAdmissionError);valid=true;
}
{
 let closes=0,writes=0,n=0;h={io:{OpenMode:{CREATE:1,TRUNC:2,WRITE_ONLY:4},openSync:()=>({fd:5}),writeSync:()=>{writes++;return 1},fsyncSync:()=>{},closeSync:()=>{closes++},renameSync:()=>{}}};
 const f=new N.NativeTextFile('/tmp','x');await assert.rejects(f.write('a',()=>{if(++n===2)throw new IdentityAdmissionError('cancel');}),IdentityUncertainError);
 assert.equal(writes,0);assert.equal(closes,1);
}
{
 h={crypto:{createMd:()=>({updateSync:()=>{throw Error('platform')},digestSync:()=>({data:new Uint8Array(32)})})}};
 await assert.rejects(N.nativeCertDigest(pem,checkpoint),IdentityUncertainError);
}
{
 const runner=new N.NativeIdentityEffectRunner();let calls=0;
 for(const kind of ['READ_IDENTITY','WRITE_IDENTITY','DELETE_IDENTITY','VERIFY_IDENTITY','DIGEST_IDENTITY','GENERATE_IDENTITY']) { const result=await runner.run(kind,async()=>42);assert.equal(result.certain,false,'generic work must not be certified for '+kind); }
 const unsupported=await runner.run('PUBLISH',async()=>{calls++;});assert.equal(unsupported.certain,true);assert.equal(unsupported.ok,false);assert.equal(calls,0);
 h={io:{accessSync:()=>true,readTextSync:()=>{calls++;return 'record';}}};const f=new N.NativeTextFile('/tmp','x');
 const read=await runner.run('READ_IDENTITY',()=>f.read());assert.equal(read.certain,false);assert.equal(read.value,'record');
 h={io:{accessSync:()=>{throw Error('read');}}};const fail=await runner.run('READ_IDENTITY',()=>f.read());assert.equal(fail.certain,false);assert.equal(fail.ok,false);
 const write=await runner.run('WRITE_IDENTITY',async()=>{throw new IdentityUncertainError();});assert.equal(write.certain,false);
 const crypto=await runner.run('DIGEST_IDENTITY',async()=>new Uint8Array(32));assert.equal(crypto.certain,false);assert.equal(crypto.ok,true);
 const failedCrypto=await runner.run('GENERATE_IDENTITY',async()=>{throw Error('platform')});assert.equal(failedCrypto.certain,false);assert.equal(failedCrypto.ok,false);
}
{
 // Real store + real NativeTextFile + actual runner: unknown crypto completion quarantines even on success.
 h={io:{accessSync:()=>true,readTextSync:()=>JSON.stringify({v:1,certPem:pem,keyPem:'x'})}};
 const owner=M.ProcessOwner.getOrCreateProcessOwner(),ability=owner.attachAbility();assert.equal(owner.checked(owner.beginVerification(ability)),true);
 const env=new M.OperationEnvelope.OperationEnvelope(owner,ability,()=>{});const runner=new N.NativeIdentityEffectRunner();
 const f=new N.NativeTextFile('/tmp','x');const store=new M.IdentityStore.IdentityStore(f,async()=>new Uint8Array(32),async()=>'',async()=>({certPem:pem,keyPem:'x'}),{envelope:env,runner});
 await assert.rejects(store.load(),IdentityUncertainError);assert.equal(owner.snapshot().state,'QUARANTINED');assert.equal(env.retainedCount(),1);
}
console.log('NativeIdentity instrumented host seams and runner: 7 groups passed');
