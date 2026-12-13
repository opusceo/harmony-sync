// Real stores, envelope, ConfigProvider and NativeEnroll with instrumented platform boundaries.
import './test_identity_sync_crypto.mjs';
import { loadCore } from '../H017-1/host_load.mjs';
import assert from 'node:assert/strict';
const scenario=process.argv[2]??'success';let files=new Map(),tmp='',steps=[],remote,clock=0,release,started;
const seen=new Promise(r=>started=r), gate=new Promise(r=>release=r);
globalThis.__enrollFs={OpenMode:{CREATE:1,TRUNC:2,WRITE_ONLY:4},accessSync:p=>files.has(p),readTextSync:p=>files.get(p),openSync:p=>({fd:1,path:p}),writeSync:(_f,b)=>{tmp=Buffer.from(b).toString();return Buffer.byteLength(tmp)},fsyncSync:()=>{},closeSync:f=>files.set(f.path,tmp),renameSync:(a,b)=>{files.set(b,files.get(a));files.delete(a)},unlinkSync:p=>files.delete(p)};
globalThis.__enrollSocket={Protocol:{TLSv13:1},constructTLSSocketInstance(){steps.push('construct');return {async bind(){steps.push('bind');if(scenario==='cancel'||scenario==='late'||scenario==='timeout'){started();await gate;}},async connect(){steps.push('connect');if(scenario==='refused')throw Error('connection refused')},async getRemoteCertificate(){steps.push('remote');return scenario==='invalid'?undefined:{data:remote,encodingFormat:9}},async close(){steps.push('close');if(scenario==='closelate')clock=9000;if(scenario==='close')throw Error('close failed')}}}};
const original=globalThis.__syncCert.createX509Cert;globalThis.__syncCert.createX509Cert=async x=>x.encodingFormat===9?{getEncoded:async()=>{steps.push('der');return {data:remote}}}:original(x);
const kit={__shim_networkkit:'export const socket=globalThis.__enrollSocket;',__shim_basicserviceskit:`export const systemDateTime={TimeType:{STARTUP:0},getUptime:()=>globalThis.__enrollClock()*1000000};`,__shim_arkts:`export const util={Base64Helper:class{decodeSync(s){return new Uint8Array(Buffer.from(s,'base64'));}},TextEncoder:class{encodeInto(s){return new TextEncoder().encode(s);}}};`,__shim_cryptoarchitecturekit:'export const cryptoFramework=globalThis.__syncCrypto;',__shim_devicecertificatekit:'export const cert=globalThis.__syncCert;',__shim_corefilekit:'export const fileIo=globalThis.__enrollFs;'};
globalThis.__enrollClock=()=>clock;
const m=await loadCore(['NativeIdentity.ets','ConfigProvider.ets'],kit,['SyncSession']);const owner=m.ProcessOwner.getOrCreateProcessOwner(),a=owner.attachAbility();assert.equal(owner.checked(owner.beginVerification(a)),true);const env=new m.OperationEnvelope.OperationEnvelope(owner,a,()=>{});
const ids=m.NativeIdentity.createNativeIdentityStore(env,'/identity'),peers=m.NativeIdentity.createNativePeerStore(env,'/peer');await ids.ensure();assert.equal(owner.checked(owner.beginVerification(a)),true);
const foreign=await m.NativeIdentity.nativeGenerateIdentity(()=>{});remote=m.NativeIdentity.pemToDer(foreign.certPem);const digest=await m.NativeIdentity.nativeCertDigest(foreign.certPem,()=>{});const id=scenario==='self'?m.DeviceId.formatDeviceId((await ids.load()).identity.digest):m.DeviceId.formatDeviceId(digest);const forbidden=()=>{throw Error('generic fetch used')};
if(scenario==='enroll'||scenario==='self'){await peers.pair({deviceId:id,address:'host',port:22000,folder:'folder',name:'peer',certPem:''});assert.equal(owner.checked(owner.beginVerification(a)),true);}
const originalTimeout=globalThis.setTimeout;if(scenario==='timeout')globalThis.setTimeout=(fn)=>originalTimeout(()=>{clock=9000;fn()},0);
const pending=(scenario==='enroll'||scenario==='self')?m.ConfigProvider.enrollPeer(ids,peers,forbidden,env):m.ConfigProvider.pairPeer(ids,peers,forbidden,id,'host',22000,'folder','peer',env);
if(scenario==='cancel'||scenario==='late'||scenario==='timeout'){
 await seen;await assert.rejects(ids.clear(),/BUSY/);await assert.rejects(peers.clear(),/BUSY/);
 if(scenario==='timeout'){await assert.rejects(pending,/IDENTITY_UNCERTAIN/);release();await new Promise(r=>setImmediate(r));globalThis.setTimeout=originalTimeout;}
 else if(scenario==='cancel'){const closing=owner.detachAbility(a);assert.ok(closing);const next=owner.attachAbility();assert.equal(owner.beginVerification(next),undefined);const drain=env.drain();release();await assert.rejects(pending,/IDENTITY_UNCERTAIN/);assert.equal(await drain,false);assert.equal(owner.finishClosing(closing),false);}
 else {clock=9000;release();await assert.rejects(pending,/IDENTITY_UNCERTAIN/);}
 assert.equal(steps.includes('connect'),false);assert.equal(owner.snapshot().state,'QUARANTINED');assert.ok(env.retainedCount()>=3);
} else if(scenario==='self'){assert.deepEqual(await pending,{code:'SELF_PAIRING',enrolled:false});assert.equal(steps.length,0);}
else if(scenario==='closelate'){await assert.rejects(pending,/ENROLL_TIMEOUT/);assert.equal(owner.snapshot().state,'CHECKING');assert.equal(env.retainedCount(),0);}
else if(scenario==='close'||scenario==='invalid'||scenario==='refused'){
 await assert.rejects(pending,/IDENTITY_UNCERTAIN/);assert.equal(owner.snapshot().state,'QUARANTINED');assert.ok(env.retainedCount()>=3);
} else {
 assert.deepEqual(await pending,{code:'',enrolled:true});assert.deepEqual(steps,['construct','bind','connect','remote','der','close']);const init=env.begin('INITIALIZE',()=>{},[peers]).ticket;assert.ok(init);assert.equal((await peers.loadBorrowed(init)).peer.certPem,foreign.certPem);assert.equal(env.finish(init,'CERTAIN'),true);assert.equal(owner.snapshot().state,'CHECKING');assert.equal(owner.checked(owner.beginVerification(a)),true);assert.equal((await peers.load()).peer.certPem,foreign.certPem);
}
console.log('protected actual enrollment',scenario,'PASS');
