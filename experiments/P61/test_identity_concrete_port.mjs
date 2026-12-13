// Actual NativeIdentityPort with Node kit shims.
import './test_identity_sync_crypto.mjs';
import { loadCore } from '../H017-1/host_load.mjs';
import assert from 'node:assert/strict';
let files=new Map(),fdText='',accesses=0,failAccess=false;
globalThis.__portFs={OpenMode:{CREATE:1,TRUNC:2,WRITE_ONLY:4},accessSync:p=>{accesses++;if(failAccess)throw Error('read failed');return files.has(p)},readTextSync:p=>files.get(p),
 openSync:p=>{fdText='';return {fd:1,path:p}},writeSync:(_fd,b)=>{fdText=Buffer.from(b).toString();return Buffer.byteLength(fdText)},fsyncSync:()=>{},
 closeSync:f=>files.set(f.path,fdText),renameSync:(a,b)=>{files.set(b,files.get(a));files.delete(a)},unlinkSync:p=>files.delete(p)};
const kit={__shim_arkts:`export const util={Base64Helper:class{decodeSync(s){return new Uint8Array(Buffer.from(s,'base64'));}},TextEncoder:class{encodeInto(s){return new TextEncoder().encode(s);}}};`,__shim_cryptoarchitecturekit:`export const cryptoFramework=globalThis.__syncCrypto;`,__shim_devicecertificatekit:`export const cert=globalThis.__syncCert;`,__shim_corefilekit:`export const fileIo=globalThis.__portFs;`};
const m=await loadCore(['NativeIdentity.ets'],kit),o=m.ProcessOwner.getOrCreateProcessOwner(),a=o.attachAbility();assert.equal(o.checked(o.beginVerification(a)),true);
const env=new m.OperationEnvelope.OperationEnvelope(o,a,()=>{}),port=new m.NativeIdentity.NativeIdentityPort(env,'/identity');
assert.equal(port.owns(env),true);assert.equal(port.readIdentity.length,1);assert.equal(port.writeIdentity.length,2);
const denied=await port.readIdentity({envelopeTicket:'entry'});assert.equal(denied.ok,false);assert.equal(accesses,0,'forged ticket performed I/O');
const forbidden={async read(){throw Error('wrong file')},async write(){throw Error('wrong file')},async remove(){throw Error('wrong file')}};
const store=new m.IdentityStore.IdentityStore(forbidden,async()=>{throw Error('wrong digest')},async()=>{throw Error('wrong check')},async()=>{throw Error('wrong generator')},{envelope:env,runner:{async run(){throw Error('generic callback used')}},port});
assert.equal((await store.load()).state,'EMPTY');
const doOp=async(kind,fn)=>{const ticket=env.begin(kind,()=>{},[port]).ticket;assert.ok(ticket);const result=await fn(ticket);assert.equal(env.finish(ticket,'CERTAIN'),true);if(o.snapshot().state==='CHECKING')assert.equal(o.checked(o.beginVerification(a)),true);return result;};
failAccess=true;const readFail=await doOp('IDENTITY_READ',t=>port.readIdentity(t));assert.equal(readFail.certain,true);assert.equal(readFail.ok,false);failAccess=false;
const gen=await doOp('IDENTITY_WRITE',t=>port.generateIdentity(t));assert.equal(gen.certain,true);assert.equal(gen.ok,true);
const text=JSON.stringify({v:1,...gen.value});const written=await doOp('IDENTITY_WRITE',t=>port.writeIdentity(t,text));assert.equal(written.certain,true);assert.equal(files.get('/identity/identity.json'),text);
const read=await doOp('IDENTITY_READ',t=>port.readIdentity(t));assert.equal(read.certain,true);assert.equal(read.value,text);
const digest=await doOp('IDENTITY_READ',t=>port.digestIdentity(t,gen.value.certPem));assert.equal(digest.certain,true);assert.equal(digest.value.length,32);
const removed=await doOp('IDENTITY_WRITE',t=>port.removeIdentity(t));assert.equal(removed.certain,true);assert.equal(files.has('/identity/identity.json'),false);
const controlled=m.NativeIdentity.createNativeIdentityStore(env,'/identity');
assert.equal((await controlled.load()).state,'EMPTY');
assert.equal((await controlled.ensure()).state,'READY');assert.equal(files.has('/identity/identity.json'),true);
if(o.snapshot().state==='CHECKING')assert.equal(o.checked(o.beginVerification(a)),true);
assert.equal((await controlled.load()).state,'READY');
await controlled.clear();
if(o.snapshot().state==='CHECKING')assert.equal(o.checked(o.beginVerification(a)),true);
assert.equal((await controlled.load()).state,'EMPTY');
const originalCert=globalThis.__syncCert.createX509Cert;globalThis.__syncCert.createX509Cert=async()=>undefined;
const missing=await doOp('IDENTITY_READ',t=>port.verifyIdentity(t,gen.value));assert.equal(missing.ok,true);assert.equal(missing.value,'IDENTITY_INVALID');
globalThis.__syncCert.createX509Cert=originalCert;
console.log('NativeIdentityPort host: controlled full identity cycle; missing certificate rejected PASS');
