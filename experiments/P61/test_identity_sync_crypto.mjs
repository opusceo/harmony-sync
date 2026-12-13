// Real production NativeIdentity + Node crypto kit shims. This is host equivalence, not native timing evidence.
import { createHash, generateKeyPairSync, randomBytes, sign, verify, createPublicKey, createPrivateKey, X509Certificate } from 'node:crypto';
import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { loadCore } from '../H017-1/host_load.mjs';
const blob=(data)=>({data:new Uint8Array(data)});
const signer=()=>{let key;return {initSync(k){key=k;},signSync(x){return blob(sign('sha256',x.data,{key,dsaEncoding:'der'}));}};};
const asn=(s)=>{const d=new Date(s);return d.getUTCFullYear().toString()+String(d.getUTCMonth()+1).padStart(2,'0')+String(d.getUTCDate()).padStart(2,'0')+String(d.getUTCHours()).padStart(2,'0')+String(d.getUTCMinutes()).padStart(2,'0')+String(d.getUTCSeconds()).padStart(2,'0')+'Z';};
globalThis.__syncCrypto={
 createAsyKeyGenerator(){return {generateKeyPairSync(){const {privateKey,publicKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});return {pubKey:{getEncoded:()=>blob(publicKey.export({format:'der',type:'spki'}))},priKey:{getEncoded:()=>blob(privateKey.export({format:'der',type:'sec1'})),key:privateKey}};},convertPemKeySync(_p,k){return {priKey:createPrivateKey(k)};},convertKeySync(p){return {pubKey:createPublicKey({key:Buffer.from(p.data),format:'der',type:'spki'})};}};},
 createRandom(){return {generateRandomSync(n){return blob(randomBytes(n));}};},
 createMd(){const h=createHash('sha256');return {updateSync(x){h.update(x.data);},digestSync(){return blob(h.digest());}};},
 createSign(){const s=signer();return {initSync(k){s.initSync(k.key??k);},signSync:s.signSync};},
 createVerify(){let key;return {initSync(k){key=k;},verifySync(x,s){return verify('sha256',x.data,key,s.data);}};}
};
globalThis.__syncCert={EncodingFormat:{FORMAT_PEM:0},async createX509Cert(v){const c=new X509Certificate(Buffer.from(v.data));return {getNotBeforeTime:()=>asn(c.validFrom),getNotAfterTime:()=>asn(c.validTo)};}};
const kit={__shim_arkts:`export const util={Base64Helper:class{decodeSync(s){return new Uint8Array(Buffer.from(s,'base64'));}},TextEncoder:class{encodeInto(s){return new TextEncoder().encode(s);}}};`,__shim_cryptoarchitecturekit:`export const cryptoFramework=globalThis.__syncCrypto;`,__shim_devicecertificatekit:`export const cert=globalThis.__syncCert;`,__shim_corefilekit:`export const fileIo={};`};
const N=(await loadCore(['NativeIdentity.ets'],kit)).NativeIdentity;
const times=[];let first;
for(let i=0;i<5;i++){const start=performance.now();const rec=await N.nativeGenerateIdentity(()=>{});times.push(performance.now()-start);const cert=new X509Certificate(rec.certPem);assert.equal(cert.verify(cert.publicKey),true);assert.match(rec.keyPem,/BEGIN EC PRIVATE KEY/);assert.equal(await N.nativeCheckIdentity(rec,()=>{}),'');assert.deepEqual(Buffer.from(await N.nativeCertDigest(rec.certPem,()=>{})),createHash('sha256').update(cert.raw).digest());if(!first)first=rec;else assert.equal(await N.nativeCheckIdentity({certPem:first.certPem,keyPem:rec.keyPem},()=>{}),'IDENTITY_KEY_MISMATCH');}
console.log('Node crypto shims: 5 certificates, matching/mismatched keys and digests PASS');console.log('Host generation milliseconds:',times.map(x=>x.toFixed(2)).join(', '));
