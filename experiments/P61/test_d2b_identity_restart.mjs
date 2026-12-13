// Real IdentityStore and NativeIdentityPort, Node crypto/file seams; separate processes preserve one damaged record.
import './test_identity_sync_crypto.mjs';
import {loadCore} from '../H017-1/host_load.mjs';import {mkdtempSync,writeFileSync,readFileSync} from 'node:fs';import {tmpdir} from 'node:os';import {join} from 'node:path';import {spawnSync} from 'node:child_process';import assert from 'node:assert/strict';
const kit={__shim_arkts:`export const util={Base64Helper:class{decodeSync(s){return new Uint8Array(Buffer.from(s,'base64'));}},TextEncoder:class{encodeInto(s){return new TextEncoder().encode(s);}}};`,__shim_cryptoarchitecturekit:'export const cryptoFramework=globalThis.__syncCrypto;',__shim_devicecertificatekit:'export const cert=globalThis.__syncCert;',__shim_corefilekit:`import fs from 'node:fs';export const fileIo={accessSync:fs.existsSync,readTextSync:p=>fs.readFileSync(p,'utf8')};`};
const m=await loadCore(['NativeIdentity.ets','OperationEnvelope.ets','ProcessOwner.ets'],kit);
if(process.argv[2]==='child'){
 const dir=process.argv[3],scenario=process.argv[4],owner=m.ProcessOwner.getOrCreateProcessOwner(),a=owner.attachAbility();assert.equal(owner.checked(owner.beginVerification(a)),true);
 const env=new m.OperationEnvelope.OperationEnvelope(owner,a,()=>{}),store=m.NativeIdentity.createNativeIdentityStore(env,dir),before=readFileSync(join(dir,'identity.json'),'utf8');
 if(scenario==='bad-cert'){await assert.rejects(store.load(),/IDENTITY_UNCERTAIN/);assert.equal(owner.snapshot().state,'QUARANTINED');}
 else {const r=await store.load();assert.equal(r.state,'CORRUPT');assert.equal(r.reason,'IDENTITY_KEY_MISMATCH');const ensured=await store.ensure();assert.equal(ensured.state,'CORRUPT');assert.notEqual(owner.snapshot().state,'QUARANTINED');}
 assert.equal(readFileSync(join(dir,'identity.json'),'utf8'),before);console.log('PASS',scenario);process.exit(0);
}
const first=await m.NativeIdentity.nativeGenerateIdentity(()=>{}),second=await m.NativeIdentity.nativeGenerateIdentity(()=>{}),dir=mkdtempSync(join(tmpdir(),'d2b-id-'));
for(const [scenario,record] of [['bad-cert',{v:1,certPem:'-----BEGIN CERTIFICATE-----\nbad\n-----END CERTIFICATE-----',keyPem:first.keyPem}],['wrong-key',{v:1,certPem:first.certPem,keyPem:second.keyPem}]]){
 writeFileSync(join(dir,'identity.json'),JSON.stringify(record),{mode:0o600});const before=readFileSync(join(dir,'identity.json'),'utf8');
 for(let i=0;i<2;i++){const r=spawnSync(process.execPath,[new URL(import.meta.url).pathname,'child',dir,scenario],{encoding:'utf8'});assert.equal(r.status,0,scenario+' restart '+i+' '+r.stderr);assert.equal(readFileSync(join(dir,'identity.json'),'utf8'),before);}
 console.log('PASS same damaged record across two processes:',scenario);
}
