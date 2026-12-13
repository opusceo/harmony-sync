// Exhaustive host check of the independently specified P6.1-A.1 effect allowlist.
import { mkdtempSync, copyFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
const dir=mkdtempSync(join(tmpdir(),'p61-matrix-'));
copyFileSync(resolve('app/core/src/main/ets/ProcessOwner.ets'),join(dir,'ProcessOwner.ts'));
const url=pathToFileURL(join(dir,'ProcessOwner.ts')).href;
const matrix={
 INITIALIZE:['READ_HISTORY','OPEN_CATALOG','READ_STATUS','READ_IDENTITY','VERIFY_IDENTITY','DIGEST_IDENTITY','READ_CONFIG'], STATUS:['READ_STATUS','CHECK_GRANT'], VERIFY_GRANT:['READ_STATUS','CHECK_GRANT','ACTIVATE'],
 PEER_READ:['READ_CONFIG','DIGEST_IDENTITY'], IDENTITY_READ:['READ_IDENTITY','VERIFY_IDENTITY','DIGEST_IDENTITY'],
 IDENTITY_WRITE:['READ_CONFIG','READ_IDENTITY','VERIFY_IDENTITY','DIGEST_IDENTITY','GENERATE_IDENTITY','WRITE_IDENTITY','DELETE_IDENTITY'], PAIR:['READ_CONFIG','READ_IDENTITY','VERIFY_IDENTITY','DIGEST_IDENTITY','CONNECT','WRITE_PEER'],
 ENROLL:['READ_CONFIG','READ_IDENTITY','VERIFY_IDENTITY','DIGEST_IDENTITY','CONNECT','WRITE_PEER'], REMOVE_PEER:['DELETE_PEER'], SCAN:['READ_CONFIG','READ_IDENTITY','VERIFY_IDENTITY','DIGEST_IDENTITY','CONNECT'],
 BACKUP:['READ_CONFIG','READ_IDENTITY','VERIFY_IDENTITY','DIGEST_IDENTITY','READ_STATUS','CHECK_GRANT','ACTIVATE','CONNECT','PUBLISH'],
 CHOOSE:['READ_STATUS','CHECK_GRANT','SELECT_FOLDER','WRITE_TRACKED','PERSIST'],
 FORGET_KNOWN:['READ_STATUS','CHECK_GRANT','REVOKE','WRITE_TRACKED'],
 FORGET_CURRENT:['READ_STATUS','CHECK_GRANT','REVOKE','WRITE_TRACKED']
};
const effects=[...new Set(Object.values(matrix).flat()),'UNKNOWN'];
for(const [kind,allowed] of Object.entries(matrix)){
 const source=`import assert from 'node:assert/strict'; const {getOrCreateProcessOwner}=await import(process.argv[1]);
 const o=getOrCreateProcessOwner(),a=o.attachAbility(); assert.equal(o.checked(o.beginVerification(a)),true);
 const t=o.tryBegin(a,process.argv[2]).token; assert.ok(t); const allowed=JSON.parse(process.argv[3]),effects=JSON.parse(process.argv[4]);
 for(const e of effects) assert.equal(o.check(t,e),allowed.includes(e),process.argv[2]+' '+e);
 assert.equal(o.requestCancel(t),true); for(const e of effects) assert.equal(o.check(t,e),false);
 assert.equal(o.end(t,'CERTAIN'),true); assert.equal(o.end(t,'CERTAIN'),false);
 const mutations=['IDENTITY_WRITE','PAIR','ENROLL','REMOVE_PEER','CHOOSE','FORGET_KNOWN','FORGET_CURRENT'];
 assert.equal(o.snapshot().state,mutations.includes(process.argv[2])?'CHECKING':'READY');`;
 const r=spawnSync(process.execPath,['--input-type=module','-e',source,url,kind,JSON.stringify(allowed),JSON.stringify(effects)],{encoding:'utf8'});
 assert.equal(r.status,0,kind+' '+r.stderr);
}
console.log(`P6.1-A.1 effect matrix: ${Object.keys(matrix).length} operations passed`);
