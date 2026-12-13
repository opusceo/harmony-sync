// P6.1-A.1: each scenario runs in a fresh process against the supplied source.
import { mkdtempSync, copyFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';
const dir = mkdtempSync(join(tmpdir(), 'p61-a1-'));
copyFileSync(process.env.P61_OWNER_SOURCE ?? resolve('app/core/src/main/ets/ProcessOwner.ets'), join(dir, 'ProcessOwner.ts'));
const url = pathToFileURL(join(dir, 'ProcessOwner.ts')).href;
const setup = `import assert from 'node:assert/strict'; const {getOrCreateProcessOwner}=await import(process.argv[1]);
const o=getOrCreateProcessOwner(); const a=o.attachAbility();
const beginCheck=(x)=>typeof o.beginVerification==='function'?o.beginVerification(x):x;
const ready=(x)=>o.checked(beginCheck(x));`;
const scenarios = {
  'A-M01 stale verification after foreground': `
const old=beginCheck(a); o.onBackground(a,'UNKNOWN'); o.onForeground(a);
assert.equal(o.checked(old),false,'stale check must not authorize new foreground epoch');
assert.equal(o.snapshot().state,'CHECKING'); const fresh=beginCheck(a); assert.equal(o.checked(fresh),true); assert.equal(o.checked(fresh),false);`,
  'A-M02 stale teardown generation': `
assert.equal(ready(a),true); const old=o.detachAbility(a); const b=o.attachAbility();
assert.ok(old); assert.equal(o.finishClosing(old),true); assert.equal(ready(b),true);
const now=o.detachAbility(b); const c=o.attachAbility(); assert.ok(now);
assert.equal(o.finishClosing(old),false,'old teardown must not close new generation');
assert.equal(o.finishClosing({closingToken:'closing'}),false,'forged closing token');
assert.equal(o.tryBegin(c,'SCAN').code,'ABILITY_INACTIVE'); assert.equal(o.finishClosing(now),true);`,
  'A-M03 status cannot persist': `
assert.equal(ready(a),true); const op=o.tryBegin(a,'STATUS').token; assert.ok(op);
assert.equal(o.check(op,'READ_STATUS'),true); assert.equal(o.check(op,'PERSIST'),false,'status cannot persist');
assert.equal(o.check(op,'WRITE_IDENTITY'),false); assert.equal(o.check(op,'UNKNOWN'),false);
assert.equal(o.end(op,'CERTAIN'),true);`,
  'A-M04 mutation invalidates checks': `
assert.equal(ready(a),true); const op=o.tryBegin(a,'IDENTITY_WRITE').token; assert.ok(op);
assert.equal(o.check(op,'WRITE_IDENTITY'),true); assert.equal(o.end(op,'CERTAIN'),true);
assert.equal(o.tryBegin(a,'BACKUP').code,'CHECKING','mutation requires a fresh check');
assert.equal(ready(a),true); assert.ok(o.tryBegin(a,'BACKUP').token);`,
};
let failed=0;
for(const [name,body] of Object.entries(scenarios)) {
 const r=spawnSync(process.execPath,['--input-type=module','-e',setup+body,url],{encoding:'utf8'});
 if(r.status===0) console.log('PASS '+name); else {failed++; console.log('FAIL '+name+' :: '+(r.stderr.match(/AssertionError[^\n]*/)?.[0] ?? r.stderr.split('\n').slice(-3).join(' ')));}
}
console.log(`P6.1-A.1: passed=${Object.keys(scenarios).length-failed} failed=${failed}`);
process.exit(failed?1:0);
