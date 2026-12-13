import {readFileSync} from 'node:fs';import assert from 'node:assert/strict';
const entry=readFileSync('app/entry_prod/src/main/ets/entryability/EntryAbility.ets','utf8'),index=readFileSync('app/entry_prod/src/main/ets/pages/Index.ets','utf8');
assert.doesNotMatch(entry,/setOrCreate<IdentityLoad>\('identityLoad'/,'private identity enters LocalStorage');
assert.doesNotMatch(entry,/setOrCreate<PeerLoad>\('peerLoad'/,'PEM peer record enters LocalStorage');
assert.doesNotMatch(index,/@Local private (?:identityLoad: IdentityLoad|peerLoad: PeerLoad)/,'presentation contains raw identity');
for (const key of ['identityStore','peerStore','folderKeeper','operationEnvelope','trustedSyncAdapter']) assert.ok(!new RegExp(`setOrCreate<[^>]+>\\('${key}'`).test(entry),'service in LocalStorage '+key);
assert.ok(index.includes('servicesFor(attachment)'));assert.ok(index.includes('UIUtils.getTarget'));assert.ok(index.includes('ownDeviceId()'));assert.ok(index.includes('pairPeer('));
console.log('PASS presentation excludes raw identity records');
