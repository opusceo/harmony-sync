// Exercise production discovery without a network or a device.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import { loadCore } from '../H017-1/host_load.mjs';
const { DeviceId } = await loadCore(['DeviceId.ets']);
const source = readFileSync('app/entry_prod/src/main/ets/model/LocalDiscovery.ets', 'utf8');
const { parseLocalAnnouncement, mergeDiscoveredPeer } = await import(
  'data:text/javascript;base64,' + Buffer.from(stripTypeScriptTypes(source)).toString('base64'));
const sender = '192.0.2.1';
const parse = bytes => parseLocalAnnouncement(Uint8Array.from(bytes), sender);
const id = Array.from({length: 32}, (_, i) => i);
const packet = url => [46,167,217,11,10,32,...id,18,url.length,...Buffer.from(url)];
const valid = packet('tcp://0.0.0.0:22000');
const peer = parse(valid);
assert.equal(peer.deviceId, DeviceId.formatDeviceId(Uint8Array.from(id)));
assert.equal(peer.address, sender);
assert.equal(peer.port, 22000);
for (let i=0; i<valid.length; i++) assert.equal(parse(valid.slice(0,i)), undefined);
for (const bad of [[0,...valid.slice(1)], [...valid,...Array(4096).fill(0)], packet('quic://host:22000'), packet('tcp://host:65536')])
  assert.equal(parse(bad), undefined);
assert.deepEqual(mergeDiscoveredPeer([],peer,peer.deviceId), []);
let peers = [peer];
for (let i=0; i<10; i++) peers = mergeDiscoveredPeer(peers,{...peer,deviceId:String(i)},'');
assert.equal(peers.length,8);
assert.equal(mergeDiscoveredPeer(peers,peers[0],'').length,8);
console.log('Discovery host checks passed');
