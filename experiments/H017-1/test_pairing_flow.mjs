// Host checks of pairPeer/enrollPeer (ConfigProvider.ets) over the production stores with a fake certificate fetch.
// usage: node experiments/H017-1/test_pairing_flow.mjs
import { createHash, generateKeyPairSync, sign, createPrivateKey, createPublicKey, X509Certificate, randomBytes } from 'node:crypto';
import { loadCore } from './host_load.mjs';
const M = await loadCore(['ConfigProvider.ets', 'X509Builder.ets'], {__shim_networkkit:'export const socket={};', __shim_devicecertificatekit:'export const cert={};', __shim_basicserviceskit:'export const systemDateTime={};'}, ['SyncSession']);
const { pairPeer, enrollPeer, composeConfig } = M.ConfigProvider; const { IdentityStore } = M.IdentityStore; const { PeerStore } = M.PeerStore;
const { buildCertificate, pem } = M.X509Builder; const { formatDeviceId } = M.DeviceId;
let passed = 0; const failures = [];
const ok = (c, l) => { if (c) passed++; else failures.push(l); };
const derOf = (p) => Buffer.from(p.replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, ''), 'base64');
const digestSeam = async (p) => new Uint8Array(createHash('sha256').update(derOf(p)).digest());
function memFile() { const f = { text: undefined, writes: 0, async read() { return f.text; }, async write(t) { f.text = t; f.writes++; }, async remove() { f.text = undefined; } }; return f; }
async function realRecord() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' }); const now = Date.now();
  const der = await buildCertificate({ name: 'syncthing', spki: new Uint8Array(publicKey.export({ type: 'spki', format: 'der' })), serial: new Uint8Array(randomBytes(16)), notBeforeMs: now - 86400000, notAfterMs: now + 7 * 365 * 86400000 },
    async (tbs) => new Uint8Array(sign('sha256', tbs, { key: privateKey, dsaEncoding: 'der' })));
  return { certPem: pem('CERTIFICATE', der), keyPem: privateKey.export({ type: 'sec1', format: 'pem' }) };
}
const checkSeam = async (rec) => { try { const c = new X509Certificate(rec.certPem); const mine = createPublicKey(createPrivateKey(rec.keyPem)).export({ type: 'spki', format: 'der' });
  return Buffer.from(mine).equals(c.publicKey.export({ type: 'spki', format: 'der' })) ? '' : 'IDENTITY_KEY_MISMATCH'; } catch (e) { return 'IDENTITY_INVALID'; } };
const idOf = async (p) => formatDeviceId(await digestSeam(p));
const peerCert = await realRecord(), otherCert = await realRecord(); const peerId = await idOf(peerCert.certPem);
function world(fetchImpl) { const fi = memFile(), fp = memFile(); const calls = [];
  const fetch = async (...a) => { calls.push(a); return fetchImpl(...a); };
  return { fi, fp, calls, fetch, ids: new IdentityStore(fi, digestSeam, checkSeam, realRecord), peers: new PeerStore(fp, digestSeam) }; }
const pair = (w, over = {}) => pairPeer(w.ids, w.peers, w.fetch, over.id ?? peerId, over.address ?? '10.0.2.2', over.port ?? 22000, over.folder ?? 'phone', over.name ?? 'laptop');

// success
let w = world(async () => peerCert.certPem); await w.ids.ensure();
let r = await pair(w);
ok(r.code === '' && r.enrolled, 'pairing with a matching certificate enrolls');
ok(w.calls.length === 1 && w.calls[0][0] === '10.0.2.2' && w.calls[0][1] === 22000, 'the certificate is fetched from the typed address and port');
const me = (await w.ids.load()).identity;
ok(w.calls[0][2] === me.certPem && w.calls[0][3] === me.keyPem, 'the fetch presents this device identity');
const cfg = await composeConfig(w.ids, w.peers, 'phone');
ok(cfg.code === '' && cfg.config.ca === peerCert.certPem, 'the composed config uses the verified certificate as trust anchor');
ok((await pair(w)).code === 'PEER_EXISTS' && w.calls.length === 1, 'a second pairing is refused and fetches nothing');

// input and identity are checked before anything is written or fetched
for (const [label, over, code] of [['id', { id: 'nonsense' }, 'DEVICE_ID_INVALID'], ['address', { address: 'http://x' }, 'ADDRESS_INVALID'], ['port', { port: 0 }, 'PORT_INVALID'],
  ['folder', { folder: '' }, 'FOLDER_INVALID'], ['name', { name: '' }, 'NAME_INVALID']]) {
  const x = world(async () => peerCert.certPem); await x.ids.ensure(); const res = await pair(x, over);
  ok(res.code === code && !res.enrolled && x.calls.length === 0 && x.fp.writes === 0, 'invalid ' + label + ' -> ' + code + ', nothing written or fetched');
}
{ const x = world(async () => peerCert.certPem); const res = await pair(x); ok(res.code === 'IDENTITY_MISSING' && x.fi.writes === 0 && x.fp.writes === 0 && x.calls.length === 0, 'no identity: IDENTITY_MISSING, nothing created, written or fetched'); }
{ const x = world(async () => peerCert.certPem); await x.ids.ensure(); x.fi.text = 'zzz'; const res = await pair(x); ok(res.code === 'IDENTITY_CORRUPT' && x.fp.writes === 0 && x.calls.length === 0 && x.fi.text === 'zzz', 'corrupt identity: IDENTITY_CORRUPT, untouched'); }
{ const x = world(async () => peerCert.certPem); const mine = (await x.ids.ensure()).identity; const res = await pair(x, { id: mine.deviceId });
  ok(res.code === 'SELF_PAIRING' && x.fp.writes === 0 && x.calls.length === 0, 'own device ID: SELF_PAIRING before any write or fetch'); }

// fetch failures and a foreign certificate
{ const x = world(async () => { throw new Error('connect 10.0.2.2:22000 refused /data/secret'); }); await x.ids.ensure(); const res = await pair(x);
  ok(res.code === 'FETCH_FAILED' && !res.enrolled && JSON.stringify(res).indexOf('10.0.2.2') < 0 && JSON.stringify(res).indexOf('secret') < 0, 'failed fetch: FETCH_FAILED without the platform text');
  ok((await x.peers.load()).state === 'READY' && (await x.peers.load()).peer.certPem === '', 'the paired but not enrolled peer stays for a retry');
  ok((await composeConfig(x.ids, x.peers, 'phone')).code === 'PEER_NOT_ENROLLED', 'and no config is composed from it');
  const back = await enrollPeer(x.ids, x.peers, async () => peerCert.certPem);
  ok(back.code === '' && back.enrolled, 'a retry through enrollPeer enrolls'); }
{ const x = world(async () => otherCert.certPem); await x.ids.ensure(); const res = await pair(x);
  ok(res.code === 'CERT_MISMATCH' && !res.enrolled, 'a certificate that does not match the device ID: CERT_MISMATCH');
  ok((await x.peers.load()).peer.certPem === '', 'nothing from the foreign certificate was stored');
  const again = await enrollPeer(x.ids, x.peers, async () => otherCert.certPem); ok(again.code === 'CERT_MISMATCH', 'a second attempt with the same foreign certificate fails the same way'); }
{ const x = world(async () => 'garbage'); await x.ids.ensure(); x.peers = new PeerStore(x.fp, async (p) => { if (!p.startsWith('-----BEGIN')) throw new Error('not pem'); return digestSeam(p); });
  const res = await pair(x); ok(res.code === 'CERT_INVALID' && !res.enrolled, 'text that is not a certificate (digest fails): CERT_INVALID'); }
{ const x = world(async () => 'x'.repeat(5000)); await x.ids.ensure(); const res = await pair(x); ok(res.code === 'CERT_INVALID' && !res.enrolled, 'an oversized certificate is CERT_INVALID'); }
{ const x = world(async () => peerCert.certPem); await x.ids.ensure(); await pair(x); x.calls.length = 0; const res = await enrollPeer(x.ids, x.peers, x.fetch);
  ok(res.code === '' && res.enrolled && x.calls.length === 0, 'enrolling an enrolled peer is a no-op without a fetch'); }
{ const x = world(async () => peerCert.certPem); await x.ids.ensure(); ok((await enrollPeer(x.ids, x.peers, x.fetch)).code === 'PEER_NOT_READY' && x.calls.length === 0, 'enroll without a peer: PEER_NOT_READY'); }
{ const x = world(async () => peerCert.certPem); await x.ids.ensure(); x.fp.text = 'zzz'; ok((await enrollPeer(x.ids, x.peers, x.fetch)).code === 'PEER_CORRUPT' && x.calls.length === 0, 'enroll with a corrupt peer record: PEER_CORRUPT'); }
// overlapping pairings: one wins, the other fetches nothing
{ const x = world(async () => { await new Promise((r) => setTimeout(r, 15)); return peerCert.certPem; }); await x.ids.ensure();
  const out = await Promise.all([pair(x), pair(x)]); const codes = out.map((o) => o.code).sort();
  ok(codes.join() === ',PEER_EXISTS' && x.calls.length === 1, 'concurrent pairing: one succeeds, one PEER_EXISTS, one fetch (' + codes.join('|') + ', fetches ' + x.calls.length + ')'); }
// the stage the Devices screen shows
{ const { devicesStageOf } = M.ConfigProvider;
  const L = (state, peer) => ({ state, identity: state === 'READY' ? {} : undefined, peer, reason: state === 'CORRUPT' ? 'X' : '' });
  const P = (state, cert) => ({ state, peer: state === 'READY' ? { certPem: cert } : undefined, reason: state === 'CORRUPT' ? 'X' : '' });
  const cases = [[undefined, undefined, 'loading'], [L('EMPTY'), undefined, 'no_identity'], [L('CORRUPT'), undefined, 'identity_corrupt'], [L('CORRUPT'), P('READY', 'c'), 'identity_corrupt'],
    [L('READY'), undefined, 'loading'], [L('READY'), P('EMPTY'), 'no_peer'], [L('READY'), P('CORRUPT'), 'peer_corrupt'], [L('READY'), P('READY', ''), 'peer_not_enrolled'], [L('READY'), P('READY', 'c'), 'peer_ready'],
    [L('EMPTY'), P('READY', 'c'), 'no_identity']];
  for (const [i, p, want] of cases) ok(devicesStageOf(i, p) === want, 'stage ' + want + ' (' + (i && i.state) + ',' + (p && p.state) + ')'); }
console.log('pairing flow (host): passed=' + passed + ' failed=' + failures.length);
if (failures.length) { console.log(failures.join('\n')); process.exit(1); }
