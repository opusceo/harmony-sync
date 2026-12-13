// Host checks of ConfigProvider.composeConfig over the production modules (IdentityStore, PeerStore, X509Builder, DeviceId).
// SyncSession is imported for its SyncConfig type only. usage: node experiments/H017-1/test_config_provider.mjs
import { createHash, generateKeyPairSync, sign, createPrivateKey, createPublicKey, X509Certificate, randomBytes } from 'node:crypto';
import { loadCore } from './host_load.mjs';
const M = await loadCore(['ConfigProvider.ets', 'X509Builder.ets'], {__shim_networkkit:'export const socket={};', __shim_devicecertificatekit:'export const cert={};', __shim_basicserviceskit:'export const systemDateTime={};'}, ['SyncSession']);
const { composeConfig } = M.ConfigProvider; const { IdentityStore } = M.IdentityStore; const { PeerStore } = M.PeerStore;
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
const idOf = async (pemText) => formatDeviceId(await digestSeam(pemText));
const input = (id, over = {}) => ({ deviceId: id, address: '10.0.2.2', port: 22000, folder: 'phone', name: 'laptop', certPem: '', ...over });
const stores = () => { const fi = memFile(), fp = memFile(); return { fi, fp, ids: new IdentityStore(fi, digestSeam, checkSeam, realRecord), peers: new PeerStore(fp, digestSeam) }; };

const peerCert = await realRecord(); const peerId = await idOf(peerCert.certPem);

// incomplete states, in the order the user meets them
let t = stores();
let r = await composeConfig(t.ids, t.peers, 'phone');
ok(r.config === undefined && r.code === 'IDENTITY_MISSING', 'fresh install: IDENTITY_MISSING');
ok(t.fi.writes === 0 && t.fp.writes === 0, 'composing never creates an identity or a peer');
await t.ids.ensure();
r = await composeConfig(t.ids, t.peers, 'phone'); ok(r.config === undefined && r.code === 'PEER_MISSING', 'identity without peer: PEER_MISSING');
await t.peers.pair(input(peerId));
r = await composeConfig(t.ids, t.peers, 'phone'); ok(r.config === undefined && r.code === 'PEER_NOT_ENROLLED', 'peer without certificate: PEER_NOT_ENROLLED');
await t.peers.storeCertificate(peerCert.certPem);
r = await composeConfig(t.ids, t.peers, 'phone');
ok(r.code === '' && r.config !== undefined, 'complete state composes a config');
const c = r.config, me = (await t.ids.load()).identity;
ok(c.address === '10.0.2.2' && c.port === 22000 && c.folder === 'phone' && c.localName === 'phone' && c.peerName === 'laptop', 'address, port, folder and names come from the stores');
ok(c.ca === peerCert.certPem, 'trust anchor is the stored, verified peer certificate');
ok(c.clientCert === me.certPem && c.clientKey === me.keyPem, 'client identity is this device identity');
ok(Buffer.from(c.peerDigest).equals(createHash('sha256').update(derOf(peerCert.certPem)).digest()), 'peerDigest equals SHA-256 of the peer certificate (the pin)');
ok(Buffer.from(c.localDigest).equals(Buffer.from(me.digest)), 'localDigest is the identity digest');
ok(c.localDigest.length === 32 && c.peerDigest.length === 32, 'both digests are 32 bytes (SyncSession requires it)');

// corrupt stores surface as such and carry the store reason
{ const g = stores(); await g.ids.ensure(); g.fi.text = 'zzz';
  const x = await composeConfig(g.ids, g.peers, 'phone'); ok(x.config === undefined && x.code === 'IDENTITY_CORRUPT' && x.detail === 'IDENTITY_RECORD_INVALID', 'corrupt identity: IDENTITY_CORRUPT with reason'); }
{ const g = stores(); await g.ids.ensure(); await g.peers.pair(input(peerId)); g.fp.text = 'zzz';
  const x = await composeConfig(g.ids, g.peers, 'phone'); ok(x.config === undefined && x.code === 'PEER_CORRUPT' && x.detail === 'PEER_RECORD_INVALID', 'corrupt peer: PEER_CORRUPT with reason'); }
{ const g = stores(); await g.ids.ensure(); await g.peers.pair(input(peerId)); await g.peers.storeCertificate(peerCert.certPem);
  const other = await realRecord(); g.fp.text = JSON.stringify({ ...JSON.parse(g.fp.text), certPem: other.certPem });
  const x = await composeConfig(g.ids, g.peers, 'phone'); ok(x.config === undefined && x.code === 'PEER_CORRUPT' && x.detail === 'PEER_CERT_MISMATCH', 'a swapped peer certificate never reaches a config'); }
// pairing the device with itself
{ const g = stores(); const mine = (await g.ids.ensure()).identity; await g.peers.pair(input(mine.deviceId)); await g.peers.storeCertificate(mine.certPem);
  const x = await composeConfig(g.ids, g.peers, 'phone'); ok(x.config === undefined && x.code === 'SELF_PAIRING', 'own device ID as peer: SELF_PAIRING'); }
// no secrets in the result of a failure
{ const g = stores(); await g.ids.ensure(); g.fi.text = JSON.stringify({ v: 1, certPem: 'x', keyPem: 'PRIVATE-MARKER' });
  const x = await composeConfig(g.ids, g.peers, 'phone'); ok(!JSON.stringify(x).includes('PRIVATE-MARKER'), 'a failure result carries no key material'); }
console.log('config provider (host): passed=' + passed + ' failed=' + failures.length);
if (failures.length) { console.log(failures.join('\n')); process.exit(1); }
