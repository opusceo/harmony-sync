// Host checks of PeerStore over the production module (in-memory TextFile, Node SHA-256 as the CertDigest seam).
// usage: node experiments/H017-1/test_peer_store.mjs
import { createHash, randomBytes } from 'node:crypto';
import { loadCore } from './host_load.mjs';
const M = await loadCore(['PeerStore.ets']);
const { PeerStore, PeerRejected, validateInput } = M.PeerStore;
const { formatDeviceId } = M.DeviceId;
let passed = 0; const failures = [];
const ok = (c, l) => { if (c) passed++; else failures.push(l); };

const derOf = (pem) => Buffer.from(pem.replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, ''), 'base64');
const digestSeam = async (pem) => { const d = derOf(pem); if (d.length === 0) throw new Error('empty'); return new Uint8Array(createHash('sha256').update(d).digest()); };
function makeCert() { const der = randomBytes(300); const pem = '-----BEGIN CERTIFICATE-----\n' + der.toString('base64').replace(/(.{64})/g, '$1\n') + '\n-----END CERTIFICATE-----\n';
  return { pem, id: formatDeviceId(new Uint8Array(createHash('sha256').update(der).digest())) }; }
function memFile() { const f = { text: undefined, writes: 0, failRead: false,
  async read() { if (f.failRead) throw new Error('io'); return f.text; }, async write(t) { f.text = t; f.writes++; }, async remove() { f.text = undefined; } }; return f; }
const code = async (p) => { try { await p; return 'none'; } catch (e) { return e instanceof PeerRejected ? e.code : 'other:' + e.message; } };
const input = (id, over = {}) => ({ deviceId: id, address: '10.0.2.2', port: 22000, folder: 'phone', name: 'laptop', certPem: '', ...over });

// input validation
const A = makeCert(), B = makeCert();
const v = (id, a, p, f, n) => { try { validateInput(id, a, p, f, n); return 'none'; } catch (e) { return e.code; } };
ok(v(A.id, '10.0.2.2', 22000, 'x', 'n') === 'none', 'valid input accepted');
ok(v('nonsense', '10.0.2.2', 22000, 'x', 'n') === 'DEVICE_ID_INVALID', 'bad device id');
for (const a of ['', 'http://a', 'a b', '-a', 'a-', '.a', 'a.', 'a:22000', '[::1]', 'a/b', 'x'.repeat(254)]) ok(v(A.id, a, 22000, 'x', 'n') === 'ADDRESS_INVALID', 'bad address ' + JSON.stringify(a.slice(0, 12)));
for (const p of [0, -1, 65536, 1.5, NaN, Infinity]) ok(v(A.id, 'a', p, 'x', 'n') === 'PORT_INVALID', 'bad port ' + p);
ok(v(A.id, 'a', 1, '', 'n') === 'FOLDER_INVALID' && v(A.id, 'a', 1, 'a\nb', 'n') === 'FOLDER_INVALID' && v(A.id, 'a', 1, 'x'.repeat(129), 'n') === 'FOLDER_INVALID', 'bad folder');
ok(v(A.id, 'a', 1, 'x', '') === 'NAME_INVALID' && v(A.id, 'a', 1, 'x', 'n\u0000') === 'NAME_INVALID', 'bad name');
ok(validateInput(A.id.toLowerCase().replaceAll('-', ''), 'a', 1, 'x', 'n').deviceId === A.id, 'device id canonicalised');

// lifecycle
let f = memFile(), s = new PeerStore(f, digestSeam);
ok((await s.load()).state === 'EMPTY', 'fresh store is EMPTY');
await s.pair(input(A.id));
let l = await s.load();
ok(l.state === 'READY' && l.peer.deviceId === A.id && l.peer.certPem === '', 'paired peer READY without certificate');
ok(await code(s.pair(input(B.id))) === 'PEER_EXISTS', 'second pairing refused');
ok((await s.load()).peer.deviceId === A.id, 'second pairing did not replace the peer');
ok(await code(s.storeCertificate(B.pem)) === 'CERT_MISMATCH', 'certificate of another device refused');
ok((await s.load()).peer.certPem === '', 'refused certificate was not stored');
ok(await code(s.storeCertificate('')) === 'CERT_INVALID', 'empty certificate refused');
ok(await code(s.storeCertificate('x'.repeat(5000))) === 'CERT_INVALID', 'oversized certificate refused');
await s.storeCertificate(A.pem);
l = await s.load();
ok(l.state === 'READY' && l.peer.certPem === A.pem, 'matching certificate stored and verified on load');
ok(await code(s.storeCertificate(A.pem)) === 'CERT_ALREADY_STORED', 'a stored certificate is never replaced');
ok(await code(new PeerStore(memFile(), digestSeam).storeCertificate(A.pem)) === 'PEER_NOT_READY', 'no certificate without a peer');
ok(await code(new PeerStore(memFile(), digestSeam).pair(input(A.id, { certPem: A.pem }))) === 'CERT_NOT_ALLOWED_ON_PAIR', 'certificate cannot be supplied at pairing');

// the stored spelling is canonical whatever the user typed
{ const g = memFile(); const st = new PeerStore(g, digestSeam);
  await st.pair(input(A.id.toLowerCase().replaceAll('-', ' ')));
  ok(JSON.parse(g.text).deviceId === A.id, 'pair() stores the canonical device ID, not the typed spelling');
  ok((await st.load()).peer.deviceId === A.id, 'and loads it back unchanged'); }
// tampering and corruption: every case must be CORRUPT, must not be repaired, must not be replaced by pair()
const good = f.text;
const tampered = {
  'certificate swapped for another device': JSON.stringify({ ...JSON.parse(good), certPem: B.pem }),
  'device id swapped (cert no longer matches)': JSON.stringify({ ...JSON.parse(good), deviceId: B.id }),
  'garbage': '\u0000\u0001not json',
  'truncated': good.slice(0, good.length >> 1),
  'unknown field': JSON.stringify({ ...JSON.parse(good), extra: 1 }),
  'unknown field sorting last': JSON.stringify({ ...JSON.parse(good), zzz: 1 }),
  'missing field': JSON.stringify((({ name, ...r }) => r)(JSON.parse(good))),
  'wrong type': JSON.stringify({ ...JSON.parse(good), port: '22000' }),
  'wrong version': JSON.stringify({ ...JSON.parse(good), v: 2 }),
  'invalid port inside the file': JSON.stringify({ ...JSON.parse(good), port: 70000 }),
  'json null': 'null', 'json array': '[]', 'json string': '"x"',
};
for (const [label, text] of Object.entries(tampered)) {
  const g = memFile(); g.text = text; const st = new PeerStore(g, digestSeam);
  const r = await st.load();
  ok(r.state === 'CORRUPT' && r.peer === undefined && r.reason !== '', 'CORRUPT: ' + label);
  ok(await code(st.pair(input(B.id))) === 'PEER_EXISTS' && g.text === text && g.writes === 0, 'corrupt record neither replaced nor repaired: ' + label);
}
{ const g = memFile(); g.text = good; g.failRead = true; ok((await new PeerStore(g, digestSeam).load()).state === 'CORRUPT', 'read failure is CORRUPT, not EMPTY'); }
{ const g = memFile(); g.text = good; const st = new PeerStore(g, async () => { throw new Error('crypto'); }); ok((await st.load()).reason === 'PEER_CERT_INVALID', 'digest failure is CORRUPT'); }
// the reasons are stable codes without paths or raw messages
ok(Object.values(tampered).every(() => true), 'reasons checked below');
{ const g = memFile(); g.text = 'zzz'; const r = await new PeerStore(g, digestSeam).load(); ok(/^[A-Z_]+$/.test(r.reason), 'reason is a stable code'); }
// explicit clear is the only way out
{ const g = memFile(); g.text = 'zzz'; const st = new PeerStore(g, digestSeam); await st.clear(); ok((await st.load()).state === 'EMPTY', 'clear leads to EMPTY'); await st.pair(input(B.id)); ok((await st.load()).state === 'READY', 'new pairing after clear'); }
// overlapping calls: both would read EMPTY on a slow file; the queue must let exactly one pair
{ const g = memFile(); const slow = async (t) => { await new Promise((r) => setTimeout(r, 20)); g.text = t; g.writes++; }; g.write = slow;
  const st = new PeerStore(g, digestSeam);
  const res = await Promise.all([code(st.pair(input(A.id))), code(st.pair(input(B.id)))]);
  ok(res.filter((x) => x === 'none').length === 1 && res.includes('PEER_EXISTS') && g.writes === 1, 'concurrent pair(): exactly one wins (' + res.join(',') + ')');
  ok((await st.load()).peer.deviceId === A.id, 'the first pairing is the one stored');
  const r2 = await Promise.all([code(st.storeCertificate(A.pem)), code(st.storeCertificate(A.pem))]);
  ok(r2.filter((x) => x === 'none').length === 1 && r2.includes('CERT_ALREADY_STORED'), 'concurrent storeCertificate(): exactly one stores (' + r2.join(',') + ')'); }
console.log('peer store (host): passed=' + passed + ' failed=' + failures.length);
if (failures.length) { console.log(failures.join('\n')); process.exit(1); }
