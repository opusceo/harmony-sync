// Host checks of IdentityStore over the production module, with the production X509Builder producing real certificates and
// Node crypto as the platform seam (key generation, signing, key/certificate match, validity).
// usage: node experiments/H017-1/test_identity_store.mjs
import { createHash, generateKeyPairSync, sign, createPrivateKey, createPublicKey, X509Certificate, randomBytes } from 'node:crypto';
import { loadCore } from './host_load.mjs';
const guarded = process.env.H017_IDENTITY_GUARDED === '1';
const M = await loadCore(['IdentityStore.ets', 'X509Builder.ets', ...(guarded ? ['ProcessOwner.ets', 'OperationEnvelope.ets'] : [])]);
const { IdentityStore } = M.IdentityStore;
const { buildCertificate, pem } = M.X509Builder;
let passed = 0; const failures = [];
const ok = (c, l) => { if (c) passed++; else failures.push(l); };

const derOf = (p) => Buffer.from(p.replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, ''), 'base64');
const digestSeam = async (p) => new Uint8Array(createHash('sha256').update(derOf(p)).digest());
function memFile() { const f = { text: undefined, writes: 0, failRead: false,
  async read() { if (f.failRead) throw new Error('io'); return f.text; }, async write(t) { f.text = t; f.writes++; }, async remove() { f.text = undefined; } }; return f; }

async function realRecord(opts = {}) {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const now = Date.now();
  const der = await buildCertificate({ name: 'syncthing', spki: new Uint8Array(publicKey.export({ type: 'spki', format: 'der' })), serial: new Uint8Array(randomBytes(16)),
    notBeforeMs: opts.notBeforeMs ?? now - 86400000, notAfterMs: opts.notAfterMs ?? now + 20 * 365 * 86400000 },
    async (tbs) => new Uint8Array(sign('sha256', tbs, { key: privateKey, dsaEncoding: 'der' })));
  return { certPem: pem('CERTIFICATE', der), keyPem: privateKey.export({ type: 'sec1', format: 'pem' }) };
}
const checkSeam = async (rec) => {
  try {
    const c = new X509Certificate(rec.certPem);
    if (Date.now() > new Date(c.validTo).getTime() || Date.now() < new Date(c.validFrom).getTime()) return 'IDENTITY_EXPIRED';
    const mine = createPublicKey(createPrivateKey(rec.keyPem)).export({ type: 'spki', format: 'der' });
    if (!Buffer.from(mine).equals(c.publicKey.export({ type: 'spki', format: 'der' }))) return 'IDENTITY_KEY_MISMATCH';
    return '';
  } catch (e) { return 'IDENTITY_INVALID'; }
};
let gens = 0;
const generate = async () => { gens++; return realRecord(); };
let guard;
if (guarded) {
  const owner = M.ProcessOwner.getOrCreateProcessOwner(), ability = owner.attachAbility();
  if (!owner.checked(owner.beginVerification(ability))) throw new Error('test setup');
  const envelope = new M.OperationEnvelope.OperationEnvelope(owner, ability, () => {
    if (owner.snapshot().state === 'CHECKING' && !owner.checked(owner.beginVerification(ability))) throw new Error('test verification');
  });
  // Controlled host adapter provides explicit completion evidence, not a platform assertion.
  const runner = { async run(_effect, work) { try { const value = await work(); return { certain: true, ok: true, value }; }
    catch (error) { return { certain: true, ok: false, error }; } } };
  guard = { envelope, runner };
}
const mk = (f, gen = generate, chk = checkSeam) => new IdentityStore(f, digestSeam, chk, gen, guard);

// first use creates, later uses reuse
let f = memFile(), s = mk(f);
ok((await s.load()).state === 'EMPTY', 'load never creates');
ok(f.writes === 0 && gens === 0, 'nothing generated or written by load');
const first = await s.ensure();
ok(first.state === 'READY' && first.identity.digest.length === 32 && /^([A-Z2-7]{7}-){7}[A-Z2-7]{7}$/.test(first.identity.deviceId), 'ensure() creates a READY identity with a device id');
const fp = new X509Certificate(first.identity.certPem).fingerprint256.replaceAll(':', '').toLowerCase();
ok(Buffer.from(first.identity.digest).toString('hex') === fp, 'digest equals the SHA-256 of the certificate DER (independent: openssl-style fingerprint)');
const second = await s.ensure();
ok(second.state === 'READY' && second.identity.deviceId === first.identity.deviceId && gens === 1 && f.writes === 1, 'second ensure() reuses it: no new key, no new write');
ok((await mk(f).load()).identity.deviceId === first.identity.deviceId, 'a fresh store instance reads the same identity');

// corruption is never repaired, never regenerated
const good = f.text;
const bad = {
  'garbage': 'zzz', 'truncated': good.slice(0, 40), 'unknown field': JSON.stringify({ ...JSON.parse(good), extra: 1 }),
  'field sorting last': JSON.stringify({ ...JSON.parse(good), zzz: 1 }), 'wrong version': JSON.stringify({ ...JSON.parse(good), v: 2 }),
  'certificate not PEM': JSON.stringify({ ...JSON.parse(good), certPem: 'x' }), 'empty key': JSON.stringify({ ...JSON.parse(good), keyPem: '' }),
  'json null': 'null',
};
const other = await realRecord();
bad['key of another identity'] = JSON.stringify({ v: 1, certPem: JSON.parse(good).certPem, keyPem: other.keyPem });
bad['expired certificate'] = JSON.stringify({ v: 1, ...(await realRecord({ notBeforeMs: Date.now() - 3 * 86400000, notAfterMs: Date.now() - 86400000 })) });
for (const [label, text] of Object.entries(bad)) {
  const g = memFile(); g.text = text; const before = gens; const st = mk(g);
  const r = await st.load();
  ok(r.state === 'CORRUPT' && r.identity === undefined && /^[A-Z_]+$/.test(r.reason), 'CORRUPT: ' + label + ' (' + r.reason + ')');
  const e = await st.ensure();
  ok(e.state === 'CORRUPT' && gens === before && g.text === text && g.writes === 0, 'ensure() neither regenerates nor overwrites: ' + label);
}
{ const g = memFile(); g.text = good; g.failRead = true; ok((await mk(g).ensure()).state === 'CORRUPT' && g.writes === 0, 'read failure is CORRUPT, not EMPTY, and nothing is written'); }
{ const g = memFile(); g.text = good; ok((await mk(g, generate, async () => { throw new Error('crypto'); }).load()).reason === 'IDENTITY_INVALID', 'a throwing check is CORRUPT'); }

{ const g = memFile(); g.text = good; const st = new IdentityStore(g, async () => new Uint8Array(16), checkSeam, generate, guard); const r = await st.load(); ok(r.state === 'CORRUPT' && r.reason === 'IDENTITY_INVALID', 'a digest of the wrong length is CORRUPT'); }
// failed generation writes nothing and the next call can succeed
{ const g = memFile(); let n = 0; const st = mk(g, async () => { n++; if (n === 1) throw new Error('rng'); return realRecord(); });
  const a = await st.ensure(); ok(a.state === 'CORRUPT' && a.reason === 'IDENTITY_GENERATE_FAILED' && g.writes === 0, 'generator failure writes nothing');
  ok((await st.ensure()).state === 'READY', 'the next ensure() can create the identity'); }
// a generated record that does not pass the check is not stored
{ const g = memFile(); const st = mk(g, async () => ({ certPem: (await realRecord()).certPem, keyPem: other.keyPem }));
  const a = await st.ensure(); ok(a.state === 'CORRUPT' && g.writes === 0, 'generated record with a foreign key is not written'); }
{ const g = memFile(); const st = mk(g, async () => ({ certPem: 'nope', keyPem: 'k' })); ok((await st.ensure()).state === 'CORRUPT' && g.writes === 0, 'generated non-PEM certificate is not written'); }
// overlapping first uses create one identity
{ const g = memFile(); const w = g.write; g.write = async (t) => { await new Promise((r) => setTimeout(r, 20)); return w(t); }; const before = gens; const st = mk(g);
  const [x, y] = await Promise.all([st.ensure(), st.ensure()]);
  ok(x.state === 'READY' && y.state === 'READY' && x.identity.deviceId === y.identity.deviceId && gens === before + 1 && g.writes === 1, 'concurrent ensure(): one identity, one write'); }
// explicit clear
{ const g = memFile(); g.text = 'zzz'; const st = mk(g); await st.clear(); ok((await st.load()).state === 'EMPTY', 'clear leads to EMPTY'); ok((await st.ensure()).state === 'READY', 'new identity only after the explicit clear'); }
console.log('identity store (host): passed=' + passed + ' failed=' + failures.length);
if (failures.length) { console.log(failures.join('\n')); process.exit(1); }
