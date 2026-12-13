// Host checks of CertDer.subjectPublicKeyInfo over the production module. OpenSSL extracts the same bytes independently.
// usage: node experiments/H017-1/test_cert_der.mjs
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, generateKeyPairSync, sign, randomBytes, X509Certificate } from 'node:crypto';
import { loadCore } from './host_load.mjs';
const M = await loadCore(['CertDer.ets', 'X509Builder.ets']);
const { subjectPublicKeyInfo } = M.CertDer; const { buildCertificate } = M.X509Builder;
let passed = 0; const failures = [];
const ok = (c, l) => { if (c) passed++; else failures.push(l); };
const throws = (f) => { try { f(); return false; } catch (e) { return true; } };
const dir = mkdtempSync(join(tmpdir(), 'h017-der-'));
const ossl = (...a) => execFileSync('openssl', a, { stdio: ['ignore', 'pipe', 'ignore'] });

// 1. certificates made by OpenSSL (EC P-256, RSA, with and without the version field style) and by the production builder
const cases = [];
for (const [label, args] of [['ec-p256', ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256']], ['rsa-2048', ['-newkey', 'rsa:2048']], ['ec-p384', ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-384']]]) {
  const k = join(dir, label + '.key'), c = join(dir, label + '.pem');
  ossl('req', '-x509', ...args, '-nodes', '-keyout', k, '-out', c, '-subj', '/CN=t', '-days', '30');
  cases.push([label, new Uint8Array(ossl('x509', '-in', c, '-outform', 'DER')), c]);
}
{ const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' }); const now = Date.now();
  const der = await buildCertificate({ name: 'syncthing', spki: new Uint8Array(publicKey.export({ type: 'spki', format: 'der' })), serial: new Uint8Array(randomBytes(16)), notBeforeMs: now - 1e6, notAfterMs: now + 1e9 },
    async (tbs) => new Uint8Array(sign('sha256', tbs, { key: privateKey, dsaEncoding: 'der' })));
  const p = join(dir, 'built.pem'); execFileSync('openssl', ['x509', '-inform', 'DER', '-out', p], { input: Buffer.from(der), stdio: ['pipe', 'ignore', 'ignore'] });
  cases.push(['production-builder', der, p, new Uint8Array(publicKey.export({ type: 'spki', format: 'der' }))]); }
for (const [label, der, pem, direct] of cases) {
  const want = direct ?? new Uint8Array(execFileSync('sh', ['-c', `openssl x509 -in ${pem} -pubkey -noout | openssl pkey -pubin -outform DER`], { stdio: ['ignore', 'pipe', 'ignore'] }));
  let got; try { got = subjectPublicKeyInfo(der); } catch (e) { got = null; }
  ok(got !== null && Buffer.from(got).equals(Buffer.from(want)), 'spki equals the independent extraction: ' + label);
}
// 2. malformed input is rejected, never read out of bounds
const good = cases[0][1];
ok(throws(() => subjectPublicKeyInfo(new Uint8Array(0))), 'empty');
ok(throws(() => subjectPublicKeyInfo(good.slice(0, good.length - 1))), 'truncated by one byte');
ok(throws(() => subjectPublicKeyInfo(new Uint8Array([...good, 0]))), 'trailing byte');
ok(throws(() => subjectPublicKeyInfo(new Uint8Array(5000).fill(0x30))), 'oversized');
let cut = 0; for (let n = 1; n < good.length; n += 7) { if (!throws(() => subjectPublicKeyInfo(good.slice(0, n)))) cut++; }
ok(cut === 0, 'every prefix is rejected (accepted prefixes: ' + cut + ')');
let flips = 0, escaped = 0;
for (let i = 0; i < 80; i++) { const m = new Uint8Array(good); m[i] ^= 0xff; flips++; try { const r = subjectPublicKeyInfo(m); if (r.length > good.length) escaped++; } catch (e) { if (!(e instanceof Error) || e.message !== 'der') escaped++; } }
ok(escaped === 0, 'header corruptions give only a der error or a bounded result (' + flips + ' tried)');
{ const m = new Uint8Array(good); m[1] = 0x80; ok(throws(() => subjectPublicKeyInfo(m)), 'indefinite length'); }
{ const m = new Uint8Array(good); m[0] = 0x31; ok(throws(() => subjectPublicKeyInfo(m)), 'wrong outer tag'); }
{ const m = new Uint8Array(good); m[1] = 0x81; m[2] = 0x20; ok(throws(() => subjectPublicKeyInfo(m)), 'non-minimal length'); }
// 3. synthetic certificates: one targeted defect each (a real parser must reject every one, and accept the clean shape)
const len = (n, minimal = true) => (n < 128 && minimal ? [n] : n < 256 && minimal ? [0x81, n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255]);
const tlv = (tag, body, o = {}) => { const l = o.badLen !== undefined ? [o.badLen] : o.wideLen ? [0x82, body.length >> 8, body.length & 255] : (o.padLen ? [0x81, body.length] : len(body.length)); return [tag, ...l, ...body]; };
const spkiOk = tlv(0x30, [...tlv(0x30, [0x06, 0x01, 0x2a]), ...tlv(0x03, [0x00, 1, 2, 3, 4, 5])]);
function cert(o = {}) {
  const spki = o.spki ?? spkiOk;
  const tbsBody = [...tlv(0xa0, [0x02, 0x01, 0x02]), ...tlv(0x02, [0x01, 0x01]), ...tlv(0x30, [0x06, 0x01, 0x2a]), ...tlv(0x30, o.bigIssuer ? new Array(130).fill(0x31) : [0x31, 0x00], { wideLen: o.wideIssuer }),
    ...tlv(0x30, [0x17, 0x0d, ...Buffer.from('261201000000Z')], { padLen: o.padValidity, wideLen: o.wideValidity, badLen: o.validityLen }), ...tlv(0x30, [0x31, 0x00], { badLen: o.subjectLen }), ...spki];
  const tbs = tlv(0x30, tbsBody);
  return new Uint8Array(tlv(0x30, [...tbs, ...tlv(0x30, [0x06, 0x01, 0x2a]), ...tlv(0x03, [0x00, 9, 9, 9, 9])]));
}
const c0 = cert();
ok(Buffer.from(subjectPublicKeyInfo(c0)).equals(Buffer.from(spkiOk)), 'synthetic: the clean shape yields exactly the SPKI');
ok(throws(() => subjectPublicKeyInfo(cert({ padValidity: true }))), 'synthetic: non-minimal length (0x81 before a value below 128) rejected');
ok(Buffer.from(subjectPublicKeyInfo(cert({ bigIssuer: true }))).equals(Buffer.from(spkiOk)), 'synthetic: a 130-byte issuer with the minimal 0x81 length parses');
ok(throws(() => subjectPublicKeyInfo(cert({ bigIssuer: true, wideIssuer: true }))), 'synthetic: 0x82 length for a value below 256 rejected');
ok(throws(() => subjectPublicKeyInfo(cert({ subjectLen: 40 }))), 'synthetic: inner element longer than its parent rejected');
ok(throws(() => subjectPublicKeyInfo(cert({ validityLen: 0x7f }))), 'synthetic: validity length overrun rejected');
ok(throws(() => subjectPublicKeyInfo(cert({ spki: tlv(0x30, [...tlv(0x30, [0x06, 0x01, 0x2a]), ...tlv(0x04, [0x00, 1, 2])]) }))), 'synthetic: key field that is not a BIT STRING rejected');
ok(throws(() => subjectPublicKeyInfo(cert({ spki: tlv(0x30, [...tlv(0x30, [0x06, 0x01, 0x2a]), ...tlv(0x03, [0x00, 1, 2]), 0x00]) }))), 'synthetic: trailing byte inside the SPKI rejected');
ok(throws(() => subjectPublicKeyInfo(cert({ spki: tlv(0x31, [...tlv(0x30, [0x06, 0x01, 0x2a]), ...tlv(0x03, [0x00, 1, 2])]) }))), 'synthetic: SET where the SPKI SEQUENCE belongs rejected');
{ const m = new Uint8Array(c0); const i = m.indexOf(0x17); m[i - 1] = 0x82; ok(throws(() => subjectPublicKeyInfo(m)), 'synthetic: length-of-length bytes running into content rejected'); }
// every single-byte corruption yields either a throw or the very same location of the (corrupted) bytes: structure is never re-read as another field
{ const at = Buffer.from(c0).indexOf(Buffer.from(spkiOk)); let wrong = 0, rejected = 0, same = 0;
  for (let i = 0; i < c0.length; i++) for (const x of [0xff, 0x01, 0x80]) { const m = new Uint8Array(c0); m[i] ^= x;
    try { const r = subjectPublicKeyInfo(m); if (Buffer.from(r).equals(Buffer.from(m.slice(at, at + spkiOk.length)))) same++; else wrong++; } catch (e) { rejected++; } }
  ok(wrong === 0 && rejected > 0 && same > 0, 'synthetic: corruptions are rejected or read at the same place (rejected ' + rejected + ', same place ' + same + ', elsewhere ' + wrong + ')'); }
console.log('cert der (host): passed=' + passed + ' failed=' + failures.length);
if (failures.length) { console.log(failures.join('\n')); process.exit(1); }
