// Host acceptance of app/core/src/main/ets/X509Builder.ets (H017 X2). OpenSSL is the independent judge; the real Syncthing
// certificate recorded by X1 is the shape reference. usage: node experiments/H017-1/test_x509.mjs
import { readFileSync, writeFileSync, mkdtempSync, copyFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';

const here = fileURLToPath(new URL('.', import.meta.url));
const src = process.env.H017_X509_SOURCE ? resolve(process.env.H017_X509_SOURCE) : join(here, '../../app/core/src/main/ets/X509Builder.ets');
const temp = mkdtempSync(join(tmpdir(), 'h017-x509-'));
copyFileSync(src, join(temp, 'X509Builder.ts'));
const B = await import(pathToFileURL(join(temp, 'X509Builder.ts')).href);

let passed = 0; const failures = [];
const ok = (c, l) => { if (c) passed++; else failures.push(l); };
const throws = async (fn) => { try { await fn(); return null; } catch (e) { return e; } };
const openssl = (args, input) => spawnSync('openssl', args, { input, encoding: 'utf8' });

const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const spki = new Uint8Array(publicKey.export({ type: 'spki', format: 'der' }));
const signer = async (tbs) => new Uint8Array(crypto.sign('sha256', tbs, { key: privateKey, dsaEncoding: 'der' }));
const NB = Date.UTC(2026, 11, 7, 12, 0, 0), NA = Date.UTC(2046, 11, 7, 12, 0, 0);
const serial = new Uint8Array(crypto.randomBytes(16));
const spec = (o = {}) => ({ name: 'syncthing', spki, serial, notBeforeMs: NB, notAfterMs: NA, ...o });
const certPem = async (o, sg = signer) => B.pem('CERTIFICATE', await B.buildCertificate(spec(o), sg));

// ---- judged by OpenSSL ----
const pem = await certPem();
const dir = mkdtempSync(join(tmpdir(), 'h017-x509-pem-')); const f = join(dir, 'c.pem'); writeFileSync(f, pem);
const text = openssl(['x509', '-in', f, '-noout', '-text']);
ok(text.status === 0, 'openssl parses the certificate');
ok(/Signature Algorithm: ecdsa-with-SHA256/.test(text.stdout), 'signature algorithm is ecdsa-with-SHA256');
ok(/Version: 3 \(0x2\)/.test(text.stdout), 'version 3');
ok(/Issuer: O = Syncthing, OU = Automatically Generated, CN = syncthing/.test(text.stdout), 'issuer');
ok(/Subject: O = Syncthing, OU = Automatically Generated, CN = syncthing/.test(text.stdout), 'subject equals issuer');
ok(/Not Before: Dec  7 12:00:00 2026 GMT/.test(text.stdout) && /Not After : Dec  7 12:00:00 2046 GMT/.test(text.stdout), 'validity');
ok(/CA:FALSE/.test(text.stdout) && /X509v3 Basic Constraints: critical/.test(text.stdout), 'basic constraints critical CA:FALSE');
ok(/X509v3 Key Usage: critical\s+Digital Signature, Key Encipherment/.test(text.stdout), 'key usage critical, digitalSignature+keyEncipherment');
ok(/TLS Web Server Authentication, TLS Web Client Authentication/.test(text.stdout), 'extended key usage server+client');
ok(/DNS:syncthing/.test(text.stdout), 'subject alternative name');
ok(/ASN1 OID: prime256v1/.test(text.stdout), 'public key is P-256');
const pubFromCert = openssl(['x509', '-in', f, '-noout', '-pubkey']).stdout;
ok(pubFromCert.replace(/\s/g, '') === publicKey.export({ type: 'spki', format: 'pem' }).replace(/\s/g, ''), 'the certificate carries exactly the supplied public key');
// OpenSSL does not check the signature of a self-signed trust anchor unless asked to: -check_ss_sig is required.
const verify = openssl(['verify', '-check_ss_sig', '-CAfile', f, f]);
ok(verify.status === 0 && /: OK/.test(verify.stdout), 'openssl verifies the self-signature (-check_ss_sig)');
ok(new crypto.X509Certificate(pem).verify(publicKey), 'node verifies the signature with the public key');
ok(!new crypto.X509Certificate(pem).verify(crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey), 'node refuses the signature under another key');
const sn = /Serial Number:\s*\n?\s*([0-9a-f:]+)/.exec(text.stdout);
ok(sn !== null && sn[1].replace(/:/g, '') === Buffer.from(B.integer(serial).subarray(2)).toString('hex').replace(/^00/, ''), 'serial is the supplied positive integer');

// ---- the signature is real: a flipped TBS bit must fail ----
{
  const der = Buffer.from(await B.buildCertificate(spec(), signer));
  const t = Buffer.from(der); t[40] ^= 1;
  const g = join(dir, 't.pem'); writeFileSync(g, B.pem('CERTIFICATE', new Uint8Array(t)));
  const v = openssl(['verify', '-check_ss_sig', '-CAfile', g, g]);
  ok(v.status !== 0 && !/: OK\s*$/m.test(v.stdout), 'a tampered certificate does not verify (the check can fail)');
  // a flipped bit in the SIGNATURE (last bytes), the structure staying valid: only the signature check can notice
  const u = Buffer.from(der); u[u.length - 3] ^= 1;
  const h = join(dir, 'u.pem'); writeFileSync(h, B.pem('CERTIFICATE', new Uint8Array(u)));
  ok(openssl(['verify', '-check_ss_sig', '-CAfile', h, h]).status !== 0, 'a flipped signature bit does not verify');
}

// ---- shape parity with the real Syncthing certificate recorded in X1 ----
{
  const exts = (p) => openssl(['x509', '-in', p, '-noout', '-ext', 'keyUsage,extendedKeyUsage,basicConstraints,subjectAltName']).stdout
    .split('\n').map((l) => l.trim()).filter(Boolean).sort().join('|');
  ok("CA:FALSE|DNS:syncthing|Digital Signature, Key Encipherment|TLS Web Server Authentication, TLS Web Client Authentication|X509v3 Basic Constraints: critical|X509v3 Extended Key Usage:|X509v3 Key Usage: critical|X509v3 Subject Alternative Name:" === exts(f), 'extensions are identical to the real Syncthing certificate');
  const subj = (p) => openssl(['x509', '-in', p, '-noout', '-subject', '-issuer']).stdout.replace(/subject=|issuer=/g, '').split('\n').filter(Boolean).join('|');
  ok("O = Syncthing, OU = Automatically Generated, CN = syncthing|O = Syncthing, OU = Automatically Generated, CN = syncthing" === subj(f), 'subject and issuer are identical to the real Syncthing certificate');
  const sa = (p) => /Signature Algorithm: (\S+)/.exec(openssl(['x509', '-in', p, '-noout', '-text']).stdout)[1];
  ok("ecdsa-with-SHA256" === sa(f), 'signature algorithm equals the real certificate');
}

// ---- encodings ----
const hex = (u) => Buffer.from(u).toString('hex');
ok(hex(B.oid('1.2.840.10045.4.3.2')) === '06082a8648ce3d040302', 'oid ecdsa-with-SHA256');
ok(hex(B.oid('2.5.4.3')) === '0603550403', 'oid commonName');
ok(hex(B.oid('1.3.6.1.5.5.7.3.1')) === '06082b06010505070301', 'oid serverAuth');
ok(hex(B.integer(new Uint8Array([0, 0, 0x81, 2]))) === '02030081' + '02', 'integer: leading zeros trimmed, sign byte added');
ok(hex(B.integer(new Uint8Array([0x7f, 1]))) === '02027f01', 'integer: no sign byte when bit 7 clear');
ok((await throws(() => B.integer(new Uint8Array([0, 0])))) !== null, 'integer: zero refused');
ok(hex(B.time(Date.UTC(2049, 11, 31, 23, 59, 59))).startsWith('170d' + Buffer.from('491231235959Z').toString('hex')), 'time: 2049 is UTCTime');
ok(hex(B.time(Date.UTC(2050, 0, 1, 0, 0, 0))).startsWith('180f' + Buffer.from('20500101000000Z').toString('hex')), 'time: 2050 is GeneralizedTime');
ok(hex(B.time(Date.UTC(1999, 0, 1, 0, 0, 0))).startsWith('170d' + Buffer.from('990101000000Z').toString('hex')), 'time: 1999 is UTCTime');
{
  const far = await certPem({ notAfterMs: Date.UTC(2060, 0, 1) }); const g = join(dir, 'far.pem'); writeFileSync(g, far);
  ok(/Not After : Jan  1 00:00:00 2060 GMT/.test(openssl(['x509', '-in', g, '-noout', '-text']).stdout), 'a 2060 expiry is accepted by openssl');
}
for (let n = 0; n <= 50; n++) {
  const d = crypto.randomBytes(n); const p = B.pem('X', new Uint8Array(d));
  const body = p.split('\n').slice(1, -2).join('');
  if (body !== d.toString('base64')) { failures.push('base64 length ' + n); break; }
  if (n === 50) passed++;
}
ok(B.pem('X', crypto.randomBytes(120)).split('\n').slice(1, -2).every((l) => l.length <= 64), 'pem lines are at most 64 characters');
ok(B.tbsCertificate(spec()).length === B.tbsCertificate(spec()).length && hex(B.tbsCertificate(spec())) === hex(B.tbsCertificate(spec())), 'the to-be-signed part is deterministic');

// ---- refusals ----
const bad = async (o, label, sg) => ok((await throws(() => B.buildCertificate(spec(o), sg ?? signer))) instanceof B.X509Fault, 'refused: ' + label);
await bad({ name: '' }, 'empty name');
await bad({ name: 'a'.repeat(64) }, 'name of 64 characters');
await bad({ name: 'has space' }, 'name with a space');
await bad({ name: '*.example' }, 'wildcard name');
await bad({ name: 'ž' }, 'non-ascii name');
await bad({ spki: spki.subarray(0, 90) }, 'short SPKI');
{ const t = new Uint8Array(spki); t[26] = 0x02; await bad({ spki: t }, 'compressed point marker'); }
{ const p384 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).publicKey.export({ type: 'spki', format: 'der' }); await bad({ spki: new Uint8Array(p384) }, 'P-384 key'); }
{ const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'der' }); await bad({ spki: new Uint8Array(rsa) }, 'RSA key'); }
await bad({ serial: new Uint8Array(7) }, 'short serial');
await bad({ serial: new Uint8Array(21).fill(1) }, 'long serial');
await bad({ serial: new Uint8Array(16) }, 'all-zero serial');
await bad({ notAfterMs: NB }, 'empty validity');
await bad({ notAfterMs: NB - 1 }, 'reversed validity');
await bad({ notBeforeMs: NaN }, 'NaN time');
await bad({}, 'raw r||s signature', async () => new Uint8Array(64).fill(7));
await bad({}, 'empty signature', async () => new Uint8Array(0));
await bad({}, 'signature with trailing bytes', async (t) => { const s = await signer(t); const o = new Uint8Array(s.length + 1); o.set(s); o[1] += 1; return o; });
await bad({}, 'non-minimal signature integer', async () => new Uint8Array([0x30, 0x08, 0x02, 0x02, 0x00, 0x01, 0x02, 0x02, 0x00, 0x01]));
ok((await throws(() => B.buildCertificate(spec(), async () => { throw new Error('signer down'); })))?.message === 'signer down', 'a failing signer propagates its error');

console.log('H017 X2 X509Builder (host): passed=' + passed + ' failed=' + failures.length);
for (const x of failures) console.log('  FAIL', x);
process.exit(failures.length ? 1 : 0);
