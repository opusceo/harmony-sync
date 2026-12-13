// Host checks of CertTime over the production module; OpenSSL's own notBefore/notAfter strings are the independent judge.
// usage: node experiments/H017-1/test_cert_time.mjs
import { execFileSync } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadCore } from './host_load.mjs';
const M = await loadCore(['CertTime.ets']);
const { parseAsn1Time, validityCode } = M.CertTime;
let passed = 0; const failures = [];
const ok = (c, l) => { if (c) passed++; else failures.push(l); };
const d = (s) => Date.UTC(...s);
ok(parseAsn1Time('461202190537Z') === d([2046, 11, 2, 19, 5, 37]), 'UTCTime 46 is 2046 (the value the device reported in X2)');
ok(parseAsn1Time('491231235959Z') === d([2049, 11, 31, 23, 59, 59]), 'UTCTime 49 is 2049');
ok(parseAsn1Time('500101000000Z') === d([1950, 0, 1, 0, 0, 0]), 'UTCTime 50 is 1950 (RFC 5280)');
ok(parseAsn1Time('20511202190537Z') === d([2051, 11, 2, 19, 5, 37]), 'GeneralizedTime 2051');
ok(parseAsn1Time('240229000000Z') === d([2024, 1, 29, 0, 0, 0]), 'leap day accepted');
for (const bad of ['', 'x', '461202190537', '461202190537z', '4612021905Z', '461302190537Z', '461200190537Z', '461202240537Z', '461202196037Z', '461202190560Z',
  '230229000000Z', '230431000000Z', '46120219053AZ', '4612021905370Z', '2046120219053700Z', ' 461202190537Z', '461202190537Z '])
  ok(parseAsn1Time(bad) === undefined, 'rejected: ' + JSON.stringify(bad));
// validity decisions
const now = d([2026, 11, 7, 12, 0, 0]);
ok(validityCode('261201000000Z', '461202190537Z', now) === '', 'inside the window');
ok(validityCode('261207120000Z', '461202190537Z', now) === '', 'boundary notBefore == now');
ok(validityCode('271201000000Z', '461202190537Z', now) === 'IDENTITY_EXPIRED', 'not yet valid');
ok(validityCode('200101000000Z', '261206000000Z', now) === 'IDENTITY_EXPIRED', 'expired');
ok(validityCode('261201000000Z', 'garbage', now) === 'IDENTITY_INVALID', 'unparseable notAfter');
ok(validityCode('461202190537Z', '261201000000Z', now) === 'IDENTITY_INVALID', 'notAfter before notBefore');
// independence: openssl's strings for a generated certificate parse to the dates openssl was asked for
const dir = mkdtempSync(join(tmpdir(), 'h017-time-'));
execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', join(dir, 'k.pem'), '-out', join(dir, 'c.pem'), '-subj', '/CN=t', '-days', '7300'], { stdio: 'ignore' });
const text = execFileSync('openssl', ['x509', '-in', join(dir, 'c.pem'), '-noout', '-startdate', '-enddate', '-dateopt', 'iso_8601']).toString();
const m = [...text.matchAll(/=(\d{4})-(\d\d)-(\d\d)(?: |T)(\d\d):(\d\d):(\d\d)/g)];
const asn = (a) => a.slice(1, 7).join('').slice(2) + 'Z';
ok(m.length === 2 && parseAsn1Time(asn(m[0])) === d([+m[0][1], +m[0][2] - 1, +m[0][3], +m[0][4], +m[0][5], +m[0][6]]), 'openssl notBefore round trip');
ok(m.length === 2 && parseAsn1Time(asn(m[1])) !== undefined && parseAsn1Time(asn(m[1])) > Date.now(), 'openssl notAfter parses and lies in the future');
console.log('cert time (host): passed=' + passed + ' failed=' + failures.length);
if (failures.length) { console.log(failures.join('\n')); process.exit(1); }
