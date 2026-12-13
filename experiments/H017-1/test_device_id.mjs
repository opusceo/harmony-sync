// Host checks of DeviceId.parseDeviceId over the production module. Vectors come from deviceid.py (the host reference that
// matched a real Syncthing log in X2) and from round trips. usage: node experiments/H017-1/test_device_id.mjs
import { createHash, randomBytes } from 'node:crypto';
import { loadCore } from './host_load.mjs';
const M = await loadCore(['DeviceId.ets']);
const { parseDeviceId, formatDeviceId, DeviceIdError } = M.DeviceId;
let passed = 0; const failures = [];
const ok = (c, l) => { if (c) passed++; else failures.push(l); };
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const faultOf = (s) => { try { parseDeviceId(s); return 'none'; } catch (e) { return e instanceof DeviceIdError ? e.fault : 'other:' + e.message; } };

// reference vector: SHA-256 of the bytes 0..255 computed by the python reference
const digest = new Uint8Array(createHash('sha256').update(Uint8Array.from({ length: 256 }, (_, i) => i)).digest());
import { execFileSync } from 'node:child_process';
const refId = execFileSync('python3', ['-c',
  "import sys; sys.path.insert(0,'experiments/H017-1'); import deviceid; print(deviceid.device_id(bytes(range(256))))"]).toString().trim();
ok(formatDeviceId(digest) === refId, 'production format equals the python reference');
ok(eq(parseDeviceId(refId), digest), 'parse(reference id) returns the digest');
ok(eq(parseDeviceId(refId.toLowerCase()), digest), 'lower case accepted');
ok(eq(parseDeviceId(refId.replaceAll('-', ' ')), digest), 'spaces instead of dashes accepted');
ok(eq(parseDeviceId(refId.replaceAll('-', '')), digest), 'no separators accepted');
ok(eq(parseDeviceId('  ' + refId + '\n'), digest), 'surrounding whitespace accepted');
for (let i = 0; i < 200; i++) {                                     // round trip over random digests
  const d = new Uint8Array(randomBytes(32));
  if (!eq(parseDeviceId(formatDeviceId(d)), d)) { failures.push('round trip ' + i); break; }
}
passed++;
// fault classes
ok(faultOf('') === 'LENGTH', 'empty is LENGTH');
ok(faultOf(refId.slice(0, -1)) === 'LENGTH', 'one character short is LENGTH');
ok(faultOf(refId + 'A') === 'LENGTH', 'one character long is LENGTH');
ok(faultOf(refId.replace(refId[0], '!')) === 'ALPHABET', 'foreign character is ALPHABET');
ok(faultOf(refId.replace(/[A-Z]/, '9').length === 63 ? refId.replace(/[A-Z]/, '9') : 'x') !== 'none', 'digit 9 outside the alphabet is rejected');
const flip = (id, at) => { const c = id.replaceAll('-', ''); const a = c[at] === 'A' ? 'B' : 'A'; return c.slice(0, at) + a + c.slice(at + 1); };
let allChecked = true;
for (let at = 0; at < 56; at++) { const f = faultOf(flip(refId, at)); if (f !== 'CHECK') { allChecked = false; failures.push('single-char change at ' + at + ' gave ' + f); } }
ok(allChecked, 'every single-character change is caught as CHECK');
// Transposition of two adjacent characters: Luhn-32 does not catch every one (a property of the algorithm). The production
// decision must agree with the independent python reference for each swap, so no swap is accepted that the reference rejects.
const c = refId.replaceAll('-', ''); const swaps = [];
for (let at = 0; at < 13; at++) if (c[at] !== c[at + 1]) swaps.push(c.slice(0, at) + c[at + 1] + c[at] + c.slice(at + 2));
const refAccepts = JSON.parse(execFileSync('python3', ['-c',
  "import sys,json; sys.path.insert(0,'experiments/H017-1'); import deviceid as d; xs=json.loads(sys.argv[1]); " +
  "print(json.dumps([d.luhn32(x[0:13])==x[13] and d.luhn32(x[14:27])==x[27] and d.luhn32(x[28:41])==x[41] and d.luhn32(x[42:55])==x[55] for x in xs]))",
  JSON.stringify(swaps)]).toString());
let agree = true; for (let i = 0; i < swaps.length; i++) { const accepted = faultOf(swaps[i]) === 'none'; if (accepted !== refAccepts[i]) agree = false; }
ok(swaps.length > 0 && agree, 'swap decisions agree with the python reference (' + refAccepts.filter((x) => !x).length + '/' + swaps.length + ' rejected)');
// a valid check character set over non-zero padding bits is rejected (not a digest of 256 bits)
const pad = (() => { // build 4 groups with last data char having non-zero low bits and correct luhn
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; const luhn = (g) => { let f = 1, t = 0; for (const ch of g) { const x = f * A.indexOf(ch); f = f === 1 ? 2 : 1; t += Math.floor(x / 32) + (x % 32); } return A[(32 - (t % 32)) % 32]; };
  const g = 'AAAAAAAAAAAAB'; return [g, g, g, g].map((x) => x + luhn(x)).join(''); })();
ok(faultOf(pad) === 'CHECK', 'non-zero padding bits rejected');
// lookalike digits as Syncthing normalises them
const lk = refId.replaceAll('O', '0').replaceAll('I', '1').replaceAll('B', '8');
ok(eq(parseDeviceId(lk), digest), 'lookalike digits 0/1/8 accepted');
console.log('device id (host): passed=' + passed + ' failed=' + failures.length);
if (failures.length) { console.log(failures.join('\n')); process.exit(1); }
