/**
 * Minimal X.509 v3 builder for the self-signed device certificate of a Syncthing peer (H017 X2).
 *
 * The platform offers no API that creates a certificate (cert kit parses and validates only), so the
 * to-be-signed structure is encoded here. The module is pure: no platform import, the public key arrives as
 * a SubjectPublicKeyInfo DER and the signature is produced by a callback, so the same source runs on the
 * device (cryptoFramework) and in the host acceptance suite (Node crypto + OpenSSL as the independent judge).
 *
 * Shape (measured on a real Syncthing 1.27.2 certificate, experiments/H017-1/RESULT-X1.md):
 *   subject = issuer = O=Syncthing, OU=Automatically Generated, CN=<name>; v3; ecdsa-with-SHA256;
 *   KeyUsage (critical) digitalSignature+keyEncipherment; ExtendedKeyUsage serverAuth+clientAuth;
 *   BasicConstraints (critical) CA:FALSE; SubjectAltName DNS:<name>.
 */
export class X509Fault extends Error {
  constructor(m: string) { super(m); }
}

export interface CertSpec {
  name: string;            // CN and the DNS SAN; Syncthing peers expect "syncthing"
  spki: Uint8Array;        // SubjectPublicKeyInfo DER of the key that signs
  serial: Uint8Array;      // 8..20 random bytes; normalised to a positive minimal INTEGER
  notBeforeMs: number;
  notAfterMs: number;
}

export type Signer = (tbs: Uint8Array) => Promise<Uint8Array>;   // returns the DER ECDSA-Sig-Value

const NAME_MAX: number = 63;

function cat(parts: Uint8Array[]): Uint8Array {
  let n: number = 0;
  for (let i = 0; i < parts.length; i++) { n += parts[i].length; }
  const out: Uint8Array = new Uint8Array(n);
  let p: number = 0;
  for (let i = 0; i < parts.length; i++) { out.set(parts[i], p); p += parts[i].length; }
  return out;
}

function lengthOf(n: number): Uint8Array {
  if (n < 128) { return new Uint8Array([n]); }
  if (n < 256) { return new Uint8Array([0x81, n]); }
  if (n < 65536) { return new Uint8Array([0x82, Math.floor(n / 256), n % 256]); }
  throw new X509Fault('length too large');
}

function tlv(tag: number, body: Uint8Array): Uint8Array {
  return cat([new Uint8Array([tag]), lengthOf(body.length), body]);
}

function seq(parts: Uint8Array[]): Uint8Array { return tlv(0x30, cat(parts)); }

export function oid(dotted: string): Uint8Array {
  const arcs: string[] = dotted.split('.');
  if (arcs.length < 2) { throw new X509Fault('bad oid'); }
  const nums: number[] = [];
  for (let i = 0; i < arcs.length; i++) {
    if (!/^(0|[1-9][0-9]{0,8})$/.test(arcs[i])) { throw new X509Fault('bad oid'); }
    nums.push(Number(arcs[i]));
  }
  if (nums[0] > 2 || (nums[0] < 2 && nums[1] > 39)) { throw new X509Fault('bad oid'); }
  const bytes: number[] = [nums[0] * 40 + nums[1]];
  for (let i = 2; i < nums.length; i++) {
    const chunk: number[] = [];
    let v: number = nums[i];
    chunk.push(v % 128);
    v = Math.floor(v / 128);
    while (v > 0) { chunk.push(128 + (v % 128)); v = Math.floor(v / 128); }
    for (let j = chunk.length - 1; j >= 0; j--) { bytes.push(chunk[j]); }
  }
  return tlv(0x06, new Uint8Array(bytes));
}

function ascii(s: string): Uint8Array {
  const out: Uint8Array = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) {
    const c: number = s.charCodeAt(i);
    if (c < 0x20 || c > 0x7e) { throw new X509Fault('not printable ascii'); }
    out[i] = c;
  }
  return out;
}

/** A positive INTEGER with the minimal encoding: no redundant leading zero, a zero byte when bit 7 is set. */
export function integer(raw: Uint8Array): Uint8Array {
  let start: number = 0;
  while (start < raw.length - 1 && raw[start] === 0) { start++; }
  const body: Uint8Array = raw.subarray(start);
  if (body.length === 0 || (body.length === 1 && body[0] === 0)) { throw new X509Fault('serial must be positive'); }
  return tlv(0x02, (body[0] & 0x80) !== 0 ? cat([new Uint8Array([0]), body]) : body);
}

function rdn(oidDotted: string, value: string): Uint8Array {
  return tlv(0x31, seq([oid(oidDotted), tlv(0x13, ascii(value))]));   // PrintableString-compatible subset checked below
}

function pad2(n: number): string { return n < 10 ? '0' + n.toString() : n.toString(); }

/** UTCTime for 1950..2049, GeneralizedTime otherwise (RFC 5280 4.1.2.5). */
export function time(ms: number): Uint8Array {
  if (!Number.isFinite(ms)) { throw new X509Fault('bad time'); }
  const d: Date = new Date(ms);
  const y: number = d.getUTCFullYear();
  const rest: string = pad2(d.getUTCMonth() + 1) + pad2(d.getUTCDate()) + pad2(d.getUTCHours()) +
    pad2(d.getUTCMinutes()) + pad2(d.getUTCSeconds()) + 'Z';
  if (y >= 1950 && y <= 2049) { return tlv(0x17, ascii(pad2(y % 100) + rest)); }
  if (y < 1000 || y > 9999) { throw new X509Fault('year out of range'); }
  return tlv(0x18, ascii(y.toString() + rest));
}

function extension(oidDotted: string, critical: boolean, value: Uint8Array): Uint8Array {
  const parts: Uint8Array[] = [oid(oidDotted)];
  if (critical) { parts.push(tlv(0x01, new Uint8Array([0xff]))); }
  parts.push(tlv(0x04, value));
  return seq(parts);
}

function checkName(name: string): void {
  if (name.length === 0 || name.length > NAME_MAX) { throw new X509Fault('bad name length'); }
  if (!/^[A-Za-z0-9.-]+$/.test(name)) { throw new X509Fault('bad name characters'); }
}

function checkSpki(spki: Uint8Array): void {
  // SEQUENCE { SEQUENCE { OID id-ecPublicKey, OID prime256v1 }, BIT STRING 04||X||Y }: exactly the P-256 form.
  const head: number[] = [0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04];
  if (spki.length !== 91) { throw new X509Fault('public key is not an uncompressed P-256 SubjectPublicKeyInfo'); }
  for (let i = 0; i < head.length; i++) {
    if (spki[i] !== head[i]) { throw new X509Fault('public key is not an uncompressed P-256 SubjectPublicKeyInfo'); }
  }
}

/** The to-be-signed part, exposed so that a test can sign it independently. */
export function tbsCertificate(spec: CertSpec): Uint8Array {
  checkName(spec.name);
  checkSpki(spec.spki);
  if (spec.serial.length < 8 || spec.serial.length > 20) { throw new X509Fault('serial length'); }
  if (!(spec.notAfterMs > spec.notBeforeMs)) { throw new X509Fault('validity is empty'); }
  const ecdsaSha256: Uint8Array = seq([oid('1.2.840.10045.4.3.2')]);
  const name: Uint8Array = seq([
    rdn('2.5.4.10', 'Syncthing'), rdn('2.5.4.11', 'Automatically Generated'), rdn('2.5.4.3', spec.name)
  ]);
  const exts: Uint8Array = seq([
    extension('2.5.29.15', true, tlv(0x03, new Uint8Array([0x05, 0xa0]))),                       // digitalSignature | keyEncipherment
    extension('2.5.29.37', false, seq([oid('1.3.6.1.5.5.7.3.1'), oid('1.3.6.1.5.5.7.3.2')])),   // serverAuth, clientAuth
    extension('2.5.29.19', true, seq([])),                                                      // CA:FALSE
    extension('2.5.29.17', false, seq([tlv(0x82, ascii(spec.name))]))                           // DNS name
  ]);
  return seq([
    tlv(0xa0, tlv(0x02, new Uint8Array([2]))),                                                  // v3
    integer(spec.serial),
    ecdsaSha256,
    name,
    seq([time(spec.notBeforeMs), time(spec.notAfterMs)]),
    name,
    spec.spki,
    tlv(0xa3, exts)
  ]);
}

/** Structural check of an ECDSA-Sig-Value DER: SEQUENCE { INTEGER r, INTEGER s }, both positive, minimal. */
export function checkEcdsaDer(sig: Uint8Array): void {
  if (sig.length < 8 || sig.length > 72 || sig[0] !== 0x30 || sig[1] !== sig.length - 2) { throw new X509Fault('signature is not DER'); }
  let p: number = 2;
  for (let k = 0; k < 2; k++) {
    if (p + 2 > sig.length || sig[p] !== 0x02) { throw new X509Fault('signature is not DER'); }
    const n: number = sig[p + 1];
    if (n === 0 || p + 2 + n > sig.length || (sig[p + 2] & 0x80) !== 0) { throw new X509Fault('signature is not DER'); }
    if (n > 1 && sig[p + 2] === 0 && (sig[p + 3] & 0x80) === 0) { throw new X509Fault('signature is not minimal'); }
    p += 2 + n;
  }
  if (p !== sig.length) { throw new X509Fault('signature is not DER'); }
}

export async function buildCertificate(spec: CertSpec, sign: Signer): Promise<Uint8Array> {
  const tbs: Uint8Array = tbsCertificate(spec);
  const sig: Uint8Array = await sign(tbs);
  checkEcdsaDer(sig);
  return seq([tbs, seq([oid('1.2.840.10045.4.3.2')]), tlv(0x03, cat([new Uint8Array([0]), sig]))]);
}

const B64: string = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

export function pem(label: string, der: Uint8Array): string {
  let b: string = '';
  for (let i = 0; i < der.length; i += 3) {
    const a: number = der[i];
    const c: number = i + 1 < der.length ? der[i + 1] : 0;
    const d: number = i + 2 < der.length ? der[i + 2] : 0;
    b += B64.charAt(a >> 2) + B64.charAt(((a & 3) << 4) | (c >> 4));
    b += i + 1 < der.length ? B64.charAt(((c & 15) << 2) | (d >> 6)) : '=';
    b += i + 2 < der.length ? B64.charAt(d & 63) : '=';
  }
  let body: string = '';
  for (let i = 0; i < b.length; i += 64) { body += b.substring(i, i + 64) + '\n'; }
  return '-----BEGIN ' + label + '-----\n' + body + '-----END ' + label + '-----\n';
}
