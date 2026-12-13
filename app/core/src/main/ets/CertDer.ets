// Extracts the SubjectPublicKeyInfo from a DER certificate. The certificate kit's own public-key object cannot be handed to the
// crypto framework (the process aborts in a CFI check, measured in H017 X7), so the key crosses between the two kits as bytes.
// Strict: definite lengths only, every length is bounds-checked against its parent, the shape must be exactly what
// RFC 5280 gives for a v3 certificate. Anything else throws and the caller treats the certificate as invalid.

const DER_MAX: number = 4096;

interface Tlv {
  tag: number;
  start: number;     // first content byte
  end: number;       // one past the last content byte
}

function readTlv(b: Uint8Array, pos: number, limit: number): Tlv {
  if (pos + 2 > limit) {
    throw new Error('der');
  }
  const tag: number = b[pos];
  let len: number = b[pos + 1];
  let at: number = pos + 2;
  if (len >= 0x80) {
    const n: number = len & 0x7f;
    if (n === 0 || n > 2 || at + n > limit) {
      throw new Error('der');                     // indefinite or oversized length
    }
    len = 0;
    for (let i = 0; i < n; i++) {
      len = len * 256 + b[at + i];
    }
    at += n;
    if (len < 0x80 || (n === 2 && len < 0x100)) {
      throw new Error('der');                     // not the shortest form (0x81 needs >= 0x80, 0x82 needs >= 0x100)
    }
  }
  if (at + len > limit) {
    throw new Error('der');
  }
  return { tag: tag, start: at, end: at + len };
}

export function subjectPublicKeyInfo(der: Uint8Array): Uint8Array {
  if (der.length < 16 || der.length > DER_MAX) {
    throw new Error('der');
  }
  const cert: Tlv = readTlv(der, 0, der.length);
  if (cert.tag !== 0x30 || cert.end !== der.length) {
    throw new Error('der');
  }
  const tbs: Tlv = readTlv(der, cert.start, cert.end);
  if (tbs.tag !== 0x30) {
    throw new Error('der');
  }
  let pos: number = tbs.start;
  let field: Tlv = readTlv(der, pos, tbs.end);
  if (field.tag === 0xa0) {                      // explicit version
    pos = field.end;
    field = readTlv(der, pos, tbs.end);
  }
  // serialNumber, signature, issuer, validity, subject, then subjectPublicKeyInfo
  const expected: number[] = [0x02, 0x30, 0x30, 0x30, 0x30];
  for (let i = 0; i < expected.length; i++) {
    if (field.tag !== expected[i]) {
      throw new Error('der');
    }
    pos = field.end;
    field = readTlv(der, pos, tbs.end);
  }
  if (field.tag !== 0x30) {
    throw new Error('der');
  }
  const spki: Uint8Array = der.slice(pos, field.end);
  // inner shape: SEQUENCE { SEQUENCE algorithm, BIT STRING key }
  const inner: Tlv = readTlv(spki, 0, spki.length);
  const alg: Tlv = readTlv(spki, inner.start, inner.end);
  const key: Tlv = readTlv(spki, alg.end, inner.end);
  if (inner.end !== spki.length || alg.tag !== 0x30 || key.tag !== 0x03 || key.end !== inner.end) {
    throw new Error('der');
  }
  return spki;
}
