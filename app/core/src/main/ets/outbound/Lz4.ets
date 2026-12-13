/**
 * Strict LZ4 block decoder, decode only: we never compress a frame we send.
 *
 * The caller must have capped the declared output size before calling; the decoder itself never
 * allocates and refuses every stream that does not end exactly at the declared size.
 */
export class Lz4Fault extends Error {
  readonly reason: string;
  constructor(reason: string) { super(reason); this.reason = reason; }
}

export function lz4Decode(src: Uint8Array, start: number, end: number, out: Uint8Array): void {
  const outSize: number = out.length;
  let o: number = 0;
  let i: number = start;
  while (true) {
    if (i >= end) { throw new Lz4Fault('truncated: missing token'); }
    const tok: number = src[i++];
    let lit: number = tok >> 4;
    if (lit === 15) {
      while (true) {
        if (i >= end) { throw new Lz4Fault('truncated: literal length'); }
        const b: number = src[i++];
        lit += b;
        if (lit > outSize) { throw new Lz4Fault('output exceeds declared size'); }
        if (b !== 255) { break; }
      }
    }
    if (lit > end - i) { throw new Lz4Fault('truncated: literals'); }
    if (o + lit > outSize) { throw new Lz4Fault('output exceeds declared size'); }
    out.set(src.subarray(i, i + lit), o);
    o += lit; i += lit;
    if (i === end) { break; }                                   // the final sequence carries literals only
    if (end - i < 2) { throw new Lz4Fault('truncated: offset'); }
    const off: number = src[i] | (src[i + 1] << 8);
    i += 2;
    if (off === 0) { throw new Lz4Fault('zero offset'); }
    if (off > o) { throw new Lz4Fault('offset before start of output'); }
    let ml: number = tok & 15;
    if (ml === 15) {
      while (true) {
        if (i >= end) { throw new Lz4Fault('truncated: match length'); }
        const b: number = src[i++];
        ml += b;
        if (ml > outSize) { throw new Lz4Fault('output exceeds declared size'); }
        if (b !== 255) { break; }
      }
    }
    ml += 4;
    if (o + ml > outSize) { throw new Lz4Fault('output exceeds declared size'); }
    for (let k = 0; k < ml; k++) { out[o] = out[o - off]; o++; }   // byte-wise: overlap-safe
  }
  if (o !== outSize) { throw new Lz4Fault('output shorter than declared size'); }
}
