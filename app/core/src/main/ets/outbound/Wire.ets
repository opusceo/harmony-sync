/**
 * Minimal protobuf wire reader of the frame decoder. No platform imports: the same source runs in the
 * application and in the host acceptance suite.
 */
export class WireFault extends Error {
  constructor(m: string) { super(m); }
}

export class WireReader {
  private a: Uint8Array;
  private p: number = 0;
  constructor(a: Uint8Array) { this.a = a; }
  done(): boolean { return this.p >= this.a.length; }
  varint(): number {
    let n: number = 0;
    let f: number = 1;
    for (let i = 0; i < 10; i++) {
      if (this.p >= this.a.length) { throw new WireFault('truncated varint'); }
      const b: number = this.a[this.p++];
      n += (b % 128) * f;
      // A tenth byte may only carry bit 63: anything above overflows 64 bits and is refused, as the reference does.
      if (i === 9 && b > 1) { throw new WireFault('varint overflow'); }
      if (b < 128) { return n; }
      f *= 128;
    }
    throw new WireFault('overlong varint');
  }
  tag(): number { return this.varint(); }               // field*8 + wiretype
  bytes(): Uint8Array {
    const len: number = this.varint();
    if (len > this.a.length - this.p) { throw new WireFault('truncated field'); }
    const out: Uint8Array = this.a.subarray(this.p, this.p + len);
    this.p += len;
    return out;
  }
  skip(wt: number): void {
    if (wt === 0) { this.varint(); }
    else if (wt === 2) { this.bytes(); }
    else if (wt === 1) { this.take(8); }
    else if (wt === 5) { this.take(4); }
    else { throw new WireFault('unsupported wire type'); }
  }
  private take(n: number): void {
    if (n > this.a.length - this.p) { throw new WireFault('truncated field'); }
    this.p += n;
  }
}

/** True iff the whole buffer is a structurally valid protobuf message; field number 0 is invalid. */
export function wireWellFormed(b: Uint8Array): boolean {
  try {
    const r: WireReader = new WireReader(b);
    while (!r.done()) {
      const t: number = r.tag();
      if (Math.floor(t / 8) === 0) { return false; }
      r.skip(t % 8);
    }
    return true;
  } catch (e) {
    return false;
  }
}
