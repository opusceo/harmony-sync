/**
 * Frame decoding policy of H013.1b, taken over from the R018 acceptance contract
 * (experiments/R018-interop/ACCEPTANCE.md, AC-F1 / AC-U / AC-R) without a change of the rules.
 *
 * This is the only place where a decoded frame arises. Stream.nextFrame() and PeerLink.next() are
 * loops over decodeFrame. The caps below are the single authority of the wire limits; BepCodec
 * re-exports them under its historical names.
 */
import { WireReader, wireWellFormed } from './Wire';
import { Lz4Fault, lz4Decode } from './Lz4';

export const HEADER_MAX: number = 1024;
export const BODY_MAX: number = 65536;
export const INDEX_MAX: number = 2097152;
export const RESPONSE_MAX: number = 16777216 + 64;
export const SKIP_FRAMES_MAX: number = 256;      // unknown-type frames tolerated per session
export const SKIP_BYTES_MAX: number = 1048576;   // ... and their total wire bytes
export const RESPONSE_UNCHECKED: number = -2;    // no outstanding-request context supplied (type cap only)
export const NO_REQUEST: number = -1;            // no request outstanding: a compressed Response is unsolicited

export class SessionState {
  firstKnownSeen: boolean = false;
  skippedFrames: number = 0;
  skippedBytes: number = 0;
}

/** kind: 'frame' | 'skip' | 'incomplete' | 'error'; category of an error: protocol_error | client_limit | ref_laxity */
export class FrameResult {
  kind: string = 'error';
  messageType: number = 0;
  body: Uint8Array = new Uint8Array(0);
  category: string = '';
  reason: string = '';
  consumed: number = 0;
}

/** The one allocation of a decoded frame; injectable so a test can prove nothing is allocated above the cap. */
export class Allocator {
  alloc(n: number): Uint8Array { return new Uint8Array(n); }
}

export function typeCap(t: number): number {
  return t === 4 ? RESPONSE_MAX : ((t === 1 || t === 2) ? INDEX_MAX : BODY_MAX);
}

function fail(cat: string, reason: string): FrameResult {
  const r: FrameResult = new FrameResult();
  r.kind = 'error'; r.category = cat; r.reason = reason;
  return r;
}

function u32(a: Uint8Array, p: number): number {
  return a[p] * 16777216 + a[p + 1] * 65536 + a[p + 2] * 256 + a[p + 3];
}

export function decodeFrame(buf: Uint8Array, st: SessionState, expectedResponseMax: number,
  mem: Allocator): FrameResult {
  if (buf.length < 2) {
    const r: FrameResult = new FrameResult(); r.kind = 'incomplete'; return r;
  }
  const hlen: number = buf[0] * 256 + buf[1];
  if (hlen > HEADER_MAX) { return fail('client_limit', 'header length limit'); }
  if (buf.length < 2 + hlen + 4) {
    const r: FrameResult = new FrameResult(); r.kind = 'incomplete'; return r;
  }
  let mtype: number = 0;
  let comp: number = 0;
  try {
    const h: WireReader = new WireReader(buf.subarray(2, 2 + hlen));
    while (!h.done()) {
      const t: number = h.tag();
      if (t === 8) { mtype = h.varint(); }
      else if (t === 16) { comp = h.varint(); }
      else { h.skip(t % 8); }
    }
  } catch (e) {
    return fail('protocol_error', 'malformed header');
  }
  // A type outside int32 is never an unknown type to skip: a decoder that truncates it would read another frame.
  if (mtype > 2147483647) { return fail('protocol_error', 'message type out of range'); }
  if (comp !== 0 && comp !== 1) { return fail('protocol_error', 'unknown message compression'); }
  const n: number = u32(buf, 2 + hlen);
  let cap: number = typeCap(mtype);
  if (mtype === 4 && expectedResponseMax !== RESPONSE_UNCHECKED) {
    if (expectedResponseMax < 0) {
      if (comp === 1) { return fail('protocol_error', 'unsolicited compressed response'); }
    } else {
      // Worst-case LZ4 expansion of a response that answers the outstanding request.
      cap = Math.min(cap, expectedResponseMax + Math.floor(expectedResponseMax / 255) + 32);
    }
  }
  if (n > cap) { return fail('client_limit', 'body length limit'); }            // wire size, before reading the body
  const total: number = 6 + hlen + n;
  if (buf.length < total) {
    const r: FrameResult = new FrameResult(); r.kind = 'incomplete'; return r;
  }
  if (mtype > 7) {                                                              // unknown type: skip, never decode
    if (st.skippedFrames + 1 > SKIP_FRAMES_MAX || st.skippedBytes + total > SKIP_BYTES_MAX) {
      return fail('client_limit', 'unknown-type skip budget exceeded');
    }
    st.skippedFrames++; st.skippedBytes += total;
    const r: FrameResult = new FrameResult();
    r.kind = 'skip'; r.messageType = mtype; r.consumed = total;
    return r;
  }
  // F8: a Close may be the first frame (the peer ends the relation before its ClusterConfig); its reason is kept. Anything else first is refused.
  if (!st.firstKnownSeen && mtype !== 0 && mtype !== 7) { return fail('protocol_error', 'ClusterConfig must be first'); }
  let body: Uint8Array = buf.subarray(6 + hlen, total);
  if (comp === 1) {
    if (body.length < 4) { return fail('protocol_error', 'compressed message too short'); }
    const declared: number = u32(body, 0);
    const dcap: number = (mtype === 4 && expectedResponseMax >= 0) ? expectedResponseMax : typeCap(mtype);
    if (declared > dcap) { return fail('client_limit', 'declared uncompressed size exceeds cap'); }   // BEFORE allocating
    const out: Uint8Array = mem.alloc(declared);
    try {
      lz4Decode(body, 4, body.length, out);
    } catch (e) {
      const reason: string = (e instanceof Lz4Fault) ? (e as Lz4Fault).reason : 'lz4 failure';
      // The reference accepts a block that carries no data and a block shorter than its prefix; we refuse both.
      const lax: boolean = body.length === 4 || reason === 'output shorter than declared size';
      return fail(lax ? 'ref_laxity' : 'protocol_error', 'lz4: ' + reason);
    }
    body = out;
  }
  if (!wireWellFormed(body)) { return fail('protocol_error', 'unmarshal'); }
  st.firstKnownSeen = true;
  const r: FrameResult = new FrameResult();
  r.kind = 'frame'; r.messageType = mtype; r.body = body; r.consumed = total;
  return r;
}
