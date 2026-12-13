// The certificate kit reports validity as the raw ASN.1 time string: UTCTime "yyMMddHHmmssZ" (X2 measured "461202190537Z")
// or GeneralizedTime "yyyyMMddHHmmssZ". Parsing is strict: any other shape is undefined and the caller treats the certificate
// as invalid. RFC 5280: a two-digit year below 50 is 20yy, otherwise 19yy.

function digits(s: string, from: number, count: number): number {
  let v: number = 0;
  for (let i = from; i < from + count; i++) {
    const c: number = s.charCodeAt(i);
    if (c < 48 || c > 57) {
      return -1;
    }
    v = v * 10 + (c - 48);
  }
  return v;
}

export function parseAsn1Time(s: string): number | undefined {
  let year: number = 0;
  let at: number = 0;
  if (s.length === 13) {
    const yy: number = digits(s, 0, 2);
    if (yy < 0) {
      return undefined;
    }
    year = yy < 50 ? 2000 + yy : 1900 + yy;
    at = 2;
  } else if (s.length === 15) {
    year = digits(s, 0, 4);
    if (year < 0) {
      return undefined;
    }
    at = 4;
  } else {
    return undefined;
  }
  if (s.charAt(s.length - 1) !== 'Z') {
    return undefined;
  }
  const month: number = digits(s, at, 2);
  const day: number = digits(s, at + 2, 2);
  const hour: number = digits(s, at + 4, 2);
  const minute: number = digits(s, at + 6, 2);
  const second: number = digits(s, at + 8, 2);
  if (month < 1 || month > 12 || day < 1 || hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59) {
    return undefined;
  }
  const ms: number = Date.UTC(year, month - 1, day, hour, minute, second);
  const back: Date = new Date(ms);
  if (back.getUTCFullYear() !== year || back.getUTCMonth() !== month - 1 || back.getUTCDate() !== day) {
    return undefined;                  // 31 February and the like
  }
  return ms;
}

/** '' when nowMs lies inside [notBefore, notAfter]; otherwise a stable code. */
export function validityCode(notBefore: string, notAfter: string, nowMs: number): string {
  const from: number | undefined = parseAsn1Time(notBefore);
  const to: number | undefined = parseAsn1Time(notAfter);
  if (from === undefined || to === undefined || to < from) {
    return 'IDENTITY_INVALID';
  }
  if (nowMs < from || nowMs > to) {
    return 'IDENTITY_EXPIRED';
  }
  return '';
}
