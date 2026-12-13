import { deviceID } from './BepCodec';

// H017: parsing of a device ID typed by the user. A Syncthing device ID is base32(SHA-256(DER certificate)) in four
// 13-character groups, each followed by a Luhn-32 check character, shown as eight groups of seven separated by '-'.
// The 32 bytes returned here are the pin: SyncSession compares them with the digest of the certificate the peer presents.
// The check characters only catch typing mistakes. They add no security; the pin does.

export type DeviceIdFault = 'LENGTH' | 'ALPHABET' | 'CHECK';

export class DeviceIdError extends Error {
  readonly fault: DeviceIdFault;
  constructor(fault: DeviceIdFault) {
    super('device id ' + fault);
    this.fault = fault;
  }
}

const ALPHABET: string = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function luhn32(group: string): string {
  let factor: number = 1;
  let sum: number = 0;
  for (let i = 0; i < group.length; i++) {
    const v: number = factor * ALPHABET.indexOf(group.charAt(i));
    factor = factor === 1 ? 2 : 1;
    sum += Math.floor(v / 32) + (v % 32);
  }
  return ALPHABET.charAt((32 - (sum % 32)) % 32);
}

/**
 * Parses a typed device ID into the 32-byte SHA-256 digest of the peer certificate.
 * Accepts upper or lower case, spaces and dashes anywhere, and Syncthing's lookalike digits (0 for O, 1 for I, 8 for B).
 * Any other deviation is a fault; a wrong check character is never repaired.
 */
export function parseDeviceId(text: string): Uint8Array {
  let s: string = '';
  for (let i = 0; i < text.length; i++) {
    const c: string = text.charAt(i);
    if (c === ' ' || c === '-' || c === '\t' || c === '\n' || c === '\r') {
      continue;
    }
    s += c.toUpperCase();
  }
  if (s.length !== 56) {
    throw new DeviceIdError('LENGTH');
  }
  let n: string = '';
  for (let i = 0; i < s.length; i++) {
    let c: string = s.charAt(i);
    if (c === '0') {
      c = 'O';
    } else if (c === '1') {
      c = 'I';
    } else if (c === '8') {
      c = 'B';
    }
    if (ALPHABET.indexOf(c) < 0) {
      throw new DeviceIdError('ALPHABET');
    }
    n += c;
  }
  let data: string = '';
  for (let g = 0; g < 4; g++) {
    const group: string = n.substring(g * 14, g * 14 + 13);
    if (luhn32(group) !== n.charAt(g * 14 + 13)) {
      throw new DeviceIdError('CHECK');
    }
    data += group;
  }
  // 52 base32 characters are 260 bits: 256 bits of digest and 4 padding bits that must be zero.
  const out: Uint8Array = new Uint8Array(32);
  let acc: number = 0;
  let bits: number = 0;
  let at: number = 0;
  for (let i = 0; i < data.length; i++) {
    acc = acc * 32 + ALPHABET.indexOf(data.charAt(i));
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      const div: number = Math.pow(2, bits);
      if (at < 32) {
        out[at] = Math.floor(acc / div);
        at++;
      }
      acc = acc % div;
    }
  }
  if (acc !== 0) {
    throw new DeviceIdError('CHECK');
  }
  return out;
}

/** The canonical display form of a digest (the same text Syncthing shows). */
export function formatDeviceId(digest: Uint8Array): string {
  return deviceID(digest);
}
