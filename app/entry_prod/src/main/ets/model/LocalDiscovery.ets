/**
 * Pure ArkTS parser for Syncthing Local Discovery v4 announcements (UDP port 21027).
 *
 * Security & bounds:
 * - Zero platform imports, zero I/O, zero logging.
 * - Strict size cap (MAX_DISCOVERY_BYTES = 4096) checked before decoding.
 * - Discovery is strictly a convenience hint for IP/port/ID autofill; peer identity
 *   is still pinned and verified via TLS certificate SHA-256 during pairing/sync.
 */

export const LOCAL_DISCOVERY_PORT: number = 21027;
export const MAX_DISCOVERY_BYTES: number = 4096;
export const MAX_DISCOVERED_PEERS: number = 8;

const MAGIC_0: number = 0x2e;
const MAGIC_1: number = 0xa7;
const MAGIC_2: number = 0xd9;
const MAGIC_3: number = 0x0b;
const MAX_ADDRESSES: number = 16;
const MAX_ADDRESS_LEN: number = 256;
const ALPHABET: string = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export interface DiscoveredPeer {
  deviceId: string;
  shortId: string;
  address: string;
  port: number;
}

interface ParsedEndpoint {
  host: string;
  port: number;
}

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

/** Formats a 32-byte SHA-256 certificate digest into a canonical 63-char Syncthing Device ID. */
export function formatDeviceId(idBytes: Uint8Array): string | undefined {
  if (idBytes.length !== 32) {
    return undefined;
  }
  let base32: string = '';
  let acc: number = 0;
  let bits: number = 0;
  for (let i = 0; i < 32; i++) {
    acc = (acc << 8) | idBytes[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      base32 += ALPHABET.charAt((acc >>> bits) & 31);
    }
  }
  if (bits > 0) {
    base32 += ALPHABET.charAt((acc << (5 - bits)) & 31);
  }
  if (base32.length !== 52) {
    return undefined;
  }
  let withChecks: string = '';
  for (let g = 0; g < 4; g++) {
    const chunk: string = base32.substring(g * 13, g * 13 + 13);
    withChecks += chunk + luhn32(chunk);
  }
  const groups: string[] = [];
  for (let i = 0; i < 8; i++) {
    groups.push(withChecks.substring(i * 7, i * 7 + 7));
  }
  return groups.join('-');
}

export function shortDeviceId(deviceId: string): string {
  if (deviceId.length < 15) {
    return deviceId;
  }
  return deviceId.substring(0, 7) + '-…-' + deviceId.substring(deviceId.length - 7);
}

function decodeAscii(bytes: Uint8Array, start: number, len: number): string | undefined {
  if (len <= 0 || len > MAX_ADDRESS_LEN || start + len > bytes.length) {
    return undefined;
  }
  let out: string = '';
  for (let i = 0; i < len; i++) {
    const b: number = bytes[start + i];
    if (b < 0x20 || b > 0x7e) {
      return undefined;
    }
    out += String.fromCharCode(b);
  }
  return out;
}

function isValidHost(host: string): boolean {
  if (host.length === 0 || host.length > 200) {
    return false;
  }
  for (let i = 0; i < host.length; i++) {
    const c: number = host.charCodeAt(i);
    if (c <= 0x20 || c > 0x7e || c === 0x2f || c === 0x5c) {
      return false;
    }
  }
  return true;
}

function parseTcpUrl(url: string, senderAddress: string): ParsedEndpoint | undefined {
  let rest: string = '';
  if (url.startsWith('tcp://')) {
    rest = url.substring(6);
  } else if (url.startsWith('tcp4://')) {
    rest = url.substring(7);
  } else {
    return undefined;
  }
  const slash: number = rest.indexOf('/');
  if (slash >= 0) {
    rest = rest.substring(0, slash);
  }
  let host: string = '';
  let portStr: string = '';
  if (rest.startsWith('[')) {
    const close: number = rest.indexOf(']');
    if (close < 0 || close + 1 >= rest.length || rest.charAt(close + 1) !== ':') {
      return undefined;
    }
    host = rest.substring(1, close);
    portStr = rest.substring(close + 2);
  } else {
    const colon: number = rest.lastIndexOf(':');
    if (colon < 0) {
      return undefined;
    }
    host = rest.substring(0, colon);
    portStr = rest.substring(colon + 1);
  }
  if (!/^[0-9]{1,5}$/.test(portStr)) {
    return undefined;
  }
  const port: number = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return undefined;
  }
  if (host === '' || host === '0.0.0.0' || host === '::') {
    host = senderAddress.trim();
  }
  if (!isValidHost(host)) {
    return undefined;
  }
  return { host: host, port: port };
}

/**
 * Parses a raw Syncthing Local Discovery v4 datagram.
 * Returns undefined on any invalid magic, truncation, oversized frame, or missing TCP endpoint.
 */
export function parseLocalAnnouncement(bytes: Uint8Array, senderAddress: string): DiscoveredPeer | undefined {
  if (bytes.length < 6 || bytes.length > MAX_DISCOVERY_BYTES) {
    return undefined;
  }
  if (bytes[0] !== MAGIC_0 || bytes[1] !== MAGIC_1 || bytes[2] !== MAGIC_2 || bytes[3] !== MAGIC_3) {
    return undefined;
  }
  let pos: number = 4;
  let idBytes: Uint8Array | undefined = undefined;
  const addresses: string[] = [];

  while (pos < bytes.length) {
    // Read protobuf tag varint (up to 5 bytes)
    let tag: number = 0;
    let shift: number = 0;
    let ok: boolean = false;
    for (let i = 0; i < 5 && pos < bytes.length; i++) {
      const b: number = bytes[pos++];
      tag |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) {
        ok = true;
        break;
      }
      shift += 7;
    }
    if (!ok || tag <= 0) {
      return undefined;
    }
    const fieldNum: number = tag >>> 3;
    const wireType: number = tag & 7;

    if (wireType === 0) {
      // Varint (e.g., instance_id) — skip up to 10 bytes
      let vOk: boolean = false;
      for (let i = 0; i < 10 && pos < bytes.length; i++) {
        if ((bytes[pos++] & 0x80) === 0) {
          vOk = true;
          break;
        }
      }
      if (!vOk) {
        return undefined;
      }
    } else if (wireType === 1) {
      if (pos + 8 > bytes.length) {
        return undefined;
      }
      pos += 8;
    } else if (wireType === 5) {
      if (pos + 4 > bytes.length) {
        return undefined;
      }
      pos += 4;
    } else if (wireType === 2) {
      // Length-delimited
      let len: number = 0;
      let lShift: number = 0;
      let lOk: boolean = false;
      for (let i = 0; i < 5 && pos < bytes.length; i++) {
        const b: number = bytes[pos++];
        len |= (b & 0x7f) << lShift;
        if ((b & 0x80) === 0) {
          lOk = true;
          break;
        }
        lShift += 7;
      }
      if (!lOk || len < 0 || pos + len > bytes.length) {
        return undefined;
      }
      if (fieldNum === 1 && len === 32) {
        idBytes = bytes.slice(pos, pos + 32);
      } else if (fieldNum === 2 && addresses.length < MAX_ADDRESSES) {
        const addr: string | undefined = decodeAscii(bytes, pos, len);
        if (addr !== undefined) {
          addresses.push(addr);
        }
      }
      pos += len;
    } else {
      return undefined;
    }
  }

  if (idBytes === undefined) {
    return undefined;
  }
  const deviceId: string | undefined = formatDeviceId(idBytes);
  if (deviceId === undefined) {
    return undefined;
  }

  let endpoint: ParsedEndpoint | undefined = undefined;
  for (let i = 0; i < addresses.length; i++) {
    const parsed: ParsedEndpoint | undefined = parseTcpUrl(addresses[i], senderAddress);
    if (parsed !== undefined) {
      endpoint = parsed;
      break;
    }
  }
  if (endpoint === undefined) {
    return undefined;
  }

  return {
    deviceId: deviceId,
    shortId: shortDeviceId(deviceId),
    address: endpoint.host,
    port: endpoint.port
  };
}

/** Merges a newly discovered peer into a bounded list, excluding ownDeviceId. */
export function mergeDiscoveredPeer(
  list: DiscoveredPeer[],
  peer: DiscoveredPeer,
  ownDeviceId: string
): DiscoveredPeer[] {
  if (ownDeviceId.length > 0 && peer.deviceId === ownDeviceId) {
    return list;
  }
  const next: DiscoveredPeer[] = [];
  let replaced: boolean = false;
  for (let i = 0; i < list.length; i++) {
    if (list[i].deviceId === peer.deviceId) {
      next.push(peer);
      replaced = true;
    } else {
      next.push(list[i]);
    }
  }
  if (!replaced) {
    if (next.length >= MAX_DISCOVERED_PEERS) {
      next.shift();
    }
    next.push(peer);
  }
  return next;
}
