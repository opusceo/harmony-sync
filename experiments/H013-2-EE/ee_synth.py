"""H013.2 E-E: the HOST's own implementation of the synthetic file content of EeLab.ets (synthByte). Written separately in Python so that
the expected SHA-256 of a source file is computed outside the app. Must stay byte-identical to EeLab.synthByte (test_ee_lab.mjs checks it).
"""
import hashlib

M = 0xFFFFFFFF


def synth_bytes(seed, size):
    try:
        import numpy as np
    except ImportError:
        np = None
    s = (seed * 0x85EBCA77) & M
    if np is not None:
        i = np.arange(size, dtype=np.uint64)
        x = ((i * np.uint64(0x9E3779B1)) & np.uint64(M)) ^ np.uint64(s)
        x ^= x >> np.uint64(15)
        x = (x * np.uint64(0x2C1B3C6D)) & np.uint64(M)
        x ^= x >> np.uint64(12)
        x = (x * np.uint64(0x297A2D39)) & np.uint64(M)
        x ^= x >> np.uint64(15)
        return (x & np.uint64(0xFF)).astype(np.uint8).tobytes()
    out = bytearray(size)
    for i in range(size):
        x = ((i * 0x9E3779B1) & M) ^ s
        x ^= x >> 15
        x = (x * 0x2C1B3C6D) & M
        x ^= x >> 12
        x = (x * 0x297A2D39) & M
        x ^= x >> 15
        out[i] = x & 0xFF
    return bytes(out)


def synth_sha256(seed, size):
    return hashlib.sha256(synth_bytes(seed, size)).hexdigest()


if __name__ == '__main__':
    import sys
    # usage: python3 ee_synth.py <seed> <size> [<seed> <size> ...]  -> one SHA-256 per pair
    a = sys.argv[1:]
    for k in range(0, len(a), 2):
        print(synth_sha256(int(a[k]), int(a[k + 1])))
