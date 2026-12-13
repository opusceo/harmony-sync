"""Syncthing device ID of a certificate: base32(SHA-256(DER)) in four 13-character groups, each followed by a Luhn-32 check
character, then split into eight groups of seven. Host-side reference for X2/X3; validated against a real Syncthing log."""
import base64, hashlib

A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'


def luhn32(s):
    f, t, n = 1, 0, 32
    for c in s:
        x = f * A.index(c)
        f = 2 if f == 1 else 1
        t += (x // n) + (x % n)
    return A[(n - (t % n)) % n]


def device_id(der):
    b = base64.b32encode(hashlib.sha256(der).digest()).decode().rstrip('=')
    s = ''.join(g + luhn32(g) for g in (b[i * 13:(i + 1) * 13] for i in range(4)))
    return '-'.join(s[i * 7:(i + 1) * 7] for i in range(8))
