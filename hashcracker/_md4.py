"""Pure-Python MD4 fallback for NTLM.

OpenSSL 3 drops MD4 from the default provider, so hashlib.new('md4') may fail.
This implements RFC 1320 directly. Only used when the system hashlib can't.

NTLM uses MD4 of a UTF-16LE-encoded password — that's the single caller.
"""

from __future__ import annotations

import struct


def _leftrotate(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def md4(data: bytes) -> bytes:
    msg = bytearray(data)
    msg_len = len(data)
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", (msg_len * 8) & 0xFFFFFFFFFFFFFFFF)

    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476

    for i in range(0, len(msg), 64):
        block = msg[i:i + 64]
        x = list(struct.unpack("<16I", block))
        aa, bb, cc, dd = a, b, c, d

        # Round 1
        for k in [0, 4, 8, 12]:
            a = _leftrotate((a + ((b & c) | (~b & 0xFFFFFFFF & d)) + x[k]) & 0xFFFFFFFF, 3)
            d = _leftrotate((d + ((a & b) | (~a & 0xFFFFFFFF & c)) + x[k + 1]) & 0xFFFFFFFF, 7)
            c = _leftrotate((c + ((d & a) | (~d & 0xFFFFFFFF & b)) + x[k + 2]) & 0xFFFFFFFF, 11)
            b = _leftrotate((b + ((c & d) | (~c & 0xFFFFFFFF & a)) + x[k + 3]) & 0xFFFFFFFF, 19)

        # Round 2
        for k in [0, 1, 2, 3]:
            a = _leftrotate((a + ((b & c) | (b & d) | (c & d)) + x[k] + 0x5A827999) & 0xFFFFFFFF, 3)
            d = _leftrotate((d + ((a & b) | (a & c) | (b & c)) + x[k + 4] + 0x5A827999) & 0xFFFFFFFF, 5)
            c = _leftrotate((c + ((d & a) | (d & b) | (a & b)) + x[k + 8] + 0x5A827999) & 0xFFFFFFFF, 9)
            b = _leftrotate((b + ((c & d) | (c & a) | (d & a)) + x[k + 12] + 0x5A827999) & 0xFFFFFFFF, 13)

        # Round 3
        for k in [0, 2, 1, 3]:
            a = _leftrotate((a + (b ^ c ^ d) + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, 3)
            d = _leftrotate((d + (a ^ b ^ c) + x[k + 8] + 0x6ED9EBA1) & 0xFFFFFFFF, 9)
            c = _leftrotate((c + (d ^ a ^ b) + x[k + 4] + 0x6ED9EBA1) & 0xFFFFFFFF, 11)
            b = _leftrotate((b + (c ^ d ^ a) + x[k + 12] + 0x6ED9EBA1) & 0xFFFFFFFF, 15)

        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF

    return struct.pack("<4I", a, b, c, d)
