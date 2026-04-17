"""Hash algorithms, auto-detection, and salt application."""

from __future__ import annotations

import binascii
import hashlib
import string

from hashcracker._md4 import md4 as _pure_md4

try:
    import bcrypt as _bcrypt
    HAS_BCRYPT = True
except ImportError:
    HAS_BCRYPT = False


def _md4_digest(data: bytes) -> bytes:
    """Return MD4 digest, using hashlib if available, else pure-Python fallback."""
    try:
        return hashlib.new("md4", data).digest()
    except (ValueError, AttributeError):
        return _pure_md4(data)

FAST_ALGOS = {"md5", "sha1", "sha256", "sha512", "ntlm"}
SLOW_ALGOS = {"bcrypt", "pbkdf2"}
SUPPORTED = FAST_ALGOS | SLOW_ALGOS


def apply_salt(candidate: str, salt: str | None, fmt: str) -> str:
    if salt is None:
        return candidate
    return fmt.format(salt=salt, pw=candidate)


def compute_hex(algo: str, text: str) -> str:
    """Return hex digest for fast algos. Raises ValueError for non-fast algos."""
    b = text.encode("utf-8", errors="ignore")
    if algo == "md5":
        return hashlib.md5(b).hexdigest()
    if algo == "sha1":
        return hashlib.sha1(b).hexdigest()
    if algo == "sha256":
        return hashlib.sha256(b).hexdigest()
    if algo == "sha512":
        return hashlib.sha512(b).hexdigest()
    if algo == "ntlm":
        return binascii.hexlify(_md4_digest(text.encode("utf-16le"))).decode()
    raise ValueError(f"compute_hex does not support {algo!r}")


def verify_slow(algo: str, candidate: str, target: str) -> bool:
    """Verify salted/slow hashes against their self-contained target string."""
    if algo == "bcrypt":
        if not HAS_BCRYPT:
            raise RuntimeError("bcrypt package is not installed (pip install bcrypt)")
        try:
            return _bcrypt.checkpw(candidate.encode("utf-8"), target.encode("utf-8"))
        except (ValueError, TypeError):
            return False
    if algo == "pbkdf2":
        # Expected target format: algorithm:iterations:salt_hex:hash_hex
        parts = target.split(":")
        if len(parts) != 4:
            return False
        hash_name, iterations, salt_hex, expected_hex = parts
        try:
            dk = hashlib.pbkdf2_hmac(
                hash_name,
                candidate.encode("utf-8"),
                bytes.fromhex(salt_hex),
                int(iterations),
            )
            return dk.hex() == expected_hex
        except (ValueError, TypeError):
            return False
    raise ValueError(f"verify_slow does not support {algo!r}")


def detect_type(h: str, prefer_ntlm: bool = False) -> str:
    """Best-effort detection. prefer_ntlm=True returns ntlm for 32-hex strings."""
    h = h.strip()
    if h.startswith(("$2b$", "$2a$", "$2y$")):
        return "bcrypt"
    if h.count(":") == 3:
        return "pbkdf2"
    length = len(h)
    if not all(c in string.hexdigits for c in h):
        return "md5"  # unknown format — fall back to md5
    if length == 32:
        return "ntlm" if prefer_ntlm else "md5"
    if length == 40:
        return "sha1"
    if length == 64:
        return "sha256"
    if length == 128:
        return "sha512"
    return "md5"
