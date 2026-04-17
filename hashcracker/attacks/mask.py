"""Mask attack — hashcat-style ?l?u?d?s?a?h?H syntax."""

from __future__ import annotations

import itertools
import string
from collections.abc import Iterator

from hashcracker.attacks.base import AttackBase

MASK_CHARSETS: dict[str, str] = {
    "l": string.ascii_lowercase,
    "u": string.ascii_uppercase,
    "d": string.digits,
    "s": string.punctuation,
    "a": string.ascii_letters + string.digits + string.punctuation,
    "h": "0123456789abcdef",
    "H": "0123456789ABCDEF",
}


def parse_mask(mask: str) -> list[str]:
    """Parse a hashcat-style mask into per-position character pools.

    Tokens:
      ?l ?u ?d ?s ?a ?h ?H — predefined charsets
      ??                    — literal '?'
      any other char        — literal
    """
    positions: list[str] = []
    i = 0
    while i < len(mask):
        ch = mask[i]
        if ch == "?" and i + 1 < len(mask):
            nxt = mask[i + 1]
            if nxt in MASK_CHARSETS:
                positions.append(MASK_CHARSETS[nxt])
                i += 2
                continue
            if nxt == "?":
                positions.append("?")
                i += 2
                continue
            raise ValueError(f"Unknown mask token ?{nxt} at position {i}")
        positions.append(ch)
        i += 1
    if not positions:
        raise ValueError("Empty mask")
    return positions


class MaskAttack(AttackBase):
    """Generate candidates matching a fixed-length mask pattern."""

    def __init__(self, mask: str):
        self.mask = mask
        self.positions = parse_mask(mask)

    def candidates(self) -> Iterator[str]:
        for combo in itertools.product(*self.positions):
            yield "".join(combo)

    def total(self) -> int | None:
        n = 1
        for p in self.positions:
            n *= len(p)
        return n
