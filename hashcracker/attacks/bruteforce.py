from __future__ import annotations

import itertools
import string
from collections.abc import Iterator

from hashcracker.attacks.base import AttackBase

CHARSETS: dict[str, str] = {
    "lower": string.ascii_lowercase,
    "upper": string.ascii_uppercase,
    "digits": string.digits,
    "alpha": string.ascii_letters,
    "alphanum": string.ascii_letters + string.digits,
    "all": string.ascii_letters + string.digits + string.punctuation,
}


class BruteForceAttack(AttackBase):
    """Generate all combinations of *charset* up to *max_length*."""

    def __init__(self, charset: str, max_length: int = 6, min_length: int = 1):
        if min_length < 1:
            raise ValueError("min_length must be >= 1")
        if max_length < min_length:
            raise ValueError("max_length must be >= min_length")
        self.charset = charset
        self.max_length = max_length
        self.min_length = min_length

    def candidates(self) -> Iterator[str]:
        for length in range(self.min_length, self.max_length + 1):
            for combo in itertools.product(self.charset, repeat=length):
                yield "".join(combo)

    def total(self) -> int | None:
        n = len(self.charset)
        return sum(n**k for k in range(self.min_length, self.max_length + 1))
