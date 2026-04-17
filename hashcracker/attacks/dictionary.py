from __future__ import annotations

import os
from collections.abc import Iterator

from hashcracker.attacks.base import AttackBase


class DictionaryAttack(AttackBase):
    """Try each word from a wordlist file."""

    def __init__(self, wordlist_path: str):
        if not os.path.isfile(wordlist_path):
            raise FileNotFoundError(f"Wordlist not found: {wordlist_path}")
        self.wordlist_path = wordlist_path

    def candidates(self) -> Iterator[str]:
        with open(self.wordlist_path, encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                word = line.rstrip("\n\r")
                if word:
                    yield word

    def total(self) -> int | None:
        with open(self.wordlist_path, "rb") as fh:
            return sum(1 for _ in fh)
