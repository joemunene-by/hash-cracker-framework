"""
mutations.py — Password mutation rules for hybrid attacks.

Provides functions that take a base word and yield mutated variants:
  - Numeric suffixes (0-999)
  - Leet-speak substitutions
  - Capitalisation variants
  - Reversal
  - Common symbol suffixes
"""

from typing import Generator

# ---------------------------------------------------------------------------
# Leet-speak mapping
# ---------------------------------------------------------------------------
LEET_MAP = {
    "a": "@",
    "e": "3",
    "s": "$",
    "o": "0",
    "i": "1",
    "t": "7",
    "l": "1",
}

COMMON_SUFFIXES = ["!", "@", "#", "$", "123", "1234", "12345", "!", "!!", "1", "2"]


# ---------------------------------------------------------------------------
# Individual mutation generators
# ---------------------------------------------------------------------------

def append_numbers(word: str, upper: int = 1000) -> Generator[str, None, None]:
    """Yield *word* with every integer in [0, upper) appended."""
    for i in range(upper):
        yield f"{word}{i}"


def leet_speak(word: str) -> Generator[str, None, None]:
    """Yield progressively leet-ified versions of *word*.

    For each character that has a leet substitute the function yields the word
    with that single character replaced **and** a fully-substituted version at
    the end.
    """
    lower = word.lower()
    # Single-character replacements
    for idx, ch in enumerate(lower):
        if ch in LEET_MAP:
            yield lower[:idx] + LEET_MAP[ch] + lower[idx + 1:]
    # Full replacement
    full = lower
    for orig, repl in LEET_MAP.items():
        full = full.replace(orig, repl)
    if full != lower:
        yield full


def capitalise_first(word: str) -> Generator[str, None, None]:
    """Yield the word with the first character upper-cased."""
    cap = word[0].upper() + word[1:] if word else word
    if cap != word:
        yield cap


def capitalise_all(word: str) -> Generator[str, None, None]:
    """Yield the fully upper-cased word."""
    up = word.upper()
    if up != word:
        yield up


def reverse_word(word: str) -> Generator[str, None, None]:
    """Yield the reversed word."""
    rev = word[::-1]
    if rev != word:
        yield rev


def common_suffixes(word: str) -> Generator[str, None, None]:
    """Yield the word with each common suffix appended."""
    for suffix in COMMON_SUFFIXES:
        yield f"{word}{suffix}"


# ---------------------------------------------------------------------------
# Master generator — used by HybridAttack
# ---------------------------------------------------------------------------

def mutate(word: str) -> Generator[str, None, None]:
    """Yield the original word followed by all mutations."""
    yield word
    yield from capitalise_first(word)
    yield from capitalise_all(word)
    yield from reverse_word(word)
    yield from common_suffixes(word)
    yield from leet_speak(word)
    yield from append_numbers(word, upper=1000)
