"""Password mutation rules for hybrid attacks."""

from __future__ import annotations

from collections.abc import Generator

LEET_MAP = {
    "a": "@",
    "e": "3",
    "s": "$",
    "o": "0",
    "i": "1",
    "t": "7",
    "l": "1",
}

COMMON_SUFFIXES = [
    "!", "@", "#", "$", "?", "*",
    "!!", "!!!", "?!",
    "1", "2", "12", "123", "1234", "12345", "123456",
    "01", "007", "69",
]

YEARS = [str(y) for y in range(1990, 2031)]


def append_numbers(word: str, upper: int = 1000) -> Generator[str, None, None]:
    for i in range(upper):
        yield f"{word}{i}"


def append_years(word: str) -> Generator[str, None, None]:
    for y in YEARS:
        yield f"{word}{y}"


def prepend_years(word: str) -> Generator[str, None, None]:
    for y in YEARS:
        yield f"{y}{word}"


def leet_speak(word: str) -> Generator[str, None, None]:
    lower = word.lower()
    for idx, ch in enumerate(lower):
        if ch in LEET_MAP:
            yield lower[:idx] + LEET_MAP[ch] + lower[idx + 1:]
    full = lower
    for orig, repl in LEET_MAP.items():
        full = full.replace(orig, repl)
    if full != lower:
        yield full


def capitalise_first(word: str) -> Generator[str, None, None]:
    if word:
        cap = word[0].upper() + word[1:]
        if cap != word:
            yield cap


def capitalise_all(word: str) -> Generator[str, None, None]:
    up = word.upper()
    if up != word:
        yield up


def reverse_word(word: str) -> Generator[str, None, None]:
    rev = word[::-1]
    if rev != word:
        yield rev


def common_suffixes(word: str) -> Generator[str, None, None]:
    for suffix in COMMON_SUFFIXES:
        yield f"{word}{suffix}"


def cap_first_plus_suffix(word: str) -> Generator[str, None, None]:
    if not word:
        return
    cap = word[0].upper() + word[1:]
    for suffix in COMMON_SUFFIXES:
        yield f"{cap}{suffix}"


def cap_first_plus_year(word: str) -> Generator[str, None, None]:
    if not word:
        return
    cap = word[0].upper() + word[1:]
    for y in YEARS:
        yield f"{cap}{y}"


def mutate(word: str) -> Generator[str, None, None]:
    """Yield the original word and a broad set of mutations.

    Order is roughly highest-probability-first so early cracks exit fast.
    """
    yield word
    yield from capitalise_first(word)
    yield from capitalise_all(word)
    yield from common_suffixes(word)
    yield from append_years(word)
    yield from cap_first_plus_suffix(word)
    yield from cap_first_plus_year(word)
    yield from reverse_word(word)
    yield from leet_speak(word)
    yield from prepend_years(word)
    yield from append_numbers(word, upper=1000)
