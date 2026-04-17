from pathlib import Path

import pytest

from hashcracker.attacks import BruteForceAttack, DictionaryAttack, HybridAttack, MaskAttack
from hashcracker.engine import HashCracker
from hashcracker.hashes import compute_hex


@pytest.fixture
def wordlist(tmp_path: Path) -> Path:
    p = tmp_path / "wl.txt"
    p.write_text("\n".join(["admin", "password", "hello", "letmein"]) + "\n")
    return p


def test_dictionary_finds_password(wordlist):
    target = compute_hex("md5", "password")
    cracker = HashCracker(
        targets=[target], algo="md5",
        attack=DictionaryAttack(str(wordlist)),
        threads=1,
    )
    results = cracker.run()
    assert results == {target: "password"}


def test_hybrid_finds_mutated_password(wordlist):
    # "Password!" is a mutation of "password" (cap_first + common suffix).
    target = compute_hex("sha256", "Password!")
    cracker = HashCracker(
        targets=[target], algo="sha256",
        attack=HybridAttack(str(wordlist)),
        threads=1,
    )
    results = cracker.run()
    assert results == {target: "Password!"}


def test_mask_cracks_short_hash():
    # Target: md5("ab12")
    target = compute_hex("md5", "ab12")
    cracker = HashCracker(
        targets=[target], algo="md5",
        attack=MaskAttack("?l?l?d?d"),
        threads=1,
    )
    results = cracker.run()
    assert results == {target: "ab12"}


def test_bruteforce_finds_two_char():
    target = compute_hex("md5", "zz")
    cracker = HashCracker(
        targets=[target], algo="md5",
        attack=BruteForceAttack(charset="abcdefghijklmnopqrstuvwxyz", max_length=2),
        threads=1,
    )
    results = cracker.run()
    assert results == {target: "zz"}


def test_salted_md5():
    target = compute_hex("md5", "saltpassword")
    cracker = HashCracker(
        targets=[target], algo="md5",
        attack=MaskAttack("password"),  # literal-only mask matches exactly one candidate
        threads=1,
        salt="salt",
        salt_format="{salt}{pw}",
    )
    results = cracker.run()
    assert results == {target: "password"}


def test_multiple_targets_single_pass():
    # Two targets, same algo — the batch strategy should crack both in one sweep.
    t1 = compute_hex("md5", "admin")
    t2 = compute_hex("md5", "hello")
    cracker = HashCracker(
        targets=[t1, t2], algo="md5",
        attack=DictionaryAttack(str(_tmp_wordlist())),
        threads=1,
    )
    results = cracker.run()
    assert results == {t1: "admin", t2: "hello"}


def _tmp_wordlist() -> Path:
    import tempfile
    p = Path(tempfile.mkstemp(suffix=".txt")[1])
    p.write_text("admin\npassword\nhello\nletmein\n")
    return p
