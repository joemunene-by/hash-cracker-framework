#!/usr/bin/env python3
"""
cracker.py — Hash Cracker Framework

A professional hash-cracking tool supporting dictionary, brute-force, and
hybrid attack modes across MD5, SHA-1, SHA-256, SHA-512, NTLM, bcrypt, and
PBKDF2 hash types.

LEGAL DISCLAIMER:
  This tool is intended for authorized security auditing and educational
  purposes only.  Unauthorized use against systems you do not own or have
  explicit written permission to test is illegal and unethical.  The authors
  accept no liability for misuse.
"""

from __future__ import annotations

import argparse
import hashlib
import binascii
import itertools
import multiprocessing
import os
import string
import sys
import time
from abc import ABC, abstractmethod
from typing import Generator, List, Optional, Tuple

try:
    import bcrypt as _bcrypt
    HAS_BCRYPT = True
except ImportError:
    HAS_BCRYPT = False

try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
except ImportError:
    # Minimal stubs so the tool still works without colorama installed.
    class _Stub:
        def __getattr__(self, _):
            return ""
    Fore = Style = _Stub()

from mutations import mutate

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
BANNER = r"""
  _   _           _        ____                _
 | | | | __ _ ___| |__    / ___|_ __ __ _  ___| | _____ _ __
 | |_| |/ _` / __| '_ \  | |   | '__/ _` |/ __| |/ / _ \ '__|
 |  _  | (_| \__ \ | | | | |___| | | (_| | (__|   <  __/ |
 |_| |_|\__,_|___/_| |_|  \____|_|  \__,_|\___|_|\_\___|_|
"""

DISCLAIMER = (
    "LEGAL DISCLAIMER: This tool is provided for AUTHORIZED security testing\n"
    "and educational purposes ONLY.  Unauthorized access to computer systems\n"
    "is a criminal offence.  You must have explicit written permission from\n"
    "the system owner before running this tool.  The authors assume NO\n"
    "liability for misuse.\n"
)

DEFAULT_CHARSET = string.ascii_lowercase + string.digits
CHARSETS = {
    "lower": string.ascii_lowercase,
    "upper": string.ascii_uppercase,
    "digits": string.digits,
    "alpha": string.ascii_letters,
    "alphanum": string.ascii_letters + string.digits,
    "all": string.ascii_letters + string.digits + string.punctuation,
}


# ---------------------------------------------------------------------------
# Hash helpers
# ---------------------------------------------------------------------------

def _hash_candidate(algo: str, candidate: str, target: str) -> Optional[str]:
    """Hash *candidate* with *algo* and return it if it matches *target*, else None."""
    try:
        computed = _compute_hash(algo, candidate, target)
    except Exception:
        return None
    if computed == target:
        return candidate
    return None


def _compute_hash(algo: str, text: str, target: str = "") -> str:
    """Return the hex-digest (or bcrypt/PBKDF2 check) for *text*."""
    if algo == "md5":
        return hashlib.md5(text.encode("utf-8", errors="ignore")).hexdigest()
    if algo == "sha1":
        return hashlib.sha1(text.encode("utf-8", errors="ignore")).hexdigest()
    if algo == "sha256":
        return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()
    if algo == "sha512":
        return hashlib.sha512(text.encode("utf-8", errors="ignore")).hexdigest()
    if algo == "ntlm":
        return binascii.hexlify(
            hashlib.new("md4", text.encode("utf-16le")).digest()
        ).decode()
    if algo == "bcrypt":
        if not HAS_BCRYPT:
            raise RuntimeError("bcrypt package is not installed (pip install bcrypt)")
        # target must be the bcrypt hash itself for verification
        try:
            if _bcrypt.checkpw(text.encode("utf-8"), target.encode("utf-8")):
                return target
        except Exception:
            pass
        return ""
    if algo == "pbkdf2":
        # Expect format: algorithm:iterations:salt_hex:hash_hex
        parts = target.split(":")
        if len(parts) == 4:
            hash_name, iterations, salt_hex, expected_hex = parts
            dk = hashlib.pbkdf2_hmac(
                hash_name, text.encode("utf-8"),
                bytes.fromhex(salt_hex), int(iterations),
            )
            return f"{hash_name}:{iterations}:{salt_hex}:{dk.hex()}"
        return ""
    raise ValueError(f"Unsupported algorithm: {algo}")


def detect_hash_type(h: str) -> str:
    """Best-effort hash-type detection based on format and length."""
    h = h.strip()
    if h.startswith("$2b$") or h.startswith("$2a$") or h.startswith("$2y$"):
        return "bcrypt"
    if ":" in h and len(h.split(":")) == 4:
        return "pbkdf2"
    length = len(h)
    if length == 32 and all(c in string.hexdigits for c in h):
        return "md5"  # could also be NTLM; MD5 is the safer default
    if length == 40 and all(c in string.hexdigits for c in h):
        return "sha1"
    if length == 64 and all(c in string.hexdigits for c in h):
        return "sha256"
    if length == 128 and all(c in string.hexdigits for c in h):
        return "sha512"
    return "md5"  # fallback


# ---------------------------------------------------------------------------
# Worker functions (must be top-level for multiprocessing)
# ---------------------------------------------------------------------------

def _worker_check(args: Tuple[str, str, str]) -> Optional[str]:
    """Check a single candidate. Used by Pool.imap_unordered."""
    algo, candidate, target = args
    return _hash_candidate(algo, candidate, target)


# ---------------------------------------------------------------------------
# Attack base class
# ---------------------------------------------------------------------------

class AttackBase(ABC):
    """Abstract base for all attack strategies."""

    @abstractmethod
    def candidates(self) -> "Generator[str, None, None]":
        """Yield password candidates to test."""

    def name(self) -> str:
        return self.__class__.__name__


# ---------------------------------------------------------------------------
# Concrete attacks
# ---------------------------------------------------------------------------

class DictionaryAttack(AttackBase):
    """Try each word from a wordlist file."""

    def __init__(self, wordlist_path: str):
        if not os.path.isfile(wordlist_path):
            raise FileNotFoundError(f"Wordlist not found: {wordlist_path}")
        self.wordlist_path = wordlist_path

    def candidates(self):
        with open(self.wordlist_path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                word = line.rstrip("\n\r")
                if word:
                    yield word


class BruteForceAttack(AttackBase):
    """Generate all combinations of *charset* up to *max_length*."""

    def __init__(self, charset: str = DEFAULT_CHARSET, max_length: int = 6):
        self.charset = charset
        self.max_length = max_length

    def candidates(self):
        for length in range(1, self.max_length + 1):
            for combo in itertools.product(self.charset, repeat=length):
                yield "".join(combo)


class HybridAttack(AttackBase):
    """Dictionary words passed through the mutation engine."""

    def __init__(self, wordlist_path: str):
        if not os.path.isfile(wordlist_path):
            raise FileNotFoundError(f"Wordlist not found: {wordlist_path}")
        self.wordlist_path = wordlist_path

    def candidates(self):
        with open(self.wordlist_path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                word = line.rstrip("\n\r")
                if word:
                    yield from mutate(word)


# ---------------------------------------------------------------------------
# Main cracker class
# ---------------------------------------------------------------------------

class HashCracker:
    """Orchestrates an attack against one or more target hashes."""

    def __init__(
        self,
        targets: List[str],
        algo: str,
        attack: AttackBase,
        threads: int = 0,
    ):
        self.targets = [t.strip() for t in targets if t.strip()]
        self.algo = algo.lower()
        self.attack = attack
        self.threads = threads if threads > 0 else max(1, multiprocessing.cpu_count())
        self.results: dict[str, str] = {}  # hash -> plaintext

    # ---- public interface -------------------------------------------------

    def run(self) -> dict[str, str]:
        remaining = set(self.targets)
        start = time.time()
        checked = 0
        last_report = start
        chunk_size = 5000

        print(
            f"{Fore.CYAN}[*] Attack   : {self.attack.name()}\n"
            f"[*] Algorithm: {self.algo.upper()}\n"
            f"[*] Targets  : {len(remaining)}\n"
            f"[*] Threads  : {self.threads}{Style.RESET_ALL}\n"
        )

        pool = multiprocessing.Pool(processes=self.threads)

        try:
            # Build an argument iterator — for every candidate, check every remaining target
            def arg_iter():
                for candidate in self.attack.candidates():
                    for target in list(remaining):
                        yield (self.algo, candidate, target)

            for result in pool.imap_unordered(_worker_check, arg_iter(), chunksize=chunk_size):
                checked += 1
                if result is not None:
                    # Find which target matched
                    for t in list(remaining):
                        if _hash_candidate(self.algo, result, t) is not None or \
                           _compute_hash(self.algo, result, t) == t:
                            self.results[t] = result
                            remaining.discard(t)
                            print(
                                f"\n{Fore.GREEN}[+] CRACKED: "
                                f"{t}  ->  {result}{Style.RESET_ALL}\n"
                            )
                            break
                    if not remaining:
                        break

                # Progress display every 2 seconds
                now = time.time()
                if now - last_report >= 2.0:
                    elapsed = now - start
                    rate = checked / elapsed if elapsed else 0
                    print(
                        f"\r{Fore.YELLOW}[*] Checked {checked:,} candidates "
                        f"| {rate:,.0f} H/s "
                        f"| Elapsed {elapsed:.1f}s{Style.RESET_ALL}",
                        end="", flush=True,
                    )
                    last_report = now
        except KeyboardInterrupt:
            print(f"\n{Fore.RED}[!] Interrupted by user.{Style.RESET_ALL}")
        finally:
            pool.terminate()
            pool.join()

        elapsed = time.time() - start
        print(
            f"\n\n{Fore.CYAN}[*] Finished in {elapsed:.2f}s "
            f"| {checked:,} candidates checked "
            f"| {len(self.results)}/{len(self.targets)} cracked{Style.RESET_ALL}"
        )
        return self.results


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cracker",
        description="Hash Cracker Framework -- dictionary, brute-force, and hybrid attacks.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=DISCLAIMER,
    )
    p.add_argument("--hash", dest="hash_value", help="Single target hash.")
    p.add_argument("--hashfile", help="File containing one hash per line.")
    p.add_argument("--wordlist", help="Path to wordlist file (dictionary / hybrid modes).")
    p.add_argument(
        "--mode",
        choices=["dictionary", "bruteforce", "hybrid"],
        default="dictionary",
        help="Attack mode (default: dictionary).",
    )
    p.add_argument(
        "--type",
        dest="hash_type",
        choices=["md5", "sha1", "sha256", "sha512", "ntlm", "bcrypt", "pbkdf2", "auto"],
        default="auto",
        help="Hash algorithm (default: auto-detect).",
    )
    p.add_argument(
        "--threads",
        type=int,
        default=0,
        help="Number of worker processes (default: CPU count).",
    )
    p.add_argument(
        "--max-length",
        type=int,
        default=6,
        help="Max password length for brute-force (default: 6).",
    )
    p.add_argument(
        "--charset",
        default="alphanum",
        help=(
            "Character set for brute-force. Predefined: "
            + ", ".join(CHARSETS) + ". Or supply a custom string."
        ),
    )
    p.add_argument("--output", help="Write results to this file.")
    return p


def main(argv: Optional[List[str]] = None) -> None:
    print(f"{Fore.RED}{BANNER}{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}{DISCLAIMER}{Style.RESET_ALL}")

    parser = build_parser()
    args = parser.parse_args(argv)

    # Collect target hashes
    targets: List[str] = []
    if args.hash_value:
        targets.append(args.hash_value)
    if args.hashfile:
        if not os.path.isfile(args.hashfile):
            print(f"{Fore.RED}[!] Hash file not found: {args.hashfile}{Style.RESET_ALL}")
            sys.exit(1)
        with open(args.hashfile, "r") as fh:
            for line in fh:
                h = line.strip()
                if h:
                    targets.append(h)

    if not targets:
        parser.error("Provide at least one target via --hash or --hashfile.")

    # Determine algorithm
    algo = args.hash_type
    if algo == "auto":
        algo = detect_hash_type(targets[0])
        print(f"{Fore.CYAN}[*] Auto-detected hash type: {algo.upper()}{Style.RESET_ALL}\n")

    # Build attack
    mode = args.mode
    if mode == "dictionary":
        if not args.wordlist:
            parser.error("--wordlist is required for dictionary mode.")
        attack: AttackBase = DictionaryAttack(args.wordlist)
    elif mode == "bruteforce":
        charset = CHARSETS.get(args.charset, args.charset)
        attack = BruteForceAttack(charset=charset, max_length=args.max_length)
    elif mode == "hybrid":
        if not args.wordlist:
            parser.error("--wordlist is required for hybrid mode.")
        attack = HybridAttack(args.wordlist)
    else:
        parser.error(f"Unknown mode: {mode}")

    cracker = HashCracker(
        targets=targets,
        algo=algo,
        attack=attack,
        threads=args.threads,
    )

    results = cracker.run()

    # Output
    if args.output and results:
        with open(args.output, "w") as fh:
            for h, plain in results.items():
                fh.write(f"{h}:{plain}\n")
        print(f"\n{Fore.GREEN}[+] Results saved to {args.output}{Style.RESET_ALL}")

    if not results:
        print(f"\n{Fore.RED}[-] No hashes were cracked.{Style.RESET_ALL}")
        sys.exit(1)


if __name__ == "__main__":
    main()
