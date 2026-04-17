"""Command-line interface for the hash cracker framework."""

from __future__ import annotations

import argparse
import os
import sys

try:
    from colorama import Fore, Style
    from colorama import init as colorama_init
    colorama_init(autoreset=True)
except ImportError:
    class _Stub:
        def __getattr__(self, _):
            return ""
    Fore = Style = _Stub()

from hashcracker import __version__
from hashcracker.attacks import (
    CHARSETS,
    BruteForceAttack,
    DictionaryAttack,
    HybridAttack,
    MaskAttack,
)
from hashcracker.engine import HashCracker
from hashcracker.hashes import SUPPORTED, detect_type
from hashcracker.session import load as load_session

BANNER = r"""
  _   _           _        ____                _
 | | | | __ _ ___| |__    / ___|_ __ __ _  ___| | _____ _ __
 | |_| |/ _` / __| '_ \  | |   | '__/ _` |/ __| |/ / _ \ '__|
 |  _  | (_| \__ \ | | | | |___| | | (_| | (__|   <  __/ |
 |_| |_|\__,_|___/_| |_|  \____|_|  \__,_|\___|_|\_\___|_|
"""

DISCLAIMER = (
    "LEGAL DISCLAIMER: This tool is for AUTHORIZED security testing and educational\n"
    "use ONLY. Unauthorized access to computer systems is a criminal offence. You\n"
    "must have explicit written permission from the system owner before using this\n"
    "tool. The authors assume NO liability for misuse.\n"
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hash-cracker",
        description="Hash Cracker Framework — dictionary, brute-force, hybrid, and mask attacks.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=DISCLAIMER,
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    tgt = p.add_argument_group("targets")
    tgt.add_argument("--hash", dest="hash_value", help="Single target hash.")
    tgt.add_argument("--hashfile", help="File with one hash per line.")

    mode = p.add_argument_group("attack mode")
    mode.add_argument(
        "--mode",
        choices=["dictionary", "bruteforce", "hybrid", "mask"],
        default="dictionary",
    )
    mode.add_argument("--wordlist", help="Wordlist path (dictionary/hybrid).")
    mode.add_argument("--mask", help="Mask string for mask mode, e.g. ?l?l?l?d?d.")
    mode.add_argument(
        "--charset",
        default="alphanum",
        help=f"Brute-force charset: {', '.join(CHARSETS)}, or a custom string.",
    )
    mode.add_argument("--min-length", type=int, default=1, help="Brute-force min length.")
    mode.add_argument("--max-length", type=int, default=6, help="Brute-force max length.")

    alg = p.add_argument_group("hash options")
    alg.add_argument(
        "--type",
        dest="hash_type",
        choices=[*sorted(SUPPORTED), "auto"],
        default="auto",
    )
    alg.add_argument(
        "--prefer-ntlm",
        action="store_true",
        help="When auto-detecting, treat 32-hex strings as NTLM instead of MD5.",
    )
    alg.add_argument("--salt", help="Global salt applied to every candidate.")
    alg.add_argument(
        "--salt-format",
        default="{salt}{pw}",
        help="Salt/password composition. Tokens: {salt}, {pw}. Default: {salt}{pw}",
    )

    run = p.add_argument_group("runtime")
    run.add_argument("--threads", type=int, default=0, help="Worker processes (default: CPU count).")
    run.add_argument("--output", help="Write cracked hash:plaintext pairs to this file.")
    run.add_argument("--save-state", help="Periodically write session state to this file.")
    run.add_argument(
        "--save-every",
        type=int,
        default=100_000,
        help="Candidates between state snapshots (default: 100000).",
    )
    run.add_argument("--resume", help="Resume from a previous --save-state file.")
    run.add_argument("--quiet", action="store_true", help="Suppress banner and disclaimer.")

    return p


def _load_hashes(args: argparse.Namespace) -> list[str]:
    targets: list[str] = []
    if args.hash_value:
        targets.append(args.hash_value)
    if args.hashfile:
        if not os.path.isfile(args.hashfile):
            sys.exit(f"[!] Hash file not found: {args.hashfile}")
        with open(args.hashfile) as fh:
            targets.extend(line.strip() for line in fh if line.strip())
    return targets


def _build_attack(args: argparse.Namespace):
    if args.mode == "dictionary":
        if not args.wordlist:
            raise SystemExit("--wordlist is required for dictionary mode.")
        return DictionaryAttack(args.wordlist)
    if args.mode == "hybrid":
        if not args.wordlist:
            raise SystemExit("--wordlist is required for hybrid mode.")
        return HybridAttack(args.wordlist)
    if args.mode == "bruteforce":
        charset = CHARSETS.get(args.charset, args.charset)
        return BruteForceAttack(
            charset=charset,
            max_length=args.max_length,
            min_length=args.min_length,
        )
    if args.mode == "mask":
        if not args.mask:
            raise SystemExit("--mask is required for mask mode.")
        return MaskAttack(args.mask)
    raise SystemExit(f"Unknown mode: {args.mode}")


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.quiet:
        print(f"{Fore.RED}{BANNER}{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}{DISCLAIMER}{Style.RESET_ALL}")

    resume_from = 0
    prior_results: dict[str, str] = {}
    if args.resume:
        state = load_session(args.resume)
        resume_from = state.progress
        prior_results = state.results
        if not args.hash_value and not args.hashfile:
            # Reuse the saved target list.
            args.hash_value = None
            targets = state.targets
        else:
            targets = _load_hashes(args)
        if args.hash_type == "auto":
            args.hash_type = state.algo
        if args.salt is None:
            args.salt = state.salt
            args.salt_format = state.salt_format
        print(
            f"{Fore.CYAN}[*] Resuming from {args.resume} "
            f"(progress={resume_from:,}, already cracked={len(prior_results)})"
            f"{Style.RESET_ALL}"
        )
    else:
        targets = _load_hashes(args)

    if not targets:
        parser.error("Provide at least one target via --hash or --hashfile.")

    algo = args.hash_type
    if algo == "auto":
        algo = detect_type(targets[0], prefer_ntlm=args.prefer_ntlm)
        print(f"{Fore.CYAN}[*] Auto-detected hash type: {algo.upper()}{Style.RESET_ALL}\n")

    attack = _build_attack(args)

    cracker = HashCracker(
        targets=targets,
        algo=algo,
        attack=attack,
        threads=args.threads,
        salt=args.salt,
        salt_format=args.salt_format,
        save_state_path=args.save_state,
        save_every=args.save_every,
        resume_from=resume_from,
    )
    cracker.results.update(prior_results)

    results = cracker.run()

    if args.output and results:
        with open(args.output, "w") as fh:
            for h, plain in results.items():
                fh.write(f"{h}:{plain}\n")
        print(f"{Fore.GREEN}[+] Results saved to {args.output}{Style.RESET_ALL}")

    if not results:
        print(f"{Fore.RED}[-] No hashes were cracked.{Style.RESET_ALL}")
        sys.exit(1)


if __name__ == "__main__":
    main()
