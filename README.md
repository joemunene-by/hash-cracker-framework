# Hash Cracker Framework

[![ci](https://github.com/joemunene-by/hash-cracker-framework/actions/workflows/ci.yml/badge.svg)](https://github.com/joemunene-by/hash-cracker-framework/actions/workflows/ci.yml)
[![python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![license](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)

A modular, multiprocessing hash-cracking and password-auditing framework written in Python. Built for **authorized** security testing, CTFs, compliance audits, and education.

Supports dictionary, brute-force, hybrid, and hashcat-style **mask** attacks across MD5, SHA-1, SHA-256, SHA-512, NTLM, bcrypt, and PBKDF2 — with salt support, session save/resume, and a live progress bar.

> **Legal**: you must have explicit written permission from the system owner before using this tool. Unauthorized use is illegal. See the disclaimer at the bottom.

## Install

```bash
git clone https://github.com/joemunene-by/hash-cracker-framework.git
cd hash-cracker-framework
pip install -e .
```

This installs a `hash-cracker` console entry point. You can also run the module directly:

```bash
python -m hashcracker ...
```

## Quickstart

```bash
# Crack five sample MD5s with the bundled tiny wordlist
hash-cracker --hashfile examples/hashes.txt --wordlist examples/tiny-wordlist.txt
```

## Attack modes

### Dictionary

```bash
hash-cracker --hash "5f4dcc3b5aa765d61d8327deb882cf99" --wordlist rockyou.txt
```

### Hybrid (dictionary + mutations)

Applies capitalisation, leet, reversal, year suffixes (1990–2030), and common-suffix rules to every word:

```bash
hash-cracker --hash "..." --mode hybrid --wordlist wordlist.txt
```

### Brute-force

```bash
hash-cracker --hash "..." --mode bruteforce --charset alphanum --max-length 5
```

Charset presets: `lower`, `upper`, `digits`, `alpha`, `alphanum`, `all`. Or pass any custom string.

### Mask (hashcat syntax)

```bash
# 4 lowercase + 2 digits — e.g. abcd12
hash-cracker --hash "..." --mode mask --mask "?l?l?l?l?d?d"
```

| Token | Charset |
|-------|---------|
| `?l` | a–z |
| `?u` | A–Z |
| `?d` | 0–9 |
| `?s` | punctuation |
| `?a` | `?l` + `?u` + `?d` + `?s` |
| `?h` / `?H` | lower/upper hex |
| `??` | literal `?` |
| any other char | literal |

## Salted hashes

```bash
# md5(salt + password) where salt is "s3cr3t"
hash-cracker --hash "..." --salt "s3cr3t" --wordlist wordlist.txt

# md5(password + salt)
hash-cracker --hash "..." --salt "s3cr3t" --salt-format "{pw}{salt}" --wordlist wordlist.txt
```

`bcrypt` and `PBKDF2` hashes carry their own salt inline (`$2b$12$…` / `algo:iters:salt:hash`) — no `--salt` needed.

## Session save / resume

```bash
# Start a long brute-force, checkpointing every 1M candidates
hash-cracker --hash "..." --mode mask --mask "?a?a?a?a?a" \
    --save-state run.state --save-every 1000000

# Resume later from the checkpoint
hash-cracker --resume run.state
```

## Performance notes

- Fast algos (MD5/SHA-1/SHA-256/SHA-512/NTLM) use a **batch strategy**: each candidate is hashed once per worker and the result is looked up in a target set. With N targets, this is O(candidates) rather than O(candidates × N).
- bcrypt and PBKDF2 are intentionally slow by design — orders of magnitude fewer hashes per second than the fast algos.
- Brute-force complexity grows exponentially. Expect `?a?a?a?a?a?a` (95⁶ ≈ 7.4 × 10¹¹) to take days on a single machine.

## Full CLI reference

```
hash-cracker --help
```

Key flags:

| Flag | Purpose |
|------|---------|
| `--hash`, `--hashfile` | target hashes |
| `--mode` | dictionary / bruteforce / hybrid / mask |
| `--type` | md5 / sha1 / sha256 / sha512 / ntlm / bcrypt / pbkdf2 / auto |
| `--prefer-ntlm` | treat 32-hex as NTLM instead of MD5 when auto-detecting |
| `--wordlist` | wordlist file (dictionary/hybrid) |
| `--mask` | mask string (mask mode) |
| `--charset`, `--min-length`, `--max-length` | brute-force knobs |
| `--salt`, `--salt-format` | global salt applied to every candidate |
| `--threads` | worker processes (default: CPU count) |
| `--save-state`, `--save-every`, `--resume` | session checkpointing |
| `--output` | write cracked `hash:plaintext` pairs |
| `--quiet` | suppress banner and disclaimer |

## Project layout

```
hashcracker/
    cli.py          argparse entry point (hash-cracker)
    engine.py       parallel evaluation engine
    hashes.py       algorithms, auto-detect, salt
    mutations.py    hybrid-mode mutation rules
    session.py      save/resume state
    attacks/
        base.py     AttackBase
        dictionary.py
        bruteforce.py
        hybrid.py
        mask.py
tests/              pytest suite
examples/           sample hashes + wordlist
.github/workflows/  CI
```

## Development

```bash
pip install -e ".[dev]"
pytest         # unit tests
ruff check .   # lint
```

## Legal disclaimer

This software is provided strictly for authorized security testing and educational purposes. You must have explicit written permission from the owner of any system or data before using this tool. Unauthorized use may violate local, state, national, or international law. The authors and contributors accept no responsibility or liability for any misuse or damage caused by this software. Use responsibly.

## License

Apache License 2.0 — see [LICENSE](LICENSE) for full text.
