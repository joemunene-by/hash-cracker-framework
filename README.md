# Hash Cracker Framework

A modular, multiprocessing-capable hash-cracking tool written in Python. It supports dictionary, brute-force, and hybrid attack modes across seven common hash types and is designed for authorized security auditing and educational use.

## Supported Hash Types

| Algorithm | Format / Length | Notes |
|-----------|----------------|-------|
| MD5 | 32 hex characters | Fast; cryptographically broken |
| SHA-1 | 40 hex characters | Fast; cryptographically broken |
| SHA-256 | 64 hex characters | Secure general-purpose hash |
| SHA-512 | 128 hex characters | Higher-security variant of SHA-2 |
| NTLM | 32 hex characters (MD4 of UTF-16LE) | Windows authentication hashes |
| bcrypt | `$2b$` / `$2a$` / `$2y$` prefix | Salted; verification mode only |
| PBKDF2 | `algo:iterations:salt_hex:hash_hex` | Salted; verification mode only |

The tool can auto-detect the hash type from its length and format when `--type auto` is used (this is the default).

## Attack Modes

### Dictionary

Reads a wordlist file line by line and hashes each entry against the target. This is the fastest mode when you have a good wordlist (e.g., `rockyou.txt`).

### Brute-Force

Generates every possible combination from a character set up to a configurable maximum length. Exhaustive but slow for long passwords. Character-set presets include `lower`, `upper`, `digits`, `alpha`, `alphanum`, and `all`.

### Hybrid

Reads a wordlist and applies a comprehensive set of mutations to each word before testing. Mutations are defined in `mutations.py` and include:

- Capitalise first letter / all letters
- Reverse the word
- Append digits 0 through 999
- Leet-speak substitutions (a to @, e to 3, s to $, o to 0, etc.)
- Common suffixes (!, @, #, $, 123, 1234, 12345)

This mode dramatically expands coverage without requiring a larger wordlist.

## Installation

```bash
git clone https://github.com/joemunene-by/hash-cracker-framework.git
cd hash-cracker-framework
pip install -r requirements.txt
```

Python 3.8 or later is required. The `bcrypt` package is needed only for cracking bcrypt hashes; all other algorithms use the standard library.

## Usage

### Basic dictionary attack

```bash
python cracker.py --hash "5f4dcc3b5aa765d61d8327deb882cf99" --wordlist wordlist.txt
```

### Specify the hash type explicitly

```bash
python cracker.py --hash "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3" \
    --type sha1 --wordlist wordlist.txt
```

### Crack multiple hashes from a file

```bash
python cracker.py --hashfile hashes.txt --wordlist rockyou.txt --output results.txt
```

### Brute-force attack (lowercase + digits, up to 5 characters)

```bash
python cracker.py --hash "e99a18c428cb38d5f260853678922e03" \
    --mode bruteforce --charset alphanum --max-length 5
```

### Hybrid attack with mutations

```bash
python cracker.py --hash "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8" \
    --type sha256 --mode hybrid --wordlist wordlist.txt
```

### Control parallelism

```bash
python cracker.py --hash "..." --wordlist wordlist.txt --threads 8
```

### Full option reference

```
--hash          Single target hash
--hashfile      File with one hash per line
--wordlist      Path to wordlist (required for dictionary and hybrid modes)
--mode          dictionary | bruteforce | hybrid  (default: dictionary)
--type          md5 | sha1 | sha256 | sha512 | ntlm | bcrypt | pbkdf2 | auto
--threads       Worker processes  (default: number of CPU cores)
--max-length    Maximum password length for brute-force  (default: 6)
--charset       Character set for brute-force  (lower/upper/digits/alpha/alphanum/all or custom)
--output        Write cracked hash:plaintext pairs to a file
```

## Performance Notes

- The tool uses `multiprocessing.Pool` to distribute candidates across CPU cores. For CPU-bound algorithms (MD5, SHA-1, SHA-256, SHA-512, NTLM) scaling is near-linear up to the physical core count.
- bcrypt and PBKDF2 are intentionally slow by design. Expect orders of magnitude fewer hashes per second compared with fast algorithms.
- Brute-force complexity grows exponentially with password length. Lengths beyond 7-8 characters with a full character set may take an impractical amount of time on a single machine.
- A progress line showing candidates tested and hashes-per-second is printed every two seconds.

## Project Structure

```
hash-cracker-framework/
    cracker.py          Main CLI tool and HashCracker engine
    mutations.py        Password mutation rules for hybrid mode
    requirements.txt    Python dependencies
    README.md           This file
    LICENSE             Apache 2.0
    CONTRIBUTING.md     Contribution guidelines
    SECURITY.md         Security policy
```

## Legal Disclaimer

This software is provided strictly for authorized security testing and educational purposes. You must have explicit written permission from the owner of any system or data before using this tool. Unauthorized use may violate local, state, national, or international law. The authors and contributors accept no responsibility or liability for any misuse or damage caused by this software. Use responsibly.

## License

Apache License 2.0 -- see [LICENSE](LICENSE) for full text.
