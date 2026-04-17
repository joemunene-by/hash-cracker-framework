# Examples

Small sample inputs for the quickstart commands in the main README.

## Files

- `hashes.txt` — five known MD5 hashes (plaintext shown below). All are crackable by `tiny-wordlist.txt`.
- `tiny-wordlist.txt` — 20 common passwords.

## Plaintext for the sample hashes

| Hash | Plaintext |
|------|-----------|
| `5f4dcc3b5aa765d61d8327deb882cf99` | `password` |
| `21232f297a57a5a743894a0e4a801fc3` | `admin` |
| `e10adc3949ba59abbe56e057f20f883e` | `123456` |
| `5ebe2294ecd0e0f08eab7690d2a6ee69` | `secret` |
| `fcea920f7412b5da7be0cf42b8c93759` | `1234567` |

## Try it

```bash
hash-cracker --hashfile examples/hashes.txt --wordlist examples/tiny-wordlist.txt
```

All five should crack in well under a second.

```bash
# Mask attack — find a known 4-char lowercase password
hash-cracker --hash "900150983cd24fb0d6963f7d28e17f72" --mode mask --mask "?l?l?l"
# cracks 'abc'
```
