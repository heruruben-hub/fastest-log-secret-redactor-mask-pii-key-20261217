# Fastest Log Secret Redactor: Mask PII & Keys

[![make.fun](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/heruruben-hub/fastest-log-secret-redactor-mask-pii-key-20261217/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/heruruben-hub/fastest-log-secret-redactor-mask-pii-key-20261217/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

A Node.js 22 program (`main.ts`, standard library only) that sanitizes a
log file: it reads the single file in the input directory
(`/input/<id>.in`, or `$MAKEFUN_INPUT_DIR`) and writes the redacted log to
the output directory (`/output/<id>.out`, or `$MAKEFUN_OUTPUT_DIR`),
leaving every other byte exactly as it was.

Replacements happen in the brief's exact order, each pass seeing the
previous pass's output:

1. API keys matching `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` become `[KEY]`
2. Email addresses matching `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` become `[EMAIL]`
3. 16-digit card sequences matching `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` become `[CARD]`

Example: `user=alice@example.com token=sk_live_AbCd1234EfGh card=4532-1111-2222-3333 ok=200`
becomes `user=[EMAIL] token=[KEY] card=[CARD] ok=200`.

## Approach

Speed is the score. The file is read and written as latin1 (one byte per
character): every character the patterns name is ASCII, and every byte at
or above 0x80 is a non-word character just like the non-ASCII character it
belongs to, so matching on the raw bytes gives byte-identical results to
decoding UTF-8 first — while skipping the decode/encode of multi-byte
text and keeping V8 on its fast one-byte string path.

Keys and cards use the brief's regular expressions directly. The email
pattern is the expensive one as a regex (its local-part class matches
almost every word, so the engine backtracks over the whole log), so
emails use a scanner that hops from `@` to `@` with `indexOf` and checks
each candidate in time proportional to its own length: the local part is
the maximal run of local-part characters ending at the `@` (cut at the
previous match's end), and the domain ends at the rightmost dot in the
domain run that has at least two letters after it, taking all consecutive
letters there — exactly the regex's leftmost-greedy match. On the kit's
1.8 MB practice log this took the email pass from ~63 ms to ~2 ms and the
whole transform from ~76 ms to ~13 ms per run in-process, with output
byte-identical to the three-regex reference (also fuzz-checked against
the regex on 20,000 generated tricky inputs).

## Run

```sh
MAKEFUN_INPUT_DIR=/input MAKEFUN_OUTPUT_DIR=/output node main.ts
```

---
Built for [make.fun](https://make.fun) — join via https://make.fun/r/kh6903y0
