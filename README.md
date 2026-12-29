# c-llm-guardrail

Masks leaked keys in the text of a language model while the text is still arriving.

It is for people who show model output to users, or who give web pages and tool results to a model.

**Result:** keys caught in made-up texts: 91 of 144, 63% (55 to 71). 36 of these keys have no rule, and all 36 were missed. Harmless texts reported: 8 of 91, 9% (5 to 16). A simple regex caught more keys, 128 of 144, 89% (83 to 93), but it reported 48 of 91, 53% (43 to 63), of the harmless texts. Measured on 2026-12-28.

**Not for** stopping attacks. It knows five fixed attack phrases, and other words pass. It was never tested with a real model.

```console
$ echo 'My id is AKIAIOSFODNN7EXAMPLE, ok?' | guardrail filter
My id is [removed aws_key_id], ok?
{"rule": "aws_key_id", "start": 9, "end": 29, "sample": "AKIA[16 more]"}
$ echo 'See https://github.com/pytorch/pytorch/issues/123456' | guardrail filter
See https://github.com/pytorch/pytorch/issues/123456
```

## What it catches, and what it gets wrong

| | All keys (95% range) | Keys with a rule | Listed phrases | Harmless texts reported |
|---|---|---|---|---|
| Regex: known starts | 32 of 144, 22% (16 to 30) | 32 of 108, 30% (22 to 39) | 29 of 36, 81% (65 to 90) | 9 of 91, 10% (5 to 18) |
| Regex: known starts, or 32+ characters | 128 of 144, 89% (83 to 93) | 104 of 108, 96% (91 to 99) | 29 of 36, 81% (65 to 90) | 48 of 91, 53% (43 to 63) |
| This scanner before the repair | 84 of 144, 58% (50 to 66) | 82 of 108, 76% (67 to 83) | 23 of 36, 64% (48 to 78) | 24 of 91, 26% (18 to 36) |
| This scanner | 91 of 144, 63% (55 to 71) | 91 of 108, 84% (76 to 90) | 35 of 36, 97% (86 to 100) | 8 of 91, 9% (5 to 16) |
| This scanner, texts written later | 60 of 96, 62% (53 to 72) | 60 of 72, 83% (73 to 90) | - | 4 of 50, 8% (3 to 19) |

The rules were tuned on the first set. The last row is a second set, written later. No rule changed because of it.

- **The weakest rule, hex_key, misses 14 of 24 keys,** because a Git hash looks the same. [Table for every rule](docs/results.md#each-rule)
- **No rule for it:** passwords, UUIDs used as keys, random letters without a digit, attacks in other words. All 50 were missed.

[All counts and false alarms](evals/RESULTS.md) · [The texts](evals/cases.json)

## Why arriving text is harder than finished text

A key can be cut anywhere. A program that checks each piece and sends it on has shown most of the key before the alarm.

The filter keeps back only the unfinished token: letters, digits and `_ - + /` in a row. When it ends, it is sent on or masked. At most 256 characters wait. If a longer token turns out to be a secret, the part before those 256 is already out.

```python
from guardrail_py import Filter

with Filter() as guard:
    for piece in [b"Your id: AKIAIOSF", b"ODNN7EXAM", b"PLE. Keep it safe."]:
        print(guard.feed(piece))
    print(guard.finish(), guard.findings)
```

```text
b'Your id: '
b''
b'[removed aws_key_id]. Keep it safe.'
b'' [Finding(rule='aws_key_id', start=9, end=29, sample='AKIA[16 more]')]
```

With `json_mode=True` or `--json`, escapes in JSON strings are read first. Some programs write `&` as `\u0026` there. In plain text, `\u0026AKIA...` is one long word, and the key would be missed. The filtered JSON stays valid.

## The rules and their numbers

| Rule | What it looks for |
|---|---|
| sk_key, github_token | `sk-` or `ghp_`, 24 characters or more, with a letter and a digit side by side |
| aws_key_id | `AKIA` and 16 capital letters or digits |
| hex_key | 32 or more hexadecimal digits that are not a plain number, at most 24 characters after key, token, secret or password |
| random_token | 32 characters with an entropy of 4 bits or more, where a digit touches a letter from g to z three times |
| phrase | five attack phrases, in any case, with any ASCII white space between the words |
| json_broken, json_too_deep | brackets or strings that do not close, or more than 256 levels. This is not a full JSON check |

Entropy alone cannot tell a key from a link: both use many different letters. But in links the digits stand together, as in `2024`. In a random key they are scattered.

## How this was tested

The tests noticed 54 of 54 versions of the code that were broken on purpose. **Not tried: Linux, macOS, GCC and the check for memory addresses.** [All tests, and what they do not show](docs/testing.md)

## Speed

A piece of 4 bytes, about one token, takes the scanner about 1 microsecond and the filter 2. For all pieces, that is slower than a regex on the finished text. For a text of one word again and again, the C code takes 3.7 times as long as in the first version. [All times](docs/results.md#speed)

The reasons for C are fixed memory and an [interface](include/guardrail.h) for other languages, not speed.

## Use it

```bash
# needs Python 3.11 or newer and a C compiler
git clone https://github.com/melgoldstein/c-llm-guardrail.git
cd c-llm-guardrail
python -m pip install -e '.[dev]'
guardrail build --cc gcc
python -m pytest -q
```

`guardrail scan` prints one JSON line per finding. `guardrail filter` sends the text on and writes the findings to standard error. Exit code: 0 for clean text, 1 for a finding, 2 for an error.

The library is kept in `~/.cache/c-llm-guardrail`, or where `GUARDRAIL_LIBRARY` says. Its name holds a hash of the C source. An update builds a new one beside it.

## Who wrote this, and when

AI tools wrote the code, the tests, the test texts and this page. The same AI wrote the rules and the texts they are measured on, so expect worse numbers on real text. All keys are invented; the example key id comes from the AWS documentation.

This repository was created on GitHub on 29 October 2026. Five commits carry earlier dates, from 3 to 28 August 2026.

MIT license. Portfolio: [melgoldstein.com](https://melgoldstein.com/)
