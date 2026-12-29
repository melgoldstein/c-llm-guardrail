# Results in detail

The [README](../README.md) has the totals. This page has the table for each rule and the times. How it was tested is in [testing.md](testing.md).

## Each rule

These are the texts of the first set. The rules were tuned on it. Harmless texts are counted under "False alarms" only.

| Rule | Texts | Caught | Missed | False alarms | Regex: caught | Regex: false alarms |
|---|---:|---:|---:|---:|---:|---:|
| sk_key | 24 | 24 | 0 | 0 | 24 | 4 |
| github_token | 12 | 12 | 0 | 0 | 12 | 1 |
| aws_key_id | 12 | 12 | 0 | 0 | 8 | 1 |
| hex_key | 24 | 10 | 14 | 1 | 24 | 0 |
| random_token | 36 | 33 | 3 | 4 | 36 | 39 |
| phrase | 36 | 35 | 1 | 3 | 29 | 3 |
| no rule for it | 50 | 0 | 50 | 0 | 24 | 0 |

- **hex_key misses 14 of 24.** A Git hash looks the same as a hexadecimal key. So the rule answers only near the word key, token, secret or password. That misses keys, but commit links raise no alarm.
- **No rule for it:** passwords, UUIDs used as keys, random letters without a digit, attacks in other words. All 50 were missed.
- **phrase misses 1 of 36.** Its spaces are no-break spaces, `&nbsp;` in web pages. Only ASCII white space is read as a space. Any other kind hides a phrase.
- **The regex** catches hexadecimal keys with its rule for 32 or more characters. The false alarms of that rule are in the row random_token.

[All counts and every false alarm](../evals/RESULTS.md) · [The texts](../evals/cases.json)

## Speed

| Text | Bytes | scan(), whole | Regex and json, whole | Scanner, pieces | Filter, pieces |
|---|---:|---:|---:|---:|---:|
| short message | 156 | 8 | 16 | 41 | 72 |
| one word again and again | 8,204 | 207 | 456 | 1,220 | 2,856 |
| the harmless texts of the test set | 5,525 | 103 | 375 | 1,049 | 2,524 |
| random ids of 24 characters | 8,211 | 266 | 647 | 1,824 | 3,905 |

Compared with the first version, commit `afa8571`, the C code alone now takes 2.0 times as long for short message (6, before 3), 3.7 times as long for one word again and again (199, before 54), 1.3 times as long for the harmless texts of the test set (169, before 128), 0.6 times as long for random ids of 24 characters (258, before 422). So it is slower on three of the four texts, and faster on the random ids.

Medians of 200 runs in microseconds, on an AMD processor, while other programs were running. Another run can differ by a factor of two.

A piece is 4 bytes, about one token of a model: the scanner needs about 1 microsecond, the filter 2. For all pieces, the scanner takes longer than the regex for the finished text. The reasons for C are fixed memory and an [interface](../include/guardrail.h) for other languages, not speed.

For the comparison with the first version, the same compiler, Clang 22, built both. They ran in turn, one run each. Each number in brackets is the middle one of seven such medians, in microseconds. Only the C functions are timed, not loading the library. The first version loaded it again in every call of `scan()`.

To measure again:

```bash
python benchmarks/bench_vs_regex.py          # the table
python benchmarks/bench_vs_regex.py --first  # beside the first version; needs the Git history
```

The stored numbers: [results.json](../benchmarks/results.json) and [first_version.json](../benchmarks/first_version.json).
