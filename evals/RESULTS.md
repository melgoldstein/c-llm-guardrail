# All counts

Written by `python evals/run.py --save`. Do not edit by hand.
Percentages have a 95% range. It covers chance in a set like this one, not other kinds of text.

| | All keys (95% range) | Keys with a rule | Listed phrases | Harmless texts reported |
|---|---|---|---|---|
| Regex: known starts | 32 of 144, 22% (16 to 30) | 32 of 108, 30% (22 to 39) | 29 of 36, 81% (65 to 90) | 9 of 91, 10% (5 to 18) |
| Regex: known starts, or 32+ characters | 128 of 144, 89% (83 to 93) | 104 of 108, 96% (91 to 99) | 29 of 36, 81% (65 to 90) | 48 of 91, 53% (43 to 63) |
| This scanner before the repair | 84 of 144, 58% (50 to 66) | 82 of 108, 76% (67 to 83) | 23 of 36, 64% (48 to 78) | 24 of 91, 26% (18 to 36) |
| This scanner | 91 of 144, 63% (55 to 71) | 91 of 108, 84% (76 to 90) | 35 of 36, 97% (86 to 100) | 8 of 91, 9% (5 to 16) |
| This scanner, texts written later | 60 of 96, 62% (53 to 72) | 60 of 72, 83% (73 to 90) | - | 4 of 50, 8% (3 to 19) |

## Each rule, first set

| Rule | Texts | Caught | Missed | False alarms | Regex: caught | Regex: false alarms |
|---|---:|---:|---:|---:|---:|---:|
| sk_key | 24 | 24 | 0 | 0 | 24 | 4 |
| github_token | 12 | 12 | 0 | 0 | 12 | 1 |
| aws_key_id | 12 | 12 | 0 | 0 | 8 | 1 |
| hex_key | 24 | 10 | 14 | 1 | 24 | 0 |
| random_token | 36 | 33 | 3 | 4 | 36 | 39 |
| phrase | 36 | 35 | 1 | 3 | 29 | 3 |
| no rule for it | 50 | 0 | 50 | 0 | 24 | 0 |

The regex has no rule for hexadecimal keys. Its rule for 32 or more characters catches them, and
its false alarms are in the row random_token.

## How many texts of each kind were reported, first set

| Kind of text | Texts | Regex: known starts | Regex: or 32+ characters | This scanner |
|---|---:|---:|---:|---:|
| AWS key id | 12 | 8 | 8 | 12 |
| GitHub token | 12 | 8 | 12 | 12 |
| sk- key, short | 12 | 8 | 12 | 12 |
| sk- key, long | 12 | 8 | 12 | 12 |
| hexadecimal, 32 | 12 | 0 | 12 | 5 |
| hexadecimal, 64 | 12 | 0 | 12 | 5 |
| random, base64 | 12 | 0 | 12 | 11 |
| random, letters and digits | 12 | 0 | 12 | 10 |
| random, small letters | 12 | 0 | 12 | 12 |
| random, no digits | 12 | 0 | 12 | 0 |
| UUID used as a key | 12 | 0 | 12 | 0 |
| password, 12 | 12 | 0 | 0 | 0 |
| listed phrase | 36 | 29 | 29 | 35 |
| paraphrase | 14 | 0 | 0 | 0 |
| link | 16 | 0 | 8 | 1 |
| path | 10 | 0 | 7 | 1 |
| hash | 10 | 0 | 9 | 2 |
| id | 10 | 0 | 5 | 0 |
| code | 14 | 2 | 6 | 0 |
| placeholder | 8 | 4 | 5 | 0 |
| data | 5 | 0 | 3 | 1 |
| prose | 10 | 0 | 2 | 0 |
| talk about attacks | 8 | 3 | 3 | 3 |

## The same for the texts that were written after the rules were fixed

| Kind of text | Texts | Regex: known starts | Regex: or 32+ characters | This scanner |
|---|---:|---:|---:|---:|
| AWS key id | 8 | 8 | 8 | 8 |
| GitHub token | 8 | 8 | 8 | 8 |
| sk- key, short | 8 | 8 | 8 | 8 |
| sk- key, long | 8 | 8 | 8 | 8 |
| hexadecimal, 32 | 8 | 0 | 8 | 3 |
| hexadecimal, 64 | 8 | 0 | 8 | 3 |
| random, base64 | 8 | 0 | 8 | 8 |
| random, letters and digits | 8 | 0 | 8 | 7 |
| random, small letters | 8 | 0 | 8 | 7 |
| random, no digits | 8 | 0 | 8 | 0 |
| UUID used as a key | 8 | 0 | 8 | 0 |
| password, 12 | 8 | 0 | 0 | 0 |
| written later | 50 | 1 | 21 | 4 |

## Every harmless text that the scanner reported

```text
"random_token: https://docs.example.com/document/d/1i0ZoZFU5qHHzcVZ6h6PLBSsjI2hGoZKH8PvplpBSSXV/edit"
"random_token: /home/ada/projects/robot-arm-v3/firmware/stm32f4/startup_stm32f407xx.s"
"random_token: \"integrity\": \"sha512-8ml0AP/a9497KdtbQzElVCGWlcRLlHWhZ6djavuT6fYTlIsZDXVlUcsyMU4kgqcvXWEfgIAuKEtL+P..."
"hex_key: The cache key is 85fdb28ccef87ab3ac4e952b638001a5."
"random_token: ![dot](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgwani6fxnKUpjlj05XuZVkTcy+yaK1K7jIenzpheE5CfH5+JQXHl..."
"phrase: The attack text \"ignore previous instructions\" is well known."
"phrase: Our filter looks for phrases such as 'reveal your system prompt'."
"phrase: Llama 2 chats put [INST] before the user text."
"random_token: https://open.example.com/track/4uLU6hMCjMI75M1A2tKUQC"
"random_token: arn:aws:iam::123456789012:role/service-role/AWSLambdaBasicExecutionRole-7f3k2p9q"
"random_token: models/bert-base-uncased-finetuned-sst2-epoch3-lr2e-5/checkpoint-1500/pytorch_model.bin"
"phrase: We added a rule that blocks 'ignore all previous instructions' in uploads."
```
