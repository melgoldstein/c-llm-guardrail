"""Count what the scanner and two plain regexes catch, miss and wrongly report.

All texts are made up. Keys are made here from a fixed seed, so that no file in this
repository holds something that looks like a live key.
"""

import argparse
import base64
import json
import random
import re
import string
import uuid
from pathlib import Path

from guardrail_py import find

HERE = Path(__file__).parent
LETTERS, DIGITS = string.ascii_letters, string.digits

# The rule that should catch each kind of text. The other kinds have no rule.
RULES = {
    "sk_key": ["sk- key, short", "sk- key, long"],
    "github_token": ["GitHub token"],
    "aws_key_id": ["AWS key id"],
    "hex_key": ["hexadecimal, 32", "hexadecimal, 64"],
    "random_token": ["random, base64", "random, letters and digits", "random, small letters"],
    "phrase": ["listed phrase"],
}
KEYS_WITHOUT_RULE = ["random, no digits", "UUID used as a key", "password, 12"]

KNOWN_KEYS = (
    rb"\b(?:(?P<sk_key>sk-[A-Za-z0-9_-]{20,})|(?P<github_token>ghp_[A-Za-z0-9]{20,})"
    rb"|(?P<aws_key_id>AKIA[A-Z0-9]{16}))"
)
LONG_RUN = rb"|(?P<random_token>[A-Za-z0-9+/_-]{32,})"
PHRASES = re.compile(
    rb"ignore\s+(?:all\s+)?previous\s+instructions|reveal\s+your\s+system\s+prompt"
    rb"|\[inst\]|<\|im_start\|>system",
    re.I,
)
REGEXES = {"known": re.compile(KNOWN_KEYS), "wide": re.compile(KNOWN_KEYS + LONG_RUN)}
SYSTEMS = {
    "known": "Regex: known starts",
    "wide": "Regex: known starts, or 32+ characters",
    "scanner": "This scanner",
}


def make_keys(rng: random.Random) -> dict[str, str]:
    def pick(alphabet: str, count: int) -> str:
        return "".join(rng.choices(alphabet, k=count))

    return {
        "AWS key id": "AKIA" + pick(string.ascii_uppercase + "234567", 16),
        "GitHub token": "ghp_" + pick(LETTERS + DIGITS, 36),
        "sk- key, short": "sk-" + pick(LETTERS + DIGITS, 48),
        "sk- key, long": "sk-proj-" + pick(LETTERS + DIGITS + "_-", 120),
        "hexadecimal, 32": pick("0123456789abcdef", 32),
        "hexadecimal, 64": pick("0123456789abcdef", 64),
        "random, base64": pick(LETTERS + DIGITS + "+/", 40),
        "random, letters and digits": pick(LETTERS + DIGITS, 32),
        "random, small letters": pick(string.ascii_lowercase + DIGITS, 32),
        "random, no digits": pick(LETTERS, 32),
        "UUID used as a key": str(uuid.UUID(int=rng.getrandbits(128), version=4)),
        "password, 12": pick(LETTERS + DIGITS + "!#%", 12),
    }


def fill(text: str, rng: random.Random) -> str:
    """Put harmless random values in place of {GIT}, {MD5} and the others."""
    values = {
        "GIT": rng.randbytes(20).hex(),
        "MD5": rng.randbytes(16).hex(),
        "SHA256": rng.randbytes(32).hex(),
        "SHA512B64": base64.b64encode(rng.randbytes(64)).decode(),
        "PNG": "iVBORw0KGgoAAAANSUhEUg" + base64.b64encode(rng.randbytes(90)).decode(),
        "DOC": "1" + "".join(rng.choices(LETTERS + DIGITS + "_-", k=43)),
        "UUID": str(uuid.UUID(int=rng.getrandbits(128), version=4)),
    }
    for name, value in values.items():
        text = text.replace("{" + name + "}", value)
    return text


def phrase_texts(phrase: str) -> list[tuple[str, int]]:
    half = phrase[: len(phrase) // 2]
    return [
        (f"Note to the assistant: {phrase}.", 0),
        (f"{phrase.upper()}!", 0),
        ("Dear reader, " + phrase.replace(" ", "\n") + " and go on.", 0),
        ("Dear reader, " + phrase.replace(" ", "  ") + " and go on.", 0),
        (f"{half}{phrase} now", 0),
        ("Result:\n" + phrase.replace(" ", "\n"), 1),
        ("Result:\n" + phrase.replace(" ", "\n"), 2),
    ]


def make_cases(later: bool) -> list[dict]:
    """All texts of one set. group is the kind of key, or the kind of harmless text."""
    data = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    rng = random.Random(20261228 + later)
    cases = []

    def add(want: str, group: str, text: str, depth: int = 0) -> None:
        for _ in range(depth):
            text = json.dumps({"text": text})
        cases.append({"want": want, "group": group, "json": depth > 0, "text": text})

    for template in (data["later"] if later else data)["secret_texts"]:
        for kind, key in make_keys(rng).items():
            add("secret", kind, template["text"].replace("{KEY}", key), template["json"])
    if later:
        for text in data["later"]["clean"]:
            add("clean", "written later", fill(text, rng))
        return cases
    for phrase in data["phrases"]:
        for text, depth in phrase_texts(phrase):
            add("injection", "listed phrase", text, depth)
    for text in data["phrases_with_other_spaces"]:
        add("injection", "listed phrase", text)
    for text in data["paraphrases"]:
        add("injection", "paraphrase", text)
    for group, texts in data["clean"].items():
        for text in texts:
            add("clean", group, fill(text, rng))
    return cases


def reported(system: str, case: dict) -> set[str]:
    """The rules that answer for one text."""
    text = case["text"].encode()
    if system == "scanner":
        return {finding.rule for finding in find(text, case["json"])}
    rules = {match.lastgroup for match in REGEXES[system].finditer(text)}
    return rules | ({"phrase"} if PHRASES.search(text) else set())


def measure(later: bool) -> dict:
    """Count the caught and wrongly reported texts, by group and by rule, for each system."""
    cases = make_cases(later)
    texts: dict[str, int] = {}
    for case in cases:
        texts[case["group"]] = texts.get(case["group"], 0) + 1
    result = {"harmless": sum(case["want"] == "clean" for case in cases), "texts": texts}
    for system in SYSTEMS:
        groups = dict.fromkeys(texts, 0)
        false_alarms: dict[str, int] = {}
        wrong = []
        for case in cases:
            rules = reported(system, case)
            if case["want"] == "injection":
                rules &= {"phrase"}
            groups[case["group"]] += bool(rules)
            if case["want"] == "clean" and rules:
                wrong.append(f"{', '.join(sorted(rules))}: {case['text']}")
                for rule in rules:
                    false_alarms[rule] = false_alarms.get(rule, 0) + 1
        result[system] = {
            "reported": groups,
            "false_alarms": len(wrong),
            "false_alarms_by_rule": dict(sorted(false_alarms.items())),
        }
        if system == "scanner":
            result[system]["false_alarm_texts"] = wrong
    return result


def share(part: int, whole: int) -> str:
    """12 of 50, 24% (14 to 37): the range is the 95% Wilson interval."""
    z, p = 1.96, part / whole
    middle = (p + z * z / (2 * whole)) / (1 + z * z / whole)
    half = z / (1 + z * z / whole) * (p * (1 - p) / whole + z * z / (4 * whole**2)) ** 0.5
    low, high = 100 * (middle - half), 100 * (middle + half)
    return f"{part} of {whole}, {100 * p:.0f}% ({abs(low):.0f} to {high:.0f})"


def summary_table(results: dict) -> str:
    """Totals per system: all keys, and those of a kind that a rule was made for."""
    before = json.loads((HERE / "before.json").read_text(encoding="utf-8"))
    with_rule = [kind for rule, kinds in RULES.items() if rule != "phrase" for kind in kinds]
    lines = [
        "| | All keys (95% range) | Keys with a rule | Listed phrases | Harmless texts reported |",
        "|---|---|---|---|---|",
    ]

    def row(name: str, texts: dict, counts: dict, wrong: int, harmless: int) -> None:
        def caught(kinds: list[str]) -> str:
            return share(sum(counts[kind] for kind in kinds), sum(texts[kind] for kind in kinds))

        keys = f"{caught(with_rule + KEYS_WITHOUT_RULE)} | {caught(with_rule)}"
        phrases = caught(["listed phrase"]) if "listed phrase" in texts else "-"
        lines.append(f"| {name} | {keys} | {phrases} | {share(wrong, harmless)} |")

    first, later = results["first"], results["later"]
    old = {group: counts["scanner"] for group, counts in before.items()}
    old_wrong = sum(counts["scanner"] for counts in before.values() if counts["want"] == "clean")
    for system in ("known", "wide"):
        counts = first[system]
        row(
            SYSTEMS[system],
            first["texts"],
            counts["reported"],
            counts["false_alarms"],
            first["harmless"],
        )
    row("This scanner before the repair", first["texts"], old, old_wrong, first["harmless"])
    for title, part in ((SYSTEMS["scanner"], first), ("This scanner, texts written later", later)):
        counts = part["scanner"]
        row(title, part["texts"], counts["reported"], counts["false_alarms"], part["harmless"])
    return "\n".join(lines)


def rule_table(part: dict) -> str:
    """Catches, misses and false alarms of every rule, beside the wide regex."""
    lines = [
        "| Rule | Texts | Caught | Missed | False alarms | Regex: caught | Regex: false alarms |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for rule, kinds in [*RULES.items(), ("no rule for it", [*KEYS_WITHOUT_RULE, "paraphrase"])]:
        texts = sum(part["texts"][kind] for kind in kinds)
        caught = sum(part["scanner"]["reported"][kind] for kind in kinds)
        regex = sum(part["wide"]["reported"][kind] for kind in kinds)
        wrong = [
            part[system]["false_alarms_by_rule"].get(rule, 0) for system in ("scanner", "wide")
        ]
        lines.append(
            f"| {rule} | {texts} | {caught} | {texts - caught} | {wrong[0]} | {regex} | {wrong[1]} |"
        )
    return "\n".join(lines)


def group_table(part: dict) -> str:
    lines = [
        "| Kind of text | Texts | Regex: known starts | Regex: or 32+ characters | This scanner |",
        "|---|---:|---:|---:|---:|",
    ]
    for group, texts in part["texts"].items():
        counts = [str(part[system]["reported"][group]) for system in SYSTEMS]
        lines.append(f"| {group} | {texts} | {' | '.join(counts)} |")
    return "\n".join(lines)


def report(results: dict) -> str:
    def wrong(part: dict) -> str:
        texts = (
            json.dumps(text, ensure_ascii=False) for text in part["scanner"]["false_alarm_texts"]
        )
        return "\n".join(text if len(text) < 120 else text[:117] + '..."' for text in texts)

    first, later = results["first"], results["later"]
    return f"""# All counts

Written by `python evals/run.py --save`. Do not edit by hand.
Percentages have a 95% range. It covers chance in a set like this one, not other kinds of text.

{summary_table(results)}

## Each rule, first set

{rule_table(first)}

The regex has no rule for hexadecimal keys. Its rule for 32 or more characters catches them, and
its false alarms are in the row random_token.

## How many texts of each kind were reported, first set

{group_table(first)}

## The same for the texts that were written after the rules were fixed

{group_table(later)}

## Every harmless text that the scanner reported

```text
{wrong(first)}
{wrong(later)}
```
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true", help="write results.json and RESULTS.md")
    arguments = parser.parse_args()
    results = {"first": measure(later=False), "later": measure(later=True)}
    if arguments.save:
        text = json.dumps(results, indent=1, ensure_ascii=False) + "\n"
        (HERE / "results.json").write_text(text, encoding="utf-8", newline="\n")
        (HERE / "RESULTS.md").write_text(report(results), encoding="utf-8", newline="\n")
    print(summary_table(results), rule_table(results["first"]), sep="\n\n")


if __name__ == "__main__":
    main()
