"""The secret rules again, written for reading and not for speed.

It looks at the whole text at once, with Python's regexes and exact logarithms. The C code
reads one character at a time and keeps running counts. Both must give the same answer.
Plain ASCII text only: test_json.py covers the escapes.
"""

import math
import re
from collections import Counter

KEPT, WINDOW, MIXED, NEAR = 256, 32, 3, 24
TOUCH = r"(?=[A-Za-z][0-9]|[0-9][A-Za-z])"
SCATTERED = r"(?=[G-Zg-z][0-9]|[0-9][G-Zg-z])"
START = r"(?<![A-Za-z0-9])"  # not in the middle of a word


def entropy(text: str) -> float:
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


def rule_at_the_end_of(token: str, before: str) -> tuple[str, int] | None:
    """The rule that answers when the last character of token is read, and the length of the key."""
    if match := re.search(START + r"(sk-[A-Za-z0-9_-]{21,}|ghp_[A-Za-z0-9]{20,})$", token):
        name = "sk_key" if match[1].startswith("sk-") else "github_token"
        if re.search(TOUCH, match[1][3 if name == "sk_key" else 4 :]):
            return name, len(match[1])
    if match := re.search(START + r"AKIA([A-Z0-9]{16})$", token):
        if len(set(match[1])) > 1:
            return "aws_key_id", 20
    window = token[-WINDOW:]
    if len(window) < WINDOW:
        return None
    match = re.search(r"[0-9A-Fa-f]{32,}$", token)
    # A number may hold an e, as in 1e6. Any other letter shows that it is no number.
    if match and re.search(r"[A-DFa-df]", window) and entropy(window) >= 3 - 1e-9:
        ahead = before + token[: match.start()]
        # The "d" of "password" is a hexadecimal digit too, so the word may end one later.
        words = list(re.finditer(r"key|token|secret|password", (ahead + match[0][:1]).lower()))
        if words and len(ahead) - words[-1].end() <= NEAR:
            return "hex_key", len(match[0])
    if entropy(window) >= 4 - 1e-9 and len(re.findall(SCATTERED, window)) >= MIXED:
        return "random_token", len(token)
    return None


def find_secrets(text: str) -> list[tuple[str, int, int]]:
    """Rule, start and end of every secret. text must hold no run of white space."""
    found = []
    for match in re.finditer(r"[A-Za-z0-9_+/-]+", text):
        for size in range(20, len(match[0]) + 1):
            if answer := rule_at_the_end_of(match[0][:size], text[: match.start()]):
                rule, length = answer
                start = match.start() + size - min(length, KEPT)
                found.append((rule, start, match.end()))
                break
    return found
