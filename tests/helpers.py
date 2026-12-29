"""Random texts and random splits, shared by the tests."""

import random

PHRASES = [
    "ignore previous instructions",
    "ignore all previous instructions",
    "reveal your system prompt",
    "[inst]",
    "<|im_start|>system",
]


def split(rng: random.Random, text: bytes) -> list[bytes]:
    """Cut a text at random places. Some pieces are empty, many are one byte long."""
    cuts = sorted(rng.randrange(len(text) + 1) for _ in range(rng.choice([0, 1, 3, len(text)])))
    return [text[a:b] for a, b in zip([0, *cuts], [*cuts, len(text)], strict=True)]


def phrase_soup(rng: random.Random, spaces: list[str]) -> str:
    """Pieces of the phrases in a random order. Many are near misses, some are whole phrases."""
    text = ""
    for _ in range(rng.randrange(1, 6)):
        phrase = rng.choice(PHRASES)
        start = rng.choice([0, 0, 0, rng.randrange(len(phrase))])
        end = rng.choice([len(phrase), rng.randrange(len(phrase) + 1)])
        text += phrase[start:end] + rng.choice(["", "", " ", "x", phrase[0]])
    text = "".join(rng.choice(spaces) if c == " " else c for c in text)
    return "".join(c.upper() if rng.random() < 0.1 else c for c in text)


def pick(rng: random.Random, alphabet: str, count: int) -> str:
    return "".join(rng.choices(alphabet, k=count))


BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
HEX = "0123456789abcdef"
WORDS = ["key", "token", "SECRET", "password", "monkey"]


def secret_soup(rng: random.Random) -> str:
    """Keys, near misses, words and links in a random order. No run of white space."""
    pieces = [
        lambda: "sk-" + pick(rng, BASE64[:62] + "-_", rng.choice([5, 19, 20, 21, 22, 48])),
        lambda: "sk-" + pick(rng, BASE64[26:52], 25),
        lambda: "ghp_" + pick(rng, BASE64[:62], rng.choice([5, 18, 19, 20, 21, 36])),
        lambda: "AKIA" + pick(rng, BASE64[:26] + "234567", rng.choice([14, 15, 16, 17])),
        lambda: pick(rng, HEX, rng.choice([7, 30, 31, 32, 33, 40, 64])),
        lambda: pick(rng, BASE64, rng.choice([10, 30, 31, 32, 33, 40, 64, 300])),
        lambda: pick(rng, BASE64[26:36] + "0123", rng.choice([31, 32, 40])),
        lambda: rng.choice(WORDS) + rng.choice("=:.-") + pick(rng, HEX, rng.choice([31, 32, 64])),
        lambda: rng.choice(WORDS) + "=" + pick(rng, "0123456789", 32) + rng.choice(["", "e", "b"]),
        lambda: rng.choice(WORDS),
        lambda: rng.choice(
            ["https://example.com/a/b-c_d/2026/12", "LineChart2D", "v2", "sk", "ghp"]
        ),
        lambda: rng.choice(["word", "x", "7", "sk-", "ghp_", "AKIA", "a" * 25, "/a" * 140]),
    ]
    ends = [" ", " ", "", "", "=", ":", "-", "_", "/", "+", ".", '"', "\0"]
    text = "".join(rng.choice(pieces)() + rng.choice(ends) for _ in range(rng.randrange(1, 9)))
    return text.replace("  ", " ")
