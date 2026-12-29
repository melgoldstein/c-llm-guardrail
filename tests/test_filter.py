"""The filter: no part of a found secret gets out, and only the unfinished token stays back."""

import json
import random
import re

import pytest
from helpers import BASE64, HEX, WORDS, phrase_soup, pick, secret_soup, split

from guardrail_py import Filter, find

LETTERS_AND_DIGITS = BASE64[:62]


def run_filter(pieces: list[bytes], json_mode: bool = False) -> bytes:
    guard = Filter(json_mode)
    return b"".join([guard.feed(piece) for piece in pieces] + [guard.finish()])


def make_key(rng: random.Random) -> str:
    """A key that a rule always finds, because of the fixed characters at its start.

    So these tests check the masking. How many random keys are found at all: see evals/run.py.
    """
    return rng.choice(
        [
            "AKIA" + "Q7" + pick(rng, BASE64[:26], 14),
            "ghp_" + "a1" + pick(rng, LETTERS_AND_DIGITS, 34),
            "sk-proj-" + "a1" + pick(rng, LETTERS_AND_DIGITS + "-_", 90),
            "w3Qz9Lk" + pick(rng, BASE64, 57),
            "key=" + "0a1b2c3d4e5f" + pick(rng, HEX, 52),
        ]
    )


def test_no_part_of_a_planted_key_gets_out() -> None:
    """Every piece of five characters of every planted key must be gone, for every split."""
    rng = random.Random(9)
    for _ in range(5_000):
        keys = [make_key(rng) for _ in range(rng.randrange(1, 4))]
        text = "Hello. "
        for key in keys:
            text += rng.choice(["Try ", "a\nb\t", '"', "x/", "(", "é "]) + key
            text += rng.choice([" ok. ", "\n", '", ', ") ", "é"])
        output = run_filter(split(rng, text.encode())).decode()
        assert output.count("[removed ") == len(keys), text
        for key in keys:
            key = key.removeprefix("key=").removeprefix("sk-proj-")
            for start in range(len(key) - 4):
                assert key[start : start + 5] not in output, (text, output)


def test_every_split_gives_the_same_text() -> None:
    """The findings of the whole text say what the output must be."""
    rng = random.Random(10)
    for _ in range(10_000):
        text = (secret_soup(rng) + phrase_soup(rng, [" ", "\n"])).encode()
        expected, done = b"", 0
        for finding in find(text):
            if finding.rule != "phrase":
                expected += text[done : finding.start] + f"[removed {finding.rule}]".encode()
                done = finding.end
        expected += text[done:]
        assert run_filter(split(rng, text)) == expected


def test_only_the_unfinished_token_is_held_back() -> None:
    rng = random.Random(11)
    for _ in range(5_000):
        guard = Filter()
        fed = b""
        sent = 0
        for piece in split(rng, secret_soup(rng).encode()):
            fed += piece
            sent += len(guard.feed(piece))
            token = re.search(rb"[A-Za-z0-9_+/-]*$", fed)[0]
            if not guard.findings and not guard._in_secret:
                assert len(fed) - sent == min(len(token), 256)
        guard.close()


def test_a_very_long_token_does_not_fill_the_memory() -> None:
    guard = Filter()
    for _ in range(1000):
        guard.feed(b"a" * 1000)
        assert len(guard._held) == 256
    guard.feed(b"/" + b"Zq7mN2xK9pLw4TbR8vYc3HsD6fGj1QaE")
    for _ in range(1000):
        assert guard.feed(b"Zq7mN2xK9pLw") == b""
        assert guard._held == b""
    assert guard.finish() == b""
    (finding,) = guard.findings
    assert finding.end == 1_000_000 + 33 + 12_000
    assert finding.sample.startswith("aaaa[")


def test_json_stays_valid_and_equals_the_filtered_plain_text() -> None:
    """Python's json module writes the escapes and reads the result back."""
    rng = random.Random(12)
    for number in range(10_000):
        text = secret_soup(rng) + rng.choice(["\n", "é", '"', "\\n", "😀"]) + secret_soup(rng)
        wrapped = json.dumps({"text": text}, ensure_ascii=number % 2 == 0).encode()
        output = run_filter(split(rng, wrapped), True)
        assert json.loads(output)["text"] == run_filter([text.encode()]).decode(), text


def test_long_numbers_in_json_are_not_changed() -> None:
    """The words before the numbers are those that make a hexadecimal number a key."""
    rng = random.Random(13)
    for _ in range(5_000):
        number = rng.choice(["", "-"]) + "1" + pick(rng, "0123456789", rng.randrange(50))
        number += rng.choice(["", "." + pick(rng, "0123456789", rng.randrange(1, 50))])
        number += rng.choice(["", "e1", "E-12", "e+3"])
        name, secret = rng.choice(WORDS), "AKIAIOSFODNN7EXAMPLE"
        text = f'{{"{name}": {number}, "text": "{secret}", "{name}s": [{number},{number}]}}'
        json.loads(text)
        expected = text.replace(secret, "[removed aws_key_id]")
        assert run_filter(split(rng, text.encode()), True).decode() == expected


@pytest.mark.parametrize("text", [b"", b"plain", b'{"a": "b\\', b'"\\u00', b"\xff\xfe\x00 \\"])
def test_harmless_or_broken_text_is_passed_on_unchanged(text) -> None:
    for json_mode in (False, True):
        assert run_filter([text[n : n + 1] for n in range(len(text))], json_mode) == text


def test_a_finished_filter_takes_no_more_text() -> None:
    guard = Filter()
    guard.finish()
    with pytest.raises(RuntimeError):
        guard.feed(b"late")
    with pytest.raises(RuntimeError):
        guard.finish()
