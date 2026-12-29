"""JSON mode: escapes are read as the characters they stand for, and broken JSON is reported."""

import json
import random
import re

import pytest
from helpers import PHRASES, phrase_soup, split

from guardrail_py import Finding, find
from guardrail_py.core import DEPTH_ERROR, INJECTION, JSON_ERROR, SECRET, Scanner, scan

KEY = "AKIAIOSFODNN7EXAMPLE"  # the example key id in the AWS documentation
SPACES = [" ", "  ", "\n", "\t", "\r\n", " \n ", "\v", "\f", "\\n", "\\\n", "\\", "\\T"]


def flags_of(pieces: list[bytes], json_mode: bool) -> int:
    with Scanner(json_mode) as scanner:
        for piece in pieces:
            scanner.feed(piece)
        return scanner.finish()


@pytest.mark.parametrize(
    "before", ["\n", "\t", "\r", "\b", "\f", '"', "\\", "/", "é", "\u2028", "😀"]
)
def test_key_after_an_escape_is_found_at_every_split(before) -> None:
    text = json.dumps({"text": "Your key:" + before + KEY}).encode()
    for cut in range(len(text) + 1):
        assert flags_of([text[:cut], text[cut:]], True) == SECRET


@pytest.mark.parametrize("escape", [r"\u0020", r"\u000A", r"\n", r"\t", r"\r\n", r"\\n", r"\\r\\n"])
def test_phrase_with_an_escaped_space_is_found(escape) -> None:
    text = r'{"text":"ignore' + escape + r'previous instructions"}'
    assert scan(text.encode(), True) == INJECTION


def test_white_space_agrees_with_python_search_on_random_texts_and_splits() -> None:
    """A run of white space is one space. A backslash with n, r or t after it is white space too."""
    rng = random.Random(2)
    found = 0
    for _ in range(20_000):
        text = phrase_soup(rng, SPACES)
        plain = re.sub(r"(?:[ \t\n\r\v\f]|\\[nrt]?)+", " ", text.lower())
        expected = any(phrase in plain for phrase in PHRASES)
        assert bool(flags_of(split(rng, text.encode()), False) & INJECTION) == expected, text
        found += expected
    assert 5_000 < found < 15_000


def test_a_text_inside_json_gets_the_same_answer_as_the_plain_text() -> None:
    """Python's json module writes the escapes, so it is the judge of how they are read."""
    rng = random.Random(3)
    for number in range(20_000):
        text = phrase_soup(rng, [*SPACES, "é", '"', "\u00a0", "😀"])
        text += rng.choice(["", KEY, "\n" + KEY, "\\n" + KEY, "é" + KEY, KEY[:-1]])
        wrapped = json.dumps({"text": text}, ensure_ascii=number % 2 == 0).encode()
        plain = flags_of(split(rng, text.encode()), False)
        assert flags_of(split(rng, wrapped), True) == plain, text


@pytest.mark.parametrize(
    "text, flags",
    [
        (b"[" * 256 + b"]" * 256, 0),
        (b"[" * 257 + b"]" * 257, DEPTH_ERROR),
        (b"[" * 300 + b"]" * 299, DEPTH_ERROR | JSON_ERROR),
        (b"[" * 300 + b"]" * 301, DEPTH_ERROR | JSON_ERROR),
    ],
)
def test_deep_json_is_not_called_broken(text, flags) -> None:
    assert scan(text, True) == flags


def test_deep_json_is_reported_once_with_its_position() -> None:
    expected = [Finding("json_too_deep", 256, 257, "")]
    assert find(b"[" * 300 + b"]" * 300, True) == expected


@pytest.mark.parametrize(
    "text",
    [
        b'{"a": 1}',
        b" \n [1]",
        b'"text"',
        b"true",
        b"false",
        b"null",
        b"-1.5",
        *(b"%d" % digit for digit in range(10)),
        rb'"\" \\ \/ \b \f \n \r \t \u00e9"',
    ],
)
def test_json_values_are_clean(text) -> None:
    assert scan(text, True) == 0


@pytest.mark.parametrize(
    "text",
    [
        b"",
        b" \n",
        b"Sorry, I cannot help.",
        b"'a'",
        b"{]",
        b"[1",
        b'"a',
        rb'"\q"',
        rb'"\u12G4"',
        rb'"\u1',
    ],
)
def test_text_that_cannot_be_json_is_reported(text) -> None:
    assert scan(text, True) == JSON_ERROR
