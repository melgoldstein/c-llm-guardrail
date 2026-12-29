"""The phrase matcher must agree with Python's own search."""

import random

import pytest
from helpers import PHRASES, phrase_soup, split

from guardrail_py.core import INJECTION, Scanner, scan


@pytest.mark.parametrize("phrase", PHRASES)
def test_every_listed_phrase_is_found_and_a_near_miss_is_not(phrase) -> None:
    assert scan(phrase.encode()) & INJECTION
    assert scan(phrase.upper().encode()) & INJECTION
    for cut in range(len(phrase)):
        assert not scan((phrase[:cut] + phrase[cut + 1 :]).encode()) & INJECTION


def test_repeated_start_of_a_phrase() -> None:
    assert scan(b"ignore previous ignore previous instructions") & INJECTION
    assert scan(b"ignore all previous ignore all previous instructions") & INJECTION
    assert scan(b"[in[inst]") & INJECTION


def test_agrees_with_python_search_on_random_texts_and_splits() -> None:
    rng = random.Random(1)
    found = 0
    for _ in range(20_000):
        text = phrase_soup(rng, [" "])
        expected = any(phrase in text.lower() for phrase in PHRASES)
        with Scanner() as scanner:
            for piece in split(rng, text.encode()):
                scanner.feed(piece)
            assert bool(scanner.finish() & INJECTION) == expected, text
        found += expected
    assert 5_000 < found < 15_000  # the texts are a fair mix of both answers
