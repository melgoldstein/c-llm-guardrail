"""Each rule for secrets: what it finds, what it leaves alone, and where the finding is."""

import json
import random

import pytest
from helpers import HEX, pick, secret_soup, split
from reference import find_secrets

from guardrail_py import Filter, find

HEX_KEY = "9f3a07c1e5b2d846" + "77a09c3be14f0d52"  # 32 characters
RANDOM = "Zq7mN2xK9pLw4TbR8vYc3HsD6fGj1QaE"  # 32 characters, a letter and a digit touch often
WEBHOOK = "https://example.com/hooks/"


def rules(text: str, json_mode: bool = False) -> list[str]:
    return [finding.rule for finding in find(text.encode(), json_mode)]


@pytest.mark.parametrize(
    "key, rule",
    [
        ("sk-" + "abcdefghij1klmnopqrst", "sk_key"),
        ("sk-proj-" + "ab_cdefghij1klmno-pq", "sk_key"),
        ("ghp_" + "abcdefghij1klmnopqrs", "github_token"),
        ("AKIA" + "IOSFODNN7EXAMPLE", "aws_key_id"),
        ("AKIA" + "BCDEFGHIJKLMNOPQ", "aws_key_id"),
        (RANDOM, "random_token"),
    ],
)
@pytest.mark.parametrize("before", ["", " ", "=", "+", "-", "_", "/", "é", WEBHOOK, "\n"])
def test_known_key_is_found_after_any_separator(key, rule, before) -> None:
    text = f"see {before}{key} now"
    (finding,) = find(text.encode())
    assert finding.rule == rule
    assert finding.end == text.encode().index(b" now")
    if rule != "random_token":  # that rule cannot know where in the token the key begins
        assert finding.start == text.encode().index(key.encode())


@pytest.mark.parametrize(
    "text",
    [
        "sk-" + "abcdefghij1klmnopqrs",  # one character short
        "sk-" + "abcdefghijklmnopqrstuvwxyz",  # no digit
        "task-" + "abcdefghij1klmnopqrst",  # in the middle of a word
        "sk-learn-tutorial-2024-introduction-to-pipelines",  # digits stand alone
        "ghp_" + "abcdefghij1klmnopqr",
        "ghp_" + "x" * 36,
        "AKIA" + "IOSFODNN7EXAMPL",
        "AKIA" + "X" * 16,
        "AKIA" + "iosfodnn7example",
        "MAKIA" + "IOSFODNN7EXAMPL",
        RANDOM[:31],
    ],
)
def test_near_miss_is_left_alone(text) -> None:
    assert rules(text) == []


@pytest.mark.parametrize("word", ["key", "token", "secret", "password", "API_KEY", "monkey"])
def test_hexadecimal_key_needs_a_word_before_it(word) -> None:
    assert rules(f"{word}={HEX_KEY}") == ["hex_key"]
    assert rules(f"{word}: {HEX_KEY * 2}") == ["hex_key"]
    assert rules(f"{word}={HEX_KEY[:31]}") == []
    assert rules(f"{word}{'.' * 24}{HEX_KEY}") == ["hex_key"]
    assert rules(f"{word}{'.' * 25}{HEX_KEY}") == []
    assert rules(f"commit {HEX_KEY}") == []


def test_a_long_number_is_not_a_hexadecimal_key() -> None:
    """A JSON number may hold an e. So this letter alone does not make it a key."""
    for number in ("1234567890" * 4, "1234567890" * 4 + "e12", "1234567890" * 4 + "E12"):
        assert rules(f"key={number}") == []
        assert rules(f"key=c{number}") == ["hex_key"]
        assert rules(f"key={number}F") == ["hex_key"]
    assert rules("key=abcdef" + "1234567890" * 2 + "." + "1234567890" * 4) == []


def test_random_64_digit_hexadecimal_keys_are_found() -> None:
    rng = random.Random(4)
    assert all(rules("API_KEY=" + pick(rng, HEX, 64)) == ["hex_key"] for _ in range(1000))


def test_limits_of_the_random_token_rule() -> None:
    # 16 different characters, each twice: entropy is exactly 4. One less different: below 4.
    assert rules("ghijklmn1o2pqrst" * 2) == ["random_token"]
    assert rules("ghijklmn1o2pqrst" + "ghijklmn1o2pqrss") == []
    # A digit touches a letter from g to z three times, then twice.
    assert rules("ghijklmnopqr1tuvwxyzABCDEFGHIJK2") == ["random_token"]
    assert rules("ghijklmnopqr1tuvwxyzABCDEFGHIJKa") == []


def test_limit_of_the_hexadecimal_rule() -> None:
    # 8 different digits, each four times: entropy is exactly 3. Then a little less.
    assert rules("key=" + "0123abcd" * 4) == ["hex_key"]
    assert rules("key=" + "0123abcd" * 3 + "0123abcc") == []
    assert rules("key=" + "0" * 32) == []


def test_hash_next_to_words_is_not_a_secret() -> None:
    rng = random.Random(8)
    for _ in range(2000):
        commit = pick(rng, HEX, 40)
        assert rules(f"https://github.com/python/cpython/commit/{commit}") == []
        assert rules(f"backup-{commit}-final.tar") == []


@pytest.mark.parametrize(
    "text",
    [
        "https://github.com/pytorch/pytorch/issues/123456",
        "https://developer.mozilla.org/en-US/docs/Web/HTTP/Status/404",
        "https://en.wikipedia.org/wiki/2024_United_States_presidential_election",
        "/usr/local/lib/python3/dist-packages/requests/adapters",
        "src/components/dashboard/charts/LineChart2D",
        "getElementByIdAndUpdateTimestampV2",
        "550e8400-e29b-41d4-a716-446655440000",
        "a" * 100_000,
    ],
)
def test_links_paths_and_names_are_not_secrets(text) -> None:
    assert rules(text) == []


def test_agrees_with_the_slow_reference_on_random_texts_and_splits() -> None:
    rng = random.Random(6)
    seen: dict[str, int] = {}
    for _ in range(10_000):
        text = secret_soup(rng)
        expected = find_secrets(text)
        guard = Filter()
        for piece in split(rng, text.encode()):
            guard.feed(piece)
        guard.finish()
        secrets = [f for f in guard.findings if f.rule != "phrase"]
        assert [(f.rule, f.start, f.end) for f in secrets] == expected, text
        for rule, _, _ in expected:
            seen[rule] = seen.get(rule, 0) + 1
    assert len(seen) == 5 and min(seen.values()) > 300, seen


def test_position_and_sample_of_every_kind_of_finding() -> None:
    text = b'{"a": "ignore\\nprevious instructions", "b": "\\u0041KIAIOSFODNN7EXAMPLE", "c": ]'
    phrase, secret, broken = find(text, True)
    assert text[phrase.start : phrase.end] == b"ignore\\nprevious instructions"
    assert (phrase.rule, phrase.sample) == ("phrase", "ignore previous instructions")
    assert json.loads(b'"' + text[secret.start : secret.end] + b'"') == "AKIAIOSFODNN7EXAMPLE"
    assert (secret.rule, secret.sample) == ("aws_key_id", "\\u00[21 more]")
    assert (broken.rule, text[broken.start : broken.end]) == ("json_broken", b"]")
