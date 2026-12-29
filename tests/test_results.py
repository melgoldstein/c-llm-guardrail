"""The stored results, and the numbers in the README and in docs/, must come from the code."""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "evals"), str(ROOT / "benchmarks")]
import bench_vs_regex  # noqa: E402
import run  # noqa: E402


def test_stored_results_are_what_the_code_gives_now() -> None:
    results = {"first": run.measure(later=False), "later": run.measure(later=True)}
    assert json.loads((ROOT / "evals/results.json").read_text(encoding="utf-8")) == results
    assert (ROOT / "evals/RESULTS.md").read_text(encoding="utf-8") == run.report(results)
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert run.summary_table(results) in readme
    details = (ROOT / "docs/results.md").read_text(encoding="utf-8")
    assert run.rule_table(results["first"]) in details


def test_the_readme_still_names_what_the_rules_miss() -> None:
    """The table for each rule is in docs/results.md. Its worst rows stay in the README."""
    results = json.loads((ROOT / "evals/results.json").read_text(encoding="utf-8"))
    table = run.rule_table(results["first"]).splitlines()
    rows = {row[0]: row[1:] for row in (line.strip("| ").split(" | ") for line in table)}
    texts, _, missed = rows["hex_key"][:3]
    without_rule, caught = rows["no rule for it"][:2]
    assert caught == "0"
    for name in ("README.md", "docs/results.md"):
        page = (ROOT / name).read_text(encoding="utf-8")
        assert f"misses {missed} of {texts}" in page
        assert f"All {without_rule} were missed." in page
    assert "(docs/results.md#each-rule)" in (ROOT / "README.md").read_text(encoding="utf-8")


def test_first_lines_of_the_readme_give_all_keys_and_the_harmless_texts() -> None:
    """Not only the keys that have a rule: a reader of the first lines must see the misses."""
    results = json.loads((ROOT / "evals/results.json").read_text(encoding="utf-8"))
    first_lines = (ROOT / "README.md").read_text(encoding="utf-8").split("\n## ")[0]
    rows = [line.strip("| ").split(" | ") for line in run.summary_table(results).splitlines()]
    assert "All keys" in rows[0][0]
    for name in ("This scanner", "Regex: known starts, or 32+ characters"):
        (row,) = [row for row in rows if row[0] == name]
        assert row[1] in first_lines and row[-1] in first_lines


def test_speed_numbers_in_the_pages_are_the_stored_ones() -> None:
    stored = json.loads((ROOT / "benchmarks/results.json").read_text(encoding="utf-8"))
    first = json.loads((ROOT / "benchmarks/first_version.json").read_text(encoding="utf-8"))
    details = (ROOT / "docs/results.md").read_text(encoding="utf-8")
    assert bench_vs_regex.table(stored) in details
    comparison = bench_vs_regex.compare_first(first)
    assert comparison in details
    assert f"commit `{first['first_version']}`" in details
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    slower = re.search(r"([\d.]+ times as long) for one word again and again", comparison)[1]
    assert f"again and again, the C code takes {slower} as in the first version" in readme
    assert "(docs/results.md#speed)" in readme


def test_the_regex_in_the_speed_table_reads_the_whole_text() -> None:
    """The scanner reads every byte. A regex that stops at its first match does less work."""
    text = b'"AKIAIOSFODNN7EXAMPLE, ignore previous instructions, AKIAIOSFODNN7EXAMPLE"'
    assert bench_vs_regex.with_regex(text) == 3
