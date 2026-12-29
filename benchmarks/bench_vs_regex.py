"""Time the scanner beside Python's own regexes. Both read the whole text.

Run: python benchmarks/bench_vs_regex.py [--first] [--save]
With --first it times the C code beside the first version instead.
"""

import argparse
import ctypes
import json
import platform
import random
import statistics
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evals"))
import run  # noqa: E402

from guardrail_py import Filter, Scanner, scan  # noqa: E402
from guardrail_py.core import NATIVE, find_compiler  # noqa: E402

ROUNDS = 200
PIECE = 4  # bytes; about one token of a language model
FIRST = "afa8571"  # the last commit with the C code of the first version
REPEATS = 7  # how often --first measures the median of each version


def payloads() -> dict[str, bytes]:
    rng = random.Random(1)
    letters = run.LETTERS + run.DIGITS
    ids = " ".join("".join(rng.choices(letters, k=24)) for _ in range(328))
    harmless = [case["text"] for case in run.make_cases(later=False) if case["want"] == "clean"]
    texts = {
        "short message": "The server is healthy and all 14 checks passed. " * 3,
        "one word again and again": "nominal " * 1024,
        "the harmless texts of the test set": "\n".join(harmless),
        "random ids of 24 characters": ids,
    }
    return {name: json.dumps({"text": text}).encode() for name, text in texts.items()}


def in_pieces(reader: Scanner | Filter, text: bytes) -> None:
    for start in range(0, len(text), PIECE):
        reader.feed(text[start : start + PIECE])
    reader.finish()
    reader.close()


def with_regex(text: bytes) -> int:
    """Count every match. With search() the regex would stop at the first one."""
    json.loads(text)
    return sum(1 for regex in (run.REGEXES["wide"], run.PHRASES) for _ in regex.finditer(text))


def one_us(call: Callable[[], object]) -> float:
    start = time.perf_counter_ns()
    call()
    return (time.perf_counter_ns() - start) / 1000


def median_us(call: Callable[[], object]) -> float:
    return round(statistics.median(one_us(call) for _ in range(ROUNDS)), 1)


def table(result: dict) -> str:
    """The medians as a table for docs/results.md, in microseconds."""
    lines = [
        "| Text | Bytes | scan(), whole | Regex and json, whole | Scanner, pieces | Filter, pieces |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for row in result["medians"]:
        columns = ["scan_us", "python_regex_json_us", "scan_pieces_us", "filter_pieces_us"]
        times = " | ".join(f"{row[name]:,.0f}" for name in columns)
        lines.append(f"| {row['text']} | {row['bytes']:,} | {times} |")
    return "\n".join(lines)


def beside_regex() -> list[dict]:
    rows = []
    for name, text in payloads().items():
        rows.append(
            {
                "text": name,
                "bytes": len(text),
                "scan_us": median_us(lambda text=text: scan(text, True)),
                "scan_pieces_us": median_us(lambda text=text: in_pieces(Scanner(True), text)),
                "filter_pieces_us": median_us(lambda text=text: in_pieces(Filter(True), text)),
                "python_regex_json_us": median_us(lambda text=text: with_regex(text)),
            }
        )
    return rows


def first_source() -> Path:
    """Take the C code of the first version out of Git."""
    folder = ROOT / "build/first"
    folder.mkdir(parents=True, exist_ok=True)
    for name in ("src/scanner.c", "include/guardrail.h"):
        command = ["git", "show", f"{FIRST}:{name}"]
        source = subprocess.run(command, cwd=ROOT, capture_output=True, check=True).stdout
        (folder / Path(name).name).write_bytes(source)
    return folder


def load_c(source: Path, name: str) -> ctypes.CDLL:
    """Build one version. Compiler and settings are the same for both."""
    output = ROOT / "build" / f"{name}.dll"
    command = [find_compiler(), "-O3", "-std=c99", "-shared", "-fPIC", str(source / "scanner.c")]
    subprocess.run([*command, "-lm", "-o", str(output)], check=True)
    library = ctypes.CDLL(str(output))
    library.gr_create.restype = ctypes.c_void_p
    library.gr_feed.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
    library.gr_finish.argtypes = library.gr_destroy.argtypes = [ctypes.c_void_p]
    return library


def whole_text(library: ctypes.CDLL, text: bytes) -> None:
    """The four C functions that both versions have."""
    context = library.gr_create(True)
    library.gr_feed(context, text, len(text))
    library.gr_finish(context)
    library.gr_destroy(context)


def beside_first() -> list[dict]:
    """Time one run of each version in turn, so that a busy computer slows both."""
    first, now = load_c(first_source(), "first"), load_c(NATIVE, "now")
    rows = []
    for name, text in payloads().items():
        row = {"text": name, "first_us": [], "now_us": []}
        for _ in range(REPEATS):
            pairs = [
                (one_us(lambda: whole_text(first, text)), one_us(lambda: whole_text(now, text)))
                for _ in range(ROUNDS)
            ]
            for key, times in zip(("first_us", "now_us"), zip(*pairs), strict=True):
                row[key].append(round(statistics.median(times), 2))
        rows.append(row)
    return rows


def compare_first(result: dict) -> str:
    """The end of a sentence for docs/results.md. Each number is a median of the repeats."""
    parts = []
    for row in result["medians"]:
        first, now = row["first_us"], row["now_us"]
        times = statistics.median(b / a for a, b in zip(first, now, strict=True))
        before, after = statistics.median(first), statistics.median(now)
        parts.append(
            f"{times:.1f} times as long for {row['text']} ({after:,.0f}, before {before:,.0f})"
        )
    return ", ".join(parts)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--first", action="store_true", help=f"time the C code beside {FIRST}")
    parser.add_argument("--save", action="store_true", help="replace the stored results")
    arguments = parser.parse_args()
    if arguments.first:
        name, settings, rows = "first_version.json", {"first_version": FIRST}, beside_first()
        print(compare_first({"medians": rows}))
    else:
        name, settings, rows = "results.json", {"bytes_per_piece": PIECE}, beside_regex()
        print(table({"medians": rows}))
    if arguments.save:
        version = subprocess.run([find_compiler(), "--version"], capture_output=True, text=True)
        result = {
            "date": time.strftime("%Y-%m-%d"),
            "platform": platform.platform(),
            "processor": platform.processor(),
            "python": platform.python_version(),
            "compiler": version.stdout.splitlines()[0],
            "rounds": ROUNDS,
            **settings,
            "medians": rows,
        }
        path = ROOT / "benchmarks" / name
        path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
