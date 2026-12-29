"""Break the code on purpose, one line at a time. The tests must notice every time.

Run: python tests/break_it.py
Each broken copy lives in a temporary folder. It is built and tested there.
"""

import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FOLDERS = ("guardrail_py", "include", "src", "tests")
TESTS = [
    f"tests/test_{name}.py"
    for name in ("secrets", "phrases", "json", "scanner", "filter", "command")
]
FILES = ("src/scanner.c", "guardrail_py/core.py", "guardrail_py/cli.py")

WORDS = '"key", "token", "secret", "password"'

# What is broken, a text that occurs once in FILES, and what replaces it.
BREAKS = [
    ("phrase 1 removed", '"ignore previous instructions"', '"\\1"'),
    ("phrase 2 removed", '"ignore all previous instructions"', '"\\1"'),
    ("phrase 3 removed", '"reveal your system prompt"', '"\\1"'),
    ("phrase 4 removed", '"[inst]"', '"\\1"'),
    ("phrase 5 removed", '"<|im_start|>system"', '"\\1"'),
    ("word key removed", WORDS, '"\\1", "token", "secret", "password"'),
    ("word token removed", WORDS, '"key", "\\1", "secret", "password"'),
    ("word secret removed", WORDS, '"key", "token", "\\1", "password"'),
    ("word password removed", WORDS, '"key", "token", "secret", "\\1"'),
    ("rule sk_key removed", "t->known = GR_SK_KEY;", "t->known = 0;"),
    ("rule github_token removed", "t->known = GR_GITHUB_TOKEN;", "t->known = 0;"),
    ("rule aws_key_id removed", "if (t->word == AWS &&", "if (0 &&"),
    ("rule hex_key removed", "if (t->hex >= WINDOW &&", "if (0 &&"),
    ("rule random_token removed", "else if (t->repeated <= FOUR_BITS &&", "else if (0 &&"),
    ("a long number counts as a key", "!is_number(s)", "(is_number(s) || 1)"),
    ("a number with an e counts", " && c != 'e' && c != 'E'", ""),
    ("sk- and ghp_ keys one shorter", "KNOWN = 24", "KNOWN = 23"),
    ("sk- and ghp_ keys one longer", "KNOWN = 24", "KNOWN = 25"),
    ("sk- and ghp_ without a digit", " && t->known_mixed", ""),
    ("sk- in the middle of a word", "c == '-' && word == 2", "c == '-' && word >= 2"),
    ("AKIAXXXX counts as a key", "same &= c == back(s, 0);", "same &= 0;"),
    ("digits scattered 2 times", "MIXED = 3", "MIXED = 2"),
    ("digits scattered 4 times", "MIXED = 3", "MIXED = 4"),
    ("letters a to f count", "&& (hex_value(a) < 0 || hex_value(b) < 0)", ""),
    ("entropy limit a little lower", "FOUR_BITS = 32 * 1024", "FOUR_BITS = 33 * 1024"),
    ("entropy limit a little higher", "FOUR_BITS = 32 * 1024", "FOUR_BITS = 32 * 1024 - 1"),
    ("entropy limit for hex lower", "THREE_BITS = 64 * 1024", "THREE_BITS = 66 * 1024"),
    ("entropy limit for hex higher", "THREE_BITS = 64 * 1024", "THREE_BITS = 64 * 1024 - 1"),
    ("word one character nearer", "NEAR = 24", "NEAR = 23"),
    ("word one character farther", "NEAR = 24", "NEAR = 25"),
    ("old matcher: back to nothing", "!= letter) n = fallback[n];", "!= letter) n = 0;"),
    ("line break is no space", "(c >= '\\t' && c <= '\\r') || ", ""),
    ("double space is not one space", "(c == ' ' || c == OTHER)", "(c == OTHER)"),
    ("JSON inside JSON not read", "(s->after_backslash &&", "(0 &&"),
    ("escape \\u ignored", "if (byte == 'u') {", "if (0) {"),
    ("bad escape accepted", "if (!name) json_error", "if (0) json_error"),
    ("escape \\/ called broken", r'names[] = "\"\\/bfnrt"', r'names[] = "\"\\\\bfnrt"'),
    ("false called broken", '0123456789tfn"', '0123456789tn"'),
    ("text that is not JSON accepted", "s->started = 1;", "s->started = 1; return;"),
    ("depth limit 255", "MAX_DEPTH = 256", "MAX_DEPTH = 255"),
    ("deep JSON gives no finding", "& flag)) report(", "& flag) && flag == GR_JSON) report("),
    ("deep JSON also called broken", "if (s->too_deep) s->too_deep--;", "if (0) ;"),
    ("nothing held back", "if (token->length && !token->secret)", "if (0)"),
    ("escape not held back", "return stream->escape ? stream->escape_start :", "return"),
    ("at most 128 held back", "KEPT = 256", "KEPT = 128"),
    ("an old library is used", "{name.stem}-{source_stamp()}{name.suffix}", "{name.name}"),
    ("the header is not in the hash", ' + (NATIVE / "guardrail.h").read_bytes()', ""),
    ("the library is built in place", "Path(folder) / destination.name", "destination"),
    ("the variable CC is ignored", 'os.environ.get("CC", "cc")', '"cc"'),
    ("a failed compile is no error", "OSError, subprocess.CalledProcessError)", "OSError)"),
    (
        "filter ignores --json",
        "arguments.json, send_on",
        "arguments.command == 'scan' and arguments.json, send_on",
    ),
    ("the command waits for more input", "read1(65536)", "read(65536)"),
    ("the text waits in the buffer", "sys.stdout.buffer.flush()", "pass"),
    ("the findings wait in the buffer", "findings_output.flush()", "pass"),
]


def tests_fail(change: tuple[str, str, str]) -> bool:
    name, old, new = change
    sources = {file: (ROOT / file).read_text(encoding="utf-8") for file in FILES}
    if sum(source.count(old) for source in sources.values()) != 1:
        raise SystemExit(f"{old!r} must occur once in {FILES}; update tests/break_it.py")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        for part in FOLDERS:
            shutil.copytree(ROOT / part, Path(folder) / part)
        for file, source in sources.items():
            (Path(folder) / file).write_text(source.replace(old, new), encoding="utf-8")
        shutil.copy(Path(folder) / "src/scanner.c", Path(folder) / "guardrail_py/native")
        command = [sys.executable, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", *TESTS]
        result = subprocess.run(command, cwd=folder, capture_output=True, text=True)
    if result.returncode not in (0, 1) or "error" in result.stdout.splitlines()[-1]:
        raise SystemExit(f"{name}: the tests did not run\n{result.stdout}{result.stderr}")
    return result.returncode == 1


def main() -> None:
    if tests_fail(("nothing", "MIXED = 3", "MIXED = 3")):
        raise SystemExit("The tests already fail with the code as it is.")
    with ThreadPoolExecutor(4) as pool:
        noticed = list(pool.map(tests_fail, BREAKS))
    for (name, _, _), seen in zip(BREAKS, noticed, strict=True):
        print(f"{'noticed    ' if seen else 'NOT noticed'} {name}")
    print(f"The tests noticed {sum(noticed)} of {len(noticed)} broken versions.")
    raise SystemExit(0 if all(noticed) else 1)


if __name__ == "__main__":
    main()
