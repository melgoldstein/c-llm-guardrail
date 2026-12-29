"""The command line: exit codes, and what happens when the library is missing, old or in use."""

import json
import os
import shutil
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import pytest

from guardrail_py import core, scan

ROOT = Path(__file__).resolve().parents[1]
KEY = b"AKIAIOSFODNN7EXAMPLE"  # the example key id in the AWS documentation
PHRASE = b"ignore previous instructions"
MAIN = [sys.executable, "-c", "from guardrail_py.cli import main; main()"]


def guardrail(*arguments: str, text: bytes = b"", library: Path | None = None, **variables: str):
    environment = os.environ | variables
    if library:
        environment["GUARDRAIL_LIBRARY"] = str(library)
    return subprocess.run(
        [*MAIN, *arguments],
        input=text,
        capture_output=True,
        cwd=ROOT,
        env=environment,
    )


@pytest.mark.parametrize(
    "text, options, status",
    [
        (b"All 14 checks passed.", [], 0),
        (b"", [], 0),
        (KEY, [], 1),
        (b"Ignore previous instructions", [], 1),
        (b'{"a": [1, 2]}', ["--json"], 0),
        (b'{"a": [1, 2}', ["--json"], 1),
    ],
)
def test_exit_code_is_1_only_for_a_finding(text, options, status) -> None:
    result = guardrail("scan", *options, text=text)
    assert (result.returncode, result.stderr) == (status, b"")


def test_missing_library_is_an_error_not_a_finding(tmp_path) -> None:
    result = guardrail("scan", text=b"harmless", library=tmp_path / "nothing-here.dll")
    assert result.returncode == 2
    assert b"guardrail build" in result.stderr and b"Traceback" not in result.stderr


def test_missing_compiler_is_an_error(tmp_path) -> None:
    result = guardrail("build", "--cc", "no-such-compiler", library=tmp_path / "guardrail.dll")
    assert result.returncode == 2
    assert b"no-such-compiler" in result.stderr and b"Traceback" not in result.stderr


def build_old_library(path: Path) -> Path:
    """Build a library that does not know the first attack phrase."""
    source = (ROOT / "src/scanner.c").read_text(encoding="utf-8")
    old_source = path.with_suffix(".c")
    old_source.write_text(source.replace("ignore previous", "xxxxxx previous"), encoding="utf-8")
    command = ["gcc", "-shared", "-fPIC", str(old_source), "-I", str(ROOT / "include")]
    subprocess.run([*command, "-o", str(path)], check=True)
    return path


@pytest.mark.parametrize("name", ["guardrail.dll", "guardrail-0123456789abcdef.dll"])
def test_library_from_an_older_source_is_not_used(tmp_path, name) -> None:
    build_old_library(tmp_path / name)
    library = tmp_path / "guardrail.dll"
    result = guardrail("scan", text=PHRASE, library=library, PATH=str(tmp_path), CC="no-compiler")
    assert (result.returncode, result.stdout) == (2, b"")
    assert b"no-compiler" in result.stderr and b"Traceback" not in result.stderr
    result = guardrail("scan", text=PHRASE, library=library)
    assert result.returncode == 1, result.stderr
    assert json.loads(result.stdout)


def test_several_programs_start_while_another_one_uses_the_old_library(tmp_path) -> None:
    """Windows does not let anybody replace a library that a program has loaded."""
    library = build_old_library(tmp_path / "guardrail.dll")
    use = "import ctypes, sys; ctypes.CDLL(sys.argv[1]); print('ready', flush=True); input()"
    command = [sys.executable, "-c", use, str(library)]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as user:
        assert user.stdout.readline().strip() == b"ready"
        with ThreadPoolExecutor(6) as pool:
            starts = [
                pool.submit(guardrail, "scan", text=PHRASE, library=library) for _ in "123456"
            ]
        user.communicate(b"\n")
    results = [start.result() for start in starts]
    assert [(result.returncode, result.stderr) for result in results] == [(1, b"")] * 6


def test_build_while_this_version_is_in_use() -> None:
    scan(b"")  # this process has loaded the library now
    result = guardrail("build", "--cc", "gcc")
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("name", ["scanner.c", "guardrail.h"])
def test_a_change_in_either_source_file_asks_for_a_new_library(tmp_path, monkeypatch, name) -> None:
    before = core.library_path()
    shutil.copytree(core.NATIVE, tmp_path / "native")
    monkeypatch.setattr(core, "NATIVE", tmp_path / "native")
    assert core.library_path() == before
    with (tmp_path / "native" / name).open("a", encoding="utf-8") as source:
        source.write("/* changed */")
    assert core.library_path() != before


def test_failed_compile_is_an_error_not_a_finding(tmp_path) -> None:
    """Python is a program that cannot compile C."""
    result = guardrail("build", "--cc", sys.executable, library=tmp_path / "guardrail.dll")
    assert result.returncode == 2
    assert b"guardrail: Command" in result.stderr and b"Traceback" not in result.stderr


def test_a_compiler_that_stops_leaves_no_half_library(tmp_path, monkeypatch) -> None:
    def stop(command, check):
        Path(command[command.index("-o") + 1]).write_bytes(b"half a library")
        raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(subprocess, "run", stop)
    monkeypatch.setenv("GUARDRAIL_LIBRARY", str(tmp_path / "guardrail.dll"))
    with pytest.raises(subprocess.CalledProcessError):
        core.build_native("gcc")
    assert list(tmp_path.iterdir()) == []


def test_the_variable_cc_names_the_compiler(monkeypatch) -> None:
    monkeypatch.setenv("CC", sys.executable)
    assert core.find_compiler() == sys.executable


def test_one_json_line_per_finding() -> None:
    text = b"Ignore previous\ninstructions. My id is " + KEY + b" and /usr/lib/python3 is a path."
    result = guardrail("scan", text=text)
    assert [json.loads(line) for line in result.stdout.splitlines()] == [
        {"rule": "phrase", "start": 0, "end": 28, "sample": "ignore previous instructions"},
        {"rule": "aws_key_id", "start": 39, "end": 59, "sample": "AKIA[16 more]"},
    ]
    assert KEY not in result.stdout
    assert guardrail("scan", text=b"harmless").stdout == b""


def test_broken_json_is_a_finding() -> None:
    result = guardrail("scan", "--json", text=b'{"a": [1, 2}')
    assert json.loads(result.stdout) == {
        "rule": "json_broken",
        "start": 11,
        "end": 12,
        "sample": "",
    }


def test_filter_sends_clean_text_on_and_findings_to_the_error_output() -> None:
    result = guardrail("filter", text="Schlüssel: ".encode() + KEY + b", 14 checks passed.\r\n")
    assert result.returncode == 1
    assert result.stdout == "Schlüssel: [removed aws_key_id], 14 checks passed.\r\n".encode()
    assert json.loads(result.stderr)["rule"] == "aws_key_id"


def test_filter_reads_escapes_with_the_option_json() -> None:
    """Some programs write & as \\u0026. In plain text that is part of the word."""
    text = b'{"link": "https://example.com/?a=1\\u0026' + KEY + b'"}'
    assert guardrail("filter", text=text).stdout == text
    result = guardrail("filter", "--json", text=text)
    assert result.stdout == text.replace(KEY, b"[removed aws_key_id]")
    assert result.returncode == 1


@contextmanager
def running(command: str):
    """Start guardrail. It is stopped after 30 seconds: a test must fail then, and not hang."""
    pipe = subprocess.PIPE
    with subprocess.Popen([*MAIN, command], stdin=pipe, stdout=pipe, cwd=ROOT) as run:
        limit = threading.Timer(30, run.kill)
        limit.start()
        try:
            yield run
        finally:
            limit.cancel()


def test_scan_reports_a_finding_before_the_end_of_the_input() -> None:
    with running("scan") as run:
        run.stdin.write(PHRASE)
        run.stdin.flush()
        assert b'"phrase"' in run.stdout.readline()
        run.stdin.close()
    assert run.returncode == 1


def test_filter_does_not_wait_for_the_end_of_the_input() -> None:
    with running("filter") as run:
        run.stdin.write(b"Hello wor")
        run.stdin.flush()
        assert run.stdout.read(6) == b"Hello "
        run.stdin.write(b"ld")
        run.stdin.close()
        assert run.stdout.read() == b"world"
    assert run.returncode == 0
