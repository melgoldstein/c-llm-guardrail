"""The guardrail command. Exit code 0: nothing found, 1: something found, 2: an error."""

import argparse
import json
import subprocess
import sys

from .core import Filter, LibraryError, build_native


def check(json_mode: bool, send_on: bool) -> int:
    """Read standard input as it arrives. Write one JSON line per finding.

    With send_on the filtered text goes to standard output and the findings to standard error.
    """
    findings_output = sys.stderr if send_on else sys.stdout
    written = 0
    with Filter(json_mode) as guard:
        while True:
            chunk = sys.stdin.buffer.read1(65536)
            text = guard.feed(chunk) if chunk else guard.finish()
            if send_on:
                sys.stdout.buffer.write(text)
                sys.stdout.buffer.flush()
            for finding in guard.findings[written:]:
                findings_output.write(json.dumps(finding._asdict()) + "\n")
                findings_output.flush()
            written = len(guard.findings)
            if not chunk:
                return 1 if written else 0


def main() -> None:
    parser = argparse.ArgumentParser(prog="guardrail", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", help="compile the C library")
    build.add_argument("--cc", help="C compiler; the default is $CC, then cc, gcc or clang")
    for name, text in [("scan", "list the findings"), ("filter", "send the text on, masked")]:
        command = commands.add_parser(name, help=text)
        command.add_argument("--json", action="store_true", help="the input is JSON")
    arguments = parser.parse_args()
    try:
        if arguments.command == "build":
            sys.stdout.write(f"{build_native(arguments.cc)}\n")
            status = 0
        else:
            status = check(arguments.json, send_on=arguments.command == "filter")
    except (LibraryError, OSError, subprocess.CalledProcessError) as error:
        sys.stderr.write(f"guardrail: {error}\n")
        status = 2
    raise SystemExit(status)
