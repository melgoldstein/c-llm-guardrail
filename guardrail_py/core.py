"""Build, load and call the C scanner."""

from __future__ import annotations

import ctypes
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from functools import lru_cache
from glob import escape
from pathlib import Path
from typing import NamedTuple

SECRET, INJECTION, JSON_ERROR, DEPTH_ERROR = 1, 2, 4, 8  # the bits in the flags
JSON_BROKEN, FIRST_PHRASE = 6, 8  # rule numbers in guardrail.h; secrets are 1 to 5
OPEN = 2**64 - 1  # the end of a secret whose token goes on
REPORT = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_int, ctypes.c_uint64, ctypes.c_uint64)
NATIVE = Path(__file__).parent / "native"


class LibraryError(RuntimeError):
    """The C library is missing, or it is old and there is no compiler to build a new one."""


def source_stamp() -> str:
    """A short hash of the C source."""
    source = (NATIVE / "scanner.c").read_bytes() + (NATIVE / "guardrail.h").read_bytes()
    return hashlib.sha256(source).hexdigest()[:16]


def library_name() -> Path:
    """Where the user wants the library, before the hash is added to the name."""
    suffix = ".dll" if sys.platform == "win32" else ".dylib" if sys.platform == "darwin" else ".so"
    default = Path.home() / ".cache/c-llm-guardrail" / f"guardrail{suffix}"
    return Path(os.environ.get("GUARDRAIL_LIBRARY") or default)


def library_path() -> Path:
    """The library for this C source. Its name holds the hash of the source.

    So a new version is a new file. It never replaces a library that a running program has
    loaded, because Windows does not allow that.
    """
    name = library_name()
    return name.parent / f"{name.stem}-{source_stamp()}{name.suffix}"


def find_compiler(wanted: str | None = None) -> str:
    names = [wanted] if wanted else [os.environ.get("CC", "cc"), "gcc", "clang"]
    for name in names:
        if shutil.which(name):
            return name
    raise LibraryError(f"no C compiler found, looked for {names}; run: guardrail build --cc <path>")


def build_native(compiler: str | None = None) -> Path:
    destination = library_path()
    destination.parent.mkdir(parents=True, exist_ok=True)
    command = [find_compiler(compiler), "-O3", "-std=c99", "-Wall", "-Wextra", "-Werror"]
    command += ["-shared", "-fPIC", "-I", str(NATIVE)]
    # Build next to the target and move it there in one step: nobody loads half a file.
    with tempfile.TemporaryDirectory(dir=destination.parent) as folder:
        output = Path(folder) / destination.name
        subprocess.run([*command, str(NATIVE / "scanner.c"), "-o", str(output)], check=True)
        try:
            os.replace(output, destination)
        except PermissionError:
            # On Windows: another program has built this version too, and uses it already.
            if not destination.exists():
                raise
    return destination


@lru_cache(maxsize=None)
def load_library() -> ctypes.CDLL:
    """Load the library once per process. If there is only an older one, build this version."""
    path, name = library_path(), library_name()
    if not path.exists():
        if not any(name.parent.glob(f"{escape(name.stem)}*{escape(name.suffix)}")):
            raise LibraryError(f"no library at {path}; run: guardrail build")
        build_native()
    library = ctypes.CDLL(str(path))
    library.gr_create.argtypes = [ctypes.c_int]
    library.gr_create.restype = ctypes.c_void_p
    library.gr_feed.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
    library.gr_feed.restype = ctypes.c_uint
    library.gr_finish.argtypes = [ctypes.c_void_p]
    library.gr_finish.restype = ctypes.c_uint
    library.gr_destroy.argtypes = [ctypes.c_void_p]
    library.gr_destroy.restype = None
    library.gr_on_finding.argtypes = [ctypes.c_void_p, REPORT, ctypes.c_void_p]
    library.gr_on_finding.restype = None
    library.gr_decided.argtypes = [ctypes.c_void_p]
    library.gr_decided.restype = ctypes.c_uint64
    library.gr_rule_name.argtypes = [ctypes.c_int]
    library.gr_rule_name.restype = ctypes.c_char_p
    return library


class Scanner:
    """Read one stream and return flag bits. Close it, or use it in a with statement."""

    def __init__(self, json_mode: bool = False) -> None:
        self._library = load_library()
        self._context = self._library.gr_create(json_mode)
        self._finished = False
        if not self._context:
            raise MemoryError("Cannot allocate guardrail context")

    def feed(self, chunk: bytes) -> int:
        if not self._context or self._finished:
            raise RuntimeError("Stream is closed or finalized")
        return int(self._library.gr_feed(self._context, chunk, len(chunk)))

    def finish(self) -> int:
        if not self._context:
            raise RuntimeError("Stream is closed")
        self._finished = True
        return int(self._library.gr_finish(self._context))

    def close(self) -> None:
        if self._context:
            self._library.gr_destroy(self._context)
            self._context = None

    def __enter__(self) -> Scanner:
        return self

    def __exit__(self, *exception: object) -> None:
        self.close()


class Finding(NamedTuple):
    rule: str
    start: int  # position of the first byte in the stream
    end: int  # position of the byte after the last one
    sample: str  # the start of a secret, or the listed phrase


class Filter:
    """Pass one stream through and replace every secret. Findings are listed in .findings.

    feed() and finish() return the text that may be sent on. Only the unfinished token stays
    back, because its next letters may turn it into a key.
    """

    def __init__(self, json_mode: bool = False) -> None:
        self.findings: list[Finding] = []
        self._scanner = Scanner(json_mode)
        self._held = b""  # text that was not given out yet
        self._base = 0  # position of its first byte in the stream
        self._in_secret = False
        self._sample = ""
        reports = self._reports = []
        self._callback = REPORT(lambda _, rule, start, end: reports.append((rule, start, end)))
        library, context = self._scanner._library, self._scanner._context
        library.gr_on_finding(context, self._callback, None)

    def feed(self, chunk: bytes) -> bytes:
        self._scanner.feed(chunk)
        self._held += chunk
        return self._release()

    def finish(self) -> bytes:
        self._scanner.finish()
        rest = self._release()
        self.close()
        return rest

    def _release(self) -> bytes:
        library, text, base = self._scanner._library, self._held, self._base
        output, sent = [], 0
        for rule, start, end in self._reports:
            name = library.gr_rule_name(rule).decode()
            if rule >= FIRST_PHRASE:
                self.findings.append(Finding("phrase", start, end, name))
            elif rule >= JSON_BROKEN:
                self.findings.append(Finding(name, start, end, ""))
            elif end == OPEN:
                first = start - base
                output += [text[sent:first], f"[removed {name}]".encode()]
                self._sample = text[first : first + 4].decode("ascii", "replace")
                self._in_secret = True
            else:
                sample = f"{self._sample}[{end - start - 4} more]"
                self.findings.append(Finding(name, start, end, sample))
                sent = end - base
                self._in_secret = False
        self._reports.clear()
        decided = library.gr_decided(self._scanner._context) - base
        if not self._in_secret:
            output.append(text[sent:decided])
        self._held, self._base = text[decided:], base + decided
        return b"".join(output)

    def close(self) -> None:
        self._scanner.close()

    def __enter__(self) -> Filter:
        return self

    def __exit__(self, *exception: object) -> None:
        self.close()


def scan(payload: bytes, json_mode: bool = False) -> int:
    """The flag bits for a whole text."""
    with Scanner(json_mode) as scanner:
        scanner.feed(payload)
        return scanner.finish()


def find(payload: bytes, json_mode: bool = False) -> list[Finding]:
    """Every finding in a whole text, in the order in which they end."""
    with Filter(json_mode) as guard:
        guard.feed(payload)
        guard.finish()
        return guard.findings
