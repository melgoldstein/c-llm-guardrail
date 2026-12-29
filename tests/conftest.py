"""Build the library from the source in this checkout, so that no test runs an old one.

The file is called .dll on every system: Windows wants a dot in the name, the others do not care.
"""

import pytest

from guardrail_py.core import build_native


@pytest.fixture(scope="session", autouse=True)
def fresh_library(tmp_path_factory):
    with pytest.MonkeyPatch.context() as patch:
        path = tmp_path_factory.mktemp("native") / "guardrail.dll"
        patch.setenv("GUARDRAIL_LIBRARY", str(path))
        build_native("gcc")
        yield path
