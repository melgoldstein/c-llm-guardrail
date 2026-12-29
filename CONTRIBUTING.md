# Development

1. Make a virtual environment and run `python -m pip install -e '.[dev]'`.
2. Change `src/scanner.c` or `include/guardrail.h`. Copy both to `guardrail_py/native/`. A test checks that they are equal.
3. Run `python -m pytest`. The tests build their own library with `gcc`.
4. Run `python tests/break_it.py`. If you add a rule, add a line there that removes it. The README holds the number of broken versions.
5. Run `make memory` on Linux.
6. If a rule changed, run `python evals/run.py --save` and copy the first table into the README and the second into `docs/results.md`.
7. If the speed may have changed, run `python benchmarks/bench_vs_regex.py --save` and copy the table into `docs/results.md`. Do the same with `--first --save` and its sentence. A test compares both pages with the stored numbers.
8. Run `python -m ruff check .` and `python -m ruff format .`.

For every fault, write a test that fails first.
