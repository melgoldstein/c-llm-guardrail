# How this was tested

- The phrase matcher agrees with Python's own search on 40,000 random texts, cut at random places. The rules for secrets agree with a slow second version in Python on 10,000.
- In 5,000 random texts with planted keys, no five characters in a row of a key came out of the filter. The keys were made so that a rule finds them: this tests the masking, not the finding. For the finding, see the table in the [README](../README.md) and the one for [each rule](results.md#each-rule).
- [break_it.py](../tests/break_it.py) breaks one line of the scanner or of the Python part at a time. The README says how many broken versions the tests noticed.
- [memory_check.c](../tests/memory_check.c) passed here with the check for undefined behaviour. **The check for memory addresses did not run here**: the compiler on this PC does not have it. It is a step in the [CI file](../.github/workflows/quality.yml), which had not run when this was written.

All of this ran on Windows 11 with Python 3.12 and Clang 22. The tests also passed with Python 3.11. Linux, macOS and GCC were not tried.
