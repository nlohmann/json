# branch_coverage.py

Measure the branch coverage of the library with
[Clang's source-based code coverage](https://clang.llvm.org/docs/SourceBasedCodeCoverage.html).

The line coverage is measured with GCC and gcov. For branches, gcov is not useful for a header-only template library: it
counts a branch once per inlined copy and per template instance, and adds edges for exceptions. This script counts the
conditions in the source code instead: each condition must have been true and false at least once, in any test and any
template instance.

Clang assigns a condition in the argument of a macro to the definition of the macro. For a condition in
`JSON_HEDLEY_LIKELY`, `NLOHMANN_VIEW_LIKELY`, or their counterparts, it would not be visible where the condition is, and
all uses of the macro would count as one. The tests are therefore built with an overlay: a copy of the headers with
spaces in place of these macros. Clang reads the copy, but reports the lines and columns of the original files.

An outcome is not counted if

- the compiler folded it in all template instances, for example the exit of `while (true)`,
- it belongs to `JSON_ASSERT` or `NLOHMANN_VIEW_ASSERT`, as a failing assertion ends the program, or
- its line has an `LCOV_EXCL_LINE` or `LCOV_EXCL_BR_LINE` comment, or is between `LCOV_EXCL_START` and
  `LCOV_EXCL_STOP` (or `LCOV_EXCL_BR_START` and `LCOV_EXCL_BR_STOP`). Give the reason in the comment.

## Usage

The CI target `ci_test_branch_coverage` builds and runs the tests, lists all missed outcomes, and writes `branches.info`:

```shell
cmake -S . -B build -DJSON_CI=ON
cmake --build build --target ci_test_branch_coverage
```

It requires CMake 3.29, Clang with the matching `llvm-cov` and `llvm-profdata`, and support for `-m32`. The target
`ci_coverage_report` combines the result with the line coverage from `ci_test_coverage` to an HTML report.

To measure without `-m32`, or to run only some of the tests, call the script directly:

```shell
tools/branch_coverage/branch_coverage.py overlay build/overlay
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_COMPILER=clang++ \
    -DCMAKE_CXX_FLAGS="-fprofile-instr-generate -fcoverage-mapping -ivfsoverlay $PWD/build/overlay/overlay.json" \
    "-DCMAKE_TEST_LAUNCHER=python3;$PWD/tools/branch_coverage/branch_coverage.py;run;$PWD/build/profiles"
cmake --build build
ctest --test-dir build
tools/branch_coverage/branch_coverage.py report --output build/branches.info build/profiles
```

After changing the code, write the overlay again and delete the `profiles` directory; the profiles of old runs are
merged otherwise.
