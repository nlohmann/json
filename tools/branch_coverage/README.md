# branch_coverage.py

Measure the branch coverage and the modified condition/decision coverage (MC/DC) of the library with
[Clang's source-based code coverage](https://clang.llvm.org/docs/SourceBasedCodeCoverage.html).

The line coverage is measured with GCC and gcov. For branches, gcov is not useful for a header-only template library: it
counts a branch once per inlined copy and per template instance, and adds edges for exceptions. This script counts the
conditions in the source code instead: each condition must have been true and false at least once, in any test and any
template instance. Like Clang and LCOV, this document calls it branch coverage. The usual term in standards for
safety-critical software is condition coverage.

Clang assigns a condition in the argument of a macro to the definition of the macro. For a condition in
`JSON_HEDLEY_LIKELY`, `NLOHMANN_VIEW_LIKELY`, or their counterparts, it would not be visible where the condition is, and
all uses of the macro would count as one. The tests are therefore built with an overlay: a copy of the headers with
spaces in place of these macros. Clang reads the copy, but reports the lines and columns of the original files.

An outcome is not counted if

- the condition is constant in all template instances, for example the exit of `while (true)`,
- it belongs to `JSON_ASSERT` or `NLOHMANN_VIEW_ASSERT`, as a failing assertion ends the program,
- it is the argument of `JSON_INTERNAL_ALWAYS`, `JSON_INTERNAL_NEVER`, or their `NLOHMANN_VIEW_` counterparts (see
  below),
- it is a `default:` after other labels, as GCC and Clang warn about its absence even if there is a label for each
  enumerator,
- it is a label of `JSON_ASSERT(false)`, of `JSON_INTERNAL_NEVER_CASE` or its `NLOHMANN_VIEW_` counterpart, or of a
  statement with an `LCOV_EXCL_LINE` comment, or
- its line has an `LCOV_EXCL_LINE` or `LCOV_EXCL_BR_LINE` comment, or is between `LCOV_EXCL_START` and
  `LCOV_EXCL_STOP` (or `LCOV_EXCL_BR_START` and `LCOV_EXCL_BR_STOP`).

## MC/DC

A test for each outcome of a condition does not show that the condition matters: in `(a || b) && c`, `a` never changes
the result if `c` is false in all tests in which `a` is true. If the tests are built with `-fcoverage-mcdc`, the script
therefore also checks each condition in a decision with `&&` or `||`. There must be two tests in which

- the condition has different values,
- the decision has different results, and
- all other conditions have the same value, or are not evaluated in one of the two tests.

This form is called unique-cause MC/DC with short-circuit evaluation. The two tests can be in different test programs
and template instances, whereas guidance for aviation software considers each template instance on its own. This also
finds conditions whose evaluation throws an exception: Clang counts them as false for the branch coverage, but not for
MC/DC.

Conditions are not counted in the cases listed above. A decision that uses `JSON_INTERNAL_ALWAYS` or a similar macro is
not counted if it has the same result in all tests, as the macro then decides the result.

If a condition cannot be shown to matter, first check whether it is needed, or whether it depends on another condition
of the decision. In `(t == object && p == nullptr) || (t == array && q == nullptr)`, for example, `t` cannot have two
values; `t == object ? p == nullptr : q == nullptr` does the same without this problem. Do not move a part of a decision
to a variable only to hide it from the measurement.

Clang does not measure a decision with a negated group, such as `a && !(b && c)`: some versions only print a warning,
others record the wrong result. The script reports these decisions as not measured if Clang skips them. Write
`a && (!b || !c)`, or move the group to a function.

## Conditions that cannot fail

Some conditions are always true or always false unless there is a bug in the library, but are checked to be on the safe
side. Wrap them in a macro and give the reason in a comment:

```cpp
else if (JSON_INTERNAL_ALWAYS(parent.is_object())) // a parent is an array or an object
if (site.doc() == nullptr || NLOHMANN_VIEW_NEVER(site.value() == nullptr)) // a site with a document has a value
```

The macros expand to the condition. The test suite and the fuzzers define `JSON_TEST_CHECK_CONDITIONS`; the program then
aborts if the condition does not have the expected value. Only wrap the part of a condition that cannot fail, so that
the other parts still need tests. Do not use the macros for conditions that depend on the platform, the standard
library, or the locale.

A `case` label that is never reached, but is listed because of `-Wswitch-enum`, goes to the front of its group:

```cpp
case value_t::object:
case value_t::array:
    JSON_INTERNAL_NEVER_CASE("the callers handle containers");
case value_t::null:
default:
    break;
```

The macro falls through to the next label. With `JSON_TEST_CHECK_CONDITIONS`, the program prints the reason and aborts.

## Usage

The CI target `ci_test_branch_coverage` builds and runs the tests, lists all missed outcomes and conditions, and writes
`branches.info`:

```shell
cmake -S . -B build -DJSON_CI=ON
cmake --build build --target ci_test_branch_coverage
```

It requires CMake 3.29, Clang 18 or later with the matching `llvm-cov` and `llvm-profdata`, and support for `-m32`. The
target `ci_coverage_report` combines the result with the line coverage from `ci_test_coverage` to an HTML report. The
target `ci_coverage_check` then lists all missed lines, branches, and conditions, and fails if there are any.

## Missed lines and branches

First find out why the line or the outcome is missed:

- A test is missing, if any input, platform, or type can reach it: add the test.
- The code is not needed: remove it.
- The condition cannot fail: use the macros above.
- The code is only used on other platforms or for inputs that are too large for a test, cannot be reached, or the tool
  is wrong: exclude the line.

An excluded line is a known gap, so the comment must give the reason. `ci_coverage_check` fails if it does not. The
reason also holds for comments in the lines that follow directly.

- `LCOV_EXCL_BR_LINE` excludes only the branches of a line. Use it if one outcome of a condition cannot
  be tested, for example because it depends on the platform.
- `LCOV_EXCL_LINE` excludes the whole line. Use it for code that cannot be reached.

```cpp
if (!is_little_endian) // LCOV_EXCL_BR_LINE (big-endian targets only)
```

GCC also reports some lines without a statement as never executed: a brace, a label, a type, or the signature of a
function whose calls were all inlined. `ci_coverage_report` removes them; they need no comment.

The conditions in the definition of another macro, such as `NLOHMANN_VIEW_STEP`, count once for all its uses.

An excluded line hides all conditions in it. Put a condition that can be tested on a line of its own.

To measure without `-m32`, or to run only some of the tests, call the script directly:

```shell
tools/branch_coverage/branch_coverage.py overlay build/overlay
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_COMPILER=clang++ \
    -DCMAKE_CXX_FLAGS="-fprofile-instr-generate -fcoverage-mapping -fcoverage-mcdc -ivfsoverlay $PWD/build/overlay/overlay.json" \
    "-DCMAKE_TEST_LAUNCHER=python3;$PWD/tools/branch_coverage/branch_coverage.py;run;$PWD/build/profiles"
cmake --build build
ctest --test-dir build
tools/branch_coverage/branch_coverage.py report --output build/branches.info build/profiles
```

After changing the code, write the overlay again and delete the `profiles` directory; the profiles of old runs are
merged otherwise.

## Tests

`test_branch_coverage.py` compiles an example with known gaps and checks that the script reports exactly these. The
target `ci_test_branch_coverage` runs it first, as the output of `llvm-cov` can change with a new version of Clang:

```shell
CXX=clang++ LLVM_COV=llvm-cov LLVM_PROFDATA=llvm-profdata tools/branch_coverage/test_branch_coverage.py
```

## Relation to standards

The measures are those of standards for safety-critical software, for example 100 % MC/DC in [NASA NPR 7150.2D](https://nodis3.gsfc.nasa.gov/displayDir.cfm?t=NPR&c=7150&s=2D), which also requires a rationale for code that
is not covered. The library does not comply with any of these standards: among others, its tests are not derived from
written requirements, and the tools are not qualified.