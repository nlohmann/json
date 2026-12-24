#!/usr/bin/env python3
"""Measure the branch coverage of the library with Clang's source-based code coverage.

GCC counts the branches of the generated code, that is, once per inlined copy and per template instance, and adds edges
for exceptions. This script counts the conditions in the source code instead: each condition must have been true and
false at least once, in any test and any template instance.

Clang assigns a condition in the argument of a macro to the definition of the macro. The tests must therefore be built
with an overlay of the headers without JSON_HEDLEY_LIKELY and similar macros.

If the tests are built with -fcoverage-mcdc, the script also measures MC/DC (modified condition/decision coverage): for
each condition in a decision with && or ||, two tests must differ in this condition and in the result of the decision,
and all other conditions must have the same value or not be evaluated in one of the tests.

An outcome is not counted if

- the condition is constant in all template instances, e.g., the exit of `while (true)`,
- it belongs to an assertion, as a failing assertion ends the program,
- it is the argument of JSON_INTERNAL_ALWAYS, JSON_INTERNAL_NEVER, or their counterparts for json_view, which abort in
  the tests if it does not have the expected value,
- it is a `default:` after other labels, as GCC and Clang warn about its absence even if there is a label for each
  enumerator,
- it is a label of `JSON_ASSERT(false)`, of JSON_INTERNAL_NEVER_CASE or its counterpart for json_view, or of a
  statement with an LCOV_EXCL_LINE comment, or
- its line is excluded with an LCOV_EXCL_LINE, LCOV_EXCL_BR_LINE, LCOV_EXCL_START/STOP, or LCOV_EXCL_BR_START/STOP
  comment.

For MC/DC, a decision with JSON_INTERNAL_ALWAYS or similar macros is not counted either if it has the same result in all
tests, as the macro then decides the result.

Usage:

    branch_coverage.py overlay <directory>
        Write the overlay for Clang's option -ivfsoverlay to <directory>/overlay.json.
    branch_coverage.py run <directory> <test> [<argument>...]
        Run a test and write its profile to the directory. To be used as CMAKE_TEST_LAUNCHER.
    branch_coverage.py report --output <tracefile> <directory>...
        Merge the profiles in the directories, print the missed outcomes, and write an lcov tracefile.
    branch_coverage.py combine --output <tracefile> <lines> <branches>
        Write a tracefile with the lines of the first and the branches and conditions of the second tracefile. Missed
        lines without a statement, such as the signature of an inlined function, are removed.
    branch_coverage.py check <tracefile>
        Print the missed lines, branches, and conditions in a tracefile, and the lines that are excluded without a
        reason, and fail if there are any.
"""

import argparse
import collections
import concurrent.futures
import itertools
import json
import os
import pathlib
import re
import subprocess  # nosec B404
import sys

INCLUDE_DIR = pathlib.Path(__file__).resolve().parents[2] / 'include'

# third-party code
IGNORED_FILES = {'nlohmann/thirdparty/hedley/hedley.hpp', 'nlohmann/thirdparty/hedley/hedley_undef.hpp'}

BRANCH = re.compile(r'Branch \((\d+):(\d+)\): \[(Folded|True: [^,\]]+), (Folded|False: [^\]]+)\]')
DECISION = re.compile(r'MC/DC Decision Region \((\d+):(\d+)\) to \((\d+):(\d+)\)')
CONDITION = re.compile(r'\bCondition C(\d+) --> \((\d+):(\d+)\)')
TEST_VECTOR = re.compile(r'\|\s+\d+ \{\s*(.*?)\s*=\s*([TF])\s*\}')
CONDITION_PAIR = re.compile(r'\bC(\d+)-Pair: (?!constant folded)')
OPERAND = re.compile(r'(&&|\|\|)[\s(!]*$')
PREDICTION = re.compile(r'\b(JSON_HEDLEY|NLOHMANN_VIEW)_(UN)?LIKELY(?=\s*\()')
PREDICTION_DEFINITION = re.compile(r'\s*#\s*define\s+(JSON_HEDLEY|NLOHMANN_VIEW)_(UN)?LIKELY\b')
EXCLUDED_LINE = re.compile(r'LCOV_EXCL_(BR_)?LINE|\b(JSON|NLOHMANN_VIEW)_ASSERT\s*\('
                           r'|#\s*define\s+(JSON_INTERNAL|NLOHMANN_VIEW)_(ALWAYS|NEVER)\(')
EXCLUDED_START = re.compile(r'LCOV_EXCL_(BR_)?START')
EXCLUDED_STOP = re.compile(r'LCOV_EXCL_(BR_)?STOP')
MARKER = re.compile(r'LCOV_EXCL_(BR_)?(LINE|START)')
MARKER_WITH_REASON = re.compile(r'LCOV_EXCL_(BR_)?(LINE|START) \([^)]*\w')
NEVER_CASE = re.compile(r'\s*(JSON_INTERNAL|NLOHMANN_VIEW)_NEVER_CASE\(')
UNREACHABLE = re.compile(r'LCOV_EXCL_LINE|_ASSERT\(false\)|_NEVER_CASE\(')
LABEL = re.compile(r'\s*(case\b.*[^:]|default)\s*:\s*(//.*|/\*.*)?\\?\s*$')

# GCC reports these lines without a statement as never executed, for example if all calls of a function were inlined
NO_STATEMENT = re.compile(r'\s*([{}]|(class|struct|(__extension__\s+)?using)\b.*)?\s*(//.*)?$')
STATEMENT = re.compile(r'\s*(if|else|for|while|do|switch|try|catch|return)\b|.*;\s*(//.*)?$')


def overlay(args):
    """Write copies of the headers with spaces in place of the macros for branch prediction, which keeps all columns."""
    directory = pathlib.Path(args.directory).resolve()
    for header in INCLUDE_DIR.rglob('*.hpp'):
        copy = directory / 'include' / header.relative_to(INCLUDE_DIR)
        lines = header.read_text(encoding='utf-8').splitlines(keepends=True)
        if header.relative_to(INCLUDE_DIR).as_posix() not in IGNORED_FILES:
            lines = [line if PREDICTION_DEFINITION.match(line) else PREDICTION.sub(lambda m: ' ' * len(m.group()), line)
                     for line in lines]
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_text(''.join(lines), encoding='utf-8')
    # Clang reads the copies, but writes the names of the original files to the coverage mapping
    content = {'version': 0, 'use-external-names': False, 'roots': [
        {'type': 'directory-remap', 'name': str(INCLUDE_DIR), 'external-contents': str(directory / 'include')}]}
    (directory / 'overlay.json').write_text(json.dumps(content), encoding='utf-8')


def run(directory, command):
    """Replace this process by the test, with the name of its profile derived from the name of the test."""
    directory = pathlib.Path(directory).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    binary = pathlib.Path(command[0]).resolve()
    (directory / f'{binary.name}.path').write_text(str(binary), encoding='utf-8')
    os.environ['LLVM_PROFILE_FILE'] = str(directory / f'{binary.name}.%p.profraw')
    os.execv(command[0], command)  # nosec B606


class Decision:
    """The conditions of a decision and the values they had in the tests."""

    def __init__(self):
        self.positions = {}  # from the number of a condition to its line and column
        self.variable = set()  # the conditions that are not constant in all template instances
        self.vectors = set()  # pairs of the values of all conditions and the result

    def merge(self, other):
        """Add the values of another test."""
        self.positions.update(other.positions)
        self.variable |= other.variable
        self.vectors |= other.vectors

    def is_shown(self, number):
        """Return whether two tests show that a condition changes the result on its own."""
        index = number - 1
        for (left, left_result), (right, right_result) in itertools.combinations(self.vectors, 2):
            if left_result != right_result and {left[index], right[index]} == {'T', 'F'} and all(
                    a == b or '-' in (a, b) for i, (a, b) in enumerate(zip(left, right)) if i != index):
                return True
        return False


def parse_decision(line, decision):
    """Add a line of the description of a decision."""
    match = CONDITION.search(line)
    if match:
        decision.positions[int(match.group(1))] = (int(match.group(2)), int(match.group(3)))
        return
    match = TEST_VECTOR.search(line)
    if match:
        decision.vectors.add((tuple(value.strip() for value in match.group(1).split(',')), match.group(2)))
        return
    match = CONDITION_PAIR.search(line)
    if match:
        decision.variable.add(int(match.group(1)))


def parse_show(lines):
    """Collect the outcomes and the decisions in the output of `llvm-cov show`.

    Returns a dictionary from (file, line, column) to a list with the state of the true and the false outcome: None if
    it is folded in all template instances, otherwise whether it was taken; and a dictionary from (file, first line,
    first column, last line, last column) to a Decision.
    """
    outcomes = {}
    decisions = {}
    decision = None
    file = None
    for line in lines:
        if line.startswith('/') and line.rstrip().endswith(':'):
            file = pathlib.Path(line.rstrip()[:-1]).resolve().relative_to(INCLUDE_DIR).as_posix()
            continue
        match = DECISION.search(line)
        if match:
            check_file(file)
            decision = decisions.setdefault((file, *map(int, match.groups())), Decision())
            continue
        match = BRANCH.search(line)
        if match is None:
            if decision is not None:
                parse_decision(line, decision)
            continue
        check_file(file)
        states = [None if m == 'Folded' else m.split(': ')[1] != '0' for m in match.group(3, 4)]
        if None in states:
            # a constant: Clang does not always count its only outcome
            states = [state or None for state in states]
        merge(outcomes, {(file, int(match.group(1)), int(match.group(2))): states})
    return outcomes, decisions


def check_file(file):
    """Fail if the file that the output of `llvm-cov show` describes is unknown."""
    if file is None:
        sys.exit('error: llvm-cov did not name the file; the test must cover more than one header')


def merge(target, source):
    """Add the outcomes of source to target."""
    for key, states in source.items():
        known = target.setdefault(key, [None, None])
        for i, state in enumerate(states):
            if state is not None:
                known[i] = bool(known[i]) or state


def read_profiles(args, path_file):
    """Return the outcomes and the decisions of one test."""
    binary = path_file.read_text(encoding='utf-8')
    name = path_file.name[:-len('.path')]
    raw = [str(p) for p in path_file.parent.glob(f'{name}.*.profraw')]
    if not raw:
        sys.exit(f'error: {binary} did not write a profile')
    data = path_file.with_name(f'{name}.profdata')
    subprocess.run([args.llvm_profdata, 'merge', '-sparse', *raw, '-o', data], check=True)  # nosec B603
    show = subprocess.run(  # nosec B603
        [args.llvm_cov, 'show', binary, f'-instr-profile={data}', '--show-branches=count', '--show-mcdc',
         '--show-line-counts=false', '--show-instantiations=false', '--use-color=false', str(INCLUDE_DIR)],
        check=True, stdout=subprocess.PIPE, encoding='utf-8', errors='replace')
    return parse_show(show.stdout.splitlines())


def excluded_lines(source):
    """Return the numbers of the lines whose branches are not counted."""
    result = set()
    in_block = False
    for number, line in enumerate(source, 1):
        if EXCLUDED_START.search(line):
            in_block = True
        if in_block or EXCLUDED_LINE.search(line):
            result.add(number)
        if EXCLUDED_STOP.search(line):
            in_block = False
    exclude_labels(source, result)
    return result


def marked_lines(source):
    """Return the numbers of the lines that a comment excludes."""
    result = set()
    in_block = False
    for number, line in enumerate(source, 1):
        in_block = in_block or bool(EXCLUDED_START.search(line))
        if in_block or MARKER.search(line):
            result.add(number)
        if EXCLUDED_STOP.search(line):
            in_block = False
    return result


def markers_without_reason(source):
    """Yield the numbers of the lines with a comment that excludes them, but gives no reason.

    The reason also holds for the comments in the lines that follow directly.
    """
    previous = 0
    for number, line in enumerate(source, 1):
        if MARKER.search(line):
            if previous != number - 1 and not MARKER_WITH_REASON.search(line):
                yield number
            previous = number


def exclude_labels(source, excluded):
    """Add the lines of a `default:` after other labels, and of the labels of unreachable statements."""
    labels = []
    for number, line in enumerate(source, 1):
        match = LABEL.match(line)
        if match:
            if match.group(1) == 'default' and labels:
                excluded.add(number)
            labels.append(number)
        elif labels and line.strip(' \\') != '{':
            if UNREACHABLE.search(line):
                excluded.update(labels)
            labels = []


def conditions(decisions, excluded):
    """Yield (line, column, whether it is shown) for each condition to be counted.

    decisions is a list of the position and the Decision of all decisions of a file.
    """
    for (first_line, _, last_line, _), decision in decisions:
        # Clang assigns the conditions in a macro to its definition
        own = {number: position for number, position in decision.positions.items()
               if first_line <= position[0] <= last_line}
        if len(own) < len(decision.positions) and len({result for _, result in decision.vectors}) < 2:
            continue
        for number, (line, column) in sorted(own.items()):
            if line not in excluded and number in decision.variable:
                yield line, column, decision.is_shown(number)


def unmeasured(outcomes, decisions, source, excluded):
    """Yield the line and column of the operands of && and || that do not belong to a decision.

    Clang does not measure a decision with a negated group and only prints a warning, which cannot be turned into an
    error.
    """
    measured = {position for _, decision in decisions for position in decision.positions.values()}
    for line, column, states in outcomes:
        if line in excluded or states == [None, None] or (line, column) in measured:
            continue
        before = source[line - 1][:column - 1]
        number = line - 1
        while number > 0 and not before.strip(' (!'):
            number -= 1
            before = source[number - 1].split('//')[0] + before
        if OPERAND.search(before):
            yield line, column


def report(args):
    """Merge the profiles, print the missed outcomes, and write a tracefile."""
    path_files = sorted(p for d in args.directories for p in pathlib.Path(d).glob('*.path'))
    if not path_files:
        sys.exit('error: no profiles found')

    outcomes = {}
    decisions = {}
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as executor:
        for new_outcomes, new_decisions in executor.map(lambda p: read_profiles(args, p), path_files):
            merge(outcomes, new_outcomes)
            for key, decision in new_decisions.items():
                decisions.setdefault(key, Decision()).merge(decision)

    files = collections.defaultdict(list)
    for (file, line, column), states in sorted(outcomes.items()):
        files[file].append((line, column, states))
    file_decisions = collections.defaultdict(list)
    for (file, *position), decision in sorted(decisions.items(), key=lambda item: item[0]):
        file_decisions[file].append((position, decision))

    total = missed = gaps = 0
    mcdc_total = mcdc_missed = 0
    with open(args.output, 'w', encoding='utf-8') as out:
        for file, branches in files.items():
            if file in IGNORED_FILES:
                continue
            source = (INCLUDE_DIR / file).read_text(encoding='utf-8').splitlines()
            excluded = excluded_lines(source)
            marked = marked_lines(source)
            found = hit = 0
            out.write(f'SF:{INCLUDE_DIR / file}\n')
            for block, (line, column, states) in enumerate(branches):
                if PREDICTION_DEFINITION.match(source[line - 1]):
                    sys.exit(f'error: the tests were built without the overlay: found a branch in {file}:{line}')
                if line in excluded:
                    gaps += states.count(False) if line in marked else 0
                    continue
                for index, state in enumerate(states):
                    if state is None:
                        continue
                    found += 1
                    hit += state
                    out.write(f'BRDA:{line},{block},{index},{int(state)}\n')
                    if not state:
                        print(f'include/{file}:{line}:{column}: never {"false" if index else "true"}: '
                              f'{source[line - 1].strip()}')
            out.write(f'BRF:{found}\nBRH:{hit}\n')
            total += found
            missed += found - hit
            found = hit = 0
            shown_conditions = list(conditions(file_decisions[file], excluded))
            if decisions:
                for line, column in unmeasured(branches, file_decisions[file], source, excluded):
                    shown_conditions.append((line, column, False))
                    print(f'include/{file}:{line}:{column}: not measured, as Clang does not support it; write '
                          '`!a || !b` instead of `!(a && b)`')
            # LCOV requires consecutive numbers for the conditions in a line
            for line, group in itertools.groupby(sorted(shown_conditions), lambda c: c[0]):
                group = list(group)
                for index, (_, column, shown) in enumerate(group):
                    found += 1
                    hit += shown
                    for sense in 'tf':
                        out.write(f'MCDC:{line},{len(group)},{sense},{int(shown)},{index},{column}\n')
                    if not shown:
                        print(f'include/{file}:{line}:{column}: never changed the result on its own: '
                              f'{source[line - 1].strip()}')
            out.write(f'MCF:{2 * found}\nMCH:{2 * hit}\nend_of_record\n')
            mcdc_total += found
            mcdc_missed += found - hit
    if total == 0:
        sys.exit('error: no branches found')
    print(f'{len(path_files)} tests, {total - missed} of {total} branches covered '
          f'({100 * (total - missed) / total:.2f} %), {missed} missed, '
          f'{gaps} more missed in lines with an LCOV_EXCL comment')
    if mcdc_total:
        print(f'MC/DC: {mcdc_total - mcdc_missed} of {mcdc_total} conditions covered '
              f'({100 * (mcdc_total - mcdc_missed) / mcdc_total:.2f} %), {mcdc_missed} missed')


def records(tracefile):
    """Yield the lines of each file in a tracefile, starting with the SF line."""
    record = []
    for line in pathlib.Path(tracefile).read_text(encoding='utf-8').splitlines():
        if line == 'end_of_record':
            yield record
            record = []
        elif not line.startswith('TN:'):
            record.append(line)


def has_statement(source, number):
    """Return whether a line is more than a brace, a label, a type, or the signature of a function."""
    line = source[number - 1]
    if NO_STATEMENT.match(line) or LABEL.match(line) or NEVER_CASE.match(line):
        return False
    # the body of a function begins on the line after its signature
    return bool(STATEMENT.match(line)) or number == len(source) or source[number].strip() != '{'


def drop_lines_without_statement(record, name):
    """Remove the missed lines without a statement from a record of a tracefile, and add the number of lines."""
    source = (INCLUDE_DIR / name).read_text(encoding='utf-8').splitlines()
    result = []
    found = hit = 0
    for entry in record:
        if entry.startswith('DA:'):
            number, count = entry[len('DA:'):].split(',')[:2]
            if count == '0' and not has_statement(source, int(number)):
                continue
            found += 1
            hit += count != '0'
        result.append(entry)
    return result + [f'LF:{found}', f'LH:{hit}']


def drop_functions_without_line(record):
    """Remove the functions that begin in a line that is not in the record, as genhtml rejects them."""
    lines = {x[len('DA:'):].split(',')[0] for x in record if x.startswith('DA:')}
    dropped = set()
    for entry in record:
        if entry.startswith('FNL:'):
            index, line = entry[len('FNL:'):].split(',')[:2]
            if line not in lines:
                dropped.add(index)
    return [x for x in record if not x.startswith(('FNF:', 'FNH:'))
            and not (x.startswith(('FNL:', 'FNA:')) and x[4:].split(',')[0] in dropped)]


def combine(args):
    """Write a tracefile with the lines of one and the branches of another tracefile."""
    def name(record):
        return record[0].split('/include/', 1)[1]

    branches = {name(r): [x for x in r if x.startswith(('BR', 'MC'))] for r in records(args.branches)}
    with open(args.output, 'w', encoding='utf-8') as out:
        for record in records(args.lines):
            lines = drop_lines_without_statement([x for x in record if not x.startswith(('BR', 'MC', 'LF:', 'LH:'))],
                                                 name(record))
            lines = drop_functions_without_line(lines)
            out.write('\n'.join(lines + branches.pop(name(record), []) + ['end_of_record']) + '\n')
        # GCC assigns no lines to a file with only macros
        for file, file_branches in sorted(branches.items()):
            out.write('\n'.join([f'SF:{INCLUDE_DIR / file}'] + file_branches + ['end_of_record']) + '\n')


def check(args):
    """Fail if a line, a branch, or a condition was missed, or if a line is excluded without a reason."""
    lines = branches = mcdc = 0
    missed = []
    for record in records(args.tracefile):
        path = pathlib.Path(record[0][len('SF:'):])
        name = path.as_posix().split('/include/', 1)[1]
        source = (INCLUDE_DIR / name).read_text(encoding='utf-8').splitlines()
        for entry in record:
            kind, _, values = entry.partition(':')
            values = values.split(',')
            if kind == 'DA':
                lines += 1
                what = 'line never executed'
            elif kind == 'BRDA':
                branches += 1
                what = f'branch never {"false" if values[2] == "1" else "true"}'
            elif kind == 'MCDC' and values[2] == 't':
                mcdc += 1
                what = f'condition in column {values[5]} never changed the result on its own'
            else:
                continue
            count = values[1] if kind == 'DA' else values[3]
            if count in ('0', '-'):
                missed.append(f'include/{name}:{values[0]}: {what}: {source[int(values[0]) - 1].strip()}')
    markers = 0
    for header in sorted(INCLUDE_DIR.rglob('*.hpp')):
        name = header.relative_to(INCLUDE_DIR).as_posix()
        source = header.read_text(encoding='utf-8').splitlines()
        markers += sum(1 for line in source if MARKER.search(line))
        for number in markers_without_reason(source):
            missed.append(f'include/{name}:{number}: excluded without a reason: {source[number - 1].strip()}')
    if lines == 0 or branches == 0 or mcdc == 0:
        sys.exit(f'error: {args.tracefile} has {lines} lines, {branches} branches, and {mcdc} conditions')
    print('\n'.join(missed + [f'{lines} lines, {branches} branches, {mcdc} conditions, {markers} comments that exclude lines, '
                              f'{len(missed)} problems']))
    if missed:
        sys.exit('error: add a test, or exclude the line and give the reason; see tools/branch_coverage/README.md')


def main():
    """Parse the command line."""
    if len(sys.argv) > 3 and sys.argv[1] == 'run':
        run(sys.argv[2], sys.argv[3:])

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True)
    parser_overlay = commands.add_parser('overlay')
    parser_overlay.add_argument('directory')
    parser_overlay.set_defaults(function=overlay)
    parser_report = commands.add_parser('report')
    parser_report.add_argument('--llvm-cov', default='llvm-cov')
    parser_report.add_argument('--llvm-profdata', default='llvm-profdata')
    parser_report.add_argument('--jobs', type=int, default=os.cpu_count())
    parser_report.add_argument('--output', required=True)
    parser_report.add_argument('directories', nargs='+')
    parser_report.set_defaults(function=report)
    parser_combine = commands.add_parser('combine')
    parser_combine.add_argument('--output', required=True)
    parser_combine.add_argument('lines')
    parser_combine.add_argument('branches')
    parser_combine.set_defaults(function=combine)
    parser_check = commands.add_parser('check')
    parser_check.add_argument('tracefile')
    parser_check.set_defaults(function=check)
    args = parser.parse_args()
    args.function(args)


if __name__ == '__main__':
    main()
