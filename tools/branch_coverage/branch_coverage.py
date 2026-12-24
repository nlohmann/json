#!/usr/bin/env python3
"""Measure the branch coverage of the library with Clang's source-based code coverage.

GCC counts the branches of the generated code, that is, once per inlined copy and per template instance, and adds edges
for exceptions. This script counts the conditions in the source code instead: each condition must have been true and
false at least once, in any test and any template instance.

Clang assigns a condition in the argument of a macro to the definition of the macro. The tests must therefore be built
with an overlay of the headers without JSON_HEDLEY_LIKELY and similar macros.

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

Usage:

    branch_coverage.py overlay <directory>
        Write the overlay for Clang's option -ivfsoverlay to <directory>/overlay.json.
    branch_coverage.py run <directory> <test> [<argument>...]
        Run a test and write its profile to the directory. To be used as CMAKE_TEST_LAUNCHER.
    branch_coverage.py report --output <tracefile> <directory>...
        Merge the profiles in the directories, print the missed outcomes, and write an lcov tracefile.
    branch_coverage.py combine --output <tracefile> <lines> <branches>
        Write a tracefile with the lines of the first and the branches of the second tracefile. Missed lines without a
        statement, such as the signature of an inlined function, are removed.
    branch_coverage.py check <tracefile>
        Print the missed lines and branches in a tracefile, and fail if there are any.
"""

import argparse
import collections
import concurrent.futures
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
PREDICTION = re.compile(r'\b(JSON_HEDLEY|NLOHMANN_VIEW)_(UN)?LIKELY(?=\s*\()')
PREDICTION_DEFINITION = re.compile(r'\s*#\s*define\s+(JSON_HEDLEY|NLOHMANN_VIEW)_(UN)?LIKELY\b')
EXCLUDED_LINE = re.compile(r'LCOV_EXCL_(BR_)?LINE|\b(JSON|NLOHMANN_VIEW)_ASSERT\s*\('
                           r'|#\s*define\s+(JSON_INTERNAL|NLOHMANN_VIEW)_(ALWAYS|NEVER)\(')
EXCLUDED_START = re.compile(r'LCOV_EXCL_(BR_)?START')
EXCLUDED_STOP = re.compile(r'LCOV_EXCL_(BR_)?STOP')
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


def parse_show(lines):
    """Collect the outcomes in the output of `llvm-cov show`.

    Returns a dictionary from (file, line, column) to a list with the state of the true and the false outcome: None if
    it is folded in all template instances, otherwise whether it was taken.
    """
    outcomes = {}
    file = None
    for line in lines:
        if line.startswith('/') and line.rstrip().endswith(':'):
            file = pathlib.Path(line.rstrip()[:-1]).resolve().relative_to(INCLUDE_DIR).as_posix()
            continue
        match = BRANCH.search(line)
        if match is None:
            continue
        if file is None:
            sys.exit('error: llvm-cov did not name the file; the test must cover more than one header')
        states = [None if m == 'Folded' else m.split(': ')[1] != '0' for m in match.group(3, 4)]
        if None in states:
            # a constant: Clang does not always count its only outcome
            states = [state or None for state in states]
        merge(outcomes, {(file, int(match.group(1)), int(match.group(2))): states})
    return outcomes


def merge(target, source):
    """Add the outcomes of source to target."""
    for key, states in source.items():
        known = target.setdefault(key, [None, None])
        for i, state in enumerate(states):
            if state is not None:
                known[i] = bool(known[i]) or state


def read_profiles(args, path_file):
    """Return the outcomes of one test."""
    binary = path_file.read_text(encoding='utf-8')
    name = path_file.name[:-len('.path')]
    raw = [str(p) for p in path_file.parent.glob(f'{name}.*.profraw')]
    if not raw:
        sys.exit(f'error: {binary} did not write a profile')
    data = path_file.with_name(f'{name}.profdata')
    subprocess.run([args.llvm_profdata, 'merge', '-sparse', *raw, '-o', data], check=True)  # nosec B603
    show = subprocess.run(  # nosec B603
        [args.llvm_cov, 'show', binary, f'-instr-profile={data}', '--show-branches=count', '--show-line-counts=false',
         '--show-instantiations=false', '--use-color=false', str(INCLUDE_DIR)],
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


def report(args):
    """Merge the profiles, print the missed outcomes, and write a tracefile."""
    path_files = sorted(p for d in args.directories for p in pathlib.Path(d).glob('*.path'))
    if not path_files:
        sys.exit('error: no profiles found')

    outcomes = {}
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as executor:
        for result in executor.map(lambda p: read_profiles(args, p), path_files):
            merge(outcomes, result)

    files = collections.defaultdict(list)
    for (file, line, column), states in sorted(outcomes.items()):
        files[file].append((line, column, states))

    total = missed = 0
    with open(args.output, 'w', encoding='utf-8') as out:
        for file, branches in files.items():
            if file in IGNORED_FILES:
                continue
            source = (INCLUDE_DIR / file).read_text(encoding='utf-8').splitlines()
            excluded = excluded_lines(source)
            found = hit = 0
            out.write(f'SF:{INCLUDE_DIR / file}\n')
            for block, (line, column, states) in enumerate(branches):
                if PREDICTION_DEFINITION.match(source[line - 1]):
                    sys.exit(f'error: the tests were built without the overlay: found a branch in {file}:{line}')
                if line in excluded:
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
            out.write(f'BRF:{found}\nBRH:{hit}\nend_of_record\n')
            total += found
            missed += found - hit
    if total == 0:
        sys.exit('error: no branches found')
    print(f'{len(path_files)} tests, {total - missed} of {total} branches covered '
          f'({100 * (total - missed) / total:.2f} %), {missed} missed')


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

    branches = {name(r): [x for x in r if x.startswith('BR')] for r in records(args.branches)}
    with open(args.output, 'w', encoding='utf-8') as out:
        for record in records(args.lines):
            lines = drop_lines_without_statement([x for x in record if not x.startswith(('BR', 'LF:', 'LH:'))], name(record))
            lines = drop_functions_without_line(lines)
            out.write('\n'.join(lines + branches.pop(name(record), []) + ['end_of_record']) + '\n')
        # GCC assigns no lines to a file with only macros
        for file, file_branches in sorted(branches.items()):
            out.write('\n'.join([f'SF:{INCLUDE_DIR / file}'] + file_branches + ['end_of_record']) + '\n')


def check(args):
    """Fail if a line or a branch in the tracefile was missed."""
    lines = branches = 0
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
            else:
                continue
            count = values[1] if kind == 'DA' else values[3]
            if count in ('0', '-'):
                missed.append(f'include/{name}:{values[0]}: {what}: {source[int(values[0]) - 1].strip()}')
    if lines == 0 or branches == 0:
        sys.exit(f'error: {args.tracefile} has {lines} lines and {branches} branches')
    print('\n'.join(missed + [f'{lines} lines, {branches} branches, {len(missed)} missed']))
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
