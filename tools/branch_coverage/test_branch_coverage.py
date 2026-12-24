#!/usr/bin/env python3
"""Test branch_coverage.py: compile and run an example with known gaps, and compare them with the reported ones.

The environment variables CXX, LLVM_COV, and LLVM_PROFDATA select the tools, and CXXFLAGS adds options for the compiler.
"""

import argparse
import contextlib
import io
import os
import pathlib
import re
import shlex
import subprocess  # nosec B404
import sys
import tempfile
import unittest

import branch_coverage

MACROS = '''
#include <cassert>
#define JSON_HEDLEY_LIKELY(expr) __builtin_expect(!!(expr), 1)
#define JSON_ASSERT(x) assert(x)
#define JSON_INTERNAL_ALWAYS(x) (x)
#define JSON_INTERNAL_NEVER(x) (x)
inline int twice(int i) { return 2 * i; }
'''

# the comments with # name the lines
EXAMPLE = '''
#include "macros.hpp"
template<typename T>
int example(T a, T b, T c)
{
    int result = 0;
    if (a)  // #both outcomes
    {
        ++result;
    }
    if (c)  // #never false
    {
        ++result;
    }
    if (JSON_HEDLEY_LIKELY(c))  // #never false in a macro
    {
        ++result;
    }
    if (sizeof(T) == 1)  // #constant in all instances
    {
        ++result;
    }
    if (sizeof(T) == 4)  // #different constants
    {
        ++result;
    }
    if (a || b)  // #each condition matters
    {
        ++result;
    }
    if ((a || b) && c)  // #c does not matter
    {
        ++result;
    }
    if ((a || c) && b)  // #a and c do not matter
    {
        ++result;
    }
    if (a && JSON_INTERNAL_ALWAYS(c))  // #a condition that cannot fail
    {
        ++result;
    }
    if (a && JSON_INTERNAL_NEVER(!c))  // #the macro decides the result
    {
        ++result;
    }
    if (c)  // LCOV_EXCL_BR_LINE (a reason)
    {
        ++result;
    }
    switch (static_cast<int>(a))
    {
        case 0:
            break;
        case 1:
            break;
        case 2:  // #never reached
            break;
        case 3:
        default:
            JSON_ASSERT(false);
    }
    switch (static_cast<int>(a))
    {
        case 0:
            break;
        case 1:
        default:  // #default after another label
            ++result;
    }
    return twice(result);
}
'''

MAIN = '''
#include "example.hpp"
int main()
{
    // a and b change the result of a || b on their own, but c is always true
    return example(0, 0, 1) + example(1, 0, 1) + example(0, 1, 1) + example(1LL, 0LL, 1LL) < 0;
}
'''

EXPECTED = [
    ('never false', 'never false'),
    ('never false in a macro', 'never false'),
    ('c does not matter', 'never false'),
    ('c does not matter', 'never changed the result on its own'),
    ('a and c do not matter', 'never false'),
    ('a and c do not matter', 'never changed the result on its own'),
    ('a and c do not matter', 'never changed the result on its own'),
    ('never reached', 'never true'),
]


# GCC can report each of these lines as never executed; only those with a statement are gaps
COMBINE_EXAMPLE = '''static int example(int i) noexcept
{
    if (i == 1)  // #statement
    {
        return 1;  // #statement
    }
    switch (i)  // #statement
    {
        case 2:
            ++i;  // #statement
            break;  // #statement
        default:
            call(i,  // #statement
                 i);  // #statement
    }
    JSON_CATCH(...) {}  // #statement
    return i;  // #statement
} // the end of the function
struct example_type;
int executed();'''


def call(function, **arguments):
    """Call a command of the script, and return its output and its error message."""
    output = io.StringIO()
    error = None
    with contextlib.redirect_stdout(output):
        try:
            function(argparse.Namespace(**arguments))
        except SystemExit as e:
            error = str(e)
    return output.getvalue(), error


class BranchCoverageTest(unittest.TestCase):
    """Run the commands of the script in a temporary directory."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = pathlib.Path(directory.name).resolve()
        self.include = self.directory / 'include'
        self.include.mkdir()
        self.addCleanup(setattr, branch_coverage, 'INCLUDE_DIR', branch_coverage.INCLUDE_DIR)
        branch_coverage.INCLUDE_DIR = self.include

    def write(self, name, content):
        """Write a file and return its path."""
        path = self.directory / name
        path.write_text(content, encoding='utf-8')
        return path

    def check(self, header, *entries):
        """Return the output and the error message of the command `check` for a header and a tracefile."""
        path = self.write('include/example.hpp', header)
        tracefile = self.write('check.info', '\n'.join([f'SF:{path}', *entries, 'end_of_record', '']))
        return call(branch_coverage.check, tracefile=tracefile)

    def test_report(self):
        """The report contains exactly the known gaps."""
        self.write('include/macros.hpp', MACROS)
        self.write('include/example.hpp', EXAMPLE)
        main = self.write('main.cpp', MAIN)
        call(branch_coverage.overlay, directory=self.directory / 'overlay')
        program = self.directory / 'example'
        subprocess.run(  # nosec B603
            [os.environ.get('CXX', 'clang++'), *shlex.split(os.environ.get('CXXFLAGS', '')), '-std=c++11',
             '-fprofile-instr-generate', '-fcoverage-mapping', '-fcoverage-mcdc',
             '-ivfsoverlay', self.directory / 'overlay' / 'overlay.json', '-I', self.include, main, '-o', program],
            check=True)
        profiles = self.directory / 'profiles'
        subprocess.run([sys.executable, branch_coverage.__file__, 'run', profiles, program], check=True)  # nosec B603

        output, error = call(branch_coverage.report, directories=[profiles], jobs=1,
                             output=self.directory / 'branches.info',
                             llvm_cov=os.environ.get('LLVM_COV', 'llvm-cov'),
                             llvm_profdata=os.environ.get('LLVM_PROFDATA', 'llvm-profdata'))

        self.assertIsNone(error)
        source = EXAMPLE.splitlines()
        gaps = []
        for number, message in re.findall(r'^include/example\.hpp:(\d+):\d+: ([^:]*):', output, re.MULTILINE):
            gaps.append((source[int(number) - 1].partition('#')[2], message))
        self.assertEqual(sorted(gaps), sorted(EXPECTED), output)
        self.assertIn('5 missed, 1 more missed in lines with an LCOV_EXCL comment', output)
        self.assertIn('MC/DC: 6 of 9 conditions covered', output)

    def test_constant(self):
        """The only outcome of a constant is not a gap, even if Clang did not count it."""
        self.write('include/example.hpp', '')
        outcomes, _ = branch_coverage.parse_show([
            f'{self.include}/example.hpp:', '  |  Branch (1:5): [True: 0, Folded]', '  |  Branch (2:5): [Folded, False: 3]',
            '  |  Branch (3:5): [True: 1.2k, False: 0]'])
        self.assertEqual(list(outcomes.values()), [[None, None], [None, True], [True, False]])

    def test_combine(self):
        """The result has the lines of one and the branches of the other tracefile, but no missed lines without a statement."""
        path = self.write('include/example.hpp', COMBINE_EXAMPLE)
        source = COMBINE_EXAMPLE.splitlines()
        macros = self.write('include/macros.hpp', MACROS)
        # no line was executed, except for the last one
        lines = self.write('lines.info', '\n'.join(
            ['TN:', f'SF:{path}', 'FNL:0,1', 'FNA:0,0,dropped', 'FNL:1,3', 'FNA:1,0,kept', 'FNF:2', 'FNH:0']
            + [f'DA:{number},{int(number == len(source))}' for number in range(1, len(source) + 1)]
            + ['BRDA:3,0,0,7', f'LF:{len(source)}', 'LH:1', 'end_of_record', '']))
        branches = self.write('branches.info', '\n'.join(
            [f'SF:{path}', 'DA:3,5', 'BRDA:3,0,0,1', 'MCDC:3,1,t,1,0,5', 'end_of_record',
             f'SF:{macros}', 'BRDA:1,0,0,1', 'end_of_record', '']))
        output = self.directory / 'coverage.info'

        call(branch_coverage.combine, lines=lines, branches=branches, output=output)

        example, only_branches = branch_coverage.records(output)
        missed = [source[int(x[len('DA:'):-len(',0')]) - 1]
                  for x in example if x.startswith('DA:') and x.endswith(',0')]
        self.assertEqual(missed, [x for x in source if '// #statement' in x])
        self.assertIn(f'DA:{len(source)},1', example)
        self.assertIn(f'LF:{len(missed) + 1}', example)
        self.assertIn('LH:1', example)
        self.assertEqual([x for x in example if x.startswith(('BR', 'MC'))], ['BRDA:3,0,0,1', 'MCDC:3,1,t,1,0,5'])
        self.assertEqual([x for x in example if x.startswith('FN')], ['FNL:1,3', 'FNA:1,0,kept'])
        self.assertEqual(only_branches, [f'SF:{macros}', 'BRDA:1,0,0,1'])

    def test_check(self):
        """The check fails for each kind of gap, and only then."""
        covered = ['DA:1,1', 'BRDA:1,0,0,1', 'MCDC:1,1,t,1,0,5', 'MCDC:1,1,f,1,0,5']
        self.assertIsNone(self.check('if (a && b)', *covered)[1])
        for gap, message in (('DA:1,0', 'line never executed'),
                             ('BRDA:1,0,1,0', 'branch never false'),
                             ('MCDC:1,1,t,0,0,5', 'condition in column 5 never changed the result on its own')):
            with self.subTest(gap):
                output, error = self.check('if (a && b)', *covered, gap)
                self.assertIn(f'include/example.hpp:1: {message}: if (a && b)', output)
                self.assertIsNotNone(error)
        for i, kind in enumerate(('lines', 'branches', 'conditions')):
            with self.subTest(f'no {kind}'):
                entries = [covered[:1], covered[1:2], covered[2:]]
                del entries[i]
                self.assertIn(f'0 {kind}', self.check('if (a && b)', *sum(entries, []))[1] or '')

    def test_check_reasons(self):
        """The check fails if a line is excluded without a reason."""
        covered = ['DA:1,1', 'BRDA:1,0,0,1', 'MCDC:1,1,t,1,0,5', 'MCDC:1,1,f,1,0,5']
        for comment, valid in (('LCOV_EXCL_LINE (a reason)', True),
                               ('LCOV_EXCL_BR_LINE (a reason)', True),
                               ('LCOV_EXCL_START (a reason)', True),
                               ('LCOV_EXCL_LINE', False),
                               ('LCOV_EXCL_BR_LINE', False),
                               ('LCOV_EXCL_LINE ()', False),
                               ('LCOV_EXCL_START', False)):
            with self.subTest(comment):
                output, error = self.check(f'a;\nb; // {comment}\n// LCOV_EXCL_STOP\n', *covered)
                self.assertEqual(error is None, valid)
                self.assertEqual('include/example.hpp:2: excluded without a reason' in output, not valid)
        # one reason for consecutive lines
        header = 'default: // LCOV_EXCL_LINE (a reason)\n    break; // LCOV_EXCL_LINE\n'
        self.assertIsNone(self.check(header, *covered)[1])
        output, _ = self.check(f'{header}a;\nb; // LCOV_EXCL_LINE\n', *covered)
        self.assertIn('include/example.hpp:4: excluded without a reason', output)
        self.assertIn('1 problems', output)


if __name__ == '__main__':
    unittest.main()
