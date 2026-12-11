#!/usr/bin/env python3
"""extract_generic drops normal-mode candidates whose walk decodes TODOs.

Normal-mode discovery promotes whatever follows a return to a function entry.
When that is data (Shrek Treasure Hunt's STUB.EXE: a table right after its
last function, 0x801CC154), the candidate's own body decodes reserved
encodings. Kept as a root, overlay mode walks the same bytes and the whole
image fails its generated-C audit, so no part of the image is compiled ahead
of time. unsupported_code_ranges names those entries; normal mode's own
data stubs (_DATA_STUB_RE) name the ones it already refused to emit.

Build/run: ctest -R extract_data_after_return
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'aot_overlay_spike'))
sys.path.insert(0, os.path.join(HERE, '..'))
import extract_generic as eg  # noqa: E402

RANGES = [
    'F 801CC07C\n', 'R 801CC07C D8\n',          # real function, ends at 0x801CC154
    'F 801CC154\n', 'R 801CC154 96AC\n',        # data promoted after its return
    'F 801D23D4\n', 'R 801CC154 96AC\n',        # alias entry into that data host
    'F 801D5800\n', 'R 801D5800 40\n',          # another real function
]


class DataAfterReturn(unittest.TestCase):
    def test_entries_whose_ranges_hold_a_todo(self):
        bad = eg.unsupported_code_ranges(RANGES, {0x801CC160})
        self.assertEqual(bad, {0x801CC154, 0x801D23D4})

    def test_no_todo_no_rejection(self):
        self.assertEqual(eg.unsupported_code_ranges(RANGES, set()), set())

    def test_range_end_is_exclusive(self):
        self.assertEqual(eg.unsupported_code_ranges(RANGES, {0x801CC154}),
                         {0x801CC154, 0x801D23D4})
        self.assertEqual(eg.unsupported_code_ranges(RANGES, {0x801D5840}), set())

    def test_kuseg_addresses_compare_physically(self):
        self.assertEqual(eg.unsupported_code_ranges(['F 001CC154\n', 'R 001CC154 10\n'],
                                                    {0x801CC158}), {0x801CC154})

    def test_todo_regex_reads_emitted_comment(self):
        line = '    /* TODO: opcode=0x3D */  /* 0x801CC160: 0xF52E1008 */'
        self.assertEqual(eg._TODO_PC_RE.findall(line), ['801CC160'])

    def test_data_stub_regex_reads_normal_mode_verdict(self):
        stub = ('void func_801CC154(CPUState* cpu)\n{\n'
                '    psx_unknown_dispatch(cpu, 0x801CC154u, 0x001CC154u);\n}\n')
        self.assertEqual(eg._DATA_STUB_RE.findall(stub), ['801CC154'])
        # A real function that merely contains an unknown dispatch is not one.
        body = ('void func_801CC07C(CPUState* cpu)\n{\n    cpu->v0 = 1;\n'
                '    psx_unknown_dispatch(cpu, 0x801CC07Cu, 0x001CC07Cu);\n}\n')
        self.assertEqual(eg._DATA_STUB_RE.findall(body), [])
        # Another entry's dispatch is not this function's data verdict.
        other = ('void func_801CC154(CPUState* cpu)\n{\n'
                 '    psx_unknown_dispatch(cpu, 0x801D0000u, 0x001D0000u);\n}\n')
        self.assertEqual(eg._DATA_STUB_RE.findall(other), [])


if __name__ == '__main__':
    unittest.main()
