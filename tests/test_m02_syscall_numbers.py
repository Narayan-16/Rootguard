"""Synthetic tests of the educational header parser."""

import unittest
from modules.syscall_inspection.labs.syscall_numbers import parse_numbers

HEADER = """#define __NR_read 0
#define __NR_write 1
#define __NR_close 3
#define __NR_getpid 39
#define __NR_openat 257
#define __NR_other 400
"""


class SyscallNumberTests(unittest.TestCase):
    def test_selected_definitions(self):
        self.assertEqual(parse_numbers(HEADER), {
            "read": 0, "write": 1, "close": 3, "getpid": 39, "openat": 257,
        })

    def test_missing_definition(self):
        with self.assertRaisesRegex(ValueError, "Missing definitions"):
            parse_numbers(HEADER.replace("#define __NR_close 3", ""))

    def test_duplicate_name(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            parse_numbers(HEADER + "#define __NR_read 42\n")

    def test_duplicate_number(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            parse_numbers(HEADER.replace("__NR_close 3", "__NR_close 0"))


if __name__ == "__main__":
    unittest.main()
