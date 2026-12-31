"""Compile and exercise the toy C dispatch table without elevated privileges."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "modules/syscall_inspection/labs/syscall_table.c"


@unittest.skipUnless(shutil.which("gcc"), "C lab requires gcc")
class ToyTableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.binary = Path(directory.name) / "syscall_table"
        subprocess.run(
            ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(SOURCE), "-o", str(cls.binary)],
            check=True, capture_output=True, timeout=20,
        )

    def run_service(self, number):
        return subprocess.run([str(self.binary), number], capture_output=True, text=True, timeout=5)

    def test_valid_handlers(self):
        for number, name, expected in [("0", "add_one", 8), ("1", "double", 14), ("3", "square", 49)]:
            with self.subTest(number=number):
                result = self.run_service(number)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout.strip(), f"number={number} handler={name} input=7 result={expected}")

    def test_invalid_and_unmapped_numbers(self):
        for number in ("2", "4", "-1", "abc", "", "1x", "999999999999999999999999"):
            with self.subTest(number=number):
                result = self.run_service(number)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertIn("Unsupported toy service number", result.stderr)


if __name__ == "__main__":
    unittest.main()
