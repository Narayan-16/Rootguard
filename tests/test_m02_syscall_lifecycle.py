"""Test the educational lab without privileged tracing."""

import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


class SyscallLifecycleTests(unittest.TestCase):
    def test_fixture_read_and_write(self):
        result = subprocess.run(
            [sys.executable, "-m", "modules.syscall_inspection.labs.syscall_lifecycle"],
            cwd=ROOT,
            capture_output=True,
            check=True,
            timeout=5,
        )
        expected = (ROOT / "modules/syscall_inspection/labs/sample.txt").read_bytes()
        self.assertEqual(result.stdout, expected)
        report = json.loads(result.stderr)
        self.assertEqual(report["bytes_read"], len(expected))
        self.assertEqual(report["bytes_written"], len(expected))
        self.assertEqual(report["stdout_fd"], 1)
        self.assertTrue(report["close_completed"])
        self.assertEqual(report["observation"], "Python OS API results, not a syscall trace")


if __name__ == "__main__":
    unittest.main()
