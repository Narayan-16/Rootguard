"""Unprivileged synthetic tests for M02 environment collection."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from modules.syscall_inspection.compatibility import collect_environment


class EnvironmentTests(unittest.TestCase):
    @patch("platform.freedesktop_os_release", return_value={"ID": "ubuntu", "VERSION_ID": "24.04"})
    @patch("platform.uname", return_value=SimpleNamespace(system="Linux", release="test-kernel", machine="x86_64"))
    def test_linux_metadata_is_not_live_integrity_evidence(self, _uname, _release):
        result = collect_environment()
        self.assertEqual(result["environment"]["os_id"], "ubuntu")
        self.assertEqual(result["environment"]["kernel_release"], "test-kernel")
        self.assertEqual(result["environment"]["architecture"], "x86_64")
        self.assertEqual(result["live_status"], "UNSUPPORTED")
        self.assertFalse(result["live_comparison_performed"])
        self.assertEqual(result["errors"], [])

    @patch("platform.freedesktop_os_release", side_effect=OSError("unavailable"))
    @patch("platform.uname", return_value=SimpleNamespace(system="Linux", release="test-kernel", machine="x86_64"))
    def test_missing_release_metadata(self, _uname, _release):
        result = collect_environment()
        self.assertIsNone(result["environment"]["os_id"])
        self.assertTrue(result["errors"])
        self.assertFalse(result["live_comparison_performed"])

    @patch("platform.freedesktop_os_release")
    @patch("platform.uname", return_value=SimpleNamespace(system="Windows", release="test", machine="AMD64"))
    def test_non_linux(self, _uname, release):
        result = collect_environment()
        release.assert_not_called()
        self.assertEqual(result["live_status"], "UNSUPPORTED")
        self.assertTrue(result["errors"])


if __name__ == "__main__":
    unittest.main()
