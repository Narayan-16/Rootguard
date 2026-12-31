"""Full-file pin tests with fabricated references only."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from modules.syscall_inspection.reference import digest_entries, load_reference
from modules.syscall_inspection.syscall_checker import scan_synthetic

FIXTURES = Path(__file__).parent / "fixtures" / "m02"
REFERENCE = FIXTURES / "reference.json"
MATCHING = FIXTURES / "matching.json"
PIN = "56b68f22f1147297b453ac1205ba95aeff304a806409567226b2987267816796"


class ReferencePinTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "reference.json"

    def altered(self, edit):
        data = json.loads(REFERENCE.read_bytes())
        edit(data)
        self.path.write_text(json.dumps(data), encoding="utf-8")
        return self.path

    def test_valid_pin(self):
        result = scan_synthetic(REFERENCE, MATCHING, expected_reference_sha256=PIN)
        self.assertEqual(result["status"], "MATCH")
        self.assertTrue(result["evidence"]["reference_file_pin_verified"])
        self.assertFalse(result["evidence"]["reference_authenticity_verified"])
        self.assertFalse(result["evidence"]["live_comparison_performed"])

    def test_unpinned_legacy_demo_explicit(self):
        result = scan_synthetic(REFERENCE, MATCHING)
        self.assertEqual(result["status"], "MATCH")
        self.assertFalse(result["evidence"]["reference_file_pin_verified"])

    def test_reference_metadata_change_is_rejected(self):
        path = self.altered(lambda d: d["identity"].update(build_id="changed-fixture"))
        load_reference(path)  # entry digest alone still matches
        result = scan_synthetic(path, MATCHING, expected_reference_sha256=PIN)
        self.assertEqual(result["status"], "ERROR")
        self.assertFalse(result["comparison_complete"])
        self.assertFalse(result["evidence"]["reference_file_pin_verified"])

    def test_recomputed_entry_hash_is_rejected(self):
        def change(data):
            data["entries"][0][1] = 101
            data["sha256"] = digest_entries(data["entries"])
        path = self.altered(change)
        load_reference(path)
        with self.assertRaisesRegex(ValueError, "pin mismatch"):
            load_reference(path, expected_file_sha256=PIN)

    def test_invalid_or_wrong_pin(self):
        for value in ("", "0" * 64, "g" * 64, PIN.upper(), 1):
            with self.subTest(pin=value):
                result = scan_synthetic(REFERENCE, MATCHING, expected_reference_sha256=value)
                self.assertEqual(result["status"], "ERROR")
                self.assertFalse(result["evidence"]["reference_file_pin_verified"])

    def test_pin_does_not_override_schema(self):
        path = self.altered(lambda d: d.update(mode="LIVE"))
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        result = scan_synthetic(path, MATCHING, expected_reference_sha256=digest)
        self.assertEqual(result["status"], "ERROR")
        self.assertFalse(result["evidence"]["reference_file_pin_verified"])

    def test_full_file_pin_covers_serialization(self):
        self.path.write_bytes(REFERENCE.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "pin mismatch"):
            load_reference(self.path, expected_file_sha256=PIN)

    def test_reference_read_once(self):
        with patch("modules.syscall_inspection.reference.read_bytes",
                   return_value=REFERENCE.read_bytes()) as read:
            load_reference(REFERENCE, expected_file_sha256=PIN)
        read.assert_called_once_with(REFERENCE)

    def test_cli_pin_requires_synthetic_inputs(self):
        result = subprocess.run([sys.executable, "-m", "modules.syscall_inspection",
                                 "--reference-sha256", PIN], capture_output=True, text=True,
                                timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertIn("requires both synthetic input files", result.stderr)


if __name__ == "__main__":
    unittest.main()
