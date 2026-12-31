"""End-to-end synthetic fixtures and fail-closed scan contract."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from modules.syscall_inspection import scan
from modules.syscall_inspection.syscall_checker import scan_synthetic

FIXTURES = Path(__file__).parent / "fixtures" / "m02"
REFERENCE = FIXTURES / "reference.json"
MATCHING = FIXTURES / "matching.json"
CHANGED = FIXTURES / "changed.json"


class PipelineTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.scratch = Path(directory.name)

    def modified(self, path, modify):
        data = json.loads(path.read_text())
        modify(data)
        target = self.scratch / path.name
        target.write_text(json.dumps(data))
        return target

    def check_incomplete(self, result, status):
        self.assertEqual(result["status"], status)
        self.assertFalse(result["comparison_complete"])
        self.assertFalse(result["evidence"]["live_comparison_performed"])
        self.assertFalse(result["evidence"]["execution_path_integrity_verified"])

    @patch("modules.syscall_inspection.syscall_checker.collect_kernel_identity",
           return_value={"status": "UNAVAILABLE", "build_id": None})
    def test_default_live_scan_is_unsupported(self, _):
        result = scan()
        self.check_incomplete(result, "UNSUPPORTED")
        self.assertEqual(result["evidence"]["mode"], "LIVE")
        self.assertEqual(set(result), {"module_id", "module_name", "timestamp", "status",
                                      "findings", "evidence", "execution_time_seconds", "errors",
                                      "comparison_complete"})

    def test_matching_relocated_entries(self):
        result = scan_synthetic(REFERENCE, MATCHING)
        self.assertEqual(result["status"], "MATCH")
        self.assertTrue(result["comparison_complete"])
        self.assertTrue(result["evidence"]["digest_matches"])
        self.assertFalse(result["evidence"]["live_comparison_performed"])
        self.assertEqual(result["evidence"]["mode"], "SYNTHETIC")
        self.assertEqual(result["evidence"]["compared_entry_count"], 3)

    def test_changed_entry(self):
        result = scan_synthetic(REFERENCE, CHANGED)
        self.assertEqual(result["status"], "REVIEW")
        self.assertTrue(result["comparison_complete"])
        self.assertFalse(result["evidence"]["digest_matches"])
        self.assertEqual(result["findings"], [{"syscall_number": 1, "reason": "Relative offset differs"}])

    def test_identity_mismatch(self):
        for field in ("build_id", "native_abi", "architecture", "kernel_release", "os_id"):
            with self.subTest(field=field):
                changed = self.modified(MATCHING, lambda d: d["identity"].update({field: "other"}))
                self.check_incomplete(scan_synthetic(REFERENCE, changed), "UNKNOWN")

    def test_table_role_mismatch(self):
        changed = self.modified(MATCHING, lambda d: d["identity"].update(table_role="ACTIVE_DISPATCH"))
        self.check_incomplete(scan_synthetic(REFERENCE, changed), "UNKNOWN")

    def test_unknown_role(self):
        r = self.modified(REFERENCE, lambda d: d["identity"].update(table_role="UNKNOWN"))
        o = self.modified(MATCHING, lambda d: d["identity"].update(table_role="UNKNOWN"))
        self.check_incomplete(scan_synthetic(r, o), "UNKNOWN")

    def test_region_mismatch(self):
        changed = self.modified(MATCHING, lambda d: d.update(region_id="other"))
        self.check_incomplete(scan_synthetic(REFERENCE, changed), "UNKNOWN")

    def test_missing_entry(self):
        changed = self.modified(MATCHING, lambda d: d["entries"].pop())
        result = scan_synthetic(REFERENCE, changed)
        self.check_incomplete(result, "UNKNOWN")
        self.assertEqual(result["findings"][0]["missing_numbers"], [1])

    def test_extra_entry(self):
        changed = self.modified(MATCHING, lambda d: d["entries"].append([2, 2400]))
        result = scan_synthetic(REFERENCE, changed)
        self.check_incomplete(result, "UNKNOWN")
        self.assertEqual(result["findings"][0]["extra_numbers"], [2])

    def test_bad_reference_digest(self):
        changed = self.modified(REFERENCE, lambda d: d.update(sha256="0" * 64))
        self.check_incomplete(scan_synthetic(changed, MATCHING), "ERROR")

    def test_invalid_input_schema(self):
        for modifier in (lambda d: d.update(mode="LIVE"),
                         lambda d: d.update(schema_version=True),
                         lambda d: d.update(schema_version=2),
                         lambda d: d.update(entries=[]),
                         lambda d: d.update(entries=[[0, 2500]]),
                         lambda d: d.update(entries=[[0, 2100], [0, 2200]]),
                         lambda d: d.update(entries=[[True, 2100]]),
                         lambda d: d.update(entries=[[0, "2100"]]),
                         lambda d: d.update(entries=[[0]]),
                         lambda d: d.update(unexpected=True)):
            with self.subTest(modifier=modifier):
                changed = self.modified(MATCHING, modifier)
                self.check_incomplete(scan_synthetic(REFERENCE, changed), "ERROR")

    def test_unreadable_or_invalid_json(self):
        missing = self.scratch / "missing.json"
        self.check_incomplete(scan_synthetic(REFERENCE, missing), "ERROR")
        missing.write_text("{not JSON")
        self.check_incomplete(scan_synthetic(REFERENCE, missing), "ERROR")
        missing.write_text('{"mode":"SYNTHETIC","mode":"LIVE"}')
        self.check_incomplete(scan_synthetic(REFERENCE, missing), "ERROR")


if __name__ == "__main__":
    unittest.main()
