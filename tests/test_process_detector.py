"""RootGuard M01 • automated checks for the three-pass Linux detector.

Save as tests/test_process_detector.py in Rootguard. From that folder's parent
(the repository root), run: python3 -B tests/test_process_detector.py -bv

Uses Python 3.11+ and the standard library. Each test loads your detector in a
temporary project tree. Synthetic reports disappear when the test finishes.
"""

# 1. Imports and the path to the team's detector
import json
import os
import subprocess
import unittest
from contextlib import chdir
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from shutil import copy2
from tempfile import TemporaryDirectory
from unittest.mock import mock_open, patch


ROOT = Path(__file__).resolve().parents[1]
MODULE = Path("modules/process_detection/process_detector.py")


class TestProcessDetector(unittest.TestCase):
    # 2. Isolate the detector and all generated reports
    def setUp(self):
        work = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(chdir(work))
        source = ROOT / MODULE
        self.assertTrue(source.is_file(), f"Cannot find {source}. Save this file in tests/.")
        target = work / MODULE
        target.parent.mkdir(parents=True)
        copy2(source, target)

        spec = spec_from_file_location("m01_under_test", target)
        self.detector = module_from_spec(spec)
        spec.loader.exec_module(self.detector)

    # 3. Exercise real collection code using simulated system responses
    def test_start_ticks_with_tricky_process_name(self):
        # Linux stat field 2 can contain spaces and a closing parenthesis.
        # Field 3 is the state, fields 4 to 21 are zeros, field 22 is 206173.
        stat = b"2840 (a worker) name) S " + b"0 " * 18 + b"206173 0 0\n"
        with patch("builtins.open", mock_open(read_data=stat)):
            self.assertEqual(self.detector.get_start_ticks(2840), 206173)

    def test_permission_error_keeps_readable_process(self):
        scanner = os.getpid()
        denied = 505 if scanner != 505 else 506

        def read_ticks(pid):
            if pid == denied:
                raise PermissionError("Permission denied (simulated)")
            return 1000

        with (
            patch("os.listdir", return_value=[str(scanner), str(denied), "self"]),
            patch.object(self.detector, "get_start_ticks", side_effect=read_ticks),
        ):
            identities, issues = self.detector.get_proc_identities()

        self.assertEqual(identities, {scanner: 1000})
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0]["pid"], denied)
        self.assertTrue(issues[0]["reason"])

    def test_ps_timeout_stops_only_the_mock_helper(self):
        # No real ps process is launched or signalled.
        with patch("subprocess.Popen") as popen:
            helper = popen.return_value.__enter__.return_value
            helper.communicate.side_effect = [
                subprocess.TimeoutExpired("ps", 5),
                ("", ""),
            ]
            with self.assertRaises(RuntimeError):
                self.detector.get_ps_processes()
            helper.kill.assert_called_once_with()
            self.assertEqual(helper.communicate.call_count, 2)

    # 4. One pass: compare /proc before, ps, then /proc after
    def check_uncertain(self, before, ps_pids, after, pid):
        candidates, uncertain = self.detector.compare_processes(before, ps_pids, after)
        self.assertEqual(candidates, set())
        self.assertEqual(uncertain, {pid})

    def test_pid_reused_within_one_pass(self):
        self.check_uncertain({101: 1000, 202: 2000}, {101}, {101: 1000, 202: 9000}, 202)

    def test_new_pid(self):
        self.check_uncertain({101: 1000}, {101}, {101: 1000, 303: 3000}, 303)

    def test_disappeared_pid(self):
        self.check_uncertain({101: 1000, 404: 4000}, {101}, {101: 1000}, 404)

    def test_seen_only_by_ps(self):
        self.check_uncertain({101: 1000}, {101, 606}, {101: 1000}, 606)

    # 5. Run all three passes and read the JSON that main() actually wrote
    def scan(self, ps_views, *, ticks=(2000, 2000, 2000), issue=None):
        observations = []
        for pass_number, start in enumerate(ticks, 1):
            # Each pass brackets one ps observation with two /proc readings.
            before = {101: 1000, 202: start}
            errors = [issue] if pass_number == 2 and issue is not None else []
            observations.append((before, errors))
            observations.append((before.copy(), []))

        with (
            patch.object(self.detector, "get_proc_identities", side_effect=observations) as proc,
            patch.object(self.detector, "get_ps_processes", side_effect=ps_views) as ps,
            patch("time.sleep"),
        ):
            self.assertEqual(self.detector.main(), 0)

        self.assertEqual(proc.call_count, 6)
        self.assertEqual(ps.call_count, 3)
        files = list(Path("reports").glob("*.json"))
        self.assertEqual(len(files), 1, f"Expected one report, found {files}")
        report = json.loads(files[0].read_text(encoding="utf-8"))
        self.assertEqual(report["module_id"], "M01")
        self.assertEqual(report["summary"]["total_passes"], 3)
        self.assertEqual(report["summary"]["collection_errors"], len(report["errors"]))
        self.assertEqual(report["summary"]["uncertain_pids"], len(report["uncertain_processes"]))
        return report

    # 6. Verify the verdict and evidence for each scenario
    def test_match_when_all_views_agree(self):
        report = self.scan([{101, 202}, {101, 202}, {101, 202}])
        self.assertEqual(report["scan_status"], "MATCH")
        self.assertIs(report["comparison_complete"], True)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["uncertain_processes"], [])
        self.assertEqual(report["summary"]["persistent_discrepancies"], 0)
        self.assertEqual(report["summary"]["temporary_discrepancies"], 0)

    def test_review_for_three_misses(self):
        report = self.scan([{101}, {101}, {101}])
        self.assertEqual(report["scan_status"], "REVIEW")
        self.assertEqual(report["summary"]["persistent_discrepancies"], 1)
        self.assertEqual(report["summary"]["temporary_discrepancies"], 0)
        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        self.assertEqual(finding["pid"], 202)
        self.assertEqual(finding["start_ticks"], 2000)
        self.assertEqual(finding["occurrences"], 3)
        self.assertEqual(finding["status"], "REVIEW")

    def test_unknown_for_one_miss(self):
        report = self.scan([{101}, {101, 202}, {101, 202}])
        self.assertEqual(report["scan_status"], "UNKNOWN")
        self.assertIs(report["comparison_complete"], False)
        self.assertEqual(report["summary"]["persistent_discrepancies"], 0)
        self.assertEqual(report["summary"]["temporary_discrepancies"], 1)
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["occurrences"], 1)
        self.assertEqual(report["findings"][0]["status"], "UNKNOWN")

    def test_unknown_on_collection_error(self):
        issue = {"pid": 505, "reason": "Permission denied (simulated)"}
        report = self.scan([{101, 202}, {101, 202}, {101, 202}], issue=issue.copy())
        self.assertEqual(report["scan_status"], "UNKNOWN")
        self.assertIs(report["comparison_complete"], False)
        self.assertEqual(report["summary"]["collection_errors"], 1)
        self.assertEqual(report["errors"], [issue])
        self.assertEqual(report["findings"], [])

    def test_pid_reused_between_passes_is_not_persistent(self):
        # PID 202 is absent from all ps views, but the identity changes.
        report = self.scan([{101}, {101}, {101}], ticks=(2000, 9000, 9000))
        self.assertEqual(report["scan_status"], "UNKNOWN")
        self.assertEqual(report["summary"]["persistent_discrepancies"], 0)
        self.assertEqual(report["summary"]["temporary_discrepancies"], 2)
        evidence = [
            (item["pid"], item["start_ticks"], item["occurrences"])
            for item in report["findings"]
        ]
        self.assertCountEqual(evidence, [(202, 2000, 1), (202, 9000, 2)])


# 7. Run the same tests from the terminal or via unittest discovery
if __name__ == "__main__":
    unittest.main()
