"""RootGuard M01 v0.4. Synthetic tests for optional direct PID lookups.

Run from the repository root with python3 -B tests/test_m01_probe.py -bv.
No test changes a real process or scans the host PID range.
"""

# 1. Load the detector in a temporary project directory
import io
import json
import unittest
from contextlib import chdir
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from shutil import copy2
from tempfile import TemporaryDirectory
from unittest.mock import mock_open, patch


ROOT = Path(__file__).resolve().parents[1]
MODULE = Path("modules/process_detection/process_detector.py")


class TestM01Probe(unittest.TestCase):
    def setUp(self):
        work = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(chdir(work))
        target = work / MODULE
        target.parent.mkdir(parents=True)
        copy2(ROOT / MODULE, target)
        spec = spec_from_file_location("m01_probe", target)
        self.detector = module_from_spec(spec)
        spec.loader.exec_module(self.detector)
        self.enterContext(patch("time.sleep"))
        self.enterContext(patch("platform.system", return_value="Linux"))
        self.enterContext(patch("os.getpid", return_value=1))

    # 2. Test the real numeric-path status parser
    def test_leader_and_thread_have_different_meanings(self):
        for tgid, expected in [(4, True), (2, False)]:
            data = b"Name:\tworker\xff\nTgid:\t%d\nPid:\t4\n" % tgid
            with self.subTest(tgid=tgid), patch("builtins.open", mock_open(read_data=data)) as f:
                self.assertIs(self.detector.is_process_leader(4), expected)
                f.assert_called_once_with("/proc/4/status", "rb")

    def test_malformed_or_mismatched_status_is_rejected(self):
        for data in (b"Pid: 4\n", b"Pid: 5\nTgid: 4\n", b"Pid: 4\nTgid: +4\n"):
            with self.subTest(data=data), patch("builtins.open", mock_open(read_data=data)):
                with self.assertRaises(ValueError):
                    self.detector.is_process_leader(4)

    def test_invalid_kernel_boundary_is_rejected(self):
        for raw in (b"0\n", b"-1", b"four", b"9999999999"):
            with self.subTest(raw=raw), patch("builtins.open", mock_open(read_data=raw)):
                with self.assertRaises(ValueError):
                    self.detector.read_pid_max()

    # 3. Synthetic host: 1 is the scanner, 2 is a thread, 3 is unused.
    # PID 4 may be reachable by direct lookup but absent from the lists.
    def scan(self, *, leaders=None, ticks=None, proc=None, ps=None,
             bounds=(5, 5, 5, 5), limit=None, enabled=True, expected_exit=0):
        if leaders is None:
            leaders = lambda pid: pid in (1, 4)
        if ticks is None:
            ticks = [2000] * 6
        if proc is None:
            proc = [({1: 1000}, [])] * 6
        if ps is None:
            ps = [{1}] * 3
        with (
            patch.object(self.detector, "read_pid_max", side_effect=bounds) as maximum,
            patch.object(self.detector, "is_process_leader", side_effect=leaders) as status,
            patch.object(self.detector, "get_start_ticks", side_effect=ticks),
            patch.object(self.detector, "get_proc_identities", side_effect=proc),
            patch.object(self.detector, "get_ps_processes", side_effect=ps),
        ):
            result = self.detector.main(probe=enabled, probe_limit=limit)
            self.assertEqual(result, expected_exit)
            if not enabled:
                maximum.assert_not_called()
                status.assert_not_called()
            self.lookups = [item.args[0] for item in status.call_args_list]
        return self.read_report()

    def read_report(self):
        files = list(Path("reports").glob("*.json"))
        self.assertEqual(len(files), 1)
        return json.loads(files[0].read_text(encoding="utf-8"))

    def test_default_scan_skips_direct_lookup(self):
        report = self.scan(enabled=False)
        self.assertEqual(report["scan_status"], "MATCH")
        self.assertNotIn("direct_probe", report)

    def test_pid_max_exclusive_and_three_discovery_sweeps(self):
        def status(pid):
            if pid == 3:
                raise FileNotFoundError
            return pid == 1

        report = self.scan(leaders=status)
        self.assertEqual(self.lookups, [1, 2, 3, 4] * 3)
        self.assertEqual(report["scan_status"], "MATCH")
        self.assertTrue(report["direct_probe"]["coverage_complete"])
        self.assertEqual(report["direct_probe"]["attempted"], 12)

    def test_direct_only_identity_seen_three_times_needs_review(self):
        report = self.scan()
        self.assertEqual(report["scan_status"], "REVIEW")
        self.assertEqual(self.lookups, [1, 2, 3, 4, 4, 4] * 3)
        self.assertEqual(report["summary"]["persistent_discrepancies"], 1)
        finding, = report["findings"]
        self.assertEqual((finding["pid"], finding["start_ticks"]), (4, 2000))
        self.assertEqual(finding["direct_only_occurrences"], 3)
        self.assertEqual(finding["listed_missing_ps_occurrences"], 0)
        for item in report["passes"]:
            self.assertEqual(item["direct_only"], [{"pid": 4, "start_ticks": 2000}])

    def test_short_range_cannot_claim_full_match(self):
        report = self.scan(limit=3)
        self.assertEqual(self.lookups, [1, 2, 3] * 3)
        self.assertEqual(report["scan_status"], "UNKNOWN")
        self.assertFalse(report["direct_probe"]["coverage_complete"])
        self.assertFalse(report["comparison_complete"])

    def test_partial_range_can_still_report_positive_evidence(self):
        report = self.scan(bounds=(10, 10, 10, 10), limit=4)
        self.assertEqual(report["scan_status"], "REVIEW")
        self.assertFalse(report["comparison_complete"])

    def test_pid_reuse_during_a_pass_is_uncertain(self):
        report = self.scan(ticks=[2000, 3000] * 3)
        self.assertEqual(report["scan_status"], "UNKNOWN")
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["uncertain_processes"], [4])

    def test_pid_reuse_across_passes_splits_evidence(self):
        report = self.scan(ticks=[2000, 2000, 3000, 3000, 3000, 3000])
        self.assertEqual(report["scan_status"], "UNKNOWN")
        self.assertEqual([f["occurrences"] for f in report["findings"]], [1, 2])

    def test_exit_after_discovery_cannot_become_a_finding(self):
        report = self.scan(ticks=[FileNotFoundError()] * 6)
        self.assertEqual(report["uncertain_processes"], [4])
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["scan_status"], "UNKNOWN")

    def test_seen_by_ps_is_not_direct_only(self):
        report = self.scan(ps=[{1, 4}] * 3)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["uncertain_processes"], [4])
        self.assertEqual(report["passes"][0]["only_in_ps"], [4])

    def test_listed_but_unreadable_is_not_direct_only(self):
        issue = {"pid": 4, "reason": "Permission denied"}
        report = self.scan(proc=[({1: 1000}, [issue])] * 6)
        self.assertEqual(report["scan_status"], "UNKNOWN")
        self.assertEqual(report["findings"], [])

    def test_two_kinds_of_omission_are_not_pooled(self):
        absent = ({1: 1000}, [])
        listed = ({1: 1000, 4: 2000}, [])
        report = self.scan(proc=[absent, absent] + [listed] * 4)
        finding, = report["findings"]
        self.assertEqual(finding["direct_only_occurrences"], 1)
        self.assertEqual(finding["listed_missing_ps_occurrences"], 2)
        self.assertEqual(report["scan_status"], "UNKNOWN")

    # 4. Coverage and error reporting
    def test_permission_denied_is_recorded(self):
        def status(pid):
            if pid == 4:
                raise PermissionError("Denied")
            return pid == 1

        report = self.scan(leaders=status)
        self.assertEqual(report["scan_status"], "UNKNOWN")
        self.assertEqual(report["errors"][0]["pid"], 4)
        self.assertEqual(report["direct_probe"]["read_issues"], 3)
        self.assertFalse(report["comparison_complete"])

    def test_missing_scanner_is_a_collection_failure(self):
        report = self.scan(leaders=lambda pid: False, expected_exit=1)
        self.assertEqual(report["scan_status"], "ERROR")
        self.assertFalse(report["direct_probe"]["coverage_complete"])

    def test_pid_max_change_removes_full_coverage(self):
        report = self.scan(bounds=(5, 5, 5, 6), leaders=lambda pid: pid == 1)
        self.assertEqual(report["scan_status"], "UNKNOWN")
        self.assertFalse(report["comparison_complete"])

    def test_unexpected_io_error_is_reported(self):
        report = self.scan(leaders=OSError("Read failure"), expected_exit=1)
        self.assertEqual(report["scan_status"], "ERROR")
        self.assertEqual(report["summary"]["completed_passes"], 0)
        self.assertIn("Read failure", report["errors"][0]["reason"])

    def test_repeated_access_failures_stop_early(self):
        with patch.object(self.detector, "MAX_PROBE_ISSUES", 2):
            report = self.scan(leaders=PermissionError("Denied"), expected_exit=1)
        self.assertEqual(report["scan_status"], "ERROR")
        self.assertEqual(report["direct_probe"]["attempted"], 2)
        self.assertEqual(report["direct_probe"]["read_issues"], 2)

    # 5. Discovery timing. PID 1 is the scanner and starts every sweep.
    @staticmethod
    def scripted_leaders(*passes):
        """Control PID 4 independently for each pass, including direct rechecks."""
        number = -1

        def status(pid):
            nonlocal number
            if pid == 1:
                number += 1
                return True
            if pid != 4:
                return False
            event = passes[number]
            if isinstance(event, Exception):
                raise event
            return event

        return status

    def test_late_pid_is_seen_on_passes_two_and_three(self):
        # The old one-sweep implementation incorrectly returned MATCH.
        report = self.scan(leaders=self.scripted_leaders(False, True, True))
        self.assertEqual(report["scan_status"], "UNKNOWN")
        self.assertFalse(report["comparison_complete"])
        self.assertEqual(report["summary"]["persistent_discrepancies"], 0)
        self.assertEqual(report["summary"]["temporary_discrepancies"], 1)
        finding, = report["findings"]
        self.assertEqual((finding["pid"], finding["start_ticks"]), (4, 2000))
        self.assertEqual(finding["direct_only_occurrences"], 2)
        self.assertEqual([bool(r["direct_only"]) for r in report["passes"]],
                         [False, True, True])

    def test_pid_first_seen_on_last_pass(self):
        report = self.scan(leaders=self.scripted_leaders(False, False, True))
        self.assertEqual(report["scan_status"], "UNKNOWN")
        self.assertEqual(report["findings"][0]["direct_only_occurrences"], 1)
        self.assertTrue(report["direct_probe"]["coverage_complete"])
        self.assertFalse(report["comparison_complete"])

    def test_candidate_set_is_rebuilt_when_pid_exits(self):
        report = self.scan(leaders=self.scripted_leaders(True, False, False))
        self.assertEqual(report["scan_status"], "UNKNOWN")
        self.assertEqual(report["findings"][0]["occurrences"], 1)
        self.assertEqual(self.lookups, [1, 2, 3, 4, 4, 4] + [1, 2, 3, 4] * 2)
        self.assertEqual(report["uncertain_processes"], [])

    def test_short_sweeps_keep_per_pass_counts(self):
        report = self.scan(limit=3)
        probe = report["direct_probe"]
        self.assertEqual(probe["coverage_scope"], "sampled_pid_ranges")
        self.assertEqual(probe["attempted"], 9)
        self.assertEqual(probe["leaders_found"], 3)
        self.assertFalse(probe["coverage_complete"])
        self.assertEqual([s["pass_number"] for s in probe["sweeps"]], [1, 2, 3])
        for sweep in probe["sweeps"]:
            self.assertTrue(sweep["completed"])
            self.assertEqual(sweep["last_pid"], 3)
            self.assertEqual(sweep["attempted"], 3)

    def test_middle_pass_permission_issue_is_retained(self):
        report = self.scan(leaders=self.scripted_leaders(False, PermissionError("Denied"), False))
        self.assertEqual(report["scan_status"], "UNKNOWN")
        self.assertFalse(report["direct_probe"]["coverage_complete"])
        self.assertEqual(report["errors"][0]["stage"], "2:discovery")
        sweeps = report["direct_probe"]["sweeps"]
        self.assertEqual([s["read_issues"] for s in sweeps], [0, 1, 0])

    def test_pid_max_change_then_restore_is_incomplete(self):
        report = self.scan(bounds=(5, 7, 5, 5), leaders=lambda pid: pid == 1)
        self.assertEqual(report["scan_status"], "UNKNOWN")
        self.assertEqual(report["direct_probe"]["attempted"], 14)
        self.assertFalse(report["direct_probe"]["coverage_complete"])
        self.assertIn("pid_max changed", report["errors"][0]["reason"])

    def test_later_discovery_error_keeps_completed_pass(self):
        report = self.scan(leaders=self.scripted_leaders(True, OSError("I/O"), False),
                           expected_exit=1)
        self.assertEqual(report["scan_status"], "ERROR")
        self.assertEqual(report["summary"]["completed_passes"], 1)
        self.assertEqual(report["findings"][0]["direct_only_occurrences"], 1)
        self.assertEqual(report["passes"][-1]["stage"], "discovery")
        self.assertEqual(report["direct_probe"]["attempted"], 8)
        self.assertFalse(report["direct_probe"]["sweeps"][-1]["completed"])
        self.assertFalse(report["direct_probe"]["coverage_complete"])

    def test_error_budget_applies_across_sweeps(self):
        denied = PermissionError("Denied")
        with patch.object(self.detector, "MAX_PROBE_ISSUES", 2):
            report = self.scan(leaders=self.scripted_leaders(denied, denied, True),
                               expected_exit=1)
        self.assertEqual(report["scan_status"], "ERROR")
        self.assertEqual(report["direct_probe"]["read_issues"], 2)
        self.assertEqual(report["summary"]["completed_passes"], 1)
        self.assertEqual(len(report["direct_probe"]["sweeps"]), 2)

    # 6. Viva demonstration with entirely synthetic process observations
    def test_direct_pid_202_end_to_end(self):
        # Simulated procfs and ps both list the scanner. PID 202 also has
        # readable files in the synthetic data. No live process is changed.
        records = {"/proc/sys/kernel/pid_max": b"203\n"}
        for pid, ticks in [(1, 1000), (202, 2000)]:
            records[f"/proc/{pid}/status"] = f"Tgid: {pid}\nPid: {pid}\n".encode()
            records[f"/proc/{pid}/stat"] = (
                f"{pid} (demo) S " + "0 " * 18 + f"{ticks} 0\n"
            ).encode()

        def fake_open(path, mode):
            self.assertEqual(mode, "rb")
            if path not in records:
                raise FileNotFoundError(path)
            return io.BytesIO(records[path])

        with (
            patch("os.listdir", return_value=["1", "self", "sys"]),
            patch.object(self.detector, "open", fake_open, create=True),
            patch("subprocess.Popen") as popen,
        ):
            helper = popen.return_value.__enter__.return_value
            helper.pid = 9
            helper.returncode = 0
            helper.communicate.return_value = ("  1\n  9\n", "")
            self.assertEqual(self.detector.main(probe=True), 0)

        report = self.read_report()
        self.assertEqual(report["scan_status"], "REVIEW")
        self.assertTrue(report["comparison_complete"])
        self.assertEqual(report["direct_probe"]["attempted"], 606)
        finding, = report["findings"]
        self.assertEqual((finding["pid"], finding["start_ticks"]), (202, 2000))
        self.assertEqual(finding["direct_only_occurrences"], 3)
        self.assertEqual(finding["listed_missing_ps_occurrences"], 0)


if __name__ == "__main__":
    unittest.main()
