"""Extra M01 regression tests. Run from the repository root in Ubuntu.

python3 -B -m unittest discover -s tests -p 'test_*.py' -bv
"""

# 1. LOAD AN ISOLATED COPY FOR EACH TEST
import io
import json
import unittest
from contextlib import chdir, redirect_stdout
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from shutil import copy2
from tempfile import TemporaryDirectory
from unittest.mock import mock_open, patch


ROOT = Path(__file__).resolve().parents[1]
MODULE = Path("modules/process_detection/process_detector.py")


class TestM01Review(unittest.TestCase):
    def setUp(self):
        work = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(chdir(work))
        target = work / MODULE
        target.parent.mkdir(parents=True)
        copy2(ROOT / MODULE, target)
        spec = spec_from_file_location("m01_review", target)
        self.detector = module_from_spec(spec)
        spec.loader.exec_module(self.detector)
        self.enterContext(patch("time.sleep"))
        self.enterContext(patch("platform.system", return_value="Linux"))

    def read_report(self):
        files = list(Path("reports").glob("*.json"))
        self.assertEqual(len(files), 1)
        return json.loads(files[0].read_text(encoding="utf-8"))

    # 2. TEST THE PS PARSER WITHOUT LAUNCHING A COMMAND
    def ps_snapshot(self, output, code=0, stderr=""):
        with patch("subprocess.Popen") as popen, patch("os.getpid", return_value=101):
            helper = popen.return_value.__enter__.return_value
            helper.pid = 999
            helper.returncode = code
            helper.communicate.return_value = (output, stderr)
            return self.detector.get_ps_processes()

    def test_excludes_only_helper(self):
        self.assertEqual(self.ps_snapshot(" 101\n 202\n 999\n"), {101, 202})

    def test_rejects_malformed_and_duplicate_pids(self):
        for value in ("2_02", "+202", "0", "-1", "101", "２", "202 303", "PID", ""):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.ps_snapshot(f"101\n{value}\n999\n")

    def test_rejects_missing_helper_or_scanner(self):
        for output in ("101\n", "999\n", "202\n999\n", ""):
            with self.subTest(output=output), self.assertRaises(RuntimeError):
                self.ps_snapshot(output)

    def test_nonzero_exit_or_diagnostic_invalidates_ps(self):
        for code, stderr in [(1, ""), (0, "incomplete observation")]:
            with self.subTest(code=code), self.assertRaises(RuntimeError):
                self.ps_snapshot("101\n999\n", code, stderr)

    # 3. CHECK /PROC RECORDS
    def test_rejects_mismatched_or_incomplete_stat(self):
        tail = b" S " + b"0 " * 18 + b"4000 0\n"
        for data in (b"777 (other)" + tail, b"101 bad)" + tail, b"101 (app) S 0", b""):
            with self.subTest(data=data), patch("builtins.open", mock_open(read_data=data)):
                with self.assertRaises(ValueError):
                    self.detector.get_start_ticks(101)

    def test_start_ticks_must_be_unsigned_decimal(self):
        for ticks in (b"-1", b"+2", b"3_00", b"0", b"123"):
            data = b"101 (app) S " + b"0 " * 18 + ticks + b" 0\n"
            with self.subTest(ticks=ticks), patch("builtins.open", mock_open(read_data=data)):
                if ticks.isdigit():
                    self.assertEqual(self.detector.get_start_ticks(101), int(ticks))
                else:
                    with self.assertRaises(ValueError):
                        self.detector.get_start_ticks(101)

    # 4. VERIFY FAILURE REPORTS AND PARTIAL EVIDENCE
    def test_missing_scanner_in_proc_stops_the_scan(self):
        with patch("os.listdir", return_value=["self"]), patch.object(
            self.detector, "get_ps_processes"
        ) as ps:
            self.assertEqual(self.detector.main(), 1)
        ps.assert_not_called()
        report = self.read_report()
        self.assertEqual(report["scan_status"], "ERROR")
        self.assertFalse(report["comparison_complete"])
        self.assertEqual(report["passes"][0]["stage"], "proc_before")
        self.assertEqual(report["summary"]["completed_passes"], 0)

    def test_malformed_ps_cannot_produce_a_match(self):
        with (
            patch.object(self.detector, "get_proc_identities", return_value=({101: 5, 202: 7}, [])),
            patch("os.getpid", return_value=101),
            patch("subprocess.Popen") as popen,
        ):
            helper = popen.return_value.__enter__.return_value
            helper.pid = 999
            helper.returncode = 0
            helper.communicate.return_value = ("101\n2_02\n999\n", "")
            self.assertEqual(self.detector.main(), 1)
        report = self.read_report()
        self.assertEqual(report["scan_status"], "ERROR")
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["passes"][0]["stage"], "ps")

    def test_failure_on_pass_two_keeps_earlier_observations(self):
        snapshot = ({101: 1000, 202: 2000}, [])
        with (
            patch.object(self.detector, "get_proc_identities", return_value=snapshot),
            patch.object(self.detector, "get_ps_processes", side_effect=[
                {101}, RuntimeError("ps timed out"),
            ]),
        ):
            self.assertEqual(self.detector.main(), 1)
        report = self.read_report()
        self.assertEqual(report["scan_status"], "ERROR")
        self.assertFalse(report["comparison_complete"])
        self.assertEqual(report["summary"]["completed_passes"], 1)
        self.assertEqual(report["summary"]["total_passes"], 3)
        self.assertEqual(report["summary"]["persistent_discrepancies"], 0)
        self.assertEqual(report["findings"][0]["occurrences"], 1)
        self.assertEqual(report["findings"][0]["status"], "UNKNOWN")
        self.assertEqual(report["passes"][1]["stage"], "ps")
        self.assertIn("ps timed out", report["errors"][-1]["reason"])

    def test_unreadable_pid_is_not_reported_as_new(self):
        issue = {"pid": 505, "reason": "Permission denied"}
        first = ({101: 1000}, [issue])
        ok = ({101: 1000, 505: 5000}, [])
        with (
            patch.object(self.detector, "get_proc_identities", side_effect=[first] + [ok] * 5),
            patch.object(self.detector, "get_ps_processes", return_value={101, 505}),
        ):
            self.assertEqual(self.detector.main(), 0)
        report = self.read_report()
        self.assertEqual(report["scan_status"], "UNKNOWN")
        self.assertEqual(report["passes"][0]["new_pids"], [])
        self.assertEqual(report["passes"][0]["unreadable_pids"], [505])
        self.assertEqual(report["uncertain_processes"], [505])

    def test_review_and_incomplete_coverage_can_coexist(self):
        issue = {"pid": 505, "reason": "Permission denied"}
        ok = ({101: 1000, 202: 2000}, [])
        first = (ok[0], [issue])
        with (
            patch.object(self.detector, "get_proc_identities", side_effect=[first] + [ok] * 5),
            patch.object(self.detector, "get_ps_processes", return_value={101}),
            redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(self.detector.main(), 0)
        report = self.read_report()
        self.assertEqual(report["scan_status"], "REVIEW")
        self.assertFalse(report["comparison_complete"])
        self.assertEqual(report["findings"][0]["pid"], 202)
        self.assertEqual(report["errors"], [issue])
        self.assertIn("[REVIEW]", output.getvalue())
        self.assertNotIn("[UNKNOWN]", output.getvalue())

    def test_unsupported_system_skips_both_collectors(self):
        with (
            patch("platform.system", return_value="Windows"),
            patch.object(self.detector, "get_proc_identities") as proc,
            patch.object(self.detector, "get_ps_processes") as ps,
        ):
            self.assertEqual(self.detector.main(), 1)
        proc.assert_not_called()
        ps.assert_not_called()
        report = self.read_report()
        self.assertEqual(report["scan_status"], "UNSUPPORTED")
        self.assertEqual(report["summary"]["completed_passes"], 0)
        self.assertFalse(report["comparison_complete"])

    # 5. A FAILED WRITE MUST NEVER LOOK LIKE A COMPLETE JSON REPORT
    def test_interrupted_write_cleans_up_temporary_file(self):
        def interrupt(report, file, **kwargs):
            file.write('{"partial"')
            raise OSError("simulated disk full")

        with (
            patch.object(self.detector, "get_proc_identities", return_value=({101: 1000}, [])),
            patch.object(self.detector, "get_ps_processes", return_value={101}),
            patch("json.dump", side_effect=interrupt),
            redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(self.detector.main(), 1)
        self.assertEqual(list(Path("reports").iterdir()), [])
        self.assertIn("[ERROR]", output.getvalue())
        self.assertNotIn("[MATCH]", output.getvalue())


if __name__ == "__main__":
    unittest.main()
