"""M01 v0.4 Section 2. The public scan() interface and the standalone CLI.

Run python3 -B -m unittest discover -s tests -p 'test_m01_scan.py' -bv
from the repository root. Process observations here are synthetic.
"""

# 1. Import the same entry point used by the team scanner
import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

from modules.process_detection import process_detector as detector
from modules.process_detection import scan


class TestM01Scan(unittest.TestCase):
    # 2. Provide a repeatable Linux view and block all standalone reports.
    def setUp(self):
        self.system = self.enterContext(patch("platform.system", return_value="Linux"))
        self.enterContext(patch.object(detector, "SCAN_INTERVAL", 0))
        self.enterContext(patch("os.getpid", return_value=1))
        self.proc = self.enterContext(patch.object(
            detector, "get_proc_identities", return_value=({1: 100, 4: 200}, [])
        ))
        self.ps = self.enterContext(patch.object(
            detector, "get_ps_processes", return_value={1, 4}
        ))
        self.max_pid = self.enterContext(patch.object(detector, "read_pid_max", return_value=5))
        self.enterContext(patch.object(
            detector, "is_process_leader", side_effect=lambda pid: pid in {1, 4}
        ))
        self.enterContext(patch.object(detector, "get_start_ticks", return_value=200))
        self.save = self.enterContext(patch.object(detector, "save_report"))

    def result(self, **options):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            result = scan(**options)
        self.assertEqual((out.getvalue(), err.getvalue()), ("", ""))
        self.save.assert_not_called()
        self.assertEqual(json.loads(json.dumps(result, allow_nan=False)), result)
        self.assertEqual(result["module_id"], "M01")
        return result

    # 3. Test imports, result shape and ordinary execution
    def test_package_import_is_quiet(self):
        source = (
            "from unittest.mock import patch\n"
            "with patch('subprocess.Popen') as child, patch('pathlib.Path.mkdir') as mkdir:\n"
            "    from modules.process_detection import scan\n"
            "    child.assert_not_called()\n"
            "    mkdir.assert_not_called()\n"
            "    assert callable(scan)\n"
        )
        run = subprocess.run(
            [sys.executable, "-B", "-c", source], cwd=ROOT,
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual((run.stdout, run.stderr), ("", ""))

    def test_zero_argument_contract(self):
        with patch("time.perf_counter", side_effect=[2.0, 3.125]):
            result = self.result()
        self.assertEqual(set(result), {
            "module_id", "module_name", "timestamp", "status", "findings", "evidence",
            "execution_time_seconds", "errors", "comparison_complete",
        })
        self.assertEqual(result["module_name"], "Process List Discrepancy Detection")
        self.assertEqual(datetime.fromisoformat(result["timestamp"]).utcoffset(), timedelta(0))
        self.assertEqual(result["execution_time_seconds"], 1.125)
        self.assertEqual(result["status"], "MATCH")
        self.assertIs(result["comparison_complete"], True)
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["findings"], [])
        evidence = result["evidence"]
        self.assertEqual(evidence["summary"]["completed_passes"], 3)
        self.assertEqual(len(evidence["passes"]), 3)
        self.assertFalse(evidence["direct_probe_requested"])
        self.assertNotIn("direct_probe", evidence)
        self.max_pid.assert_not_called()
        self.assertEqual((self.proc.call_count, self.ps.call_count), (6, 3))

    def test_caller_output_is_preserved(self):
        stream = io.StringIO()

        def other_module(**kwargs):
            print("From another module")
            return {1, 4}

        self.ps.side_effect = other_module
        with redirect_stdout(stream):
            scan()
        self.assertEqual(stream.getvalue(), "From another module\n" * 3)

    def test_independent_calls_have_fresh_evidence(self):
        first = self.result()
        first["evidence"]["passes"].clear()
        first["findings"].append({"pid": 9})
        second = self.result()
        self.assertEqual(second["findings"], [])
        self.assertEqual(len(second["evidence"]["passes"]), 3)

    # 4. Keep findings, uncertainty and collection failures separate
    def test_review_with_incomplete_evidence(self):
        issue = {"pid": 8, "reason": "Permission denied"}
        self.proc.side_effect = [({1: 100, 4: 200}, [issue])] + [self.proc.return_value] * 5
        self.ps.return_value = {1}
        result = self.result()
        self.assertEqual(result["status"], "REVIEW")
        self.assertFalse(result["comparison_complete"])
        self.assertEqual(result["errors"], [issue])
        self.assertEqual(result["findings"], [
            {"pid": 4, "start_ticks": 200, "occurrences": 3, "status": "REVIEW"}
        ])

    def test_temporary_omission_is_unknown(self):
        self.ps.side_effect = [{1, 4}, {1}, {1, 4}]
        result = self.result()
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertFalse(result["comparison_complete"])
        self.assertEqual(result["findings"][0]["occurrences"], 1)

    def test_uncertain_pid_is_preserved(self):
        self.ps.return_value = {1, 4, 5}
        result = self.result()
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["evidence"]["uncertain_processes"], [5])

    def test_failed_pass_keeps_m01_identity(self):
        self.ps.side_effect = [{1}, RuntimeError("ps timed out")]
        result = self.result()
        self.assertEqual(result["status"], "ERROR")
        self.assertFalse(result["comparison_complete"])
        self.assertEqual(result["evidence"]["summary"]["completed_passes"], 1)
        self.assertEqual(result["evidence"]["passes"][-1]["stage"], "ps")
        self.assertEqual(result["errors"][-1]["reason"], "ps timed out")
        self.assertEqual(result["findings"][0]["status"], "UNKNOWN")

    def test_unsupported_platform(self):
        self.system.return_value = "Windows"
        result = self.result()
        self.assertEqual(result["status"], "UNSUPPORTED")
        self.assertFalse(result["comparison_complete"])
        self.assertFalse(result["evidence"]["passes"])
        self.proc.assert_not_called()
        self.ps.assert_not_called()
        self.max_pid.assert_not_called()

    # 5. Check direct sweeps, input validation and CLI compatibility
    def test_direct_scan_exposes_three_sweeps(self):
        self.proc.return_value = ({1: 100}, [])
        self.ps.return_value = {1}
        result = self.result(probe=True)
        self.assertEqual(result["status"], "REVIEW")
        self.assertTrue(result["comparison_complete"])
        self.assertEqual(result["findings"][0]["direct_only_occurrences"], 3)
        direct = result["evidence"]["direct_probe"]
        self.assertTrue(direct["coverage_complete"])
        self.assertEqual(direct["attempted"], 12)
        self.assertEqual(len(direct["sweeps"]), 3)

    def test_partial_range_prevents_match(self):
        result = self.result(probe=True, probe_limit=2)
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertFalse(result["comparison_complete"])
        direct = result["evidence"]["direct_probe"]
        self.assertFalse(direct["coverage_complete"])
        self.assertEqual(direct["attempted"], 6)

    def test_invalid_options_skip_collection(self):
        with self.assertRaises(TypeError):
            scan(probe="false")
        with self.assertRaises(ValueError):
            scan(probe_limit=10)
        for bad in (0, -1, True, 1.1, "2"):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                scan(probe=True, probe_limit=bad)
        self.proc.assert_not_called()
        self.ps.assert_not_called()
        self.max_pid.assert_not_called()
        self.save.assert_not_called()

    def test_cli_and_api_agree(self):
        self.ps.return_value = {1}
        result = self.result()
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(detector.main(), 0)
        self.save.assert_called_once()
        report = self.save.call_args.args[0]
        self.assertIn("[REVIEW]", output.getvalue())
        self.assertEqual(report["scan_status"], result["status"])
        for key in ("comparison_complete", "findings", "errors"):
            self.assertEqual(report[key], result[key])
        for key in ("summary", "uncertain_processes", "passes"):
            self.assertEqual(report[key], result["evidence"][key])


if __name__ == "__main__":
    unittest.main()
