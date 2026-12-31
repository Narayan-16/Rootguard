import subprocess
import unittest
from unittest.mock import patch

from modules.syscall_inspection import vm_preflight as preflight


class PreflightTests(unittest.TestCase):
    def environment(self, system="Linux", os_id="centos"):
        return {
            "environment": {
                "system": system, "os_id": os_id,
                "kernel_release": "6.12.0-267.el10.x86_64",
            },
            "errors": [], "live_status": "UNSUPPORTED",
            "live_comparison_performed": False,
        }

    @patch.object(preflight, "_query_rpm")
    @patch.object(preflight, "collect_environment")
    def test_rpm_metadata_never_establishes_integrity(self, env, rpm):
        env.return_value = self.environment()
        rpm.side_effect = [
            ("kernel-core-6.12.0-267.el10.x86_64", None),
            ("kernel-6.12.0-267.el10.src.rpm", None),
        ]
        result = preflight.collect_preflight()
        self.assertEqual(result["build_metadata"]["source_rpm"],
                         "kernel-6.12.0-267.el10.src.rpm")
        self.assertEqual(result["live_status"], "UNSUPPORTED")
        self.assertFalse(result["live_comparison_performed"])
        self.assertFalse(result["exact_build_verified"])
        self.assertFalse(result["native_abi_verified"])
        self.assertEqual(result["table_role"], "UNKNOWN")
        self.assertEqual(rpm.call_count, 2)
        self.assertEqual(rpm.call_args_list[0].args[0][-1],
                         "/boot/vmlinuz-6.12.0-267.el10.x86_64")

    @patch.object(preflight, "_query_rpm", return_value=(None, "unavailable"))
    @patch.object(preflight, "collect_environment")
    def test_missing_metadata_is_explicit(self, env, rpm):
        env.return_value = self.environment()
        result = preflight.collect_preflight()
        self.assertIsNone(result["build_metadata"]["boot_image_rpm"])
        self.assertIsNone(result["build_metadata"]["source_rpm"])
        self.assertEqual(len(result["errors"]), 2)

    @patch.object(preflight, "_query_rpm")
    @patch.object(preflight, "collect_environment")
    def test_other_distributions_and_non_linux_skip_rpm(self, env, rpm):
        for system, os_id in [("Linux", "debian"), ("Windows", None)]:
            with self.subTest(system=system):
                env.return_value = self.environment(system, os_id)
                self.assertEqual(preflight.collect_preflight()["live_status"], "UNSUPPORTED")
        rpm.assert_not_called()

    @patch.object(preflight.subprocess, "run")
    def test_query_returns_only_unique_success(self, run):
        for code, output in [(1, "value"), (0, ""), (0, "(none)"), (0, "a\nb")]:
            with self.subTest(code=code, output=output):
                run.return_value = subprocess.CompletedProcess([], code, output, "")
                self.assertIsNone(preflight._query_rpm(["-q"])[0])
        run.return_value = subprocess.CompletedProcess([], 0, "value\n", "")
        self.assertEqual(preflight._query_rpm(["-q"]), ("value", None))
        self.assertTrue(run.call_args.kwargs["capture_output"])

    @patch.object(preflight.subprocess, "run")
    def test_query_errors_are_handled(self, run):
        for error in [FileNotFoundError(), OSError(), subprocess.TimeoutExpired("rpm", 10)]:
            with self.subTest(error=type(error).__name__):
                run.side_effect = error
                value, message = preflight._query_rpm(["-q"])
                self.assertIsNone(value)
                self.assertTrue(message)


if __name__ == "__main__":
    unittest.main()
