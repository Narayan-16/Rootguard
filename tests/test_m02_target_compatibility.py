import subprocess
import unittest
from unittest.mock import patch

from modules.syscall_inspection import target_compatibility as target
from modules.syscall_inspection import ubuntu_inventory as ubuntu
from modules.syscall_inspection import vm_preflight as preflight


class TargetTests(unittest.TestCase):
    def sample(self, distro="centos", version="10"):
        return {
            "environment": {
                "system": "Linux", "os_id": distro, "os_version": version,
                "architecture": "x86_64", "kernel_release": "fixture-release",
            },
            "build_metadata": {
                "python_process_bits": 64, "kernel_version": "fixture-version",
                "boot_image_rpm": "fixture-image", "source_rpm": "fixture-source",
            },
            "errors": [],
        }

    def test_metadata_complete_is_candidate_not_live_support(self):
        result = target.assess_target(self.sample())
        self.assertEqual(result["target_status"], "CANDIDATE")
        self.assertEqual(result["live_status"], "UNSUPPORTED")
        self.assertFalse(result["live_comparison_performed"])
        self.assertTrue(result["remaining_gates"])

    def test_missing_or_failed_metadata(self):
        for key in ("source_rpm", "kernel_version"):
            with self.subTest(key=key):
                report = self.sample()
                report["build_metadata"][key] = None
                self.assertEqual(target.assess_target(report)["target_status"],
                                 "METADATA_INCOMPLETE")
        report = self.sample()
        report["errors"].append("fixture query error")
        self.assertEqual(target.assess_target(report)["target_status"], "METADATA_INCOMPLETE")

    def test_unsupported_profiles(self):
        for distro, version in [("kali", "2026"), ("centos", "9"), ("ubuntu", "22.04")]:
            with self.subTest(distro=distro):
                self.assertEqual(target.assess_target(self.sample(distro, version))["target_status"],
                                 "OUTSIDE_TARGET")

    def test_architecture_and_process_width(self):
        for key, value in [("architecture", "aarch64"), ("system", "Windows")]:
            report = self.sample()
            report["environment"][key] = value
            self.assertEqual(target.assess_target(report)["target_status"], "OUTSIDE_TARGET")
        report = self.sample()
        report["build_metadata"]["python_process_bits"] = 32
        self.assertEqual(target.assess_target(report)["target_status"], "OUTSIDE_TARGET")

    def test_ubuntu_needs_ubuntu_fields(self):
        report = self.sample("ubuntu", "24.04")
        self.assertEqual(target.assess_target(report)["target_status"], "METADATA_INCOMPLETE")
        report["build_metadata"].update({
            "boot_image_package": "fixture-image", "boot_image_version": "fixture-ver",
            "boot_image_source_package": "fixture-source", "boot_image_source_version": "fixture-ver",
        })
        self.assertEqual(target.assess_target(report)["target_status"], "CANDIDATE")

    @patch.object(ubuntu, "collect_ubuntu_packages")
    @patch.object(preflight, "collect_environment")
    def test_ubuntu_preflight_integration(self, collect, packages):
        collect.return_value = self.sample("ubuntu", "24.04")
        packages.return_value = ({"boot_image_package": "fixture"}, [])
        result = preflight.collect_preflight()
        self.assertEqual(result["build_metadata"]["boot_image_package"], "fixture")
        self.assertFalse(result["exact_build_verified"])
        packages.assert_called_once_with("fixture-release")


class UbuntuInventoryTests(unittest.TestCase):
    release = "6.8.0-123-generic"
    package = "linux-image-6.8.0-123-generic"
    image = "/boot/vmlinuz-6.8.0-123-generic"

    @patch.object(ubuntu, "_query")
    def test_installed_package(self, query):
        query.side_effect = [
            f"{self.package}: {self.image}",
            "install ok installed\t6.8.0-123.123\tlinux-signed\t6.8.0-123.123",
        ]
        result, errors = ubuntu.collect_ubuntu_packages(self.release)
        self.assertFalse(errors)
        self.assertEqual(result["boot_image_package"], self.package)
        self.assertEqual(result["boot_image_source_package"], "linux-signed")
        self.assertEqual(query.call_args_list[0].args[0], ["-S", "--", self.image])

    @patch.object(ubuntu, "_query")
    def test_unavailable_or_ambiguous_owner(self, query):
        for owner in [None, "other: " + self.image, f"{self.package}, other: {self.image}"]:
            query.return_value = owner
            data, errors = ubuntu.collect_ubuntu_packages(self.release)
            self.assertIsNone(data["boot_image_package"])
            self.assertTrue(errors)

    @patch.object(ubuntu, "_query")
    def test_uninstalled_or_invalid_metadata(self, query):
        for fields in [None, "deinstall ok config-files\t1\tlinux\t1",
                       "install ok installed\t1\tlinux"]:
            query.side_effect = [f"{self.package}: {self.image}", fields]
            data, errors = ubuntu.collect_ubuntu_packages(self.release)
            self.assertIsNone(data["boot_image_version"])
            self.assertTrue(errors)

    @patch.object(ubuntu, "_query")
    def test_reject_query_pattern(self, query):
        data, errors = ubuntu.collect_ubuntu_packages("*")
        self.assertTrue(errors)
        self.assertIsNone(data["boot_image_package"])
        query.assert_not_called()

    @patch.object(ubuntu.subprocess, "run")
    def test_query_failure_and_timeout(self, run):
        for result in [subprocess.CompletedProcess([], 1, "value"),
                       subprocess.CompletedProcess([], 0, "a\nb")]:
            run.return_value = result
            self.assertIsNone(ubuntu._query(["-S"]))
        run.side_effect = subprocess.TimeoutExpired("dpkg-query", 10)
        self.assertIsNone(ubuntu._query(["-S"]))


if __name__ == "__main__":
    unittest.main()
