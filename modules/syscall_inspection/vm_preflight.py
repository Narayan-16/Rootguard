"""Read-only target build inventory. This is not an integrity scan."""

import json
import platform
import struct
import subprocess

from .compatibility import collect_environment


def _query_rpm(argv: list[str]) -> tuple[str | None, str | None]:
    try:
        result = subprocess.run(
            ["rpm", *argv], capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=10, check=False,
        )
    except FileNotFoundError:
        return None, "RPM command unavailable"
    except (OSError, subprocess.TimeoutExpired):
        return None, "RPM query could not complete"
    value = result.stdout.strip()
    if result.returncode or not value or "\n" in value or value == "(none)":
        return None, "RPM query returned no unique value"
    return value, None


def collect_preflight() -> dict:
    report = collect_environment()
    env = report["environment"]
    report["evidence_type"] = "environment_metadata_only"
    report["build_metadata"] = {
        "kernel_version": None,
        "python_process_bits": struct.calcsize("P") * 8,
        "boot_image_rpm": None,
        "source_rpm": None,
    }
    report["exact_build_verified"] = False
    report["native_abi_verified"] = False
    report["table_role"] = "UNKNOWN"
    if env["system"] != "Linux":
        return report

    metadata = report["build_metadata"]
    metadata["kernel_version"] = platform.version()
    if env["os_id"] == "ubuntu":
        from .ubuntu_inventory import collect_ubuntu_packages
        ubuntu, errors = collect_ubuntu_packages(env["kernel_release"])
        metadata.update(ubuntu)
        report["errors"].extend(errors)
        return report
    if env["os_id"] not in {"centos", "rhel", "fedora", "rocky", "almalinux"}:
        report["errors"].append("RPM build inventory unavailable for this distribution")
        return report

    # Query only the package database. Never read the boot image or kernel memory.
    release = env["kernel_release"]
    image = f"/boot/vmlinuz-{release}"
    for key, query_format in (
        ("boot_image_rpm", "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}"),
        ("source_rpm", "%{SOURCERPM}"),
    ):
        value, error = _query_rpm(["-qf", "--qf", query_format + "\n", image])
        metadata[key] = value
        if error:
            report["errors"].append(f"{key}: {error}")
    return report


if __name__ == "__main__":
    print(json.dumps(collect_preflight(), indent=2))
