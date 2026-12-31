"""M02 task 3.6: target candidate assessment (never live integrity approval)."""

import json

from .vm_preflight import collect_preflight


TARGETS = {
    ("centos", "10"): ("boot_image_rpm", "source_rpm"),
    ("ubuntu", "24.04"): (
        "boot_image_package", "boot_image_version",
        "boot_image_source_package", "boot_image_source_version",
    ),
}


def assess_target(report: dict) -> dict:
    """Classify a preflight report; metadata completeness is not attestation."""
    env = report["environment"]
    build = report["build_metadata"]
    target = (env.get("os_id"), env.get("os_version"))
    required = TARGETS.get(target)
    reasons = []
    if env.get("system") != "Linux":
        reasons.append("Linux required")
    if required is None:
        reasons.append("Not a selected target distribution/version")
    if env.get("architecture") != "x86_64" or build.get("python_process_bits") != 64:
        reasons.append("Selected lab profile requires x86_64 and 64-bit Python")
    if reasons:
        status = "OUTSIDE_TARGET"
    else:
        missing = [key for key in ("kernel_release",) if not env.get(key)]
        missing += [key for key in ("kernel_version", *required) if not build.get(key)]
        reasons.extend(f"Missing metadata: {key}" for key in missing)
        reasons.extend(report.get("errors", []))
        status = "METADATA_INCOMPLETE" if reasons else "CANDIDATE"
    return {
        "target_status": status,
        "target_reasons": reasons,
        "preflight": report,
        "remaining_gates": [
            "Exact running build provenance",
            "Native syscall ABI and distribution source review",
            "Table role review",
            "Authorized read-only evidence and independent trusted reference",
            "Live validation",
        ],
        "live_status": "UNSUPPORTED",
        "live_comparison_performed": False,
    }


def main() -> None:
    print(json.dumps(assess_target(collect_preflight()), indent=2))


if __name__ == "__main__":
    main()
