"""M02 preliminary environment inventory; no kernel memory inspection."""

import json
import platform


def collect_environment() -> dict:
    """Collect non-sensitive platform metadata without elevated privileges."""
    errors = []
    uname = platform.uname()
    os_id = None
    os_version = None
    if uname.system == "Linux":
        try:
            release = platform.freedesktop_os_release()
            os_id = release.get("ID") or None
            os_version = release.get("VERSION_ID") or None
        except OSError:
            errors.append("Operating system release metadata unavailable")
    else:
        errors.append("Linux is required for live M02 inspection")

    metadata = {
        "system": uname.system,
        "os_id": os_id,
        "os_version": os_version,
        "kernel_release": uname.release,
        "architecture": uname.machine,
        "python_version": platform.python_version(),
    }

    return {
        "module_id": "M02",
        "environment": metadata,
        "errors": errors,
        "live_comparison_performed": False,
        "live_status": "UNSUPPORTED",
        "reason": (
            "Preliminary metadata only; exact build, ABI, table role, "
            "trusted reference and read-only collector not validated"
        ),
    }


def check_compatibility(reference, observation) -> list[str]:
    """Compare asserted synthetic identities; not an exact-build attestation."""
    from .dispatch_scope import TableRole

    reasons = []
    for name in ("os_id", "kernel_release", "build_id", "architecture", "native_abi", "table_role"):
        if getattr(reference.identity, name) != getattr(observation.identity, name):
            reasons.append(f"Identity mismatch: {name}")
    if reference.identity.table_role is TableRole.UNKNOWN or observation.identity.table_role is TableRole.UNKNOWN:
        reasons.append("Table role unknown")
    if reference.region_id != observation.region_id or reference.region_size != observation.region_size:
        reasons.append("Relocation region mismatch")
    return reasons


if __name__ == "__main__":
    print(json.dumps(collect_environment(), indent=2))
