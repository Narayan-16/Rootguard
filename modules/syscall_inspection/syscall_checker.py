"""M02 shared result contract with explicit synthetic-only comparison mode."""
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

from .collector import SyntheticCollector
from .compatibility import collect_environment
from .integrity import compare
from .kernel_evidence import collect_kernel_identity
from .reference import load_reference


def _result(start, status, complete, findings, evidence, errors):
    return {
        "module_id": "M02", "module_name": "System Call Table Inspection",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "status": status, "findings": findings, "evidence": evidence,
        "execution_time_seconds": perf_counter() - start, "errors": errors,
        "comparison_complete": complete,
    }


def scan() -> dict:
    """Production-facing entry point: fail closed without a validated backend."""
    start = perf_counter()
    try:
        inventory = collect_environment()
    except (OSError, ValueError):
        return _result(start, "ERROR", False, [], {
            "mode": "LIVE", "live_comparison_performed": False,
            "execution_path_integrity_verified": False,
        }, ["Environment inventory failed"])
    return _result(start, "UNSUPPORTED", False, [], {
        "mode": "LIVE", "environment": inventory["environment"],
        "reason": "No approved live collector or trusted exact-build reference configured",
        "kernel_identity": collect_kernel_identity(inventory["environment"]["system"]),
        "table_entries_collected": False,
        "reference_authenticity_verified": False,
        "live_comparison_performed": False, "execution_path_integrity_verified": False,
    }, inventory["errors"])


def scan_synthetic(reference_path: Path, observation_path: Path, *,
                   expected_reference_sha256: str | None = None) -> dict:
    """Compare explicit synthetic fixtures, never a live scan."""
    start = perf_counter()
    evidence = {"mode": "SYNTHETIC", "live_comparison_performed": False,
                "execution_path_integrity_verified": False,
                "reference_authenticity_verified": False,
                "reference_file_pin_verified": False}
    try:
        reference = load_reference(reference_path, expected_file_sha256=expected_reference_sha256)
        evidence["reference_file_pin_verified"] = expected_reference_sha256 is not None
        observed = SyntheticCollector(observation_path).collect()
        outcome = compare(reference, observed)
        evidence.update({key: value for key, value in outcome.items()
                         if key not in {"status", "comparison_complete", "findings", "reasons"}})
        evidence.update({
            "reference_id": reference.reference_id,
            "reference_identity": asdict(reference.identity),
            "observation_identity": asdict(observed.identity),
            "source": "Synthetic JSON fixtures",
        })
        return _result(start, outcome["status"], outcome["comparison_complete"],
                       outcome["findings"], evidence, outcome["reasons"])
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
        # Do not echo untrusted paths or file contents in reports.
        return _result(start, "ERROR", False, [], evidence, ["Invalid or unreadable synthetic evidence"])
