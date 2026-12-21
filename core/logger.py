"""Shared result construction and logging helpers."""
from datetime import datetime, timezone
from time import perf_counter


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def make_module_result(
    *, module_id: str, module_name: str, status: str,
    findings: list, evidence: dict, comparison_complete: bool,
    errors: list | None = None, execution_time_seconds: float = 0.0,
) -> dict:
    """Build a consistent JSON-compatible module result."""
    allowed = {"MATCH", "EXPLAINED", "REVIEW", "UNKNOWN", "UNSUPPORTED", "ERROR"}
    if status not in allowed:
        raise ValueError(f"Unsupported result status: {status}")
    return {
        "module_id": module_id,
        "module_name": module_name,
        "timestamp": utc_timestamp(),
        "status": status,
        "findings": findings,
        "evidence": evidence,
        "execution_time_seconds": round(max(0.0, execution_time_seconds), 6),
        "errors": errors or [],
        "comparison_complete": bool(comparison_complete),
    }


def timed_call(function):
    """Run a zero-argument function and return (result, elapsed_seconds)."""
    start = perf_counter()
    result = function()
    return result, perf_counter() - start
