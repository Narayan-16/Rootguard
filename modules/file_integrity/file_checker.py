"""M03 starter: critical file integrity verification."""
from core.logger import make_module_result


def scan() -> dict:
    """Verify configured files against externally trusted SHA-256 baselines.

    TODO(M03): load a reviewed baseline, hash configured files, and report
    missing/unreadable/mismatched files as evidence-backed findings.
    """
    return make_module_result(
        module_id="M03",
        module_name="File Integrity Verification",
        status="UNSUPPORTED",
        findings=[],
        evidence={"reason": "Trusted file baseline and verification backend are not configured"},
        comparison_complete=False,
    )
