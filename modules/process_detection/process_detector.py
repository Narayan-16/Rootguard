"""M01 starter: process list discrepancy detection."""
from core.logger import make_module_result


def scan() -> dict:
    """Compare independent process inventories.

    TODO(M01): implement independent inventory collection and discrepancy
    classification. Do not treat /proc-vs-ps alone as independent evidence.
    """
    return make_module_result(
        module_id="M01",
        module_name="Process List Discrepancy Detection",
        status="UNSUPPORTED",
        findings=[],
        evidence={"reason": "M01 detection backend has not yet been implemented"},
        comparison_complete=False,
    )
