"""M04 starter: kernel module integrity."""
from core.logger import make_module_result


def scan() -> dict:
    """Review loaded kernel modules and configured integrity evidence.

    TODO(M04): collect supported module metadata and verify against trusted
    policy/baselines. Inventory visibility alone is not proof of integrity.
    """
    return make_module_result(
        module_id="M04",
        module_name="Kernel Module Integrity",
        status="UNSUPPORTED",
        findings=[],
        evidence={"reason": "Kernel module integrity backend has not yet been implemented"},
        comparison_complete=False,
    )
