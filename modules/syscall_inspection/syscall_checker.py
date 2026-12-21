"""M02 starter: system call table inspection."""
from core.logger import make_module_result


def scan() -> dict:
    """Inspect syscall integrity using a supported kernel-specific backend.

    TODO(M02): detect capabilities first; never assume a fixed syscall-table
    address or attempt unsafe writes to kernel memory.
    """
    return make_module_result(
        module_id="M02",
        module_name="System Call Table Inspection",
        status="UNSUPPORTED",
        findings=[],
        evidence={"reason": "No supported syscall inspection backend configured"},
        comparison_complete=False,
    )
