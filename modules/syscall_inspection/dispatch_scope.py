"""Describe the scope of a table check; never claim live integrity."""

from enum import Enum
import json


class TableRole(str, Enum):
    ACTIVE_DISPATCH = "ACTIVE_DISPATCH"
    TRACING_METADATA = "TRACING_METADATA"
    UNKNOWN = "UNKNOWN"


def describe_scope(role: TableRole, *, exact_build_reviewed: bool) -> dict:
    """An asserted role is provisional until the exact build is reviewed."""
    if not isinstance(role, TableRole):
        raise ValueError("Expected a TableRole")
    if type(exact_build_reviewed) is not bool:
        raise ValueError("Expected a boolean review flag")

    effective_role = role if exact_build_reviewed else TableRole.UNKNOWN
    limitations = {
        TableRole.ACTIVE_DISPATCH: (
            "A complete table comparison can assess handler references, "
            "not handler code or every execution path."
        ),
        TableRole.TRACING_METADATA: (
            "A complete table comparison can assess tracing-related references, "
            "not the active syscall dispatcher."
        ),
        TableRole.UNKNOWN: (
            "The table role is not established for the exact kernel build; "
            "do not perform a supported integrity comparison yet."
        ),
    }

    return {
        "table_role": effective_role.value,
        "exact_build_reviewed": exact_build_reviewed,
        "role_established": effective_role is not TableRole.UNKNOWN,
        "scope_note": limitations[effective_role],
        "live_comparison_performed": False,
        "execution_path_integrity_verified": False,
    }


if __name__ == "__main__":
    print(json.dumps(describe_scope(TableRole.UNKNOWN, exact_build_reviewed=False), indent=2))
