"""Read-only running-kernel identity metadata; not table-entry evidence."""

import json
from pathlib import Path
import struct
import sys

from .compatibility import collect_environment

NOTES_PATH = Path("/sys/kernel/notes")
MAX_NOTES_BYTES = 1024 * 1024


def parse_build_id(raw: bytes, byte_order: str) -> str | None:
    """Extract one GNU build ID from an ELF note stream; reject malformed data."""
    if byte_order not in {"little", "big"} or len(raw) > MAX_NOTES_BYTES:
        raise ValueError("Invalid note input")
    header = struct.Struct("<III" if byte_order == "little" else ">III")
    pos = 0
    found = None
    while pos < len(raw):
        if len(raw) - pos < header.size:
            raise ValueError("Truncated note header")
        namesz, descsz, note_type = header.unpack_from(raw, pos)
        start = pos + header.size
        desc_start = start + ((namesz + 3) & ~3)
        end = desc_start + ((descsz + 3) & ~3)
        if end > len(raw):
            raise ValueError("Truncated note payload")
        if raw[start:start + namesz] == b"GNU\0" and note_type == 3:
            if found is not None or not 1 <= descsz <= 64:
                raise ValueError("Ambiguous or invalid build ID")
            found = raw[desc_start:desc_start + descsz].hex()
        pos = end
    return found


def collect_kernel_identity(system: str) -> dict:
    """Use the kernel's exposed notes metadata, never kernel memory or addresses."""
    result = {"source": "Linux kernel notes metadata", "build_id": None,
              "status": "UNAVAILABLE", "reason": "Kernel notes not available on this OS",
              "exact_build_verified": False,
              "table_entries_collected": False}
    if system != "Linux":
        return result
    try:
        with NOTES_PATH.open("rb") as stream:
            raw = stream.read(MAX_NOTES_BYTES + 1)
        build_id = parse_build_id(raw, sys.byteorder)
    except OSError:
        result["reason"] = "Kernel notes unreadable or unavailable"
        return result
    except ValueError:
        result["reason"] = "Invalid or unsupported kernel note encoding"
        return result
    if build_id is not None:
        result.update(build_id=build_id, status="OBSERVED",
                      reason="Observed identity only; independent verification required")
    else:
        result["reason"] = "No GNU build ID present"
    return result


def main() -> None:
    env = collect_environment()
    print(json.dumps({
        "environment": env["environment"],
        "kernel_identity": collect_kernel_identity(env["environment"]["system"]),
        "live_status": "UNSUPPORTED",
        "live_comparison_performed": False,
    }, indent=2))


if __name__ == "__main__":
    main()
