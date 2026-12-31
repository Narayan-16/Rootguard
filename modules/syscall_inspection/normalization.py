"""Pure offset normalization for one independently validated relocation region.

No memory access, base discovery, or live-kernel compatibility verification.
"""

import json
from collections.abc import Iterable

UINT64_LIMIT = 1 << 64


def normalize_entries(
    entries: Iterable[tuple[int, int]],
    *,
    base: int,
    region_size: int,
) -> tuple[tuple[int, int], ...]:
    """Return (syscall number, relative offset) pairs in numeric order.

    The caller must independently establish the correct region and base for
    each observation. Out-of-region pointers are rejected, not silently
    removed or wrapped. Completeness must be checked separately.
    """
    if type(base) is not int or not 0 <= base < UINT64_LIMIT:
        raise ValueError("Invalid region base")
    if type(region_size) is not int or not 0 < region_size <= UINT64_LIMIT - base:
        raise ValueError("Invalid region size")

    normalized = {}
    for number, address in entries:
        if type(number) is not int or not 0 <= number < UINT64_LIMIT:
            raise ValueError("Invalid syscall number")
        if number in normalized:
            raise ValueError("Duplicate syscall number")
        if type(address) is not int or not base <= address < base + region_size:
            raise ValueError("Entry outside validated region or invalid address")
        normalized[number] = address - base

    if not normalized:
        raise ValueError("No entries to normalize")

    return tuple(sorted(normalized.items()))


if __name__ == "__main__":
    reference = normalize_entries(
        [(0, 1100), (1, 1200), (3, 1300)], base=1000, region_size=500
    )
    relocated = normalize_entries(
        [(3, 2300), (0, 2100), (1, 2200)], base=2000, region_size=500
    )
    changed = normalize_entries(
        [(0, 2100), (1, 2250), (3, 2300)], base=2000, region_size=500
    )
    print(json.dumps({
        "mode": "SYNTHETIC",
        "reference": reference,
        "relocated": relocated,
        "relocated_offsets_equal": reference == relocated,
        "changed_offsets_equal": reference == changed,
        "live_comparison_performed": False,
    }, indent=2))
