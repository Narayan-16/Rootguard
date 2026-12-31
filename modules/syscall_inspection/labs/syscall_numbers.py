"""Educational comparison of syscall numbers in two installed UAPI headers."""

import argparse
import json
import re
from pathlib import Path

NAMES = ("read", "write", "close", "getpid", "openat")
DEFINE = re.compile(r"^\s*#\s*define\s+__NR_(\w+)\s+([0-9]+)\s*$")


def parse_numbers(text: str) -> dict[str, int]:
    """Read the five selected decimal syscall definitions; reject gaps."""
    numbers = {}
    for line in text.splitlines():
        match = DEFINE.fullmatch(line)
        if match is None:
            continue
        name, value = match.groups()
        if name not in NAMES:
            continue
        if name in numbers or int(value) in numbers.values():
            raise ValueError(f"Duplicate selected definition: {name}")
        numbers[name] = int(value)
    missing = [name for name in NAMES if name not in numbers]
    if missing:
        raise ValueError("Missing definitions: " + ", ".join(missing))
    return {name: numbers[name] for name in NAMES}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("x86_64_header", type=Path)
    parser.add_argument("i386_header", type=Path)
    args = parser.parse_args()
    try:
        native = parse_numbers(args.x86_64_header.read_text(encoding="utf-8"))
        compat = parse_numbers(args.i386_header.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps({
        "observation": "Installed header definitions only",
        "live_comparison_performed": False,
        "mappings": [
            {"name": name, "x86_64": native[name], "i386": compat[name]}
            for name in NAMES
        ],
    }, indent=2))


if __name__ == "__main__":
    main()
