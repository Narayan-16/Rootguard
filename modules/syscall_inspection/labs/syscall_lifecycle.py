"""Educational M02 exercise: read a synthetic file through Python's OS API."""

import json
import os
import sys
from pathlib import Path

FIXTURE = Path(__file__).with_name("sample.txt")


def main() -> None:
    fd = os.open(FIXTURE, os.O_RDONLY)
    try:
        data = os.read(fd, 128)
        written = os.write(1, data)
        if written != len(data):
            raise OSError("Short write in demonstration")
    finally:
        os.close(fd)

    print(
        json.dumps({
            "opened_fd": fd,
            "bytes_requested": 128,
            "bytes_read": len(data),
            "stdout_fd": 1,
            "bytes_written": written,
            "close_completed": True,
            "observation": "Python OS API results, not a syscall trace",
        }),
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
