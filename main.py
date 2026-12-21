"""RootGuard command-line entry point."""
import argparse
import json
from pathlib import Path

from core.scanner import run_all


def main() -> int:
    parser = argparse.ArgumentParser(description="RootGuard Linux rootkit detection scaffold")
    parser.add_argument("--json", dest="json_path", help="Write the aggregated report to this path")
    args = parser.parse_args()

    report = run_all()
    print(json.dumps(report, indent=2))
    if args.json_path:
        output = Path(args.json_path)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
