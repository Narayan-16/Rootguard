"""CLI for the safe M02 starter."""
import argparse
import json
from pathlib import Path
from .syscall_checker import scan, scan_synthetic

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--synthetic-reference", type=Path)
parser.add_argument("--synthetic-observation", type=Path)
args = parser.parse_args()
if (args.synthetic_reference is None) != (args.synthetic_observation is None):
    parser.error("Provide both synthetic input files")
result = (scan() if args.synthetic_reference is None else
          scan_synthetic(args.synthetic_reference, args.synthetic_observation))
print(json.dumps(result, indent=2))
