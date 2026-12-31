"""CLI for the safe M02 starter."""
import argparse
import json
from pathlib import Path
from .syscall_checker import scan, scan_synthetic

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--synthetic-reference", type=Path)
parser.add_argument("--synthetic-observation", type=Path)
parser.add_argument("--reference-sha256", help="Independent SHA-256 pin for the synthetic reference file")
args = parser.parse_args()
if (args.synthetic_reference is None) != (args.synthetic_observation is None):
    parser.error("Provide both synthetic input files")
if args.reference_sha256 is not None and args.synthetic_reference is None:
    parser.error("A reference pin requires both synthetic input files")
result = (scan() if args.synthetic_reference is None else
          scan_synthetic(args.synthetic_reference, args.synthetic_observation,
                         expected_reference_sha256=args.reference_sha256))
print(json.dumps(result, indent=2))
