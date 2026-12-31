"""Repeatable synthetic detection evaluation; no real kernel data or rootkits."""

import json
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory

from .syscall_checker import scan_synthetic

FIXTURE = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "m02"
PIN = "56b68f22f1147297b453ac1205ba95aeff304a806409567226b2987267816796"


def evaluate() -> dict:
    """Evaluate labeled, fabricated cases; exclude inconclusive cases from rates."""
    cases = []
    reference = FIXTURE / "reference.json"
    matching = json.loads((FIXTURE / "matching.json").read_text(encoding="utf-8"))

    with TemporaryDirectory() as directory:
        path = Path(directory) / "observation.json"

        def run(name, expected, mutate=None, *, malformed=False, pin=PIN):
            data = json.loads(json.dumps(matching))
            if mutate:
                mutate(data)
            path.write_text("not JSON" if malformed else json.dumps(data), encoding="utf-8")
            result = scan_synthetic(reference, path, expected_reference_sha256=pin)
            cases.append({"case": name, "expected": expected, "observed": result["status"],
                          "passed": expected == result["status"],
                          "runtime_seconds": result["execution_time_seconds"]})

        run("matching", "MATCH")
        run("reordered", "MATCH", lambda d: d["entries"].reverse())
        def relocate(d):
            d["base"] += 4096
            for entry in d["entries"]:
                entry[1] += 4096
        run("relocated", "MATCH", relocate)
        run("changed", "REVIEW", lambda d: d["entries"][0].__setitem__(1, d["entries"][0][1] + 1))
        def change_multiple(d):
            for entry in d["entries"]:
                entry[1] += 1
        run("changed_multiple", "REVIEW", change_multiple)
        run("missing", "UNKNOWN", lambda d: d["entries"].pop())
        run("extra", "UNKNOWN", lambda d: d["entries"].append([2, d["base"] + 400]))
        run("build_mismatch", "UNKNOWN", lambda d: d["identity"].update(build_id="other-fixture"))
        run("bad_region", "ERROR", lambda d: d["entries"][0].__setitem__(1, d["base"] - 1))
        run("duplicate", "ERROR", lambda d: d["entries"].append(d["entries"][0]))
        run("malformed", "ERROR", malformed=True)
        run("wrong_reference_pin", "ERROR", pin="0" * 64)

    # Only unambiguous matching/changed ground-truth cases enter the rates.
    clean = [c for c in cases if c["expected"] == "MATCH"]
    changed = [c for c in cases if c["expected"] == "REVIEW"]
    tp = sum(c["observed"] == "REVIEW" for c in changed)
    tn = sum(c["observed"] == "MATCH" for c in clean)
    fp = sum(c["observed"] == "REVIEW" for c in clean)
    fn = sum(c["observed"] == "MATCH" for c in changed)
    inconclusive = sum(c["observed"] not in {"MATCH", "REVIEW"} for c in cases)
    conclusive = tp + tn + fp + fn
    return {
        "mode": "SYNTHETIC", "case_count": len(cases),
        "passed_count": sum(c["passed"] for c in cases),
        "confusion_counts": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
        "classified_labeled_cases": conclusive,
        "inconclusive_count": inconclusive,
        "inconclusive_labeled_cases": len(clean) + len(changed) - conclusive,
        "median_runtime_seconds": median(c["runtime_seconds"] for c in cases),
        "live_accuracy_established": False,
        "cases": cases,
    }


def main() -> None:
    print(json.dumps(evaluate(), indent=2))


if __name__ == "__main__":
    main()
