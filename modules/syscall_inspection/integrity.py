"""Synthetic comparison engine: identity, coverage, entries and SHA-256."""
from .compatibility import check_compatibility
from .models import Observation, Reference
from .reference import digest_entries


def compare(reference: Reference, observation: Observation) -> dict:
    reasons = check_compatibility(reference, observation)
    if reasons:
        return {"status": "UNKNOWN", "comparison_complete": False, "reasons": reasons, "findings": []}

    expected = dict(reference.entries)
    actual = dict(observation.entries)
    missing = sorted(expected.keys() - actual.keys())
    extra = sorted(actual.keys() - expected.keys())
    if missing or extra:
        return {"status": "UNKNOWN", "comparison_complete": False,
                "reasons": ["Entry coverage mismatch"],
                "findings": [{"missing_numbers": missing, "extra_numbers": extra}]}

    changed = sorted(number for number in expected if expected[number] != actual[number])
    observed_digest = digest_entries(observation.entries)
    hash_equal = reference.digest == observed_digest
    # The hashes are a supplementary signal; compare all entries as well.
    return {
        "status": "REVIEW" if changed or not hash_equal else "MATCH",
        "comparison_complete": True,
        "reasons": [],
        "findings": [{"syscall_number": number, "reason": "Relative offset differs"} for number in changed],
        "reference_sha256": reference.digest,
        "observed_sha256": observed_digest,
        "digest_matches": hash_equal,
        "compared_entry_count": len(expected),
    }
