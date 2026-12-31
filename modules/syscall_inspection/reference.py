"""Validate synthetic reference files; a digest is not an authenticity proof."""
import hashlib
import hmac
import json
from pathlib import Path

from .models import KernelIdentity, Reference
from .normalization import normalize_entries

SCHEMA_VERSION = 1
MAX_FILE_BYTES = 2_000_000
MAX_ENTRIES = 8192


def read_bytes(path: Path) -> bytes:
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError("Input file too large")
    return raw


def parse_json(raw: bytes) -> dict:
    def reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result

    result = json.loads(raw, object_pairs_hook=reject_duplicates)
    if type(result) is not dict:
        raise ValueError("Expected a JSON object")
    return result


def read_json(path: Path) -> dict:
    return parse_json(read_bytes(path))


def check_schema(data, fields):
    if type(data) is not dict or set(data) != fields:
        raise ValueError("Unexpected input schema")
    if type(data["schema_version"]) is not int or data["schema_version"] != SCHEMA_VERSION:
        raise ValueError("Unsupported schema version")
    if data["mode"] != "SYNTHETIC":
        raise ValueError("Only synthetic inputs are supported")


def text_field(data, name):
    value = data[name]
    if type(value) is not str or not value.strip() or len(value) > 256:
        raise ValueError("Invalid text field")
    return value


def entry_pairs(data):
    if type(data) is not list or not 0 < len(data) <= MAX_ENTRIES:
        raise ValueError("Invalid number of entries")
    if any(type(item) is not list or len(item) != 2 for item in data):
        raise ValueError("Invalid entry pair")
    return data


def digest_entries(entries):
    """Canonical ASCII JSON encoding of ordered integer pairs."""
    if not entries:
        raise ValueError("Cannot hash empty entries")
    canonical = json.dumps(entries, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(b"ROOTGUARD-M02-ENTRIES-V1\n" + canonical.encode("ascii")).hexdigest()


def load_reference(path: Path, *, expected_file_sha256: str | None = None) -> Reference:
    """Optionally check a separate full-file pin before parsing the same bytes.

    The pin's provenance must be established independently by the caller.
    A matching pin is not proof of authenticity or live kernel compatibility.
    """
    raw = read_bytes(path)
    if expected_file_sha256 is not None:
        if (type(expected_file_sha256) is not str or len(expected_file_sha256) != 64
                or any(c not in "0123456789abcdef" for c in expected_file_sha256)):
            raise ValueError("Invalid reference file pin")
        if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected_file_sha256):
            raise ValueError("Reference file pin mismatch")
    data = parse_json(raw)
    check_schema(data, {"schema_version", "mode", "kind", "reference_id", "identity",
                        "region_id", "region_size", "entries", "sha256"})
    if data["kind"] != "reference":
        raise ValueError("Expected a reference file")
    entries = normalize_entries(entry_pairs(data["entries"]), base=0, region_size=data["region_size"])
    digest = digest_entries(entries)
    supplied = data["sha256"]
    if type(supplied) is not str or len(supplied) != 64 or any(c not in "0123456789abcdef" for c in supplied):
        raise ValueError("Invalid SHA-256 field")
    if not hmac.compare_digest(supplied, digest):
        raise ValueError("Reference digest mismatch")
    return Reference(KernelIdentity.from_dict(data["identity"]), text_field(data, "reference_id"),
                     text_field(data, "region_id"), data["region_size"], entries, digest)
