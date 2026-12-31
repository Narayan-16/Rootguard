"""Evidence acquisition boundary: only explicitly synthetic files supported."""
from pathlib import Path
from typing import Protocol

from .models import KernelIdentity, Observation
from .normalization import normalize_entries
from .reference import check_schema, entry_pairs, read_json, text_field


class EvidenceCollector(Protocol):
    def collect(self) -> Observation:
        """Return a normalized observation from a validated source."""


class SyntheticCollector:
    def __init__(self, path: Path):
        self.path = Path(path)

    def collect(self) -> Observation:
        data = read_json(self.path)
        check_schema(data, {"schema_version", "mode", "kind", "identity", "region_id",
                            "region_size", "base", "entries"})
        if data["kind"] != "observation":
            raise ValueError("Expected an observation file")
        entries = normalize_entries(entry_pairs(data["entries"]), base=data["base"],
                                    region_size=data["region_size"])
        return Observation(KernelIdentity.from_dict(data["identity"]), text_field(data, "region_id"),
                           data["region_size"], entries)
