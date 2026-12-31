"""Strict immutable input models for the synthetic M02 comparison pipeline."""
from dataclasses import dataclass
from .dispatch_scope import TableRole


@dataclass(frozen=True)
class KernelIdentity:
    os_id: str
    kernel_release: str
    build_id: str
    architecture: str
    native_abi: str
    table_role: TableRole

    def __post_init__(self):
        for name in ("os_id", "kernel_release", "build_id", "architecture", "native_abi"):
            value = getattr(self, name)
            if type(value) is not str or not value.strip() or len(value) > 256:
                raise ValueError("Invalid kernel identity field")
        if not isinstance(self.table_role, TableRole):
            raise ValueError("Invalid table role")

    @classmethod
    def from_dict(cls, data):
        fields = {"os_id", "kernel_release", "build_id", "architecture", "native_abi", "table_role"}
        if type(data) is not dict or set(data) != fields:
            raise ValueError("Invalid kernel identity schema")
        return cls(**{**data, "table_role": TableRole(data["table_role"])})


@dataclass(frozen=True)
class Reference:
    identity: KernelIdentity
    reference_id: str
    region_id: str
    region_size: int
    entries: tuple[tuple[int, int], ...]
    digest: str


@dataclass(frozen=True)
class Observation:
    identity: KernelIdentity
    region_id: str
    region_size: int
    entries: tuple[tuple[int, int], ...]
