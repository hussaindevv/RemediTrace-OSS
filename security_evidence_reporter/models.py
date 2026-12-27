"""Stable assessment data structures for saving and later comparisons."""

from dataclasses import asdict, dataclass
from enum import Enum


class Status(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    WARNING = "warning"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


@dataclass(frozen=True)
class Finding:
    check_id: str
    title: str
    status: Status
    summary: str
    evidence: dict[str, str]
    recommendation: str

    def to_dict(self) -> dict:
        data = asdict(self)
        data["status"] = self.status.value
        return data
