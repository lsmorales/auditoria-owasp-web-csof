from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

SEVERITY_RANK: dict[str, int] = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1,
    "Info": 0,
}

@dataclass
class Finding:
    module_name: str
    category: str
    title: str
    severity: str
    endpoint: str
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    @property
    def severity_score(self) -> int:
        return SEVERITY_RANK.get(self.severity, 0)