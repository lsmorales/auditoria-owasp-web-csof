from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from src.core.models import Finding

def write_json_report(target:str, findings: list[Finding], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "target": target,
        "total_findings": len(findings),
        "findings": [asdict(item) for item in findings],
    }
    output_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return output_path