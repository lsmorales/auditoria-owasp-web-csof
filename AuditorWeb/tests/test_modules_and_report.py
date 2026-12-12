import json
from pathlib import Path

from src.modules.misconfiguration import MisconfigurationModule
from src.reporting.generator import write_json_report
from src.core.models import Finding

class DummyResponse:
    def __init__(self, status_code:int, headers: dict[str, str] | None = None):
        self.status_code = status_code
        self.headers = headers or {}

class DummyClient:
    def get(self, path:str, **kwargs):
        return DummyResponse(200, headers={})

    def test_misconfiguration_detecta_cabeceras_faltantes():
        mod = MisconfigurationModule()
        findings = mod.run(DummyClient())

        assert len(findings) == 1
        assert findings[0].module_name == "misconfiguration"
        assert "missing_headers" in findings[0].evidence

    def test_write_json_report_genera_archivo(tmb_path: Path):
        findings = Finding(
            module_name='misconfiguration',
            category= "A02:2025 - Security Misconfiguration",
            title="Cabeceras faltantes",
            severity="Medium",
            endpoint="/",
            summary="Faltan cabeceras HTTP recomendadas.",
        )
        out = write_json_report("http://127.0.0.1:3000",[findings],tmb_path / "out.json")
        data = json.loads(out.read_text(encoding="utf-8"))

        assert data["total_findings"] == 1
        assert data["target"] == "http://127.0.0.1:3000"