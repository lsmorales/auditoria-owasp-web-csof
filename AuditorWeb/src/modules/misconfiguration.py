from __future__ import annotations
from src.core.client import ControlledHttpClient
from src.core.models import Finding
from src.modules.base import BaseAuditModule

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
]

class MisconfigurationModule(BaseAuditModule):
    name = "misconfiguration"
    category = "A02:2025 - Security Misconfiguration"

    def run(self, client: ControlledHttpClient) -> list[Finding]:
        findings: list[Finding] = []
        response = client.get("/")
        missing = [h for h in SECURITY_HEADERS if h not in response.headers]

        if missing:
            findings.append(
                Finding(
                    module_name = self.name,
                    category = self.category,
                    title = "Cabeceras HTTP de seguridad ausentes en la respuesta raíz",
                    severity = "Medium",
                    endpoint = "/",
                    summary = "Se detectaron cabeceras recomendadas ausentes en la respuesta HTTP.",
                    evidence = {"status_code": response.status_code, "missing_headers": missing},
                )
            )
        return findings