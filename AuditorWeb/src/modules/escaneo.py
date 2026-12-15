from __future__ import annotations

from src.core.client import ControlledHttpClient
from src.core.models import Finding
from src.modules.base import BaseAuditModule


DISCOVERY_PATHS = (
    "/ftp/",
    "/.git/config",
    "/.well-known/security.txt",
)
DISCOVERY_MARKERS = {
    "/ftp/": "listing directory /ftp/",
    "/.git/config": "[core]",
    "/.well-known/security.txt": "Contact:",
}
AUTHENTICATION_PATH = "/rest/user/login"


class EscaneoModule(BaseAuditModule):
    name = "escaneo"
    category = "Escaneo"

    def run(self, client: ControlledHttpClient) -> list[Finding]:
        findings: list[Finding] = []

        for path in DISCOVERY_PATHS:
            response = client.get(path)
            if (
                response.status_code != 200
                or DISCOVERY_MARKERS[path] not in response.text
            ):
                continue

            if path == "/ftp/":
                title = "Directorio de descarga accesible"
                severity = "Low"
                summary = "El endpoint de descarga respondió con estado 200."
            elif path == "/.git/config":
                title = "Configuración Git accesible"
                severity = "High"
                summary = "El archivo de configuración Git respondió con estado 200."
            else:
                title = "Archivo security.txt accesible"
                severity = "Info"
                summary = "El archivo security.txt respondió con estado 200."

            findings.append(
                Finding(
                    module_name=self.name,
                    category=self.category,
                    title=title,
                    severity=severity,
                    endpoint=path,
                    summary=summary,
                    evidence={
                        "method": "GET",
                        "status_code": response.status_code,
                        "content_type": response.headers.get("Content-Type"),
                    },
                )
            )

        auth_response = client.post(AUTHENTICATION_PATH, json={})
        if auth_response.status_code in {200, 400, 401, 403}:
            findings.append(
                Finding(
                    module_name=self.name,
                    category=self.category,
                    title="Endpoint de autenticación responde",
                    severity="Info",
                    endpoint=AUTHENTICATION_PATH,
                    summary="La sonda POST controlada recibió una respuesta del endpoint de autenticación.",
                    evidence={
                        "method": "POST",
                        "status_code": auth_response.status_code,
                        "request_body": {},
                    },
                )
            )

        return findings
