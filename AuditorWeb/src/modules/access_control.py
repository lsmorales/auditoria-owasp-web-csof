from __future__ import annotations
from src.core.client import ControlledHttpClient
from src.core.models import Finding
from src.modules.base import BaseAuditModule

class AccessControlModule(BaseAuditModule):
    name = "access_control"
    category = "A01:2025 - Broken Access Control"

    def run(self, client: ControlledHttpClient) -> list[Finding]:
        findings: list[Finding]=[]
        #Verifica de forma pasiva y controlada si rutas protegidas responden sin autenticacion
        candidate_paths = ["/api/Users", "/rest/admin/application-configuration"]

        for path in candidate_paths:
            response = client.get(path)
            if response.status_code == 200:
                findings.append(
                    Finding(
                        module_name=self.name,
                        category=self.category,
                        title="Respuesta 200 en ruta sensible sin sesión autenticada",
                        severity="High",
                        endpoint=path,
                        summary="La ruta devolvió estado 200 sin credenciales previas en la sesión.",
                        evidence={"status_code": response.status_code},
                    )
                )
        return findings