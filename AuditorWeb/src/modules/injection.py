from __future__ import annotations
from src.core.client import ControlledHttpClient
from src.core.models import Finding
from src.modules.base import BaseAuditModule

class InjectionModule(BaseAuditModule):
    name = "injection"
    category = "A05:2025 - Injection"

    def run(self, client: ControlledHttpClient) -> list[Finding]:
        findings: list[Finding] = []
        #Prueba benigna de validación de entrada en parametro de consulta.
        response = client.get("/rest/products/search", params={"q":"apple"})
        error_response = client.get("/rest/products/search", params={"q":"'"})

        response_ok = response.status_code == 200
        error_response_has_empty_data = '"data":[]' in error_response.text.replace(" ", "")

        if response_ok and (error_response.status_code >= 500 or error_response_has_empty_data):
            findings.append(
                Finding(
                    module_name=self.name,
                    category=self.category,
                    title="Error de inyección SQL por manejo anómalo de delimitador en búsqueda",
                    severity="Medium",
                    endpoint="/rest/products/search",
                    summary="La consulta base devolvió resultados válidos mientras que la sonda con delimitador simple retornó respuesta vacía o estado anómalo.",
                    evidence={
                        "baseline_status": response.status_code,
                        "probe_status": error_response.status_code,
                        "error_response_empty_data": error_response_has_empty_data,
                    },
                )
            )
        return findings