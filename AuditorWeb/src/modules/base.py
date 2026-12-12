from __future__ import annotations

from abc import ABC, abstractmethod

from src.core.client import ControlledHttpClient
from src.core.models import Finding

class BaseAuditModule(ABC):
    name: str = "base"
    category: str = "OWASP Web Top 10"

    @abstractmethod
    def run(self, client: ControlledHttpClient) -> list[Finding]:
        "Ejecuta comprobaciones controladas y retorna los hallazgos registrados."
