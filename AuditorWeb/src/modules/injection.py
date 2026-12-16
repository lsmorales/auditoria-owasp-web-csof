from __future__ import annotations

import json
from typing import Any
from src.core.client import ControlledHttpClient
from src.core.models import Finding
from src.modules.base import BaseAuditModule

SQL_ERROR_MARKERS = (
    "sql syntax",
    "sqlite",
    "sql error",
    "odbc",
    "jdbc",
    "psql",
    "mysql",
    "ora-",
    "syntax error",
)

def _extract_json_data_list(text: str) -> tuple[bool, list[Any] | None]:
    #Parsea JSON y devuelve si expone una clave 'data' de tipo lista.
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        return False, None
    if isinstance(parsed, dict) and isinstance(parsed.get("data"), list):
        return True, parsed["data"]
    return False, None

class InjectionModule(BaseAuditModule):
    name = "injection"
    category = "A05:2025 - Injection"

    def run(self, client: ControlledHttpClient) -> list[Finding]:
        findings: list[Finding] = []
        endpoint = "/rest/products/search"

        #Linea base controlada con termino valido y sonda de control sin coincidencias
        baseline = client.get(endpoint, params={"q":"apple"})
        benign_miss = client.get(endpoint, params={"q":"nonexistent_probe_check"})
        probe = client.get(endpoint, params={"q":"'"})
        
        baseline_has_list, baseline_items = _extract_json_data_list(baseline.text)
        baseline_valid = (
            baseline.status_code == 200
            and len(baseline.text) > 0
            and baseline_has_list
            and baseline_items is not None
            and len(baseline_items) > 0
        )
        if not baseline_valid:
            return findings

        benign_miss_has_list, benign_miss_items = _extract_json_data_list(benign_miss.text)
        benign_miss_is_empty_list = (
            benign_miss.status_code == 200
            and benign_miss_has_list
            and benign_miss_items is not None
            and len(benign_miss_items) == 0
        )

        probe_has_list, probe_items = _extract_json_data_list(probe.text)
        probe_has_empty_data = (
            '"data": []' in probe.text.replace(" ","")
            or (probe_has_list and probe_items is not None and len(probe_items) == 0)
        )
        has_sql_marker = any(marker in probe.text.lower() for marker in SQL_ERROR_MARKERS)

        #Contraste de longitud y estructura frente a la linea base y a un 'miss' benigno.
        baseline_len = len(baseline.text)
        probe_len = len(probe.text)
        length_delta_ratio = abs(probe_len - baseline_len)/max(baseline_len, 1)
        structure_changed = baseline_has_list != probe_has_list

        signals: list[str] = []
        if probe.status_code >= 500 and (has_sql_marker or structure_changed or length_delta_ratio >=0.25):
            signals.append("server_error_with_anomaly")
        if has_sql_marker:
            signals.append("sql_error_marker_detected")
        if probe_has_empty_data and structure_changed:
            signals.append("empty_data_with_structure_change")
        elif (probe_has_empty_data and length_delta_ratio > 0.15):
            signals.append("delimiter_emptied_valid_baseline")

        if signals:
            findings.append(
                Finding(
                    module_name=self.name,
                    category=self.category,
                    title="Anomalía detectada por delimitador en parámetro de búsqueda",
                    severity="Medium",
                    endpoint=endpoint,
                    summary="La consulta base devolvió resultados válidos mientras que la sonda con delimitador simple retornó respuesta vacía o estado anómalo verificadas frente a la línea base y consulta benigna.",
                    evidence={
                        "baseline_status": baseline.status_code,
                        "probe_status": probe.status_code,
                        "baseline_length": baseline_len,
                        "probe_length": probe_len,
                        "length_delta_ratio": round(length_delta_ratio, 4),
                        "baseline_items_count": len(baseline_items),
                        "probe_has_empty_data": probe_has_empty_data,
                        "benign_miss_empty_list": benign_miss_is_empty_list,
                        "signals": signals,
                    },
                )
            )
        return findings