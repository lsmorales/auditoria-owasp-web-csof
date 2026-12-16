# Generador de Evidencias y Reportes (Lilian Morales)

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from src.core.models import Finding

HERRAMIENTA = "Auditor Ofensivo OWASP CLI v1.0"
CLAVES_SENSIBLES = ("password", "token", "authorization", "cookie", "secret", "jwt")
LIMITE_LONGITUD = 80


# Utilidades internas

def _ahora_utc() -> str:
    """Devuelve la fecha y hora actual en formato universal (UTC)."""
    return datetime.now(timezone.utc).isoformat()


def _ordenar_por_severidad(findings: list[Finding]) -> list[Finding]:
    """Ordena de mas grave (Critical) a menos grave (Info)."""
    return sorted(findings, key=lambda f: f.severity_score, reverse=True)


def sanitizar_evidencia(evidencia: dict) -> dict:
    """Tapa datos sensibles y recorta textos muy largos (evidencia minima)."""
    limpia: dict = {}
    for clave, valor in evidencia.items():
        if any(s in clave.lower() for s in CLAVES_SENSIBLES):
            limpia[clave] = "[DATO SENSIBLE CENSURADO]"
        elif isinstance(valor, dict):
            limpia[clave] = sanitizar_evidencia(valor)
        elif isinstance(valor, str) and len(valor) > LIMITE_LONGITUD:
            limpia[clave] = valor[:40] + " ...[TRUNCADO]"
        else:
            limpia[clave] = valor
    return limpia


def _finding_a_dict(f: Finding) -> dict:
    """Convierte un hallazgo en datos simples, ya sanitizados."""
    d = asdict(f)
    d["evidence"] = sanitizar_evidencia(d.get("evidence", {}))
    return d


#Salida 1: reporte tecnico en JSON

def write_json_report(target, findings, output_path, modulo: str = "all"):
    """Escribe el JSON de evidencia con metadatos y hallazgos ordenados."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    ordenados = _ordenar_por_severidad(list(findings))
    payload = {
        "metadata": {
            "herramienta": HERRAMIENTA,
            "objetivo": target,
            "modulo_ejecutado": modulo,
            "fecha_ejecucion": _ahora_utc(),
        },
        "target": target,
        "total_findings": len(ordenados),
        "findings": [_finding_a_dict(f) for f in ordenados],
    }
    output_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return output_path


#Salida 2: informe ejecutivo en Markdown

def write_markdown_report(target, findings, output_path, modulo: str = "all"):
    """Escribe el informe legible (.md) con resumen y matriz de hallazgos."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    ordenados = _ordenar_por_severidad(list(findings))

    lineas = [
        f"# Reporte de Auditoria - {HERRAMIENTA}",
        "",
        "## Resumen de Ejecucion",
        "",
        f"- **Objetivo validado:** `{target}`",
        f"- **Modulo ejecutado:** `{modulo}`",
        f"- **Fecha (UTC):** `{_ahora_utc()}`",
        f"- **Total de hallazgos:** {len(ordenados)}",
        "",
        "## Matriz Resumen de Hallazgos",
        "",
        "| # | Severidad | Titulo | Endpoint | Categoria |",
        "|---|-----------|--------|----------|-----------|",
    ]
    for i, f in enumerate(ordenados, start=1):
        lineas.append(
            f"| {i} | {f.severity} | {f.title} | `{f.endpoint}` | {f.category} |"
        )

    lineas += ["", "## Detalle de Hallazgos", ""]
    if not ordenados:
        lineas.append("No se registraron hallazgos durante la ejecucion controlada.")
    else:
        for i, f in enumerate(ordenados, start=1):
            evidencia = json.dumps(sanitizar_evidencia(f.evidence), ensure_ascii=False)
            lineas += [
                f"### {i}. {f.title}",
                "",
                f"- **Severidad:** {f.severity}",
                f"- **Modulo:** `{f.module_name}`",
                f"- **Categoria:** {f.category}",
                f"- **Endpoint:** `{f.endpoint}`",
                f"- **Marca de tiempo (UTC):** `{f.timestamp}`",
                f"- **Resumen:** {f.summary}",
                f"- **Evidencia:** `{evidencia}`",
                "",
            ]
    output_path.write_text("\n".join(lineas), encoding="utf-8")
    return output_path


#Integridad: huella SHA-256

def huella_sha256(ruta) -> str:
    """Huella criptografica de un archivo (prueba de no alteracion)."""
    return hashlib.sha256(Path(ruta).read_bytes()).hexdigest()


def escribir_inventario(rutas, output_path):
    """Guarda un inventario con la huella SHA-256 de cada archivo generado."""
    output_path = Path(output_path)
    inventario = {
        "generado_utc": _ahora_utc(),
        "artefactos": [{"archivo": str(r), "sha256": huella_sha256(r)} for r in rutas],
    }
    output_path.write_text(
        json.dumps(inventario, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return output_path


# Receta master mega mix : lo hace todo

def generar_reportes(target, findings, ruta_base, modulo: str = "all"):
    """Genera el JSON, el Markdown y el inventario de integridad de una vez."""
    ruta_base = Path(ruta_base)
    if ruta_base.suffix.lower() in {".json", ".md"}:
        ruta_base = ruta_base.with_suffix("")
    ruta_base.parent.mkdir(parents=True, exist_ok=True)
    json_path = write_json_report(target, findings, ruta_base.with_suffix(".json"), modulo)
    md_path = write_markdown_report(target, findings, ruta_base.with_suffix(".md"), modulo)
    inv_path = escribir_inventario(
        [json_path, md_path], ruta_base.parent / "inventario_evidencias.json"
    )
    return json_path, md_path, inv_path