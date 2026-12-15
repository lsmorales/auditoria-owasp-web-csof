"""Punto de entrada principal de Auditor Ofensivo OWASP CLI v1.0."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
import importlib
import json
from pathlib import Path
import socket
import sys
from typing import Any
import urllib.error
import urllib.parse

# Garantiza resolución de paquetes locales aunque se invoque desde otro directorio.
_ROOT_DIR = Path(__file__).resolve().parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

from core.gatekeeper import (
    HTTPClientNativo,
    parsear_argumentos,
    solicitar_consentimiento_etico,
    validar_perimetro,
)
from src.core.models import Finding
from src.modules.access_control import AccessControlModule
from src.modules.base import BaseAuditModule
from src.modules.injection import InjectionModule
from src.modules.misconfiguration import MisconfigurationModule

HERRAMIENTA_NOMBRE = "Auditor Ofensivo OWASP CLI v1.0"
CABECERAS_RECON = ("Server", "X-Powered-By", "Content-Type")


class _ReconocimientoNativoModule(BaseAuditModule):
    """Módulo nativo de reconocimiento base (MITRE ATT&CK T1046 / T1595)."""

    name = "recon"
    category = "Reconocimiento (MITRE T1046 / T1595)"

    def run(self, client: HTTPClientNativo) -> list[Finding]:
        objetivo_validado = validar_perimetro(client.base_url)
        parsed = urllib.parse.urlparse(objetivo_validado)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        with socket.create_connection((host, port), timeout=client.timeout):
            pass

        resp = client.get("/")
        cabeceras = {
            h: resp.headers[h]
            for h in CABECERAS_RECON
            if h in resp.headers
        }
        return [
            Finding(
                module_name=self.name,
                category=self.category,
                title="Servicio web objetivo activo y cabeceras recolectadas",
                severity="Info",
                endpoint="/",
                summary=(
                    f"Conexión TCP verificada en {host}:{port} y respuesta HTTP "
                    f"{resp.status_code} recibida."
                ),
                evidence={
                    "host": host,
                    "port": port,
                    "socket_connected": True,
                    "status_code": resp.status_code,
                    "headers": cabeceras,
                },
            )
        ]


def _cargar_modulo_opcional(ruta_modulo: str, nombre_clase: str) -> type[BaseAuditModule] | None:
    """Importa dinámicamente módulos opcionales de otras ramas del equipo."""
    try:
        mod = importlib.import_module(ruta_modulo)
        cls = getattr(mod, nombre_clase, None)
        return cls
    except ModuleNotFoundError:
        return None


def _construir_plan_modulos(modulo_solicitado: str) -> list[BaseAuditModule]:
    """Construye la secuencia de módulos a ejecutar según -m / --module."""
    recon_cls = _cargar_modulo_opcional("src.modules.reconocimiento", "ReconocimientoModule")
    escaneo_cls = _cargar_modulo_opcional("src.modules.escaneo", "EscaneoModule")

    recon_mod: BaseAuditModule = recon_cls() if recon_cls is not None else _ReconocimientoNativoModule()
    registro: dict[str, list[BaseAuditModule]] = {
        "recon": [recon_mod] + ([escaneo_cls()] if escaneo_cls is not None else []),
        "bac": [AccessControlModule()],
        "misconfig": [MisconfigurationModule()],
        "sqli": [InjectionModule()],
    }

    if modulo_solicitado == "all":
        return (
            registro["recon"]
            + registro["bac"]
            + registro["misconfig"]
            + registro["sqli"]
        )
    return registro[modulo_solicitado]


def _resolver_rutas_salida(output_base: str) -> tuple[Path, Path]:
    """Calcula las rutas .json y .md a partir de la ruta base indicada en -o."""
    base_path = Path(output_base)
    if base_path.suffix.lower() in {".json", ".md"}:
        base_path = base_path.with_suffix("")
    base_path.parent.mkdir(parents=True, exist_ok=True)
    return base_path.with_suffix(".json"), base_path.with_suffix(".md")


def _escribir_reporte_json(
    ruta_json: Path,
    objetivo: str,
    modulo: str,
    fecha_iso: str,
    findings: list[Finding],
) -> None:
    payload: dict[str, Any] = {
        "metadata": {
            "herramienta": HERRAMIENTA_NOMBRE,
            "objetivo": objetivo,
            "modulo_ejecutado": modulo,
            "fecha_ejecucion": fecha_iso,
        },
        "target": objetivo,
        "total_findings": len(findings),
        "findings": [asdict(item) for item in findings],
    }
    ruta_json.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def _escribir_reporte_markdown(
    ruta_md: Path,
    objetivo: str,
    modulo: str,
    fecha_iso: str,
    findings: list[Finding],
) -> None:
    lineas: list[str] = [
        f"# Reporte de Auditoría - {HERRAMIENTA_NOMBRE}",
        "",
        "## Resumen de Ejecución",
        "",
        f"- **Objetivo validado:** `{objetivo}`",
        f"- **Módulo ejecutado:** `{modulo}`",
        f"- **Fecha (UTC):** `{fecha_iso}`",
        f"- **Total de hallazgos:** {len(findings)}",
        "- **Salvaguardas éticas:** Perímetro loopback validado y consentimiento `ACEPTO` verificado.",
        "",
        "## Hallazgos Registrados",
        "",
    ]

    if not findings:
        lineas.append("No se registraron hallazgos durante la ejecución controlada.")
    else:
        for idx, item in enumerate(findings, start=1):
            evidencia_json = json.dumps(item.evidence, ensure_ascii=False)
            lineas.extend(
                [
                    f"### {idx}. {item.title}",
                    "",
                    f"- **Módulo:** `{item.module_name}`",
                    f"- **Categoría:** {item.category}",
                    f"- **Severidad:** {item.severity}",
                    f"- **Endpoint:** `{item.endpoint}`",
                    f"- **Resumen:** {item.summary}",
                    f"- **Evidencia:** `{evidencia_json}`",
                    "",
                ]
            )

    ruta_md.write_text("\n".join(lineas), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    """Flujo principal del CLI con barreras éticas obligatorias."""
    args = parsear_argumentos(argv)

    # Barrera 1: Validación estricta de perímetro antes de abrir sockets o pedir input.
    objetivo = validar_perimetro(args.target)
    print(f"[+] Perímetro autorizado verificado: {objetivo}")

    # Barrera 2: Consentimiento ético explícito ('ACEPTO' en STDIN).
    solicitar_consentimiento_etico()
    print(f"[+] Consentimiento ético aceptado. Iniciando módulo '{args.module}'...")

    client = HTTPClientNativo(base_url=objetivo, timeout=5.0, min_delay=0.1)
    modulos = _construir_plan_modulos(args.module)
    hallazgos: list[Finding] = []

    try:
        for mod in modulos:
            print(f"[*] Ejecutando módulo: {mod.name} ({mod.category})")
            resultados = mod.run(client)
            hallazgos.extend(resultados)
    except (urllib.error.URLError, OSError) as exc:
        print(
            f"[!] Error de conexión contra el entorno local {objetivo}: {exc}. "
            "Verifique que el contenedor Docker OWASP Juice Shop esté activo.",
            file=sys.stderr,
        )
        return 1

    fecha_iso = datetime.now(timezone.utc).isoformat()
    ruta_json, ruta_md = _resolver_rutas_salida(args.output)
    _escribir_reporte_json(ruta_json, objetivo, args.module, fecha_iso, hallazgos)
    _escribir_reporte_markdown(ruta_md, objetivo, args.module, fecha_iso, hallazgos)

    print(f"[+] Auditoría finalizada. Hallazgos registrados: {len(hallazgos)}")
    print(f"[+] Reporte JSON: {ruta_json}")
    print(f"[+] Reporte Markdown: {ruta_md}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
