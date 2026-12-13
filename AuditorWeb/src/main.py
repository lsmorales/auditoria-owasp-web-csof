from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from src.core.client import ControlledHttpClient
from src.ethics.guard import ScopePolicy, ScopeViolationError, confirm_ethics_banner, enforce_scope
from src.modules.access_control import AccessControlModule
from src.modules.base import BaseAuditModule
from src.modules.escaneo import EscaneoModule
from src.modules.injection import InjectionModule
from src.modules.misconfiguration import MisconfigurationModule
from src.modules.reconocimiento import ReconocimientoModule
from src.reporting.generator import write_json_report

def load_policy(config_path: Path) -> ScopePolicy:
    data = json.loads(config_path.read_text(encoding="utf-8"))
    return ScopePolicy(
        allowed_hosts=tuple(data.get("allowed_hosts", [])),
        allowed_cidrs=tuple(data.get("allowed_cidrs", [])),
        allowed_domains=tuple(data.get("allowed_domains", [])),
    )

def build_registry() -> dict[str, BaseAuditModule]:
    modules: list[BaseAuditModule] = [
        ReconocimientoModule(),
        EscaneoModule(),
        AccessControlModule(),
        MisconfigurationModule(),
        InjectionModule(),
    ]
    return {m.name: m for m in modules}

def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="CLI de auditoría controlada sobre OWASP Juice Shop")
    parser.add_argument("--target", default="http://127.0.0.1:3000", help="URL base del entorno local")
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("config/allowlist.json"),
        help="Ruta al archivo de destinos permitidos",
    )
    parser.add_argument(
        "--modules",
        nargs="+",
        default=[
            "reconocimiento",
            "escaneo",
            "access_control",
            "misconfiguration",
            "injection",
        ],
        help="Módulos a ejecutar",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("reports/findings.json"),
        help="Archivo JSON de salida de evidencias",
    )
    parser.add_argument(
        "--accept-ethics",
        action="store_true",
        help="Acepta el banner ético sin interacción en consola",
    )
    return parser.parse_args(argv)

def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if not confirm_ethics_banner(auto_accept=args.accept_ethics):
        print("[!] Ejecució cancelada: no se aceptó el descargo de responsabilidad ética.", file=sys.stderr)
        return 1

    try:
        policy = load_policy(args.config)
        validated_target = enforce_scope(args.target, policy)
    except (OSError, json.JSONDecodeError, ScopeViolationError) as exc:
        print(f"[!] Error de validación de alcance: {exc}", file=sys.stderr)
        return 1

    registry = build_registry()
    client = ControlledHttpClient(base_url=validated_target)
    all_findings = []

    for mod_name in args.modules:
        module = registry.get(mod_name)
        if not module:
            print(f"[!] Módulo desconocido omitido: {mod_name}", file=sys.stderr)
            continue
        all_findings.extend(module.run(client))

    report_file = write_json_report(validated_target, all_findings, args.output)
    print(f"[+] Auditoría finalizada. Evidencias guardadas en: {report_file}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())