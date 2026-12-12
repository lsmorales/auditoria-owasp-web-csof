from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlparse

ETHICS_BANNER = """
======================================================================================
AVISO ÉTICO Y DE AUTORIZACIÓN - AUDITORÍA EN ENTORNO CONTROLADO
Esta herramienta está destinada exclusivamente a fines académicos y
defensivos autorizados sobre entornos locales de prueba (p. ej.,
OWASP Juice Shop). Su uso fuera de objetivos permitidos o sin
autorización explícita está restringido.
======================================================================================
"""

@dataclass(frozen = True)
class ScopePolicy:
    allowed_hosts: tuple[str, ...]
    allowed_cidrs: tuple[str, ...]
    allowed_domains: tuple[str, ...]

class ScopeViolationError(ValueError):
    "Se lanza cuando el objetivo solicitado está fuera del alcance permitido."

def confirm_ethics_banner(auto_accept: bool = False) -> bool:
    print(ETHICS_BANNER)
    if auto_accept:
        print("[*] Aceptación ética confirmada mediante parámetro de laboratorio.")
        return True

    response = input("¿Confirma que audita un objetivo autorizado bajo políticas éticas? (s/N): ").strip().lower()
    return response in {"s", "si", "sí", "y", "yes"}

def is_target_allowed(target_url: str, policy: ScopePolicy) -> bool:
    parsed = urlparse(target_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False

    host = parsed.hostname.lower()

    if host in {h.lower() for h in policy.allowed_hosts}:
        return True

    try:
        ip_obj = ipaddress.ip_address(host)
        for cidr in policy.allowed_cidrs:
            if ip_obj in ipaddress.ip_network(cidr, strict=False):
                return True
    except ValueError:
        pass

    return False

def enforce_scope(target_url: str, policy: ScopePolicy) -> str:
    normalized = target_url.rstrip("/")
    if not is_target_allowed(normalized, policy):
        raise ScopeViolationError(
            f"Objetivo bloqueado por salvaguarda ética: '{target_url}' no está en la lista de destinos permitidos."
        )
    return normalized