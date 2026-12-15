"""Re-exportación pública del Módulo 1 (Core, CLI Parser y Gatekeeper Ético)."""

from src.core.gatekeeper import (
    BANNER_ETICO,
    DEFAULT_OUTPUT_BASE,
    HTTPClientNativo,
    HTTPResponseNativo,
    MENSAJE_BLOQUEO_ETICO,
    MODULOS_PERMITIDOS,
    crear_parser,
    es_objetivo_loopback,
    normalizar_objetivo,
    parsear_argumentos,
    solicitar_consentimiento_etico,
    validar_perimetro,
)

__all__ = [
    "BANNER_ETICO",
    "DEFAULT_OUTPUT_BASE",
    "HTTPClientNativo",
    "HTTPResponseNativo",
    "MENSAJE_BLOQUEO_ETICO",
    "MODULOS_PERMITIDOS",
    "crear_parser",
    "es_objetivo_loopback",
    "normalizar_objetivo",
    "parsear_argumentos",
    "solicitar_consentimiento_etico",
    "validar_perimetro",
]
