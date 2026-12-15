"""Módulo 1: Core, CLI Parser y Salvaguardas Éticas (Gatekeeper).

Implementado exclusivamente con la biblioteca estándar de Python 3.12 (CPython)
sin dependencias externas ni llamadas a herramientas del sistema operativo.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import ipaddress
import json
import sys
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

MENSAJE_BLOQUEO_ETICO = (
    "[BLOQUEO ÉTICO] Objetivo no autorizado: "
    "la herramienta solo opera sobre 127.0.0.1/localhost."
)

MODULOS_PERMITIDOS: tuple[str, ...] = ("all", "recon", "sqli", "bac", "misconfig")
DEFAULT_OUTPUT_BASE = "./evidencias/reporte_auditoria"

BANNER_ETICO = """
================================================================================
ADVERTENCIA LEGAL Y DESCARGO DE RESPONSABILIDAD ÉTICA
Auditor Ofensivo OWASP CLI v1.0 - Ciberseguridad Ofensiva (UCAB)
================================================================================
Esta herramienta ha sido desarrollada con fines exclusivamente académicos en la
Universidad Católica Andrés Bello (UCAB), bajo la filosofía de hacking ético
(White Hat) y restringida por diseño al entorno de laboratorio local
(127.0.0.1:3000 - Contenedor Docker bkimminich/juice-shop:v17.1.1).

Marco legal aplicable (República Bolivariana de Venezuela):
  Ley Especial Contra los Delitos Informáticos (Gaceta Oficial N° 37.313):
  - Artículo 6: Acceso indebido a sistemas protegidos.
  - Artículo 7: Sabotaje o daño a sistemas que utilicen tecnologías de info.
  - Artículo 9: Acceso indebido o sabotaje a sistemas protegidos.
  - Artículo 11: Espionaje informático (obtención o difusión indebida).

El uso de esta herramienta contra cualquier sistema o red sin autorización
expresa y por escrito constituye un delito sancionado por la ley vigente.
Al continuar, usted declara operar exclusivamente sobre su entorno local.
================================================================================
Escriba exactamente ACEPTO para continuar (cualquier otra entrada aborta):
""".strip()


class _CaseInsensitiveHeaders(dict):
    """Diccionario de cabeceras HTTP insensible a mayúsculas y minúsculas."""

    def __init__(self, initial: dict[str, str] | Any = None) -> None:
        super().__init__()
        self._lower_map: dict[str, str] = {}
        if initial:
            for key, value in dict(initial).items():
                self[key] = value

    def __setitem__(self, key: str, value: str) -> None:
        k_str = str(key)
        k_low = k_str.lower()
        existing = self._lower_map.get(k_low)
        if existing is not None and existing != k_str:
            super().__delitem__(existing)
        self._lower_map[k_low] = k_str
        super().__setitem__(k_str, str(value))

    def __contains__(self, key: object) -> bool:
        if not isinstance(key, str):
            return False
        return key.lower() in self._lower_map

    def __getitem__(self, key: str) -> str:
        real_key = self._lower_map.get(key.lower())
        if real_key is None:
            raise KeyError(key)
        return super().__getitem__(real_key)

    def get(self, key: str, default: Any = None) -> Any:
        real_key = self._lower_map.get(key.lower())
        if real_key is None:
            return default
        return super().get(real_key, default)


@dataclass
class HTTPResponseNativo:
    """Respuesta HTTP encapsulada compatible con módulos de auditoría."""

    status_code: int
    headers: _CaseInsensitiveHeaders
    body: bytes
    url: str

    @property
    def text(self) -> str:
        """Devuelve el cuerpo decodificado en UTF-8 de forma segura."""
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        """Deserializa el cuerpo de respuesta como JSON."""
        return json.loads(self.text)


def crear_parser() -> argparse.ArgumentParser:
    """Construye el parser de argumentos CLI estándar."""
    parser = argparse.ArgumentParser(
        prog="auditor_owasp.py",
        description=(
            "Auditor Ofensivo OWASP CLI v1.0 - "
            "Evaluación controlada sobre OWASP Juice Shop (127.0.0.1:3000)"
        ),
    )
    parser.add_argument(
        "-t",
        "--target",
        required=True,
        help="URL o IP del objetivo local autorizado (ej. http://127.0.0.1:3000)",
    )
    parser.add_argument(
        "-m",
        "--module",
        default="all",
        choices=MODULOS_PERMITIDOS,
        help="Módulo a ejecutar: all, recon, sqli, bac, misconfig (por defecto: all)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=DEFAULT_OUTPUT_BASE,
        help=(
            "Ruta base para los reportes .json y .md "
            "(por defecto: ./evidencias/reporte_auditoria)"
        ),
    )
    return parser


def parsear_argumentos(argv: list[str] | None = None) -> argparse.Namespace:
    """Parsea los argumentos de línea de comandos."""
    return crear_parser().parse_args(argv)


def _preparar_url_para_analisis(target_url: str) -> urllib.parse.ParseResult | None:
    """Prepara una URL o host/puerto para inspección perimetral sin red."""
    if not isinstance(target_url, str):
        return None
    raw = target_url.strip()
    if not raw or any(ch.isspace() for ch in raw):
        return None

    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        if parsed.scheme.lower() not in ("http", "https"):
            return None
    else:
        if raw.startswith("/"):
            return None
        parsed = urllib.parse.urlparse(f"http://{raw}")

    if not parsed.netloc or not parsed.hostname:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None

    try:
        port = parsed.port
    except ValueError:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None

    return parsed


def es_objetivo_loopback(target_url: str) -> bool:
    """Valida si el objetivo corresponde estrictamente a loopback o 'localhost'."""
    parsed = _preparar_url_para_analisis(target_url)
    if parsed is None or parsed.hostname is None:
        return False

    host = parsed.hostname
    if host == "localhost":
        return True

    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def normalizar_objetivo(target_url: str) -> str:
    """Normaliza la URL del objetivo validado (esquema + netloc + ruta sin '/' final)."""
    parsed = _preparar_url_para_analisis(target_url)
    if parsed is None:
        raise ValueError(f"Objetivo inválido: {target_url!r}")
    normalized = urllib.parse.urlunparse(
        (
            parsed.scheme.lower(),
            parsed.netloc,
            parsed.path.rstrip("/"),
            "",
            parsed.query,
            "",
        )
    )
    return normalized.rstrip("/")


def validar_perimetro(target_url: str) -> str:
    """Primera barrera ética: valida loopback antes de abrir cualquier socket.

    Si el objetivo no es loopback (127.0.0.1 / ::1) ni 'localhost', imprime el
    mensaje de bloqueo en stderr y aborta inmediatamente con sys.exit(1).
    """
    if not es_objetivo_loopback(target_url):
        print(MENSAJE_BLOQUEO_ETICO, file=sys.stderr)
        sys.exit(1)
    return normalizar_objetivo(target_url)


def solicitar_consentimiento_etico() -> bool:
    """Segunda barrera ética: muestra el banner legal y exige 'ACEPTO' en STDIN.

    Cualquier entrada distinta a 'ACEPTO' (o interrupción de entrada) aborta
    inmediatamente con sys.exit(0).
    """
    print(BANNER_ETICO)
    try:
        respuesta = input("Confirmación: ")
    except (EOFError, KeyboardInterrupt):
        print("\n[!] Ejecución abortada: no se confirmó el consentimiento ético.")
        sys.exit(0)

    if respuesta.strip() != "ACEPTO":
        print("[!] Ejecución abortada: debe escribir exactamente ACEPTO para continuar.")
        sys.exit(0)

    return True


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Impide redirecciones HTTP hacia objetivos fuera del perímetro loopback."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        destino = urllib.parse.urljoin(req.full_url, newurl)
        validar_perimetro(destino)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class HTTPClientNativo:
    """Cliente HTTP seguro basado únicamente en urllib.request.

    Ejecuta validar_perimetro() en su inicialización y antes de despachar
    cualquier petición GET o POST, evitando por diseño el escape de perímetro.
    """

    def __init__(
        self,
        base_url: str,
        timeout: float = 5.0,
        min_delay: float = 0.0,
        user_agent: str = "AuditorOfensivoOWASP-CLI/1.0 (UCAB Academic Lab)",
    ) -> None:
        self.base_url = validar_perimetro(base_url)
        self.timeout = float(timeout)
        self.min_delay = float(min_delay)
        self.user_agent = user_agent
        self._last_request_at: float = 0.0
        # Se desactiva el uso de proxies del sistema para garantizar tráfico local.
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _SafeRedirectHandler(),
        )

    def _throttle(self) -> None:
        if self.min_delay <= 0:
            return
        elapsed = time.monotonic() - self._last_request_at
        if elapsed < self.min_delay:
            time.sleep(self.min_delay - elapsed)

    def _construir_url(self, path: str, params: dict[str, Any] | None = None) -> str:
        if "://" in path:
            url = path
        else:
            url = urllib.parse.urljoin(f"{self.base_url}/", path.lstrip("/"))

        if params:
            parsed = urllib.parse.urlparse(url)
            query_actual = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
            for key, value in params.items():
                query_actual.append((str(key), str(value)))
            nueva_query = urllib.parse.urlencode(query_actual)
            url = urllib.parse.urlunparse(parsed._replace(query=nueva_query))
        return url

    def _serializar_cuerpo(
        self,
        data: bytes | str | dict[str, Any] | None,
        json_payload: Any,
        req_headers: dict[str, str],
    ) -> bytes | None:
        if json_payload is not None:
            req_headers.setdefault("Content-Type", "application/json; charset=utf-8")
            return json.dumps(json_payload).encode("utf-8")
        if data is None:
            return None
        if isinstance(data, bytes):
            return data
        if isinstance(data, str):
            return data.encode("utf-8")
        if isinstance(data, dict):
            req_headers.setdefault(
                "Content-Type", "application/x-www-form-urlencoded; charset=utf-8"
            )
            return urllib.parse.urlencode(data).encode("utf-8")
        raise TypeError(f"Tipo de cuerpo no soportado: {type(data).__name__}")

    def request(
        self,
        method: str,
        path: str = "/",
        *,
        params: dict[str, Any] | None = None,
        data: bytes | str | dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        **kwargs: Any,
    ) -> HTTPResponseNativo:
        """Valida el perímetro y ejecuta una petición HTTP nativa controlada."""
        validar_perimetro(self.base_url)
        full_url = self._construir_url(path, params=params)
        validar_perimetro(full_url)

        req_headers: dict[str, str] = {"User-Agent": self.user_agent}
        if headers:
            req_headers.update(headers)

        json_payload = kwargs.pop("json", None)
        timeout = float(kwargs.pop("timeout", self.timeout))
        body_bytes = self._serializar_cuerpo(data, json_payload, req_headers)

        self._throttle()
        req = urllib.request.Request(
            url=full_url,
            data=body_bytes,
            headers=req_headers,
            method=method.upper(),
        )

        try:
            with self._opener.open(req, timeout=timeout) as resp:
                raw_body = resp.read()
                resp_headers = _CaseInsensitiveHeaders(resp.headers.items())
                status_code = int(resp.getcode() or 200)
                final_url = resp.geturl()
        except urllib.error.HTTPError as exc:
            raw_body = exc.read() if exc.fp is not None else b""
            resp_headers = _CaseInsensitiveHeaders(exc.headers.items() if exc.headers else {})
            status_code = int(exc.code)
            final_url = exc.geturl() or full_url
        finally:
            self._last_request_at = time.monotonic()

        return HTTPResponseNativo(
            status_code=status_code,
            headers=resp_headers,
            body=raw_body,
            url=final_url,
        )

    def get(self, path: str = "/", **kwargs: Any) -> HTTPResponseNativo:
        """Ejecuta una petición HTTP GET validando previamente el perímetro."""
        return self.request(
            "GET",
            path,
            params=kwargs.pop("params", None),
            headers=kwargs.pop("headers", None),
            **kwargs,
        )

    def post(self, path: str = "/", **kwargs: Any) -> HTTPResponseNativo:
        """Ejecuta una petición HTTP POST validando previamente el perímetro."""
        return self.request(
            "POST",
            path,
            params=kwargs.pop("params", None),
            data=kwargs.pop("data", None),
            headers=kwargs.pop("headers", None),
            **kwargs,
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
