from __future__ import annotations

from src.core.models import Finding


def hallazgos_de_ejemplo() -> list[Finding]:
    """Devuelve una lista de hallazgos de muestra (2 reales + 3 simulados)."""
    return [
        # Son como los que producen los módulos 2 y 3
        Finding(
            module_name="reconocimiento",
            category="Reconocimiento",
            title="Reconocimiento del objetivo",
            severity="Info",
            endpoint="/",
            summary="Se establecio conexion y se recolectaron las cabeceras HTTP.",
            evidence={"host": "127.0.0.1", "port": 3000, "status_code": 200},
        ),
        Finding(
            module_name="escaneo",
            category="Escaneo",
            title="Directorio de descarga accesible",
            severity="Low",
            endpoint="/ftp/",
            summary="El endpoint de descarga respondio con estado 200.",
            evidence={"method": "GET", "status_code": 200},
        ),
        # ESTOS SON SIMULADOS (JAVI DEBE ENTREGAR EN SU MÓDULO ALGO ASÍ MÁS O MENOS):
        Finding(
            module_name="injection",
            category="A05:2025 - Injection",
            title="Bypass de autenticacion por inyeccion SQL en el login",
            severity="Critical",
            endpoint="POST /rest/user/login",
            summary="El payload de inyeccion devolvio un token de sesion valido.",
            evidence={
                "method": "POST",
                "status_code": 200,
                "payload_enviado": "admin@juice-sh.op' OR 1=1--",
                "token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.cuerpo.firma",
                "estado": "VULNERABLE",
            },
        ),
        Finding(
            module_name="access_control",
            category="A01:2025 - Broken Access Control",
            title="Lectura de /etc/passwd por salto de directorio",
            severity="High",
            endpoint="GET /ftp/",
            summary="La manipulacion del parametro de archivo permitio leer el sistema.",
            evidence={
                "method": "GET",
                "status_code": 200,
                "payload_enviado": "?md-debug=../../../../etc/passwd",
                "evidencia_capturada": "root:x:0:0:",
                "estado": "VULNERABLE",
            },
        ),
        Finding(
            module_name="misconfiguration",
            category="A02:2025 - Security Misconfiguration",
            title="Cabeceras HTTP de seguridad ausentes en la respuesta raiz",
            severity="Medium",
            endpoint="/",
            summary="Faltan cabeceras recomendadas en la respuesta HTTP.",
            evidence={
                "status_code": 200,
                "missing_headers": ["Content-Security-Policy", "X-Frame-Options"],
            },
        ),
    ]