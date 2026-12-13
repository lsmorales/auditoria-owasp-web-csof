from __future__ import annotations

import socket
import ssl
from urllib.parse import urlparse

from src.core.client import ControlledHttpClient
from src.core.models import Finding
from src.modules.base import BaseAuditModule


RESPONSE_HEADERS = ("Server", "X-Powered-By", "Content-Type")


class ReconocimientoModule(BaseAuditModule):
    name = "reconocimiento"
    category = "Reconocimiento"

    def run(self, client: ControlledHttpClient) -> list[Finding]:
        parsed = urlparse(client.base_url)
        host = parsed.hostname
        if host is None:
            raise ValueError("La URL de reconocimiento no contiene un host.")

        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        connected = False
        status_code: int | None = None
        collected_headers: dict[str, str] = {}
        error: str | None = None

        try:
            with socket.create_connection((host, port), timeout=client.timeout) as connection:
                connected = True
                target = connection

                if parsed.scheme == "https":
                    context = ssl.create_default_context()
                    target = context.wrap_socket(connection, server_hostname=host)

                request = (
                    f"GET / HTTP/1.1\r\n"
                    f"Host: {host}:{port}\r\n"
                    "User-Agent: JuiceAuditCLI/0.1 (Academic lab)\r\n"
                    "Connection: close\r\n\r\n"
                )
                target.sendall(request.encode("ascii"))

                response_chunks: list[bytes] = []
                while sum(map(len, response_chunks)) < 65_536:
                    chunk = target.recv(4096)
                    if not chunk:
                        break
                    response_chunks.append(chunk)

                response = b"".join(response_chunks).decode("latin-1")
                header_block = response.split("\r\n\r\n", 1)[0]
                lines = header_block.split("\r\n")

                if lines and lines[0].startswith("HTTP/"):
                    status_code = int(lines[0].split()[1])

                headers = {}
                for line in lines[1:]:
                    if ":" not in line:
                        continue
                    name, value = line.split(":", 1)
                    headers[name.lower()] = value.strip()

                collected_headers = {
                    header: headers[header.lower()]
                    for header in RESPONSE_HEADERS
                    if header.lower() in headers
                }
        except (OSError, ssl.SSLError, ValueError) as exc:
            error = str(exc)

        evidence: dict[str, object] = {
            "host": host,
            "port": port,
            "socket_connected": connected,
            "status_code": status_code,
            "headers": collected_headers,
        }
        if error is not None:
            evidence["error"] = error

        reachable = connected and status_code is not None
        summary = (
            "Se estableció una conexión de socket y se recolectaron las cabeceras HTTP."
            if reachable
            else "No se pudo completar el reconocimiento del objetivo."
        )

        return [
            Finding(
                module_name=self.name,
                category=self.category,
                title="Reconocimiento del objetivo",
                severity="Info",
                endpoint="/",
                summary=summary,
                evidence=evidence,
            )
        ]
