"""Pruebas unitarias nativas (unittest) para el Módulo 1: Core y Gatekeeper Ético."""

from __future__ import annotations

import contextlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

# Asegura importaciones desde la raíz de AuditorWeb independientemente del CWD.
_ROOT_DIR = Path(__file__).resolve().parents[1]
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

import auditor_owasp
from core.gatekeeper import (
    HTTPClientNativo,
    MENSAJE_BLOQUEO_ETICO,
    parsear_argumentos,
    solicitar_consentimiento_etico,
    validar_perimetro,
)


class _DummyLoopbackHandler(BaseHTTPRequestHandler):
    """Servidor HTTP local mínimo para probar peticiones autorizadas y redirecciones."""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/redirect-externo":
            self.send_response(302)
            self.send_header("Location", "http://8.8.8.8/evil")
            self.end_headers()
            return
        if self.path.startswith("/rest/products/search"):
            if "%27" in self.path or "'" in self.path:
                body = b'{"status":"success","data":[]}'
            else:
                body = b'{"status":"success","data":[{"id":1,"name":"Apple"}]}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path in {"/api/Users", "/rest/admin/application-configuration"}:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "JuiceShop-Lab")
        self.end_headers()
        self.wfile.write(b"<html><body>OWASP Juice Shop</body></html>")

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        self.send_response(401)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"received": raw}).encode("utf-8"))


class TestGatekeeperPerimetro(unittest.TestCase):
    """a) y b) Validación estricta de perímetro loopback antes de abrir sockets."""

    def test_bloquea_ips_y_dominios_externos_sin_abrir_sockets(self) -> None:
        objetivos_prohibidos = [
            "http://8.8.8.8",
            "http://192.168.1.50",
            "https://google.com",
            "http://0.0.0.0:3000",
            "http://localhost.evil.com:3000",
            "http://127.0.0.1@8.8.8.8:3000",
            "file:///etc/passwd",
            "",
        ]
        for target in objetivos_prohibidos:
            with self.subTest(target=target):
                stderr_buf = io.StringIO()
                with (
                    patch("socket.socket") as mock_socket,
                    patch("socket.create_connection") as mock_create_conn,
                    patch("urllib.request.urlopen") as mock_urlopen,
                    contextlib.redirect_stderr(stderr_buf),
                ):
                    with self.assertRaises(SystemExit) as exc_ctx:
                        validar_perimetro(target)

                    self.assertEqual(exc_ctx.exception.code, 1)
                    self.assertIn(MENSAJE_BLOQUEO_ETICO, stderr_buf.getvalue())
                    mock_socket.assert_not_called()
                    mock_create_conn.assert_not_called()
                    mock_urlopen.assert_not_called()

    def test_acepta_loopback_y_localhost(self) -> None:
        self.assertEqual(
            validar_perimetro("http://127.0.0.1:3000"),
            "http://127.0.0.1:3000",
        )
        self.assertEqual(
            validar_perimetro("http://localhost:3000"),
            "http://localhost:3000",
        )
        self.assertEqual(
            validar_perimetro("127.0.0.1:3000"),
            "http://127.0.0.1:3000",
        )


class TestGatekeeperConsentimientoEtico(unittest.TestCase):
    """c) Gestor de consentimiento ético con confirmación exacta ACEPTO."""

    def test_rechaza_si_no_escribe_exactamente_acepto(self) -> None:
        entradas_invalidas = ["NO", "si", "s", "acepto", "ACEPTO!", ""]
        for entrada in entradas_invalidas:
            with self.subTest(entrada=entrada):
                stdout_buf = io.StringIO()
                with (
                    patch("builtins.input", return_value=entrada),
                    contextlib.redirect_stdout(stdout_buf),
                ):
                    with self.assertRaises(SystemExit) as exc_ctx:
                        solicitar_consentimiento_etico()
                    self.assertEqual(exc_ctx.exception.code, 0)

                salida = stdout_buf.getvalue()
                self.assertIn("Ley Especial Contra los Delitos Informáticos", salida)
                self.assertIn("37.313", salida)
                self.assertIn("Universidad Católica Andrés Bello", salida)

    def test_rechaza_ante_eof_en_stdin(self) -> None:
        with (
            patch("builtins.input", side_effect=EOFError),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(SystemExit) as exc_ctx:
                solicitar_consentimiento_etico()
            self.assertEqual(exc_ctx.exception.code, 0)

    def test_acepta_cuando_escribe_exactamente_acepto(self) -> None:
        with (
            patch("builtins.input", return_value="ACEPTO"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertTrue(solicitar_consentimiento_etico())


class TestHTTPClientNativoYCLI(unittest.TestCase):
    """Pruebas del cliente HTTP desacoplado, parser CLI y flujo integrado."""

    def test_parser_cli_valores_por_defecto_y_argumentos(self) -> None:
        args = parsear_argumentos(["-t", "http://127.0.0.1:3000"])
        self.assertEqual(args.target, "http://127.0.0.1:3000")
        self.assertEqual(args.module, "all")
        self.assertEqual(args.output, "./evidencias/reporte_auditoria")

    def test_cliente_bloquea_objetivo_externo_en_init_y_en_peticiones(self) -> None:
        with (
            patch("socket.socket") as mock_socket,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            with self.assertRaises(SystemExit) as exc_ctx:
                HTTPClientNativo("http://8.8.8.8")
            self.assertEqual(exc_ctx.exception.code, 1)
            mock_socket.assert_not_called()

        client = HTTPClientNativo("http://127.0.0.1:3000")
        with (
            patch("socket.socket") as mock_socket,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            with self.assertRaises(SystemExit) as exc_ctx:
                client.get("http://192.168.1.50/admin")
            self.assertEqual(exc_ctx.exception.code, 1)
            mock_socket.assert_not_called()

    def test_cliente_y_cli_funcionan_contra_loopback_y_bloquean_redirect_externo(self) -> None:
        server = HTTPServer(("127.0.0.1", 0), _DummyLoopbackHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base_url = f"http://127.0.0.1:{port}"
            client = HTTPClientNativo(base_url, timeout=3.0)

            resp_get = client.get("/")
            self.assertEqual(resp_get.status_code, 200)
            self.assertIn("Server", resp_get.headers)
            self.assertEqual(resp_get.headers.get("server"), "JuiceShop-Lab")

            resp_post = client.post("/rest/user/login", json={"email": "test"})
            self.assertEqual(resp_post.status_code, 401)
            self.assertIn("test", resp_post.text)

            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as exc_ctx:
                    client.get("/redirect-externo")
                self.assertEqual(exc_ctx.exception.code, 1)

            with tempfile.TemporaryDirectory() as tmp_dir:
                out_base = Path(tmp_dir) / "evidencias" / "reporte_auditoria"
                with (
                    patch("builtins.input", return_value="ACEPTO"),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    code = auditor_owasp.main(
                        ["-t", base_url, "-m", "all", "-o", str(out_base)]
                    )

                self.assertEqual(code, 0)
                json_path = out_base.with_suffix(".json")
                md_path = out_base.with_suffix(".md")
                self.assertTrue(json_path.exists())
                self.assertTrue(md_path.exists())

                report_data = json.loads(json_path.read_text(encoding="utf-8"))
                self.assertEqual(report_data["target"], base_url)
                self.assertGreaterEqual(report_data["total_findings"], 4)
                self.assertIn("Auditor Ofensivo OWASP CLI v1.0", md_path.read_text(encoding="utf-8"))
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
