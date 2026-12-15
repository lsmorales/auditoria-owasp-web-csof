from __future__ import annotations

from typing import Any

from src.modules.escaneo import EscaneoModule
from src.modules.reconocimiento import ReconocimientoModule


class DummyResponse:
    def __init__(
        self,
        status_code: int,
        headers: dict[str, str] | None = None,
        text: str = "",
    ):
        self.status_code = status_code
        self.headers = headers or {}
        self.text = text


class DummyScanClient:
    def get(self, path: str, **kwargs: Any) -> DummyResponse:
        if path == "/ftp/":
            return DummyResponse(
                200,
                {"Content-Type": "text/html"},
                "listing directory /ftp/",
            )
        return DummyResponse(404)

    def post(self, path: str, **kwargs: Any) -> DummyResponse:
        return DummyResponse(401)


class DummyRecognitionClient:
    base_url = "http://127.0.0.1:3000"
    timeout = 5.0


class FakeSocket:
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: nginx\r\n"
        b"X-Powered-By: Express\r\n"
        b"Content-Type: text/html\r\n\r\n"
    )

    def __enter__(self) -> FakeSocket:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def sendall(self, request: bytes) -> None:
        assert b"GET / HTTP/1.1" in request

    def recv(self, size: int) -> bytes:
        response, self.response = self.response, b""
        return response


def test_reconocimiento_colecta_cabeceras_por_socket(monkeypatch):
    fake_socket = FakeSocket()
    monkeypatch.setattr(
        "src.modules.reconocimiento.socket.create_connection",
        lambda *args, **kwargs: fake_socket,
    )

    findings = ReconocimientoModule().run(DummyRecognitionClient())

    assert len(findings) == 1
    assert findings[0].module_name == "reconocimiento"
    assert findings[0].evidence["socket_connected"] is True
    assert findings[0].evidence["status_code"] == 200
    assert findings[0].evidence["headers"] == {
        "Server": "nginx",
        "X-Powered-By": "Express",
        "Content-Type": "text/html",
    }


def test_escaneo_detecta_descarga_y_endpoint_de_autenticacion():
    findings = EscaneoModule().run(DummyScanClient())

    assert [finding.endpoint for finding in findings] == [
        "/ftp/",
        "/rest/user/login",
    ]
    assert findings[0].evidence["method"] == "GET"
    assert findings[1].evidence["method"] == "POST"


def test_escaneo_no_confunde_fallback_html_con_git_config():
    class HtmlFallbackClient(DummyScanClient):
        def get(self, path: str, **kwargs: Any) -> DummyResponse:
            if path == "/.git/config":
                return DummyResponse(200, text="<html>OWASP Juice Shop</html>")
            return DummyResponse(404)

        def post(self, path: str, **kwargs: Any) -> DummyResponse:
            return DummyResponse(404)

    findings = EscaneoModule().run(HtmlFallbackClient())

    assert findings == []
