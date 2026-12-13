from __future__ import annotations

import time
from typing import Any
from urllib.parse import urljoin

import requests

class ControlledHttpClient:
    "Cliente HTTP con límite de ritmo, timeout y trazabilidad básica."

    def __init__(self, base_url:str, timeout: float = 5.0, min_delay: float = 0.25) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.min_delay = min_delay
        self._last_request_at: float = 0.0
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": "JuiceAuditCLI/0.1 (Academic lab)"})

    def _throttle(self) -> None:
        elapsed = time.monotonic() - self._last_request_at
        if elapsed < self.min_delay:
            time.sleep(self.min_delay - elapsed)

    def get(self, path: str, **kwargs: Any) -> requests.Response:
        self._throttle()
        url = urljoin(f"{self.base_url}/", path.lstrip("/"))
        response = self._session.get(url, timeout=self.timeout, **kwargs)
        self._last_request_at = time.monotonic()
        return response

    def post(self, path: str, **kwargs: Any) -> requests.Response:
        self._throttle()
        url = urljoin(f"{self.base_url}/", path.lstrip("/"))
        response = self._session.post(url, timeout=self.timeout, **kwargs)
        self._last_request_at = time.monotonic()
        return response