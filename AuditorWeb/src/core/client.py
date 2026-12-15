from __future__ import annotations

from src.core.gatekeeper import HTTPClientNativo


class ControlledHttpClient(HTTPClientNativo):
    """Cliente HTTP controlado heredado de HTTPClientNativo (cero dependencias externas)."""

    def __init__(self, base_url: str, timeout: float = 5.0, min_delay: float = 0.25) -> None:
        super().__init__(
            base_url=base_url,
            timeout=timeout,
            min_delay=min_delay,
            user_agent="JuiceAuditCLI/0.1 (Academic lab)",
        )
