from pathlib import Path
import pytest

from src.ethics.guard import ScopePolicy, ScopeViolationError, confirm_ethics_banner, enforce_scope
from src.main import main

def test_allowlist_permite_localhost_y_bloquea_externo():
    policy = ScopePolicy(
        allowed_hosts=("127.0.0.1", "localhost"),
        allowed_cidrs=("127.0.0.0/8",),
        allowed_domains=()
    )
    assert enforce_scope("http://127.0.0.1:3000", policy) == "http://127.0.0.1:3000"

    with pytest.raises(ScopeViolationError):
        enforce_scope("http://192.0.2.10:3000", policy)

def test_banner_rechazado_cancela_cli(monkeypatch, tmp_path: Path):
    monkeypatch.setattr("builtins.input", lambda _:"n")
    out_file = tmp_path / "report.json"

    exit_code = main([
        "--target", "http://127.0.0.1:3000",
        "--output", str(out_file),
    ])
    assert exit_code == 1
    assert not out_file.exists()