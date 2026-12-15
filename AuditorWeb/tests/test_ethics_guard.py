from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.ethics.guard import ScopePolicy, ScopeViolationError, enforce_scope
from src.main import main


class TestEthicsGuard(unittest.TestCase):
    def test_allowlist_permite_localhost_y_bloquea_externo(self) -> None:
        policy = ScopePolicy(
            allowed_hosts=("127.0.0.1", "localhost"),
            allowed_cidrs=("127.0.0.0/8",),
            allowed_domains=(),
        )
        self.assertEqual(
            enforce_scope("http://127.0.0.1:3000", policy),
            "http://127.0.0.1:3000",
        )

        with self.assertRaises(ScopeViolationError):
            enforce_scope("http://192.0.2.10:3000", policy)

    def test_banner_rechazado_cancela_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            out_file = Path(tmp_dir) / "report.json"
            with patch("builtins.input", return_value="n"):
                exit_code = main([
                    "--target", "http://127.0.0.1:3000",
                    "--output", str(out_file),
                ])
            self.assertEqual(exit_code, 1)
            self.assertFalse(out_file.exists())


if __name__ == "__main__":
    unittest.main()
