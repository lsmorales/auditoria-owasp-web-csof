import json
import tempfile
import unittest
from pathlib import Path

from tests.datos_de_relleno import hallazgos_de_ejemplo
from src.reporting.generator import write_json_report, write_markdown_report


class TestReporteLilian(unittest.TestCase):
    def test_json_tiene_metadatos_y_orden(self):
        with tempfile.TemporaryDirectory() as carpeta:
            salida = write_json_report(
                "http://127.0.0.1:3000",
                hallazgos_de_ejemplo(),
                Path(carpeta) / "r.json",
            )
            datos = json.loads(salida.read_text(encoding="utf-8"))
        self.assertEqual(datos["total_findings"], 5)
        self.assertEqual(
            datos["metadata"]["herramienta"], "Auditor Ofensivo OWASP CLI v1.0"
        )
        self.assertEqual(datos["findings"][0]["severity"], "Critical")

    def test_markdown_censura_el_token(self):
        with tempfile.TemporaryDirectory() as carpeta:
            salida = write_markdown_report(
                "http://127.0.0.1:3000",
                hallazgos_de_ejemplo(),
                Path(carpeta) / "r.md",
            )
            texto = salida.read_text(encoding="utf-8")
        self.assertIn("Matriz Resumen de Hallazgos", texto)
        self.assertNotIn("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9", texto)


if __name__ == "__main__":
    unittest.main()