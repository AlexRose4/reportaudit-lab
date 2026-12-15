import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.reporte_auditoria import (
    buscar_reportes_cliente,
    cargar_configuracion,
    convertir_a_pdf,
    hash_password_legacy,
    notificar_cliente,
)


class TestReporteAuditoria(unittest.TestCase):

    def test_configuracion_yaml(self):
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = Path(carpeta) / "config.yaml"
            ruta.write_text("servicio: ReportAudit", encoding="utf-8")
            self.assertEqual(
                cargar_configuracion(ruta),
                {"servicio": "ReportAudit"},
            )

    def test_consulta_sql(self):
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = Path(carpeta) / "test.db"

            with sqlite3.connect(ruta) as conexion:
                conexion.execute(
                    "CREATE TABLE reportes (id INTEGER, cliente TEXT)"
                )
                conexion.execute(
                    "INSERT INTO reportes VALUES (?, ?)",
                    (1, "o'brien_ltd"),
                )

            self.assertEqual(
                buscar_reportes_cliente("o'brien_ltd", ruta),
                [(1, "o'brien_ltd")],
            )

            self.assertEqual(
                buscar_reportes_cliente("inexistente", ruta),
                [],
            )

    @patch("app.reporte_auditoria.subprocess.run")
    def test_pdf_valido(self, ejecutar):
        self.assertEqual(
            convertir_a_pdf("informe.html"),
            "informe.html.pdf",
        )
        ejecutar.assert_called_once_with(
            ["wkhtmltopdf", "informe.html", "informe.html.pdf"],
            check=False,
            shell=False,
        )

    def test_pdf_invalido(self):
        nombres = [
            "",
            "informe final.html",
            "../informe.html",
            "informe.txt",
            "-informe.html",
            "a" * 256 + ".html",
        ]

        for nombre in nombres:
            with self.subTest(nombre=nombre):
                with self.assertRaises(ValueError):
                    convertir_a_pdf(nombre)

    @patch(
        "app.reporte_auditoria.subprocess.run",
        side_effect=FileNotFoundError,
    )
    def test_pdf_sin_utilidad(self, ejecutar):
        self.assertEqual(
            convertir_a_pdf("informe.html"),
            "informe.html.pdf",
        )

    def test_hash_password(self):
        primero = hash_password_legacy("prueba")
        segundo = hash_password_legacy("prueba")

        self.assertNotEqual(primero, segundo)

        sal, derivado = primero.split(":")
        self.assertEqual(len(bytes.fromhex(sal)), 16)

        esperado = hashlib.pbkdf2_hmac(
            "sha256", b"prueba", bytes.fromhex(sal), 600_000
        )

        self.assertEqual(derivado, esperado.hex())

    def test_notificacion(self):
        with patch("builtins.print") as registro:
            self.assertTrue(
                notificar_cliente("cliente@example.com", "prueba")
            )
            salida = str(registro.call_args)
            self.assertNotIn("cliente@example.com", salida)
            self.assertNotIn("prueba", salida)


if __name__ == "__main__":
    unittest.main()