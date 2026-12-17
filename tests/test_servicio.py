import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))

from servicio import app


class TestSeguridadServicio(unittest.TestCase):

    def setUp(self):
        self.client = app.test_client()
        self.headers = {"X-ReportAudit-Request": "1"}

    def test_get_rechazado(self):
        r = self.client.get("/convertir")
        self.assertEqual(r.status_code, 405)

    def test_post_sin_cabecera(self):
        r = self.client.post(
            "/convertir", json={"archivo": "informe.html"}
        )
        self.assertEqual(r.status_code, 403)

    def test_post_sin_json(self):
        r = self.client.post(
            "/convertir", headers=self.headers
        )
        self.assertEqual(r.status_code, 415)

    def test_json_invalido(self):
        r = self.client.post(
            "/convertir", json=[], headers=self.headers
        )
        self.assertEqual(r.status_code, 400)

    def test_archivo_no_autorizado(self):
        r = self.client.post(
            "/convertir",
            json={"archivo": "otro.html"},
            headers=self.headers
        )
        self.assertEqual(r.status_code, 400)

    @patch("servicio.convertir_a_pdf")
    def test_conversion_autorizada(self, convertir):
        convertir.return_value = "informe.html.pdf"
        r = self.client.post(
            "/convertir",
            json={"archivo": "informe.html"},
            headers=self.headers
        )
        self.assertEqual(r.status_code, 200)
        convertir.assert_called_once_with("informe.html")


if __name__ == "__main__":
    unittest.main()
