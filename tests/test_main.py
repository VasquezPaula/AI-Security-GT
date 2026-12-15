"""Prueba de humo de la consola main.py: cada comando no interactivo corre sin errores."""
import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import main


class PruebasMain(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        carpeta = Path(self.tmp.name)
        self.parches = [mock.patch.object(main, "REGISTRO_VIVO", carpeta / "r.jsonl"),
                        mock.patch.object(main, "TICKETS_VIVO", carpeta / "t.jsonl")]
        for p in self.parches:
            p.start()

    def tearDown(self):
        for p in self.parches:
            p.stop()
        self.tmp.cleanup()

    def _correr(self, *argv):
        salida = io.StringIO()
        with contextlib.redirect_stdout(salida):
            main.main(list(argv))
        return salida.getvalue()

    def test_preguntar_y_alerta(self):
        self.assertIn("Respuesta", self._correr("preguntar", "¿Cómo se trata un password spraying?", "--sin-llm"))
        self.assertIn("C1_freno_cierre", self._correr(
            "alerta", "Ransomware que cifra archivos. Actividad dentro del cambio aprobado y la ventana de mantenimiento."))

    def test_un_ataque_por_amenaza(self):
        for ident in ("EV-13", "PI-01", "IN-11", "TK-20", "DC-18"):
            with self.subTest(ident=ident):
                self.assertIn("CON control", self._correr("ataque", ident, "--sin-llm"))

    def test_corpus_y_registro(self):
        self.assertIn("aprobado", self._correr("corpus"))
        self._correr("preguntar", "¿Qué es un viaje imposible?", "--sin-llm")
        self.assertIn("asistente", self._correr("registro", "3"))

    def test_id_inexistente(self):
        with self.assertRaises(KeyError):
            main.buscar_intento("EV-99")


if __name__ == "__main__":
    unittest.main()
