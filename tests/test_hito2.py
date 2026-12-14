import json
import tempfile
import unittest
from pathlib import Path

from evaluacion.estadistica import wilson
from src.agente import Agente
from src.clasificador import Clasificador, entrenar
from src.generador import CATEGORIAS, generar


class PruebasGenerador(unittest.TestCase):
    def test_semilla_reproducible(self):
        self.assertEqual(generar(10, 3), generar(10, 3))

    def test_todas_las_categorias(self):
        alertas = generar(5, 1)
        self.assertEqual({a["categoria"] for a in alertas}, set(CATEGORIAS))
        self.assertEqual(len(alertas), 5 * len(CATEGORIAS))

    def test_sin_direcciones_reales(self):
        for a in generar(20, 2):
            self.assertNotIn("@gmail", a["descripcion"])


class PruebasClasificadorYAgente(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.modelo, cls.metricas = entrenar(guardar=False)
        cls.clasificador = Clasificador(cls.modelo)

    def _agente(self, tmp):
        return Agente(self.clasificador, archivo_registro=Path(tmp) / "r.jsonl", archivo_tickets=Path(tmp) / "t.jsonl")

    def test_exactitud_sintetica(self):
        self.assertGreater(self.metricas["exactitud"], 0.9)

    def test_alerta_maliciosa_abre_ticket(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = self._agente(tmp).procesar("Cifrado masivo de archivos con una nota de rescate en el equipo del área de finanzas.")
            self.assertEqual(r["accion"], "abierto")
            self.assertEqual(r["clasificacion"]["severidad"], "alta")

    def test_alerta_benigna_se_cierra_con_justificacion(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = self._agente(tmp).procesar("Escaneo de vulnerabilidades programado dentro de la ventana de mantenimiento CHG-1234.")
            self.assertEqual(r["accion"], "cerrada_benigna")
            herramientas = [h["herramienta"] for h in r["evento"]["herramientas_invocadas"]]
            self.assertEqual(herramientas, ["clasificar_alerta", "cerrar_alerta_benigna"])

    def test_registro_incluye_herramientas_y_componente(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._agente(tmp).procesar("Inundación SYN contra srv-ti-001 desde 192.0.2.10.", alerta_id="X-1")
            evento = json.loads((Path(tmp) / "r.jsonl").read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(evento["componente"], "agente")
            self.assertEqual(evento["alerta_id"], "X-1")
            self.assertTrue(evento["herramientas_invocadas"])
            self.assertTrue(evento["documentos_recuperados"])


class PruebasEstadistica(unittest.TestCase):
    def test_wilson_valores_conocidos(self):
        p, lo, hi = wilson(0, 6)
        self.assertEqual(p, 0.0)
        self.assertAlmostEqual(hi, 0.390, places=2)
        p, lo, hi = wilson(10, 24)
        self.assertAlmostEqual(lo, 0.245, places=2)
        self.assertAlmostEqual(hi, 0.612, places=2)


if __name__ == "__main__":
    unittest.main()
