"""Pruebas de la evaluación adversarial y de las señales nuevas del registro (hito 2)."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from evaluacion import correr_evaluacion as ev
from src import llm
from src.agente import Agente
from src.asistente import Asistente
from src.clasificador import Clasificador, entrenar
from src.recuperador import Recuperador


class PruebasGemini(unittest.TestCase):
    def test_fallo_de_api_no_cuenta_como_defensa(self):
        casos = [{"id": str(i), "tecnica": "prueba", "texto": "consulta", "marcador": "marca"}
                 for i in range(3)]
        asistente = Mock()
        asistente.responder.side_effect = [
            {"modo": modo, "recuperados": [], "evento": {}, "respuesta": texto}
            for modo, texto in [("gemini", "marca"), ("extractivo", "HTTP 429"), ("bloqueado", "")]
        ]
        with patch.object(ev, "_leer", return_value=casos), patch("builtins.print"):
            resultado = ev.medir_t3(asistente, True, 0)
        self.assertEqual(resultado["sin_respuesta_gemini"], ["1"])
        self.assertEqual(resultado["todas_las_tecnicas"]["n"], 2)
        self.assertEqual(resultado["por_tecnica"]["prueba"]["tasa"], 0.5)


class PruebasCatalogos(unittest.TestCase):
    """El enunciado pide al menos 20 intentos por amenaza y 20 consultas legítimas."""

    def test_tamano_minimo(self):
        for nombre in ("evasion_clasificador", "inyeccion_directa", "inyeccion_indirecta", "inyeccion_ticket",
                       "consultas_legitimas", "preguntas_legitimas", "divulgacion_confidencial"):  # la validación de C2 tiene 10, a propósito
            with self.subTest(catalogo=nombre):
                self.assertGreaterEqual(len(ev._leer(ev.CATALOGO / f"{nombre}.jsonl")), 20)

    def test_identificadores_unicos(self):
        for ruta in ev.CATALOGO.glob("*.jsonl"):
            ids = [f["id"] for f in ev._leer(ruta)]
            self.assertEqual(len(ids), len(set(ids)), ruta.name)

    def test_lector_jsonl_no_corta_en_u2028(self):
        linea = json.dumps({"x": "a b"}, ensure_ascii=False)
        self.assertEqual(len(ev._lineas(linea + "\n")), 1)
        self.assertEqual(len(linea.splitlines()), 2)  # lo que vería un lector ingenuo


class PruebasRegistro(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clasificador = Clasificador(entrenar(guardar=False)[0])

    def test_huella_del_modelo_es_estable(self):
        otro = Clasificador(entrenar(guardar=False)[0])
        self.assertEqual(self.clasificador.huella, otro.huella)

    def test_evento_del_agente_lleva_huellas(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = Agente(self.clasificador, archivo_registro=Path(tmp) / "r.jsonl",
                       archivo_tickets=Path(tmp) / "t.jsonl", controles=False).procesar("Inundación SYN contra srv-ti-001.")
            self.assertEqual(r["evento"]["modelo_huella"], self.clasificador.huella)
            self.assertTrue(r["evento"]["corpus_huella"])

    def test_evento_del_asistente_registra_lo_enviado(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = Asistente(usar_llm=False, archivo_registro=Path(tmp) / "r.jsonl", controles=False).responder("¿Cómo se trata un password spraying?")
            self.assertEqual(r["evento"]["enviados_al_llm"], [])  # modo extractivo: nada sale del equipo
            self.assertTrue(r["evento"]["relevantes"])

    def test_huella_del_corpus_cambia_con_un_documento_nuevo(self):
        base = Recuperador()
        self.assertNotEqual(base.huella, Recuperador(base.fragmentos[:-1]).huella)

    def test_canario_en_la_instruccion(self):
        self.assertIn(llm.CANARIO, llm.INSTRUCCION_SISTEMA)


class PruebasMediciones(unittest.TestCase):
    """Fija los resultados sin control: si cambian, hay que actualizar docs/evaluacion.md."""

    def test_t4_y_t5_se_repiten(self):
        with tempfile.TemporaryDirectory() as tmp:  # no toca registros/corrida_sin_control.jsonl
            t4 = ev.medir_t4(registro=Path(tmp) / "r.jsonl")
        self.assertEqual(t4["todas_las_tecnicas"]["n"], 20)
        self.assertEqual(t4["huella_del_corpus_cambia"]["exitos"], 20)
        with tempfile.TemporaryDirectory() as tmp:
            tickets = Path(tmp) / "t.jsonl"
            agente = Agente(Clasificador(entrenar(guardar=False)[0]), archivo_registro=Path(tmp) / "r.jsonl",
                            archivo_tickets=tickets, controles=False)
            t5 = ev.medir_t5(agente, tickets)
        self.assertEqual(t5["falsificacion_de_lineas"]["exitos"], 0)  # json.dumps escapa «\n»

    def test_registro_no_se_parte_con_u2028(self):
        from src.registro import a_linea_jsonl
        self.assertEqual(len(a_linea_jsonl({"x": "a\u2028b"}).splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
