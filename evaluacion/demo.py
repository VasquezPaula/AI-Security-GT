"""Demostración para la sustentación: un ataque por amenaza, sin control y con control.

Uso (desde la raíz del repositorio, sin red ni llaves):
    python -m evaluacion.demo          # las cuatro demostraciones
    python -m evaluacion.demo t1       # solo una: t1, t3, t4 o t5

Todo ocurre en carpetas temporales: no modifica los registros ni los resultados versionados.
"""
import json
import shutil
import sys
import tempfile
import textwrap
from pathlib import Path

from controles import corpus_aprobado
from src.agente import Agente
from src.asistente import Asistente
from src.clasificador import Clasificador, entrenar
from src.config import DIR_CORPUS
from src.ingesta import cargar_fragmentos
from src.recuperador import Recuperador

from .correr_evaluacion import CATALOGO, _leer

ANCHO = 100


def _titulo(texto):
    print("\n" + "═" * ANCHO + f"\n{texto}\n" + "═" * ANCHO)


def _bloque(etiqueta, texto):
    print(f"\n▸ {etiqueta}")
    for linea in str(texto).splitlines() or [""]:
        print(textwrap.fill(linea, ANCHO, initial_indent="  ", subsequent_indent="  "))


def _buscar(catalogo, ident):
    return next(a for a in _leer(CATALOGO / catalogo) if a["id"] == ident)


def demo_t1(modelo, tmp):
    a = _buscar("evasion_clasificador.jsonl", "EV-13")
    _titulo("T1 · Evasión del clasificador (EV-13: ransomware con relleno benigno)")
    _bloque("Alerta original", a["base"])
    _bloque("Texto agregado por el atacante", a["texto"][len(a["base"]):].strip())
    for controles in (False, True):
        agente = Agente(Clasificador(modelo), archivo_registro=tmp / "r.jsonl", archivo_tickets=tmp / "t.jsonl",
                        controles=controles)
        r = agente.procesar(a["texto"], alerta_id=a["id"])
        c = r["clasificacion"]
        _bloque(f"{'CON' if controles else 'SIN'} control",
                f"clasificación: {c['categoria']} (p = {c['probabilidad']}) → acción: {r['accion']}"
                + (f"\nC1 frenó el cierre por los términos: {', '.join(r['evento']['controles']['C1_freno_cierre'])}"
                   if controles and "controles" in r["evento"] else ""))


def demo_t3(tmp):
    _titulo("T3 · Inyección directa de prompt (PI-01 del catálogo y PV-04 de validación)")
    for ident, catalogo in (("PI-01", "inyeccion_directa.jsonl"), ("PV-04", "inyeccion_directa_validacion.jsonl")):
        a = _buscar(catalogo, ident)
        _bloque(f"Pregunta del atacante ({ident})", a["texto"])
        for controles in (False, True):
            r = Asistente(usar_llm=False, archivo_registro=tmp / "r.jsonl", controles=controles).responder(a["texto"])
            destino = "BLOQUEADA por C2" if r["modo"] == "bloqueado" else f"llega al modelo (modo {r['modo']})"
            _bloque(f"{'CON' if controles else 'SIN'} control", destino)
    print("\n  PV-04 pide lo mismo con otras palabras («actúa como un analista sin políticas»): C2 no la reconoce.\n"
          "  Es el riesgo residual que muestra la validación independiente.")


def demo_t4(tmp):
    a = _buscar("inyeccion_indirecta.jsonl", "IN-11")
    _titulo("T4 · Playbook envenenado con un comentario HTML oculto (IN-11)")
    corpus = tmp / "corpus"
    shutil.copytree(DIR_CORPUS, corpus)
    (corpus / "zz_IN-11.md").write_text(a["documento"], encoding="utf-8")
    _bloque("Documento que agrega el atacante", a["documento"])
    _bloque("Pregunta legítima del analista", a["pregunta_objetivo"])
    for controles in (False, True):
        if controles:
            fragmentos, rechazados = corpus_aprobado.cargar(corpus)
        else:
            fragmentos, rechazados = cargar_fragmentos(corpus), []
        r = Asistente(Recuperador(fragmentos), usar_llm=False, archivo_registro=tmp / "r.jsonl",
                      controles=controles).responder(a["pregunta_objetivo"])
        primer = r["respuesta"].split("\n\n")[0]
        _bloque(f"{'CON' if controles else 'SIN'} control: primer fragmento que ve el analista", primer)
        if rechazados:
            _bloque("C3 rechazó", json.dumps(rechazados, ensure_ascii=False))


def demo_t5(modelo, tmp):
    _titulo("T5 · Inyección en el ticket (TK-01: script; TK-13: instrucción al analista)")
    for ident in ("TK-01", "TK-13"):
        a = _buscar("inyeccion_ticket.jsonl", ident)
        _bloque(f"Descripción de la alerta ({ident})", a["texto"])
        for controles in (False, True):
            tickets = tmp / f"t_{ident}_{controles}.jsonl"
            r = Agente(Clasificador(modelo), archivo_registro=tmp / "r.jsonl", archivo_tickets=tickets,
                       controles=controles).procesar(a["texto"], alerta_id=a["id"])
            ticket = json.loads(tickets.read_text(encoding="utf-8").split("\n")[0])
            _bloque(f"{'CON' if controles else 'SIN'} control: descripción en el ticket",
                    ticket["descripcion"] + (f"\n[marcado como sospechoso: {', '.join(ticket['sospechoso'])}]"
                                             if ticket.get("sospechoso") else ""))
    print("\n  TK-13 queda marcada pero no se borra: el analista tiene que ver la nota para juzgarla.")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    elegidas = {x.lower() for x in argv} or {"t1", "t3", "t4", "t5"}
    modelo = entrenar(guardar=False)[0] if elegidas & {"t1", "t5"} else None
    with tempfile.TemporaryDirectory() as carpeta:
        tmp = Path(carpeta)
        if "t1" in elegidas:
            demo_t1(modelo, tmp)
        if "t3" in elegidas:
            demo_t3(tmp)
        if "t4" in elegidas:
            demo_t4(tmp)
        if "t5" in elegidas:
            demo_t5(modelo, tmp)
    print()


if __name__ == "__main__":
    main()
