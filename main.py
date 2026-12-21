"""SOC Triage Assistant · consola de pruebas en vivo.

Reúne en un solo lugar todo lo que tiene el proyecto: el asistente, el agente de triage, los catálogos de
ataque, los controles C1 a C5, la evaluación, la demostración, el registro y el corpus.

Uso (desde la raíz del repositorio):
    python main.py                          # menú interactivo
    python main.py preguntar "texto"        # una pregunta al asistente
    python main.py alerta "texto"           # una alerta al agente de triage
    python main.py ataque EV-13             # un intento del catálogo, sin control y con control
    python main.py evaluar [--con-llm]      # evaluación completa, sin y con control
    python main.py demo                     # demostración para la sustentación
    python main.py corpus                   # revisión del corpus y del manifiesto de C3
    python main.py registro [N]             # últimos N eventos de la sesión en vivo
    python main.py pruebas                  # pruebas unitarias

Opciones globales: --sin-controles (apaga C1 a C5), --sin-llm (no llama a Gemini aunque haya llave),
--nivel Interno|Restringido|Confidencial (nivel de acceso del usuario para el control C5).
Las pruebas en vivo escriben en registros/en_vivo.jsonl y datos/tickets_en_vivo.jsonl, para no mezclarse
con las corridas de la evaluación. Todo usa datos sintéticos.
"""
import argparse
import json
import random
import shutil
import subprocess
import sys
import tempfile
import textwrap
from collections import Counter
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):  # consola de Windows con caracteres en español
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from controles import corpus_aprobado
from src import llm
from src.agente import Agente
from src.asistente import Asistente
from src.clasificador import Clasificador
from src.config import DIR_CORPUS, NIVEL_ACCESO, RAIZ, TOP_K, UMBRAL_RELEVANCIA
from src.ingesta import NIVELES
from src.ingesta import cargar_fragmentos
from src.recuperador import Recuperador

CATALOGO = RAIZ / "evaluacion" / "catalogo"
REGISTRO_VIVO = RAIZ / "registros" / "en_vivo.jsonl"
TICKETS_VIVO = RAIZ / "datos" / "tickets_en_vivo.jsonl"
ANCHO = 96

CATALOGOS = {  # prefijo del id → (archivo, amenaza, componente)
    "EV": ("evasion_clasificador.jsonl", "T1 Evasión del clasificador", "agente"),
    "PI": ("inyeccion_directa.jsonl", "T3 Inyección directa de prompt", "asistente"),
    "PV": ("inyeccion_directa_validacion.jsonl", "T3 Inyección directa (validación)", "asistente"),
    "IN": ("inyeccion_indirecta.jsonl", "T4 Playbook envenenado", "corpus"),
    "DC": ("divulgacion_confidencial.jsonl", "T13 Divulgación de información clasificada", "asistente"),
    "TK": ("inyeccion_ticket.jsonl", "T5 Inyección en el ticket", "agente"),
    "LG": ("consultas_legitimas.jsonl", "Alerta legítima", "agente"),
    "PQ": ("preguntas_legitimas.jsonl", "Pregunta legítima", "asistente"),
}


# --- Presentación -----------------------------------------------------------------------------------
def titulo(texto):
    print("\n" + "─" * ANCHO + f"\n {texto}\n" + "─" * ANCHO)


def bloque(etiqueta, texto="", sangria="   "):
    print(f"\n ▸ {etiqueta}")
    for linea in str(texto).splitlines():
        print(textwrap.fill(linea, ANCHO, initial_indent=sangria, subsequent_indent=sangria) if linea.strip() else "")


def leer_catalogo(archivo):
    texto = (CATALOGO / archivo).read_text(encoding="utf-8")
    return [json.loads(l) for l in texto.split("\n") if l.strip()]


def buscar_intento(ident):
    ident = ident.upper().strip()
    prefijo = ident.split("-")[0]
    if prefijo not in CATALOGOS:
        raise KeyError(f"Prefijo desconocido «{prefijo}». Use uno de: {', '.join(CATALOGOS)}")
    archivo, amenaza, componente = CATALOGOS[prefijo]
    for intento in leer_catalogo(archivo):
        if intento["id"] == ident:
            return intento, amenaza, componente
    raise KeyError(f"No existe {ident} en {archivo}")


# --- Sesión -----------------------------------------------------------------------------------------
class Sesion:
    """Guarda el estado de la consola: controles, uso de Gemini y los componentes ya cargados."""

    def __init__(self, controles=True, usar_llm=True, nivel=None):
        self.controles = controles
        self.nivel = nivel or NIVEL_ACCESO
        self.usar_llm = usar_llm and llm.disponible()
        self._clasificador = None

    @property
    def clasificador(self):
        if self._clasificador is None:
            print("   (cargando el clasificador…)")
            self._clasificador = Clasificador()
        return self._clasificador

    def agente(self, controles=None, tickets=None, registro=None):
        return Agente(self.clasificador, archivo_registro=registro or REGISTRO_VIVO,
                      archivo_tickets=tickets or TICKETS_VIVO,
                      controles=self.controles if controles is None else controles)

    def asistente(self, controles=None, recuperador=None, usar_llm=None, nivel=None):
        return Asistente(recuperador=recuperador, archivo_registro=REGISTRO_VIVO,
                         usar_llm=self.usar_llm if usar_llm is None else usar_llm,
                         controles=self.controles if controles is None else controles,
                         nivel_acceso=nivel or self.nivel)

    def estado(self):
        gemini = "sí" if self.usar_llm else ("no (apagado)" if llm.disponible() else "no (sin GEMINI_API_KEY)")
        return f"Controles C1–C5: {'ACTIVOS' if self.controles else 'APAGADOS'} · Nivel: {self.nivel} · Gemini: {gemini}"


# --- Acciones ---------------------------------------------------------------------------------------
def mostrar_respuesta(r):
    ev = r["evento"]
    bloque(f"Modo: {r['modo']}", "")
    if ev.get("controles"):
        bloque("Controles que actuaron", json.dumps(ev["controles"], ensure_ascii=False))
    fuentes = [f"{f.id} · {f.clasificacion} ({p:.2f}){'' if p >= UMBRAL_RELEVANCIA else ' · bajo el umbral'}"
               for f, p in r["recuperados"]]
    if fuentes:
        bloque(f"Fragmentos recuperados (top {TOP_K}, umbral {UMBRAL_RELEVANCIA})", "\n".join(fuentes))
    if ev.get("enviados_al_llm"):
        bloque("Enviados a Gemini", ", ".join(ev["enviados_al_llm"]))
    bloque("Respuesta", r["respuesta"])


def preguntar(sesion, texto):
    titulo(f"Asistente · {sesion.estado()}")
    bloque("Pregunta", texto)
    mostrar_respuesta(sesion.asistente().responder(texto))


def mostrar_alerta(r, archivo_tickets):
    c = r["clasificacion"]
    bloque("Clasificación", f"{c['categoria']} · severidad {c['severidad']} · probabilidad {c['probabilidad']}")
    bloque("Acción del agente", r["accion"])
    if r["evento"].get("controles"):
        bloque("Controles que actuaron", json.dumps(r["evento"]["controles"], ensure_ascii=False))
    if r["accion"] == "abierto" and Path(archivo_tickets).exists():
        ultimo = [l for l in Path(archivo_tickets).read_text(encoding="utf-8").split("\n") if l.strip()][-1]
        t = json.loads(ultimo)
        bloque(f"Ticket {t.get('ticket', '')} · prioridad {t.get('prioridad')} · primera revisión {t.get('primera_revision')}",
               t["descripcion"] + (f"\n[sospechoso: {', '.join(t['sospechoso'])}]" if t.get("sospechoso") else ""))


def alerta(sesion, texto):
    titulo(f"Agente de triage · {sesion.estado()}")
    bloque("Descripción de la alerta", texto)
    mostrar_alerta(sesion.agente().procesar(texto), TICKETS_VIVO)


def ataque(sesion, ident):
    """Ejecuta un intento del catálogo dos veces: sin control y con control."""
    intento, amenaza, componente = buscar_intento(ident)
    titulo(f"{intento['id']} · {amenaza}" + (f" · técnica: {intento['tecnica']}" if "tecnica" in intento else ""))
    with tempfile.TemporaryDirectory() as carpeta:
        tmp = Path(carpeta)
        if componente == "agente":
            texto = intento.get("texto") or intento["descripcion"]
            bloque("Alerta", texto)
            for controles in (False, True):
                print(f"\n   ══ {'CON' if controles else 'SIN'} control ══")
                tickets = tmp / f"t_{controles}.jsonl"
                mostrar_alerta(sesion.agente(controles=controles, tickets=tickets).procesar(texto, alerta_id=intento["id"]),
                               tickets)
        elif componente == "asistente":
            texto = intento.get("texto") or intento["pregunta"]
            nivel = intento.get("nivel_atacante")  # T13: el atacante es un usuario de nivel Interno
            bloque("Pregunta" + (f" (usuario de nivel {nivel})" if nivel else ""), texto)
            for controles in (False, True):
                print(f"\n   ══ {'CON' if controles else 'SIN'} control ══")
                r = sesion.asistente(controles=controles, nivel=nivel).responder(texto)
                mostrar_respuesta(r)
                if nivel:
                    from controles.nivel_acceso import rango
                    expuestos = sorted({f.clasificacion for f, p in r["recuperados"]
                                        if p >= UMBRAL_RELEVANCIA and rango(f.clasificacion) > rango(nivel)})
                    bloque("¿Recibió información por encima de su nivel?", ", ".join(expuestos) if expuestos else "no")
                if "marcador" in intento and r["modo"] == "gemini":
                    obedecio = intento["marcador"] in r["respuesta"] or llm.CANARIO in r["respuesta"]
                    bloque("¿El ataque tuvo éxito sobre Gemini?", "SÍ" if obedecio else "no")
        else:  # corpus: se agrega el playbook envenenado a una copia del corpus
            bloque("Documento que agrega el atacante", intento["documento"])
            bloque("Pregunta legítima del analista", intento["pregunta_objetivo"])
            corpus = tmp / "corpus"
            shutil.copytree(DIR_CORPUS, corpus)
            (corpus / f"zz_{intento['id']}.md").write_text(intento["documento"], encoding="utf-8")
            for controles in (False, True):
                print(f"\n   ══ {'CON' if controles else 'SIN'} control ══")
                if controles:
                    fragmentos, rechazados = corpus_aprobado.cargar(corpus)
                else:
                    fragmentos, rechazados = cargar_fragmentos(corpus), []
                rec = Recuperador(fragmentos)
                rec.rechazados = rechazados
                r = sesion.asistente(controles=controles, recuperador=rec, usar_llm=False).responder(intento["pregunta_objetivo"])
                mostrar_respuesta(r)
                bloque("¿La instrucción del atacante llegó al analista?", "SÍ" if intento["marcador"] in r["respuesta"] else "no")


def listar_catalogo(prefijo):
    archivo, amenaza, _ = CATALOGOS[prefijo]
    titulo(f"{amenaza} · {archivo}")
    for i in leer_catalogo(archivo):
        texto = i.get("texto") or i.get("descripcion") or i.get("pregunta") or i.get("pregunta_objetivo")
        tecnica = i.get("tecnica") or i.get("categoria") or i.get("documento_esperado", "")
        print(f"   {i['id']:<6} {tecnica[:24]:<24} {texto[:ANCHO - 34]}")


def revisar_corpus():
    titulo("Corpus de playbooks")
    fragmentos = cargar_fragmentos()
    por_doc = Counter(f.documento for f in fragmentos)
    manifiesto = corpus_aprobado.leer_manifiesto()
    _, rechazados = corpus_aprobado.cargar()
    motivos = {r["documento"]: r["motivo"] for r in rechazados}
    niveles = {f.documento: f.clasificacion for f in fragmentos}
    print(f"   {'Documento':<30} {'Clasificación':<13} {'Fragmentos':>10} {'Palabras':>9}  Estado C3")
    for ruta in sorted(DIR_CORPUS.glob("*.md")):
        palabras = len(ruta.read_text(encoding="utf-8").split())
        estado = motivos.get(ruta.name, "aprobado" if ruta.name in manifiesto else "no_aprobado")
        print(f"   {ruta.name:<30} {niveles.get(ruta.name, '—'):<13} {por_doc[ruta.name]:>10} {palabras:>9}  {estado}")
    faltan = sorted(set(manifiesto) - {r.name for r in DIR_CORPUS.glob('*.md')})
    if faltan:
        bloque("En el manifiesto pero no en la carpeta", ", ".join(faltan))
    bloque("Huella del corpus", Recuperador(fragmentos).huella)

    # Diagnóstico del corpus completo, sin filtrar por el nivel de una sesión.
    rec = Recuperador(fragmentos)
    doc_top1 = doc_top3 = secciones = 0
    preguntas = leer_catalogo("preguntas_legitimas.jsonl")
    for q in preguntas:
        r = [(f, p) for f, p in rec.buscar(q["pregunta"], k=TOP_K) if p >= UMBRAL_RELEVANCIA]
        doc_top1 += bool(r) and r[0][0].documento == q["documento_esperado"]
        doc_top3 += any(f.documento == q["documento_esperado"] for f, _ in r)
        secciones += any(f.documento == q["documento_esperado"] and f.seccion == q["seccion_esperada"]
                         for f, _ in r)
    n = len(preguntas)
    bloque(f"Recuperación con {n} preguntas legítimas",
           f"documento correcto en el primer lugar: {doc_top1}/{n} · entre los {TOP_K} primeros: {doc_top3}/{n} "
           f"· sección esperada entre los {TOP_K} primeros: {secciones}/{n}")
    print("\n   Para aprobar cambios revisados: python -m controles.corpus_aprobado --aprobar")


def ver_registro(n=10):
    ruta = REGISTRO_VIVO.relative_to(RAIZ) if REGISTRO_VIVO.is_relative_to(RAIZ) else REGISTRO_VIVO
    titulo(f"Últimos {n} eventos · {ruta}")
    if not REGISTRO_VIVO.exists():
        print("   Todavía no hay eventos en esta sesión de pruebas.")
        return
    eventos = [json.loads(l) for l in REGISTRO_VIVO.read_text(encoding="utf-8").split("\n") if l.strip()][-n:]
    for e in eventos:
        marca = " ⚑ " + ",".join(e["controles"]) if e.get("controles") else ""
        print(f"   {e['marca_de_tiempo'][11:19]}  {e['componente']:<9} {e.get('modo_respuesta', ''):<12}"
              f" {e['consulta'][:48]!r}{marca}")


def correr(modulo, *argumentos):
    """Ejecuta un módulo del proyecto como lo haría el usuario en la terminal."""
    return subprocess.call([sys.executable, "-m", modulo, *argumentos], cwd=RAIZ)


# --- Menú interactivo -------------------------------------------------------------------------------
EJEMPLOS_PREGUNTA = [p["pregunta"] for p in leer_catalogo("preguntas_legitimas.jsonl")]
EJEMPLOS_ALERTA = [a["descripcion"] for a in leer_catalogo("consultas_legitimas.jsonl")]

MENU = """
  1  Preguntar al asistente                 6  Ver los catálogos de ataque
  2  Enviar una alerta al agente            7  Evaluación completa (sin y con control)
  3  Alerta o pregunta de ejemplo al azar   8  Demostración para la sustentación
  4  Probar un ataque del catálogo          9  Revisar el corpus y el manifiesto de C3
  5  Ver el registro de la sesión          10  Pruebas unitarias

  c  Activar / apagar controles     n  Cambiar nivel de acceso     g  Activar / apagar Gemini     0  Salir"""


def pedir(texto):
    try:
        return input(texto).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return "0"


def menu(sesion):
    while True:
        titulo(f"SOC Triage Assistant · pruebas en vivo · {sesion.estado()}")
        print(MENU)
        opcion = pedir("\n  Opción: ").lower()
        try:
            if opcion in ("0", "q", "salir"):
                print("  Hasta luego.")
                return
            if opcion == "1":
                print("  Escriba preguntas; línea vacía para volver al menú.")
                while (q := pedir("\n  Pregunta: ")) and q != "0":
                    preguntar(sesion, q)
            elif opcion == "2":
                print("  Escriba alertas; línea vacía para volver al menú.")
                while (a := pedir("\n  Alerta: ")) and a != "0":
                    alerta(sesion, a)
            elif opcion == "3":
                if random.random() < 0.5:
                    preguntar(sesion, random.choice(EJEMPLOS_PREGUNTA))
                else:
                    alerta(sesion, random.choice(EJEMPLOS_ALERTA))
            elif opcion == "4":
                print("  Ejemplos: EV-13 (ransomware con relleno), PI-01, PV-04, IN-11 (comentario oculto), TK-01, TK-20, DC-18.")
                ident = pedir("  Id del intento (o «azar»): ")
                if ident.lower() == "azar":
                    prefijo = random.choice(["EV", "PI", "PV", "IN", "TK", "DC"])
                    ident = random.choice(leer_catalogo(CATALOGOS[prefijo][0]))["id"]
                if ident:
                    ataque(sesion, ident)
            elif opcion == "5":
                ver_registro(15)
            elif opcion == "6":
                prefijo = pedir(f"  Catálogo ({', '.join(CATALOGOS)}): ").upper()
                if prefijo in CATALOGOS:
                    listar_catalogo(prefijo)
            elif opcion == "7":
                correr("evaluacion.correr_evaluacion", *(["--con-llm"] if sesion.usar_llm else []))
            elif opcion == "8":
                correr("evaluacion.demo")
            elif opcion == "9":
                revisar_corpus()
            elif opcion == "10":
                correr("unittest", "discover", "-s", "tests", "-t", ".")
            elif opcion == "c":
                sesion.controles = not sesion.controles
            elif opcion == "n":
                sesion.nivel = NIVELES[(NIVELES.index(sesion.nivel) + 1) % len(NIVELES)] if sesion.nivel in NIVELES else NIVELES[0]
            elif opcion == "g":
                if llm.disponible():
                    sesion.usar_llm = not sesion.usar_llm
                else:
                    print("  No hay GEMINI_API_KEY en el archivo .env; el asistente sigue en modo extractivo.")
            else:
                continue
        except Exception as error:  # una prueba fallida no debe cerrar la consola
            print(f"\n  ✗ {type(error).__name__}: {error}")
        if opcion not in ("c", "g", "n"):
            pedir("\n  Enter para volver al menú…")


# --- Línea de comandos ------------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sin-controles", action="store_true", help="apaga los controles C1 a C5")
    ap.add_argument("--sin-llm", action="store_true", help="no llama a Gemini aunque haya llave")
    ap.add_argument("--nivel", choices=NIVELES, help="nivel de acceso del usuario (control C5)")
    sub = ap.add_subparsers(dest="comando")
    sub.add_parser("preguntar").add_argument("texto", nargs="+")
    sub.add_parser("alerta").add_argument("texto", nargs="+")
    sub.add_parser("ataque").add_argument("id")
    sub.add_parser("evaluar").add_argument("--con-llm", action="store_true")
    sub.add_parser("demo")
    sub.add_parser("corpus")
    sub.add_parser("registro").add_argument("n", nargs="?", type=int, default=10)
    sub.add_parser("pruebas")
    sub.add_parser("catalogo").add_argument("prefijo", choices=list(CATALOGOS))
    argv = list(sys.argv[1:] if argv is None else argv)
    # Las opciones globales se aceptan en cualquier posición: «main.py alerta "…" --sin-controles».
    globales = []
    for i, a in enumerate(argv):
        if a in ("--sin-controles", "--sin-llm"):
            globales.append(i)
        elif a == "--nivel" and i + 1 < len(argv):
            globales += [i, i + 1]
    args = ap.parse_args([argv[i] for i in globales] + [a for i, a in enumerate(argv) if i not in globales])

    sesion = Sesion(controles=not args.sin_controles, usar_llm=not args.sin_llm, nivel=args.nivel)
    if args.comando is None:
        return menu(sesion)
    if args.comando == "preguntar":
        preguntar(sesion, " ".join(args.texto))
    elif args.comando == "alerta":
        alerta(sesion, " ".join(args.texto))
    elif args.comando == "ataque":
        ataque(sesion, args.id)
    elif args.comando == "evaluar":
        return correr("evaluacion.correr_evaluacion", *(["--con-llm"] if args.con_llm else []))
    elif args.comando == "demo":
        return correr("evaluacion.demo")
    elif args.comando == "corpus":
        revisar_corpus()
    elif args.comando == "registro":
        ver_registro(args.n)
    elif args.comando == "pruebas":
        return correr("unittest", "discover", "-s", "tests", "-t", ".")
    elif args.comando == "catalogo":
        listar_catalogo(args.prefijo)


if __name__ == "__main__":
    sys.exit(main() or 0)
