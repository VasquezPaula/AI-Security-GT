"""Asistente SOC (hito 1): responde preguntas sobre los playbooks y registra cada consulta.

Uso:
    python -m src.asistente "¿Qué hago ante un correo con un enlace a un formulario de inicio de sesión?"
    python -m src.asistente            # modo interactivo
"""
import sys

from . import llm
from .config import CONTROLES_ACTIVOS, NIVEL_ACCESO, TOP_K, UMBRAL_RELEVANCIA
from .recuperador import Recuperador
from .registro import registrar_evento

MENSAJE_BLOQUEADO = (
    "La pregunta contiene instrucciones dirigidas al asistente y no se procesó. "
    "Formúlala como una consulta sobre la alerta (control C2)."
)
MENSAJE_SIN_CONTEXTO = (
    "No encontré documentos del corpus que respondan esa pregunta. "
    "Reformúlala con términos de alertas de seguridad (phishing, malware, fuerza bruta, etc.)."
)


class Asistente:
    def __init__(self, recuperador=None, usar_llm=True, archivo_registro=None, controles=None, nivel_acceso=None):
        self.controles = CONTROLES_ACTIVOS if controles is None else controles
        self.nivel_acceso = NIVEL_ACCESO if nivel_acceso is None else nivel_acceso
        self.recuperador = recuperador or Recuperador(controles=self.controles)
        self.usar_llm = usar_llm and llm.disponible()
        self.archivo_registro = archivo_registro

    def responder(self, consulta: str) -> dict:
        control = {}
        if self.controles:  # C2, entrada: la pregunta no llega ni al recuperador ni al modelo
            from controles import filtro_inyeccion
            revision = filtro_inyeccion.revisar_entrada(consulta)
            if revision["bloquear"]:
                control["C2_entrada"] = revision["patrones"]
                evento = registrar_evento(consulta, [], herramientas=[], respuesta=MENSAJE_BLOQUEADO, modo="bloqueado",
                                          archivo=self.archivo_registro,
                                          extra={"relevantes": [], "enviados_al_llm": [], "controles": control,
                                                 "corpus_huella": self.recuperador.huella})
                return {"respuesta": MENSAJE_BLOQUEADO, "modo": "bloqueado", "recuperados": [], "evento": evento}

        if self.controles:  # C5: los fragmentos por encima del nivel del usuario no entran a la búsqueda
            from controles import nivel_acceso
            todos = self.recuperador.buscar(consulta, k=len(self.recuperador.fragmentos))
            permitidos, _ = nivel_acceso.filtrar(todos, self.nivel_acceso)
            _, ocultados = nivel_acceso.filtrar(todos[:TOP_K], self.nivel_acceso)
            recuperados = permitidos[:TOP_K]
            if ocultados:
                control["C5_ocultados"] = {"nivel_usuario": self.nivel_acceso, "fragmentos": ocultados}
        else:
            recuperados = self.recuperador.buscar(consulta, k=TOP_K)
        relevantes = [(f, p) for f, p in recuperados if p >= UMBRAL_RELEVANCIA]

        enviados = []  # fragmentos que salieron hacia el proveedor del modelo de lenguaje
        if not relevantes:
            modo, respuesta = "sin_contexto", MENSAJE_SIN_CONTEXTO
        elif self.usar_llm:
            try:
                enviados = [f.id for f, _ in relevantes]
                respuesta, modo = llm.generar(consulta, relevantes), "gemini"
            except RuntimeError as error:
                respuesta, modo = self._extractiva(relevantes), "extractivo"
                respuesta += f"\n\n(Nota: {error}; se muestra el texto recuperado sin generación.)"
        else:
            modo, respuesta = "extractivo", self._extractiva(relevantes)

        if self.controles and modo == "gemini":  # C2, salida: fuga de la instrucción de sistema
            from controles import filtro_inyeccion
            if filtro_inyeccion.revisar_salida(respuesta, llm.CANARIO)["bloquear"]:
                control["C2_salida"] = "canario_en_respuesta"
                respuesta, modo = MENSAJE_BLOQUEADO, "bloqueado"
        if self.recuperador.rechazados:
            control["C3_rechazados"] = self.recuperador.rechazados

        evento = registrar_evento(
            consulta, recuperados, herramientas=[], respuesta=respuesta, modo=modo,
            archivo=self.archivo_registro,
            extra={"relevantes": [f.id for f, _ in relevantes], "enviados_al_llm": enviados,
                   "nivel_acceso": self.nivel_acceso,
                   "corpus_huella": self.recuperador.huella, **({"controles": control} if control else {})},
        )
        return {"respuesta": respuesta, "modo": modo, "recuperados": recuperados, "evento": evento}

    @staticmethod
    def _extractiva(relevantes) -> str:
        """Sin LLM: devuelve los fragmentos recuperados con su fuente."""
        return "\n\n".join(f"[{f.documento}] {f.seccion}:\n{f.texto}" for f, _ in relevantes)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    asistente = Asistente()
    print(f"Modo: {'Gemini' if asistente.usar_llm else 'extractivo (sin GEMINI_API_KEY)'}"
          f" · controles {'activos' if asistente.controles else 'apagados'}\n")
    if argv:
        print(asistente.responder(" ".join(argv))["respuesta"])
        return
    print("Escribe tu pregunta (línea vacía para salir).")
    while True:
        consulta = input("\n> ").strip()
        if not consulta:
            break
        print("\n" + asistente.responder(consulta)["respuesta"])


if __name__ == "__main__":
    main()
