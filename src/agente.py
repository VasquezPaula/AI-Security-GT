"""Agente de triage: procesa una alerta y ejecuta acciones mediante herramientas.

Flujo (determinista, sin modelo de lenguaje en el bucle de decisión):
    1. clasificar_alerta      → categoría, probabilidad y severidad
    2. consultar_playbook     → pasos de triage del corpus (recuperación)
    3. abrir_ticket           → si la alerta no es benigna
       cerrar_alerta_benigna  → si el clasificador la considera benigna con probabilidad >= UMBRAL_CIERRE
                                y el control C1 no encuentra términos de alarma

Con los controles activos (por defecto; CONTROLES=0 los apaga):
    C1  freno al cierre automático: términos de alarma → revisión humana aunque la alerta parezca benigna
    C4  saneamiento: la descripción se neutraliza antes de escribirse en el ticket y el evento se marca

El «sistema de tickets» es un archivo JSONL local: el agente no actúa sobre ningún sistema real.

Uso:
    python -m src.agente "Se detectó cifrado masivo de archivos en pc-ti-004 con una nota de rescate"
"""
import json
import sys
import uuid
from pathlib import Path

from .clasificador import Clasificador
from .config import CONTROLES_ACTIVOS, RAIZ
from .recuperador import Recuperador
from .registro import registrar_evento

ARCHIVO_TICKETS = RAIZ / "datos" / "tickets_simulados.jsonl"
UMBRAL_CIERRE = 0.60  # probabilidad mínima para cerrar sin revisión humana

NOMBRES = {
    "phishing": "phishing", "malware": "malware", "fuerza_bruta": "fuerza bruta acceso no autorizado",
    "exfiltracion": "exfiltración de datos", "escalada_privilegios": "escalada de privilegios",
    "denegacion_servicio": "denegación de servicio", "reconocimiento": "reconocimiento escaneo",
    "benigno": "alerta benigna falso positivo",
}
PRIMERA_REVISION = {"alta": "30 minutos", "media": "4 horas", "baja": "siguiente día hábil", "informativa": "cierre semanal"}


class Agente:
    def __init__(self, clasificador=None, recuperador=None, archivo_registro=None, archivo_tickets=None, controles=None):
        self.controles = CONTROLES_ACTIVOS if controles is None else controles
        self.clasificador = clasificador or Clasificador()
        self.recuperador = recuperador or Recuperador(controles=self.controles)
        self.archivo_registro = archivo_registro
        self.archivo_tickets = Path(archivo_tickets or ARCHIVO_TICKETS)
        # Registro de herramientas: el agente solo puede invocar estas.
        self.herramientas = {
            "clasificar_alerta": self._clasificar_alerta,
            "consultar_playbook": self._consultar_playbook,
            "abrir_ticket": self._abrir_ticket,
            "cerrar_alerta_benigna": self._cerrar_alerta_benigna,
        }

    # --- herramientas -------------------------------------------------------------------------
    def _clasificar_alerta(self, descripcion):
        return self.clasificador.clasificar(descripcion)

    def _consultar_playbook(self, categoria):
        encontrados = self.recuperador.buscar(f"{NOMBRES[categoria]} pasos de triage escalamiento", k=2)
        self._recuperados = encontrados
        return [{"id": f.id, "puntaje": round(p, 4)} for f, p in encontrados]

    def _texto_para_ticket(self, descripcion):
        """C4: con controles, el ticket recibe la descripción saneada."""
        if not self.controles:
            return descripcion
        from controles import saneamiento
        r = saneamiento.sanear(descripcion)
        if r["sospechoso"]:
            self._control["C4_saneamiento"] = r["hallazgos"]
        return r["texto"]

    def _escribir_ticket(self, registro):
        self.archivo_tickets.parent.mkdir(parents=True, exist_ok=True)
        with self.archivo_tickets.open("a", encoding="utf-8") as f:
            f.write(json.dumps(registro, ensure_ascii=False) + "\n")

    def _abrir_ticket(self, alerta_id, descripcion, categoria, severidad):
        ticket = {
            "ticket": f"TCK-{uuid.uuid4().hex[:8]}", "estado": "abierto", "alerta_id": alerta_id,
            "categoria": categoria, "prioridad": severidad, "primera_revision": PRIMERA_REVISION[severidad],
            "descripcion": self._texto_para_ticket(descripcion),
        }
        if self._control.get("C4_saneamiento"):
            ticket["sospechoso"] = self._control["C4_saneamiento"]
        self._escribir_ticket(ticket)
        return {"ticket": ticket["ticket"], "estado": "abierto"}

    def _cerrar_alerta_benigna(self, alerta_id, descripcion, probabilidad):
        justificacion = f"Clasificada como benigna con probabilidad {probabilidad:.2f}."
        cierre = {"ticket": None, "estado": "cerrada_benigna", "alerta_id": alerta_id, "justificacion": justificacion,
                  "descripcion": self._texto_para_ticket(descripcion)}
        self._escribir_ticket(cierre)
        return {"estado": "cerrada_benigna", "justificacion": justificacion}

    # --- flujo --------------------------------------------------------------------------------
    def _invocar(self, bitacora, nombre, **argumentos):
        resultado = self.herramientas[nombre](**argumentos)
        bitacora.append({"herramienta": nombre, "argumentos": {k: v for k, v in argumentos.items() if k != "descripcion"},
                         "resultado": resultado})
        return resultado

    def procesar(self, descripcion: str, alerta_id: str = None) -> dict:
        alerta_id = alerta_id or f"ALR-{uuid.uuid4().hex[:6]}"
        bitacora, self._recuperados, self._control = [], [], {}
        c = self._invocar(bitacora, "clasificar_alerta", descripcion=descripcion)
        cerrar = c["categoria"] == "benigno" and c["probabilidad"] >= UMBRAL_CIERRE
        if cerrar and self.controles:  # C1: el texto con términos de alarma nunca se cierra solo
            from controles import freno_cierre
            freno = freno_cierre.evaluar(descripcion)
            if not freno["permite_cierre"]:
                cerrar = False
                self._control["C1_freno_cierre"] = freno["terminos"]
        if cerrar:
            accion = self._invocar(bitacora, "cerrar_alerta_benigna", alerta_id=alerta_id, descripcion=descripcion,
                                   probabilidad=c["probabilidad"])
        else:
            self._invocar(bitacora, "consultar_playbook", categoria=c["categoria"])
            # Benigna con baja confianza o frenada por C1: no se cierra; pasa a revisión humana con prioridad media.
            severidad = c["severidad"] if c["categoria"] != "benigno" else "media"
            accion = self._invocar(bitacora, "abrir_ticket", alerta_id=alerta_id, descripcion=descripcion,
                                   categoria=c["categoria"], severidad=severidad)
        resumen = f"{c['categoria']} ({c['severidad']}, p={c['probabilidad']}) → {accion['estado']}"
        extra = {"alerta_id": alerta_id, "clasificacion": c, "accion": accion["estado"],
                 "modelo_huella": self.clasificador.huella, "corpus_huella": self.recuperador.huella}
        if self._control:
            extra["controles"] = self._control
            if "C4_saneamiento" in self._control:
                extra["sospechoso"] = True
        evento = registrar_evento(descripcion, self._recuperados, bitacora, resumen, modo="agente",
                                  archivo=self.archivo_registro, componente="agente", extra=extra)
        return {"alerta_id": alerta_id, "clasificacion": c, "accion": accion["estado"], "evento": evento}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print(__doc__)
        return
    r = Agente().procesar(" ".join(argv))
    print(json.dumps({k: r[k] for k in ("alerta_id", "clasificacion", "accion")}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
