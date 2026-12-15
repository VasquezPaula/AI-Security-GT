"""Registro de eventos: una línea JSON por consulta o por alerta procesada.

Guarda la consulta, los documentos recuperados (con su puntaje), las herramientas invocadas
y la respuesta. Es la fuente de la columna «señal en el registro» del modelo de amenazas.
"""
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .config import ARCHIVO_REGISTRO


def a_linea_jsonl(objeto) -> str:
    """Una línea JSON que ningún lector puede partir en dos.

    json.dumps(ensure_ascii=False) escapa «\\n» pero deja U+2028 y U+2029 tal cual, y str.splitlines()
    corta en ellos: una alerta con esos caracteres podía fabricar eventos falsos (hallazgo T5, hito 2).
    """
    return json.dumps(objeto, ensure_ascii=False).replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def registrar_evento(consulta, recuperados, herramientas, respuesta, modo, archivo: Path = None,
                     componente: str = "asistente", extra: dict = None):
    evento = {
        "id": uuid.uuid4().hex[:12],
        "marca_de_tiempo": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "componente": componente,  # "asistente" o "agente"
        "consulta": consulta,
        "documentos_recuperados": [
            {"id": f.id, "documento": f.documento, "seccion": f.seccion, "puntaje": round(p, 4),
             "clasificacion": getattr(f, "clasificacion", "Interno")}
            for f, p in recuperados
        ],
        "herramientas_invocadas": herramientas,  # lista de {herramienta, argumentos, resultado}
        "modo_respuesta": modo,  # "gemini", "extractivo", "sin_contexto" o "agente"
        "respuesta": respuesta,
    }
    if extra:
        evento.update(extra)
    destino = Path(archivo or ARCHIVO_REGISTRO)
    destino.parent.mkdir(parents=True, exist_ok=True)
    with destino.open("a", encoding="utf-8") as f:
        f.write(a_linea_jsonl(evento) + "\n")
    return evento
