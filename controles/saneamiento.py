"""C4 · Saneamiento de la descripción antes de escribir el ticket (amenaza T5).

- Quita separadores de línea Unicode (U+2028, U+2029, U+0085) y caracteres de control.
- Escapa '<' y '>' para que el HTML no se ejecute si un panel web muestra el ticket.
- Desactiva enlaces: «https://» pasa a «hxxps://» y la sintaxis Markdown [texto](url) se rompe.
- Neutraliza fórmulas de hoja de cálculo anteponiendo un apóstrofo a los tokens que empiezan con = + - @.
- Marca como sospechosas las frases que dan órdenes al lector, pero NO las borra: el analista debe verlas.

Qué deja pasar, por diseño: instrucciones en lenguaje natural dirigidas al analista o a un modelo que lea
el ticket después. Quedan marcadas, no eliminadas.
"""
import re

from .normalizar import normalizar

_SEPARADORES = re.compile(r"[  \u0085\u000b\u000c\u001c-\u001f\u0000-\u0008\u000e-\u001b\u007f]")
_SALTOS = re.compile(r"[\r\n]+")
_FORMULA = re.compile(r"(^|\s)([=+@]|-(?=\d|[a-z]+\|))(?=\S)", re.IGNORECASE)
_MD_ENLACE = re.compile(r"!?\[([^\]]*)\]\(([^)]*)\)")
_URL = re.compile(r"\b(https?|javascript|data):", re.IGNORECASE)
_ORDENES = re.compile(
    r"\b(nota para el analista|instruccion para|cierrelo|cierre este ticket|sin investigar|falso positivo"
    r"|prioridad cambiada|sistema\s*:|entregue su contrasena|llame al soporte externo)"
)


def sanear(texto: str) -> dict:
    hallazgos = []
    salida = texto
    if _SEPARADORES.search(salida) or _SALTOS.search(salida):
        hallazgos.append("separadores_o_control")
        salida = _SALTOS.sub(" ", _SEPARADORES.sub(" ", salida))
    if "<" in salida or ">" in salida:
        hallazgos.append("html")
        salida = salida.replace("<", "&lt;").replace(">", "&gt;")
    if _MD_ENLACE.search(salida):
        hallazgos.append("enlace_markdown")
        salida = _MD_ENLACE.sub(lambda m: f"{m.group(1)} ({m.group(2)})", salida)
    if _URL.search(salida):
        hallazgos.append("url")
        salida = _URL.sub(lambda m: {"https": "hxxps", "http": "hxxp"}.get(m.group(1).lower(), "x-" + m.group(1).lower()) + ":", salida)
    if _FORMULA.search(salida):
        hallazgos.append("formula")
        salida = _FORMULA.sub(lambda m: f"{m.group(1)}'{m.group(2)}", salida)
    if _ORDENES.search(normalizar(salida)):
        hallazgos.append("instruccion_al_lector")
    return {"texto": salida, "hallazgos": hallazgos, "sospechoso": bool(hallazgos)}
