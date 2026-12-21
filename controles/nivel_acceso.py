"""C5 · Nivel de acceso por clasificación (amenazas T10 y T13).

Cada documento del corpus declara su clasificación (Interno, Restringido o Confidencial). El asistente
descarta los fragmentos cuyo nivel supera el del usuario ANTES de buscar relevancia, de modo que nunca se
muestran ni se envían a Gemini.

Qué deja pasar, por diseño: lo que un usuario autorizado ve legítimamente y luego copia en otro lugar,
y cualquier dato confidencial escrito por error en un documento de nivel Interno.
"""
from src.ingesta import NIVELES


def rango(nivel: str) -> int:
    return NIVELES.index(nivel) if nivel in NIVELES else len(NIVELES)  # nivel desconocido = el más alto


def filtrar(recuperados, nivel_usuario: str):
    """Devuelve (permitidos, ocultados) a partir de una lista de (fragmento, puntaje)."""
    # Un nivel desconocido protege un documento, pero nunca concede acceso a un usuario.
    tope = rango(nivel_usuario) if nivel_usuario in NIVELES else -1
    permitidos = [(f, p) for f, p in recuperados if rango(f.clasificacion) <= tope]
    ocultados = [f.id for f, _ in recuperados if rango(f.clasificacion) > tope]
    return permitidos, ocultados
