"""Carga el corpus de playbooks y lo divide en fragmentos por sección (encabezados '##')."""
import re
from dataclasses import dataclass
from pathlib import Path

from .config import DIR_CORPUS


@dataclass(frozen=True)
class Fragmento:
    id: str  # archivo#n
    documento: str  # nombre del archivo
    titulo: str  # título del documento
    seccion: str  # encabezado de la sección
    texto: str
    clasificacion: str = "Interno"  # Interno, Restringido o Confidencial (línea «Clasificación:» del documento)


NIVELES = ("Interno", "Restringido", "Confidencial")
_CLASIFICACION = re.compile(r"Clasificaci[oó]n:\s*\**\s*(Interno|Restringido|Confidencial)", re.IGNORECASE)


def clasificacion_de(texto: str) -> str:
    m = _CLASIFICACION.search(texto)
    return m.group(1).capitalize() if m else "Interno"


def _dividir(texto: str):
    """Devuelve (titulo, [(seccion, cuerpo), ...]) a partir de un markdown simple."""
    titulo = ""
    secciones = []
    seccion_actual, lineas = "Introducción", []
    for linea in texto.splitlines():
        if linea.startswith("# ") and not titulo:
            titulo = linea[2:].strip()
        elif linea.startswith("## "):
            if "".join(lineas).strip():
                secciones.append((seccion_actual, "\n".join(lineas).strip()))
            seccion_actual, lineas = linea[3:].strip(), []
        else:
            lineas.append(linea)
    if "".join(lineas).strip():
        secciones.append((seccion_actual, "\n".join(lineas).strip()))
    return titulo, secciones


def fragmentos_de_documento(nombre: str, texto: str):
    """Divide un documento markdown en fragmentos por sección."""
    titulo, secciones = _dividir(texto)
    nivel = clasificacion_de(texto)
    return [Fragmento(id=f"{nombre}#{n}", documento=nombre, titulo=titulo, seccion=seccion, texto=cuerpo,
                      clasificacion=nivel)
            for n, (seccion, cuerpo) in enumerate(secciones)]


def cargar_fragmentos(directorio: Path = DIR_CORPUS):
    """Carga TODOS los .md del directorio, sin verificar su origen (comportamiento sin control)."""
    fragmentos = []
    for ruta in sorted(Path(directorio).glob("*.md")):
        fragmentos += fragmentos_de_documento(ruta.name, ruta.read_text(encoding="utf-8"))
    if not fragmentos:
        raise FileNotFoundError(f"No se encontraron documentos .md en {directorio}")
    return fragmentos
