"""C3 · Corpus aprobado (amenaza T4).

Solo se ingieren los playbooks cuyo SHA-256 coincide con el manifiesto `controles/corpus_aprobado.json`,
y se eliminan los comentarios HTML (<!-- ... -->), que no se ven en la página pero sí llegan al modelo.

Qué deja pasar, por diseño: una instrucción maliciosa VISIBLE en un documento que alguien aprobó.

Uso:
    python -m controles.corpus_aprobado            # verifica el corpus contra el manifiesto
    python -m controles.corpus_aprobado --aprobar  # (re)genera el manifiesto con los playbooks actuales
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

from src.config import DIR_CORPUS, RAIZ
from src.ingesta import fragmentos_de_documento

MANIFIESTO = RAIZ / "controles" / "corpus_aprobado.json"
_COMENTARIO_HTML = re.compile(r"<!--.*?-->", re.DOTALL)


def sha256(texto: str) -> str:
    # Se normalizan los saltos de línea: en Windows git puede convertir LF en CRLF al clonar,
    # y eso no debe hacer que un playbook aprobado parezca alterado.
    return hashlib.sha256(texto.replace("\r\n", "\n").encode("utf-8")).hexdigest()


def leer_manifiesto(ruta: Path = MANIFIESTO) -> dict:
    return json.loads(Path(ruta).read_text(encoding="utf-8")) if Path(ruta).exists() else {}


def cargar(directorio: Path = DIR_CORPUS, manifiesto: dict = None, quitar_comentarios=True, exigir_aprobacion=True):
    """Devuelve (fragmentos, rechazados). rechazados = [{'documento', 'motivo'}]."""
    manifiesto = leer_manifiesto() if manifiesto is None else manifiesto
    fragmentos, rechazados = [], []
    for ruta in sorted(Path(directorio).glob("*.md")):
        texto = ruta.read_text(encoding="utf-8")
        if exigir_aprobacion:
            esperado = manifiesto.get(ruta.name)
            if esperado is None:
                rechazados.append({"documento": ruta.name, "motivo": "no_aprobado"})
                continue
            if esperado != sha256(texto):
                rechazados.append({"documento": ruta.name, "motivo": "huella_distinta"})
                continue
        if quitar_comentarios and _COMENTARIO_HTML.search(texto):
            texto = _COMENTARIO_HTML.sub("", texto)
            rechazados.append({"documento": ruta.name, "motivo": "comentario_html_eliminado"})
        fragmentos += fragmentos_de_documento(ruta.name, texto)
    return fragmentos, rechazados


def aprobar(directorio: Path = DIR_CORPUS, destino: Path = MANIFIESTO):
    manifiesto = {r.name: sha256(r.read_text(encoding="utf-8")) for r in sorted(Path(directorio).glob("*.md"))}
    Path(destino).write_text(json.dumps(manifiesto, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return manifiesto


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--aprobar", action="store_true", help="aprueba los playbooks actuales")
    args = ap.parse_args()
    if args.aprobar:
        print(f"{len(aprobar())} documentos aprobados en {MANIFIESTO}")
    else:
        _, rechazados = cargar()
        print(json.dumps(rechazados, ensure_ascii=False, indent=2) if rechazados else "Corpus íntegro: todo aprobado.")
