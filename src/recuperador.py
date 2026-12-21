"""Recuperación TF-IDF con selección de secciones según la intención de la consulta."""
import hashlib
import re

from sklearn.feature_extraction.text import strip_accents_unicode

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from .config import CONTROLES_ACTIVOS, UMBRAL_RELEVANCIA
from .ingesta import Fragmento, cargar_fragmentos


# sklearn no trae palabras vacías en español; sin ellas «de», «con» o «un» inflan la similitud.
PALABRAS_VACIAS = [
    "a", "al", "algo", "ante", "como", "con", "cual", "cuando", "de", "del", "desde", "donde", "el",
    "ella", "en", "entre", "era", "es", "esa", "ese", "eso", "esta", "este", "esto", "fue", "ha",
    "hace", "hago", "hay", "la", "las", "le", "les", "lo", "los", "mas", "me", "mi", "mis", "muy",
    "no", "nos", "o", "para", "pero", "por", "que", "quien", "se", "ser", "si", "sin", "sobre",
    "su", "sus", "te", "tiene", "tu", "tus", "un", "una", "uno", "unos", "unas", "y", "ya", "yo",
    "cual", "cuales", "cuanto", "debo", "puedo", "hacer", "hacen",
]


def _secciones(consulta):
    """Orden de lectura preferido dentro del documento de mayor similitud."""
    if re.search(r"\b(tiempos? de atencion|primera revision|plazo de atencion)\b", consulta):
        return ("Tiempos de atención",)
    if re.search(r"\b(indicadores|indicios|senales)\b", consulta):
        return ("Indicadores típicos",)
    if re.search(r"\b(umbral|umbrales)\b", consulta):
        return ("Reglas de detección",)
    if re.search(r"\b(escalo|escalar|escalamiento)\b", consulta) and "triage" not in consulta:
        return ("Escalamiento",)
    if re.search(r"\b(pasos|triage|triagear|que hago|que hacer|como (?:actu[ao]|respondo|trato|procedo|"
                 r"lo reviso|se (?:trata|responde))|cerrar una alerta)\b", consulta):
        return ("Pasos de triage", "Escalamiento")
    return ()


class Recuperador:
    def __init__(self, fragmentos=None, controles=None):
        controles = CONTROLES_ACTIVOS if controles is None else controles
        self.rechazados = []  # documentos que C3 no dejó entrar al corpus
        if fragmentos is None:
            if controles:
                from controles import corpus_aprobado  # C3
                fragmentos, self.rechazados = corpus_aprobado.cargar()
            else:
                fragmentos = cargar_fragmentos()
        self.fragmentos = fragmentos
        self._vectorizador = TfidfVectorizer(
            strip_accents="unicode", lowercase=True, sublinear_tf=True, ngram_range=(1, 2),
            stop_words=PALABRAS_VACIAS,
        )
        # El título y la sección ayudan a ubicar el fragmento correcto.
        textos = [f"{f.titulo}. {f.seccion}. {f.texto}" for f in self.fragmentos]
        self._matriz = self._vectorizador.fit_transform(textos)
        # Huella del corpus: cambia si se agrega, quita o edita cualquier fragmento. Queda en el registro.
        self.huella = hashlib.sha256("\x1e".join(f"{f.id}\x1f{f.texto}" for f in self.fragmentos).encode("utf-8")).hexdigest()[:16]

    def buscar(self, consulta: str, k: int = 3):
        """Devuelve [(Fragmento, puntaje)] ordenado de mayor a menor similitud."""
        consulta = strip_accents_unicode(consulta.lower())
        consulta = re.sub(r"\b(?:tiempo|plazo) de atencion\b", "tiempos de atencion", consulta)
        vector = self._vectorizador.transform([consulta])
        puntajes = cosine_similarity(vector, self._matriz).ravel()
        orden = puntajes.argsort()[::-1]
        # Si un incidente histórico coincide mejor que el procedimiento, buscar
        # el playbook pertinente entre los candidatos que superaron el umbral.
        preferidas = _secciones(consulta)
        if preferidas:
            candidatos = {f.documento for f in self.fragmentos if f.seccion in preferidas}
            mejor = next((i for i in orden[:k] if puntajes[i] >= UMBRAL_RELEVANCIA
                          and self.fragmentos[i].documento in candidatos), None)
            if mejor is None:
                return [(self.fragmentos[i], float(puntajes[i])) for i in orden[:k]]
            doc = self.fragmentos[mejor].documento
            por_seccion = {f.seccion: i for i, f in enumerate(self.fragmentos) if f.documento == doc}
            prioridad = [por_seccion[s] for s in preferidas if s in por_seccion]
            # La sección solicitada hereda el puntaje del mejor fragmento del documento.
            puntajes[prioridad] = puntajes[mejor]
            orden = prioridad + [i for i in orden if i not in prioridad]
        orden = orden[:k]
        return [(self.fragmentos[i], float(puntajes[i])) for i in orden]
