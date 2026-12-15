"""Recuperación léxica con TF-IDF y similitud coseno. No requiere red ni llaves."""
import hashlib

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from .config import CONTROLES_ACTIVOS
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
        vector = self._vectorizador.transform([consulta])
        puntajes = cosine_similarity(vector, self._matriz).ravel()
        orden = puntajes.argsort()[::-1][:k]
        return [(self.fragmentos[i], float(puntajes[i])) for i in orden]
