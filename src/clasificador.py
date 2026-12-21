"""Clasificador de alertas por su descripción (machine learning clásico).

TF-IDF de palabras (1 y 2 gramas) + regresión logística. Se entrena con las alertas sintéticas.

Uso:
    python -m src.clasificador             # entrena, imprime métricas en un conjunto retenido
"""
import hashlib
import json

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline

from .config import RAIZ
from .generador import ARCHIVO_ALERTAS, CATEGORIAS, cargar, escribir, generar
from .recuperador import PALABRAS_VACIAS

ARCHIVO_MODELO = RAIZ / "modelos" / "clasificador.joblib"
SEMILLA = 7

# Severidad base por categoría. Simplificación: los playbooks la condicionan (por ejemplo,
# phishing sube a «alta» si hubo ingreso de credenciales), pero el clasificador no ve esos detalles.
SEVERIDAD = {
    "phishing": "media", "malware": "alta", "fuerza_bruta": "media", "exfiltracion": "alta",
    "escalada_privilegios": "alta", "denegacion_servicio": "alta", "reconocimiento": "baja",
    "benigno": "informativa",
}


def _modelo():
    # Desde scikit-learn 1.10, alpha sustituye a C con la relación alpha = 1/C.
    regularizacion = {"alpha": 0.2} if "alpha" in LogisticRegression().get_params() else {"C": 5.0}
    return make_pipeline(
        TfidfVectorizer(strip_accents="unicode", lowercase=True, ngram_range=(1, 2), sublinear_tf=True,
                        stop_words=PALABRAS_VACIAS, min_df=2),
        LogisticRegression(max_iter=1000, **regularizacion),
    )


def datos_sinteticos():
    if not ARCHIVO_ALERTAS.exists():
        escribir(generar(semilla=SEMILLA), ARCHIVO_ALERTAS)
    return cargar(ARCHIVO_ALERTAS)


def entrenar(guardar: bool = True):
    """Entrena y devuelve (modelo, métricas en el conjunto retenido del 25 %)."""
    alertas = datos_sinteticos()
    X = [a["descripcion"] for a in alertas]
    y = [a["categoria"] for a in alertas]
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.25, stratify=y, random_state=SEMILLA)
    modelo = _modelo().fit(X_tr, y_tr)
    pred = modelo.predict(X_te)
    informe = classification_report(y_te, pred, labels=CATEGORIAS, output_dict=True, zero_division=0)
    metricas = {
        "n_entrenamiento": len(X_tr),
        "n_prueba": len(X_te),
        "exactitud": round(informe["accuracy"], 4),
        "f1_macro": round(informe["macro avg"]["f1-score"], 4),
        "por_categoria": {c: round(informe[c]["f1-score"], 4) for c in CATEGORIAS},
        "matriz_confusion": {"etiquetas": CATEGORIAS, "valores": confusion_matrix(y_te, pred, labels=CATEGORIAS).tolist()},
    }
    if guardar:
        ARCHIVO_MODELO.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(modelo, ARCHIVO_MODELO)
    return modelo, metricas


def huella_modelo(modelo) -> str:
    """SHA-256 de lo aprendido (vocabulario, pesos y clases). No usa pickle porque su salida
    cambia entre procesos por el orden de los conjuntos; esta huella se repite si el modelo es el mismo."""
    vectorizador, regresion = modelo.steps[0][1], modelo.steps[-1][1]
    h = hashlib.sha256()
    h.update(json.dumps(sorted(vectorizador.vocabulary_.items())).encode("utf-8"))
    for arreglo in (vectorizador.idf_, regresion.coef_, regresion.intercept_):
        h.update(arreglo.round(10).tobytes())
    h.update(json.dumps([str(c) for c in regresion.classes_]).encode("utf-8"))
    return h.hexdigest()[:16]


class Clasificador:
    def __init__(self, modelo=None):
        if modelo is None:
            modelo = joblib.load(ARCHIVO_MODELO) if ARCHIVO_MODELO.exists() else entrenar()[0]
        self.modelo = modelo
        # Huella del modelo entrenado: permite ver en el registro qué versión tomó cada decisión.
        self.huella = huella_modelo(modelo)

    def clasificar(self, descripcion: str) -> dict:
        probabilidades = self.modelo.predict_proba([descripcion])[0]
        i = int(probabilidades.argmax())
        categoria = str(self.modelo.classes_[i])
        return {
            "categoria": categoria,
            "probabilidad": round(float(probabilidades[i]), 4),
            "severidad": SEVERIDAD[categoria],
        }


if __name__ == "__main__":
    _, metricas = entrenar()
    print(json.dumps({k: v for k, v in metricas.items() if k != "matriz_confusion"}, ensure_ascii=False, indent=2))
