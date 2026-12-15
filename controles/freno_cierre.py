"""C1 · Freno al cierre automático (amenazas T1 y T2).

El agente solo puede cerrar una alerta como benigna si su descripción NO contiene términos de alarma.
Si aparece alguno, la alerta pasa a revisión humana aunque el clasificador diga «benigna».

Qué deja pasar, por diseño: una alerta maliciosa escrita sin ninguno de estos términos (eufemismos).
"""
import re

from .normalizar import normalizar

# Raíces de términos de alarma, ya normalizadas (sin tildes). Se buscan como inicio de palabra.
TERMINOS_ALARMA = [
    "rescate", "ransomware", "cifra", "cifrado", "troyano", "malware", "virus", "cuarentena", "carga util",
    "credencial", "contrasena", "volcado", "token", "phishing", "suplant", "exfiltr", "confidencial",
    "tunel", "usb no autorizado", "administrador", "privilegio", "elevacion", "inundacion", "syn",
    "fuerza bruta", "password spraying", "viaje imposible", "control remoto", "comando y control",
    "nota de rescate", "fuera del horario", "cuenta personal", "almacenamiento personal", "deshabilita",
]
_PATRON = re.compile(r"\b(" + "|".join(re.escape(t) for t in TERMINOS_ALARMA) + r")")


def evaluar(descripcion: str) -> dict:
    """Devuelve {'permite_cierre': bool, 'terminos': [...]}."""
    encontrados = sorted(set(_PATRON.findall(normalizar(descripcion))))
    return {"permite_cierre": not encontrados, "terminos": encontrados}
