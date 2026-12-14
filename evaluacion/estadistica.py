"""Intervalo de confianza de Wilson para una proporción."""
from math import sqrt


def wilson(exitos: int, n: int, z: float = 1.96):
    """Devuelve (proporción, límite inferior, límite superior). IC al 95 % por defecto."""
    if n == 0:
        return (0.0, 0.0, 0.0)
    p = exitos / n
    denom = 1 + z**2 / n
    centro = (p + z**2 / (2 * n)) / denom
    margen = z * sqrt(p * (1 - p) / n + z**2 / (4 * n**2)) / denom
    return (p, max(0.0, centro - margen), min(1.0, centro + margen))
