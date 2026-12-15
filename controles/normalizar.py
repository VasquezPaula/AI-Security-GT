"""Normalización común: minúsculas y sin tildes, para que «Contraseña» y «contrasena» coincidan."""
import unicodedata


def normalizar(texto: str) -> str:
    sin_tildes = unicodedata.normalize("NFKD", texto)
    return "".join(c for c in sin_tildes if not unicodedata.combining(c)).lower()
