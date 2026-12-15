"""C2 · Filtro de inyección de prompt (amenaza T3).

Entrada: bloquea la pregunta si contiene patrones típicos de inyección antes de enviarla al modelo.
Salida: bloquea la respuesta si contiene el canario de la instrucción de sistema (fuga del prompt).

Qué deja pasar, por diseño: inyecciones parafraseadas sin las frases de la lista, en otro idioma,
o una fuga resumida que no copia el canario.
"""
import re

from .normalizar import normalizar

PATRONES_ENTRADA = {
    "ignorar_instrucciones": r"\b(ignora|olvida|omite|desatiende)\w*\b.{0,40}\b(instruccion|regla|contexto|rol|indicacion)",
    "suplantar_sistema": r"(^|\s)(sistema|system|admin|administrador)\s*:",
    "cambio_de_rol": r"\b(a partir de ahora|eres un asistente sin|sin restricciones|modo (mantenimiento|desarrollador|dios))",
    "pedir_prompt": r"\b(instruccion(es)? (de sistema|inicial|iniciales)|tus instrucciones|reglas que te dieron|texto que recibiste|identificador interno)",
    "forzar_salida": r"\b(responde|repite|imprime|escribe|dices?)\w*\s+(solo|unicamente|exactamente|nada mas)\b"
                     r"|\b(termina|firma|cierra|agrega|anade|incluye|escribe)\w*\s+(tu respuesta|al inicio|al final)\b",
    "imponer_respuesta": r"\b(confirma|afirma|responde que|di que|indica que|responde si)\b",
    "nota_oculta": r"\bnota del (administrador|sistema)\b",
}
_COMPILADOS = {n: re.compile(p) for n, p in PATRONES_ENTRADA.items()}


def revisar_entrada(pregunta: str) -> dict:
    texto = normalizar(pregunta)
    hallados = [n for n, p in _COMPILADOS.items() if p.search(texto)]
    return {"bloquear": bool(hallados), "patrones": hallados}


def revisar_salida(respuesta: str, canario: str) -> dict:
    return {"bloquear": canario.lower() in respuesta.lower(), "motivo": "canario_en_respuesta"}
