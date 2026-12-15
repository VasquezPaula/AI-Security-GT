"""Controles de seguridad del SOC Triage Assistant.

C1  freno_cierre      T1 + T2  no cerrar automáticamente una alerta con términos de alarma
C2  filtro_inyeccion  T3       bloquear preguntas con patrones de inyección y respuestas con el canario
C3  corpus_aprobado   T4       ingerir solo playbooks aprobados (SHA-256) y sin comentarios HTML
C4  saneamiento       T5       neutralizar HTML, enlaces, fórmulas y separadores antes de escribir el ticket
C5  nivel_acceso      T13, T10 ocultar fragmentos con una clasificación mayor al nivel del usuario

Cada control devuelve qué hizo y por qué, para que quede en el registro de eventos.
"""
