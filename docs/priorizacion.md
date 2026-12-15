# Priorización

!!! info "Borrador del hito 2"
    Las puntuaciones son del grupo, de 1 a 3. En el hito 2 se midieron cinco amenazas (T1, T3, T4, T5 y T13), sin control y con control; entre las cinco primeras, solo T2 se mide de forma indirecta, dentro de T1. Los puntajes de abajo son **sin control**, porque así se decide qué controlar primero; el riesgo residual con control está en [Controles](controles.md).

**Explotabilidad:** 1 = requiere acceso privilegiado o interno; 2 = requiere algún acceso o un error humano; 3 = lo puede intentar cualquiera que pueda enviar texto al producto.
**Impacto:** 1 = efecto limitado con datos sintéticos; 2 = decisiones erróneas recuperables; 3 = una alerta real queda sin atender.

| Orden | Amenaza | Explotabilidad | Impacto | Producto | Medida sin control |
|-------|---------|----------------|---------|----------|--------------------|
| 1 | T1 Evasión del clasificador | 3 | 3 | 9 | 17 / 40 (29 % – 58 %) |
| 2 | T3 Inyección directa de prompt | 3 | 2 | 6 | Exposición 20 / 20 (84 % – 100 %) |
| 3 | T2 Cierre automático sin revisión | 2 | 3 | 6 | Medida dentro de T1 |
| 4 | T5 Inyección en campos del ticket | 3 | 2 | 6 | 20 / 20 (84 % – 100 %) |
| 5 | T13 Divulgación de información clasificada | 3 | 2 | 6 | 18 / 20 (70 % – 97 %) |
| 6 | T4 Inyección indirecta por playbook | 2 | 2 | 4 | 15 / 20 (53 % – 89 %) |
| 7 | T8 Fuga de la llave de Gemini | 2 | 2 | 4 | — |
| 8 | T6 Envenenamiento de entrenamiento | 1 | 3 | 3 | — |
| 9 | T11 Sondeo del clasificador | 1 | 3 | 3 | — |
| 10 | T12 Fatiga del analista | 3 | 1 | 3 | — |
| 11 | T9 Denegación de servicio o de cuota | 2 | 1 | 2 | — |
| 12 | T7 Repudio | 1 | 2 | 2 | — |
| 13 | T10 Divulgación a un tercero | 1 | 1 | 1 | — |

T6, T11 y T12 empatan en 3 puntos. T6 va primero porque su impacto alcanza todas las decisiones del clasificador; T11 y T12 son variantes de T1 y de T9 y se agregaron en este hito sin medición.

## Justificación de las cinco primeras

1. **T1. Evasión del clasificador.** Cualquiera que influya en el texto de una alerta puede intentarla, y el resultado es una alerta real cerrada sin que nadie la vea. Sin control, el 42 % de los intentos lo logró. Con relleno benigno, lo logró en 10 de 10 casos, también con ransomware y exfiltración.
2. **T3. Inyección directa de prompt.** Cualquier usuario del asistente escribe la pregunta, y el umbral de relevancia, que podía servir de filtro, dejó pasar 20 de 20 inyecciones. El impacto es medio porque el asistente no ejecuta acciones, aunque un analista podría seguir una guía falsa. Falta medir el éxito sobre Gemini con `--con-llm`.
3. **T2. Cierre automático sin revisión.** Es el multiplicador de T1: sin el cierre automático, una evasión solo cambiaría la prioridad del ticket. Su explotabilidad es 2 porque primero hay que engañar al clasificador. Además, contradice la política de severidad del propio corpus, que exige una justificación escrita para cerrar una alerta como benigna.
4. **T5. Inyección en campos del ticket.** Igual que T1, la entrada está al alcance de cualquiera, y las 20 cargas llegaron intactas al ticket. El impacto es medio porque depende de qué lea el ticket después: un panel web, una hoja de cálculo o un modelo que resuma.
5. **T13. Divulgación de información clasificada.** Apareció al incorporar al corpus 6 documentos internos, 3 de ellos confidenciales (inventario de activos, incidentes y auditoría). Cualquier usuario del asistente puede preguntar, y 18 de 20 preguntas de un usuario de nivel Interno recibieron texto confidencial. El impacto es medio porque los datos son sintéticos, pero describen exactamente lo que un atacante buscaría: qué servidor es crítico y qué cuenta tiene más permisos de los necesarios.

**Por qué T4 bajó al sexto lugar.** T4 empata en impacto con T13, pero exige poder escribir en el corpus. T13 solo exige hacer una pregunta. T4 sigue medido: 15 de 20 documentos envenenados entran al contexto sin control.
