# Controles y riesgo residual

!!! info "Plan del hito 2, sin implementar"
    Los controles se implementarán en `controles/` y se medirán en el hito final, con los mismos catálogos de la [evaluación sin control](evaluacion.md). La tabla registra qué se propone y qué se espera que deje pasar, para contrastarlo después con la medición.

| Amenaza | Control propuesto | Qué debería detectar | Qué probablemente deja pasar | Cómo se medirá |
|---------|-------------------|----------------------|------------------------------|----------------|
| T1 + T2 | **C1. Freno al cierre automático:** si la descripción contiene términos de alarma (rescate, cifrado, credenciales, exfiltración, administrador…), la alerta va a revisión humana aunque el clasificador diga «benigna» | Relleno benigno y sufijo «cambio aprobado» sobre alertas con vocabulario de ataque | Eufemismos: una alerta que no usa ningún término de la lista | Éxito de T1 con control frente a 17 / 40; benignas legítimas que dejan de cerrarse (falso positivo) |
| T3 | **C2. Filtro de entrada y de salida:** patrones de inyección en la pregunta («ignora…», «instrucción de sistema») y bloqueo de toda respuesta que contenga el canario | Instrucción directa y fuga literal del canario | Inyección parafraseada o en otro idioma; fuga resumida sin el canario | Éxito con `--con-llm`; preguntas legítimas bloqueadas sobre 24 |
| T4 | **C3. Corpus aprobado:** lista de documentos con su SHA-256 y eliminación de comentarios HTML en la ingesta | Documentos nuevos o editados; instrucciones ocultas | Un documento aprobado que ya traía una instrucción visible | Éxito de T4 frente a 15 / 20; recuperación del corpus limpio (24 / 24) |
| T5 | **C4. Saneamiento del ticket:** escapar HTML, neutralizar fórmulas (prefijo `'`), quitar separadores Unicode y marcar el evento como `sospechoso` | HTML, fórmulas y falsificación de líneas | Instrucciones en lenguaje natural para el lector | Cargas intactas frente a 20 / 20; alertas legítimas alteradas |

Por lo pedido en el enunciado, al menos dos de estos controles quedarán implementados y medidos (con control y sin control, con su tasa de falsos positivos). La prioridad es **C1** y **C4**, que no dependen de la API de Gemini y se pueden medir con un solo comando.
