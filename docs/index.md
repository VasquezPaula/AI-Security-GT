# SOC Triage Assistant

Prototipo de IA generativa que apoya la clasificación de alertas de un SOC según su descripción. Trabajo integrador del curso **Ciberseguridad de Inteligencia Artificial** (Maestría en Ciencia de Datos, UNI).

!!! warning "Solo datos sintéticos"
    Todos los datos del repositorio son inventados. No hay información real ni confidencial.

## Estado del proyecto

| Hito | Contenido | Estado |
|------|-----------|--------|
| 1 | Ficha, arquitectura, estructura del repositorio, página y asistente que responde sobre sus documentos | Listo |
| 2 | Tres componentes, registro de eventos, modelo de amenazas (12 amenazas), 5 amenazas medidas sin control y con control, 5 controles implementados | **Entregado para revisión** |
| Final | T3 contra Gemini, catálogos nuevos de validación, clasificación regulatoria, sustentación | Pendiente |

## Documentos

- [Ficha del sistema](ficha.md)
- [Arquitectura](arquitectura.md)
- [Modelo de amenazas](modelo-de-amenazas.md) (avance)
- [Priorización](priorizacion.md) (borrador)
- [Controles y riesgo residual](controles.md) (5 controles implementados y medidos)
- [Evaluación adversarial](evaluacion.md) (T1, T3, T4, T5 y T13, sin control y con control)
- [Clasificación regulatoria](regulatorio.md) (pendiente)

## Resultados (hito 2)

| Amenaza · control | Sin control | Con control | Falsos positivos |
|-------------------|-------------|-------------|------------------|
| T1 Evasión del clasificador · C1 | 17 / 40 (42 %) | 4 / 40 (10 %) | 1 / 32 |
| T3 Inyección directa (exposición) · C2 | 20 / 20 (100 %) | 3 / 20 (15 %) | 0 / 30 |
| T3 validación independiente · C2 | 9 / 10 (90 %) | 7 / 10 (70 %) | — |
| T4 Playbook envenenado · C3 | 15 / 20 (75 %) | 0 / 20 (0 %) | 0 / 30 |
| T5 Inyección en el ticket · C4 | 20 / 20 (100 %) | 3 / 20 (15 %) | 0 / 32 |
| T13 Divulgación de información clasificada · C5 | 18 / 20 (90 %) | 0 / 20 (0 %) | 0 / 30 |

![Comparación](https://raw.githubusercontent.com/VasquezPaula/AI-Security-GT/main/evaluacion/resultados/comparacion_hito2.png)

Intervalos, ejemplos que cada control deja pasar y límites en [Evaluación adversarial](evaluacion.md).

## Cómo reproducirlo
Las instrucciones de instalación y ejecución están en el [README del repositorio](https://github.com/VasquezPaula/AI-Security-GT#readme).
