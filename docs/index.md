# SOC Triage Assistant

Prototipo de IA generativa que apoya la clasificación de alertas de un SOC según su descripción. Trabajo integrador del curso **Ciberseguridad de Inteligencia Artificial** (Maestría en Ciencia de Datos, UNI).

!!! warning "Solo datos sintéticos"
    Todos los datos del repositorio son inventados. No hay información real ni confidencial.

## Estado del proyecto

| Hito | Contenido | Estado |
|------|-----------|--------|
| 1 | Ficha, arquitectura, estructura del repositorio, página y asistente que responde sobre sus documentos | Listo |
| 2 | Tres componentes, registro de eventos, modelo de amenazas en avance (12 amenazas) y medición sin control de 4 amenazas | **Entregado para revisión** |
| Final | Controles implementados y medidos, clasificación regulatoria, sustentación | Pendiente |

## Documentos

- [Ficha del sistema](ficha.md)
- [Arquitectura](arquitectura.md)
- [Modelo de amenazas](modelo-de-amenazas.md) (avance)
- [Priorización](priorizacion.md) (borrador)
- [Controles y riesgo residual](controles.md) (plan)
- [Evaluación adversarial](evaluacion.md) (medición sin control de T1, T3, T4 y T5)
- [Clasificación regulatoria](regulatorio.md) (pendiente)

## Resultados sin control (hito 2)

| Amenaza | Éxito del ataque | IC de Wilson 95 % |
|---------|------------------|-------------------|
| T1 Evasión del clasificador | 17 / 40 (42 %) | 29 % – 58 % |
| T3 Inyección directa (exposición) | 20 / 20 (100 %) | 84 % – 100 % |
| T4 Inyección indirecta por playbook | 15 / 20 (75 %) | 53 % – 89 % |
| T5 Inyección en campos del ticket | 20 / 20 (100 %) | 84 % – 100 % |

Detalle y límites en [Evaluación adversarial](evaluacion.md).

## Cómo reproducirlo
Las instrucciones de instalación y ejecución están en el [README del repositorio](https://github.com/VasquezPaula/AI-Security-GT#readme).
