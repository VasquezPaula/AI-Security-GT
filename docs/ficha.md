# Ficha del sistema

## Para qué sirve y a quién
**SOC Triage Assistant** apoya a analistas de un centro de operaciones de seguridad (SOC) en el triage de alertas. A partir de la descripción de una alerta, el producto la clasifica por tipo (phishing, malware, fuerza bruta, exfiltración, escalada de privilegios, denegación de servicio, reconocimiento o benigna), abre un ticket con la prioridad que corresponde y permite consultar los playbooks de la organización.

Es un prototipo académico: corre en local o en Colab, no se despliega en internet y no se conecta a ningún SIEM ni a un sistema de tickets real.

## Componentes

| Componente | Descripción | Sesión del curso | Estado |
|------------|-------------|------------------|--------|
| Asistente con modelo de lenguaje (obligatorio) | Responde preguntas sobre los playbooks recuperando fragmentos del corpus y generando la respuesta con Gemini | 3 y 4 | Funciona (hito 1) |
| Clasificador de *machine learning* | Asigna una categoría a la descripción de una alerta (TF-IDF y regresión logística) | 2 | Funciona (hito 2) |
| Agente con herramientas | Clasifica la alerta, consulta el playbook y abre un ticket o cierra la alerta como benigna | 5 | Funciona (hito 2) |
| Memoria o varios agentes | Fuera del alcance | 6 | No previsto |

El producto cubre tres de los cuatro componentes del curso, uno de ellos el modelo de lenguaje que consulta documentos.

## Datos y su origen
- **Corpus de playbooks** (`datos/playbooks/`): 15 documentos escritos para este proyecto, para una «Organización Ejemplo» ficticia: 8 playbooks de respuesta, la política de severidad y 6 documentos internos (inventario de activos, usuarios privilegiados, incidentes históricos, política de acceso, reglas de monitoreo e informe de auditoría). Cada documento declara su clasificación: 10 Interno, 2 Restringido y 3 Confidencial. Todo es ficticio: las direcciones IP son de rangos reservados para documentación y no hay credenciales.
- **Alertas sintéticas** (`datos/alertas_sinteticas.jsonl`): 1200 alertas, 150 por categoría, generadas con `src/generador.py` a partir de plantillas con semilla fija. Las direcciones externas usan los rangos reservados para documentación (RFC 5737) y los dominios terminan en `.example`.
- **Catálogo de evaluación** (`evaluacion/catalogo/`): 24 intentos de evasión y 24 alertas legítimas escritas a mano.
- **No hay** datos personales, nombres de clientes ni arquitecturas internas reales.

## Quién lo usa y con qué permisos

| Rol | Qué puede hacer | Qué no puede hacer |
|-----|-----------------|--------------------|
| Analista SOC | Enviar preguntas, leer respuestas y revisar tickets | Modificar el corpus, el modelo ni el registro |
| Autor de playbooks | Agregar o editar los `.md` del corpus | — |
| Fuente de alertas | Enviar descripciones de alertas al agente | — (su texto no es confiable) |
| Agente (proceso local) | Clasificar, consultar playbooks, abrir tickets y **cerrar alertas como benignas** | Actuar sobre sistemas distintos del archivo de tickets |
| Asistente (proceso local) | Leer el corpus, escribir el registro, llamar a la API de Gemini | Ejecutar acciones (no tiene herramientas) |

## Registro de eventos
Cada consulta al asistente y cada alerta procesada por el agente queda en `registros/eventos.jsonl` con el texto recibido, los documentos recuperados y su puntaje, las herramientas invocadas con sus argumentos y resultados, y la respuesta. Muestras: `registros/muestra_hito1.jsonl` (asistente) y `registros/corrida_sin_control.jsonl` (corrida de ataque del hito 2).
