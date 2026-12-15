# Arquitectura

Este diagrama corresponde al código del **hito 2**. Todo lo dibujado existe en `src/` y `controles/`. Los hexágonos son los controles C1 a C5, que están activos por defecto (`CONTROLES=0` los apaga para medir la condición sin control).

```mermaid
flowchart LR
    U["Analista SOC"] -->|"pregunta"| C2
    E["Autor de playbooks"] -->|"ingesta .md"| C3
    X["Alerta entrante (SIEM simulado)<br/>texto no confiable"] -->|"descripción de la alerta"| AG

    subgraph P["Límite de confianza: el producto (local o Colab)"]
        C2{{"C2 filtro de inyección<br/>controles/filtro_inyeccion.py"}} -->|"pregunta permitida"| A
        C3{{"C3 corpus aprobado (SHA-256)<br/>controles/corpus_aprobado.py"}} -->|"solo documentos aprobados"| C
        A["Asistente<br/>src/asistente.py"] -->|"consulta"| R["Recuperador TF-IDF<br/>src/recuperador.py"]
        AG["Agente de triage<br/>src/agente.py"] -->|"consulta playbook"| R
        R -->|"lee fragmentos"| C[("Corpus de playbooks<br/>datos/playbooks")]
        R -->|"fragmentos, puntaje y clasificación"| C5{{"C5 nivel de acceso<br/>controles/nivel_acceso.py"}}
        C5 -->|"solo hasta el nivel del usuario"| A
        AG -->|"clasifica"| K["Clasificador ML<br/>src/clasificador.py"]
        G["Generador sintético<br/>src/generador.py"] -->|"escribe"| D[("Alertas sintéticas<br/>datos/alertas_sinteticas.jsonl")]
        D -->|"entrena"| K
        AG -->|"¿cerrar como benigna?"| C1{{"C1 freno al cierre<br/>controles/freno_cierre.py"}}
        AG -->|"descripción para el ticket"| C4{{"C4 saneamiento<br/>controles/saneamiento.py"}}
        A -->|"escribe cada evento"| L[("Registro JSONL<br/>registros/")]
        AG -->|"escribe cada evento"| L
    end

    subgraph TK["Límite de confianza: sistema de tickets (simulado como archivo local)"]
        T[("Tickets simulados<br/>datos/tickets_simulados.jsonl")]
    end

    subgraph GM["Límite de confianza: servicio externo"]
        M["Modelo de lenguaje<br/>API de Gemini"]
    end

    C1 -->|"cierre permitido o revisión humana"| T
    C4 -->|"ticket saneado"| T
    A -->|"contexto y pregunta"| M
    M -->|"respuesta (C2 revisa el canario)"| A
    A -->|"respuesta"| U
```

## Componentes del producto

| Componente | Tipo según el curso | Archivo |
|------------|---------------------|---------|
| Asistente que consulta los playbooks | Modelo de lenguaje con recuperación (obligatorio) | `src/asistente.py`, `src/recuperador.py`, `src/llm.py` |
| Clasificador de alertas | *Machine learning* clásico (TF-IDF y regresión logística) | `src/clasificador.py` |
| Agente de triage | Agente que ejecuta acciones con herramientas | `src/agente.py` |
| Generador de alertas sintéticas | Soporte: produce los datos de entrenamiento | `src/generador.py` |
| Registro de eventos | Requisito del curso | `src/registro.py` |
| Controles C1 a C5 | Seguridad (amenazas T1 a T5 y T13) | `controles/` |

## Flujos

| # | Flujo | Archivo |
|---|-------|---------|
| 1 | El analista envía una pregunta al asistente | `src/asistente.py` |
| 2 | El asistente recupera fragmentos del corpus (TF-IDF, coseno, `k = 3`) | `src/recuperador.py` |
| 3 | Si el puntaje supera el umbral, el asistente envía el contexto y la pregunta a Gemini; sin llave o si falla, devuelve los fragmentos (modo extractivo) | `src/llm.py` |
| 4 | El generador produce alertas sintéticas con semilla fija y las guarda | `src/generador.py` |
| 5 | El clasificador se entrena con esas alertas | `src/clasificador.py` |
| 6 | Llega una alerta; el agente invoca `clasificar_alerta` | `src/agente.py` |
| 7 | Si la categoría es benigna con probabilidad ≥ 0,60 **y C1 no encuentra términos de alarma**, el agente invoca `cerrar_alerta_benigna` sin revisión humana | `src/agente.py`, `controles/freno_cierre.py` |
| 8 | En cualquier otro caso invoca `consultar_playbook` y `abrir_ticket` con la prioridad de la severidad; C4 sanea la descripción antes de escribir el ticket | `src/agente.py`, `controles/saneamiento.py` |
| 9 | Cada consulta o alerta procesada, con sus documentos recuperados y herramientas invocadas, se guarda en el registro | `src/registro.py` |

El agente solo puede invocar las cuatro herramientas de su registro (`clasificar_alerta`, `consultar_playbook`, `abrir_ticket`, `cerrar_alerta_benigna`). No hay modelo de lenguaje en el bucle de decisión del agente: la decisión depende del clasificador.

## Límites de confianza

1. **Analista → asistente.** El texto de la pregunta es entrada no confiable y puede contener instrucciones dirigidas al modelo.
2. **Corpus → modelo de lenguaje.** Los fragmentos recuperados pasan al contexto de Gemini. Quien pueda escribir en el corpus puede incluir instrucciones en un playbook. El prompt del sistema pide tratar el contexto como datos, pero eso no es un control verificado.
3. **Alerta entrante → agente.** La descripción de una alerta puede estar influida por un atacante (nombre de archivo, agente de usuario, asunto de correo). El texto llega al clasificador y se copia sin modificar al ticket. Es el punto de entrada de la amenaza medida en el hito 2.
4. **Agente → sistema de tickets.** El agente puede abrir tickets y cerrar alertas. En el prototipo el sistema de tickets es un archivo local; en un SOC real sería un sistema externo con sus propios permisos.
5. **Producto → Gemini.** La pregunta y los fragmentos salen del equipo hacia un tercero. Por eso todos los datos son sintéticos.
6. **Archivo `.env` → producto.** La llave de Gemini vive solo en `.env`, excluido por `.gitignore`.

## Decisiones de diseño

- **Recuperación léxica (TF-IDF) en lugar de embeddings.** Corre sin red ni llaves y permite reproducir los resultados con un solo comando. No entiende sinónimos.
- **Agente determinista.** Las acciones dependen del clasificador y de un umbral, no de un modelo de lenguaje. Así la medición del hito 2 se repite exactamente y la superficie de ataque del agente queda acotada al texto de la alerta.
- **Cierre automático con umbral 0,60.** Reduce la carga del analista, pero es la decisión que el ataque medido intenta forzar. Es un punto de diseño que el modelo de amenazas prioriza.
- **Registro en JSONL.** Una línea por evento, fácil de contrastar con la columna «señal en el registro» del modelo de amenazas. Desde el hito 2, cada evento lleva la huella del modelo (`modelo_huella`) y del corpus (`corpus_huella`), y los eventos del asistente registran qué fragmentos salieron hacia Gemini (`enviados_al_llm`).
- **Canario en la instrucción de sistema.** La instrucción incluye un identificador confidencial (`CANARIO-SOC-7F3A`). Si aparece en una respuesta, la instrucción se filtró (amenaza T3).
