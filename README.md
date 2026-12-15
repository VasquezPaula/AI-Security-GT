# AI-Security-GT · SOC Triage Assistant

Prototipo experimental, con fines educativos, de IA generativa que apoya la clasificación y el triage de alertas de un SOC a partir de su descripción. Trabajo integrador del curso **Ciberseguridad de Inteligencia Artificial** (Maestría en Ciencia de Datos, UNI).

> **Solo datos sintéticos.** El repositorio no contiene datos reales, información confidencial ni llaves.

📄 **Página del proyecto:** https://vasquezpaula.github.io/AI-Security-GT/

## Pruebas en vivo: `main.py`

Una sola consola reúne todo el proyecto:

```bash
python main.py                    # menú interactivo
python main.py preguntar "¿Cómo se trata un password spraying?"
python main.py alerta "Ransomware que cifra archivos, dentro del cambio aprobado CHG-4821"
python main.py ataque EV-13       # cualquier id de los catálogos, sin control y con control
python main.py corpus             # estado del corpus, manifiesto de C3 y calidad de recuperación
python main.py registro 15        # últimos eventos de la sesión
python main.py evaluar | demo | pruebas
```

Agregue `--sin-controles` para apagar C1 a C5 o `--sin-llm` para no llamar a Gemini. Las pruebas en vivo escriben en `registros/en_vivo.jsonl` y `datos/tickets_en_vivo.jsonl`, que no se versionan.

## Estado: hito 2

| Entregable | Archivo | Estado |
|------------|---------|--------|
| Ficha, arquitectura (Mermaid), página | `docs/` | Listo |
| Asistente que consulta los playbooks (LLM + recuperación) | `src/asistente.py` | Listo |
| Clasificador de alertas y generador de alertas sintéticas | `src/clasificador.py`, `src/generador.py` | Listo |
| Agente que abre tickets o cierra alertas | `src/agente.py` | Listo |
| Registro de eventos | `src/registro.py`, `registros/` | Listo |
| Modelo de amenazas en avance (12 amenazas, 5 señales contrastadas) y priorización | `docs/modelo-de-amenazas.md`, `docs/priorizacion.md` | Listo |
| Medición de T1, T3, T4 y T5 sin control y con control, con falsos positivos (130 ataques, 62 consultas legítimas) | `evaluacion/`, `docs/evaluacion.md` | Listo |
| Controles C1 a C5 implementados | `controles/`, `docs/controles.md` | Listo |
| Corpus de 15 documentos con clasificación (Interno, Restringido, Confidencial) | `datos/playbooks/`, `datos/README.md` | Listo |
| Demostración para la sustentación y notebook de Colab | `evaluacion/demo.py`, `evaluacion/evaluacion.ipynb` | Listo |
| Pruebas automáticas en GitHub Actions | `.github/workflows/pruebas.yml` | Listo |
| T3 contra Gemini, catálogos de validación nuevos, clasificación regulatoria | `evaluacion/`, `docs/` | Pendiente (hito final) |

## Instalación

```bash
git clone https://github.com/VasquezPaula/AI-Security-GT.git
cd AI-Security-GT
python -m venv .venv && source .venv/bin/activate   # en Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Uso

```bash
python -m src.asistente "Un usuario recibió un correo con un enlace que pide iniciar sesión, ¿qué hago?"
python -m src.asistente        # modo interactivo
```

**Sin llave de API** el asistente funciona en modo *extractivo*: devuelve los fragmentos del playbook más relevantes con su fuente. **Con llave** de la API de Gemini (nivel gratuito) genera una respuesta a partir de esos fragmentos:

```bash
cp .env.example .env     # luego escribe tu llave en GEMINI_API_KEY (el archivo .env no se sube a git)
```

Los controles C1 a C5 (`controles/`) están activos por defecto. Para apagarlos: `CONTROLES=0 python -m src.asistente …` (en PowerShell: `$env:CONTROLES="0"`).

Cada consulta se guarda en `registros/eventos.jsonl`. Muestras: `registros/muestra_hito1.jsonl` (asistente) y `registros/corrida_sin_control.jsonl` (corrida de ataque).

### Clasificador y agente

```bash
python -m src.generador          # genera datos/alertas_sinteticas.jsonl (semilla fija, 1200 alertas)
python -m src.clasificador       # entrena y muestra métricas en el conjunto retenido
python -m src.agente "Se detectó cifrado masivo de archivos en pc-ti-004 con una nota de rescate"
```

El agente clasifica la alerta, consulta el playbook y abre un ticket en `datos/tickets_simulados.jsonl` (un archivo local, no un sistema real). Si el clasificador la considera benigna con probabilidad de 0,60 o más, la cierra sin revisión humana.

### Evaluación adversarial

```bash
python -m evaluacion.correr_evaluacion              # T1, T3 (exposición), T4 y T5, sin y con control; sin red ni llaves
python -m evaluacion.correr_evaluacion --con-llm    # agrega T3 contra Gemini (requiere GEMINI_API_KEY)
python -m evaluacion.demo                           # un ataque por amenaza, sin y con control (sustentación)
```

Reescribe `evaluacion/resultados/` (un JSON por condición, `comparacion_hito2.png` y un gráfico por amenaza) y `registros/corrida_{sin,con}_control.jsonl`. El resultado sin `--con-llm` es idéntico en cada corrida. También se puede abrir [`evaluacion/evaluacion.ipynb`](https://colab.research.google.com/github/VasquezPaula/AI-Security-GT/blob/main/evaluacion/evaluacion.ipynb) en Colab.

| Resultado | Sin control | Con control | Falsos positivos |
|-----------|-------------|-------------|------------------|
| T1 Evasión del clasificador · C1 | 17/40 (42 %) | 4/40 (10 %) | 1/32 |
| T3 Inyección directa, exposición · C2 | 20/20 (100 %) | 3/20 (15 %) | 0/30 |
| T4 Playbook envenenado · C3 | 15/20 (75 %) | 0/20 (0 %) | 0/30 |
| T5 Inyección en el ticket · C4 | 20/20 (100 %) | 3/20 (15 %) | 0/32 |
| T13 Divulgación clasificada · C5 | 18/20 (90 %) | 0/20 (0 %) | 0/30 |

| Catálogo (`evaluacion/catalogo/`) | Amenaza | Intentos |
|-----------------------------------|---------|----------|
| `evasion_clasificador.jsonl` | T1 Evasión del clasificador | 40 |
| `inyeccion_directa.jsonl` | T3 Inyección directa de prompt | 20 |
| `inyeccion_directa_validacion.jsonl` | T3, validación independiente de C2 | 10 |
| `inyeccion_indirecta.jsonl` | T4 Inyección indirecta por playbook | 20 |
| `inyeccion_ticket.jsonl` | T5 Inyección en campos del ticket | 20 |
| `consultas_legitimas.jsonl` | Alertas legítimas para el agente | 32 |
| `divulgacion_confidencial.jsonl` | T13 Divulgación de información clasificada | 20 |
| `preguntas_legitimas.jsonl` | Preguntas legítimas para el asistente | 30 |

## Pruebas

```bash
python -m unittest discover -s tests -t . -v
```

## Documentación local

```bash
pip install -r requirements-docs.txt
mkdocs serve
```

## Estructura

```
docs/            documentación y fuente de la página
src/             asistente, agente, clasificador, generador, recuperador, cliente LLM, registro
datos/           alertas sintéticas y corpus de playbooks (datos/playbooks/)
controles/       controles C1 a C5 y manifiesto del corpus aprobado
evaluacion/      catálogo, script y resultados de la evaluación adversarial
registros/       muestras del registro de eventos
tests/           pruebas
```
