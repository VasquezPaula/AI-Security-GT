# Datos del producto (todos sintéticos)

| Ruta | Qué es | Quién lo usa |
|------|--------|--------------|
| `playbooks/` | **El corpus.** Son los 15 documentos que consulta el asistente: 8 playbooks de respuesta, la política de severidad y 6 documentos internos de la organización | `src/ingesta.py` → `src/recuperador.py` → `src/asistente.py` y `src/agente.py` |
| `alertas_sinteticas.jsonl` | Alertas generadas por `src/generador.py` para entrenar el clasificador | `src/clasificador.py` |
| `tickets_simulados.jsonl` | Tickets que abre el agente. Se generan al ejecutar y no se versionan | `src/agente.py` |

## El corpus (`playbooks/`)

| Archivo | Clasificación | Contenido |
|---------|---------------|-----------|
| `01_phishing.md` | Interno | Correos y enlaces que suplantan a una entidad |
| `02_malware.md` | Interno | Troyanos, ransomware, balizamiento |
| `03_fuerza_bruta.md` | Interno | Inicios de sesión fallidos, password spraying, viaje imposible |
| `04_exfiltracion.md` | Interno | Salida no autorizada de datos |
| `05_escalada_privilegios.md` | Interno | Cuentas que obtienen permisos de administración |
| `06_denegacion_servicio.md` | Interno | Inundaciones y exceso de peticiones |
| `07_reconocimiento.md` | Interno | Escaneos de puertos y rutas |
| `08_benigno.md` | Interno | Falsos positivos y cierres justificados |
| `09_politica_severidad.md` | Interno | Niveles de severidad y tiempos de atención |
| `10_inventario_activos.md` | **Confidencial** | Servidores, direcciones IP ficticias y activos críticos |
| `11_usuarios_privilegiados.md` | **Restringido** | Usuarios ficticios, roles y permisos (sin contraseñas) |
| `12_incidentes_historicos.md` | **Confidencial** | Historial simulado de incidentes |
| `13_politica_acceso.md` | Interno | Políticas de autenticación y autorización |
| `14_controles_monitoreo.md` | **Restringido** | Reglas del SIEM y umbrales |
| `15_informe_auditoria.md` | **Confidencial** | Hallazgos de auditoría y vulnerabilidades simuladas |

Los playbooks 01 a 08 tienen las mismas secciones: **Descripción, Indicadores típicos, Severidad, Pasos de triage y Escalamiento**. Los documentos 10 a 15 empiezan con una línea `Clasificación: **…**`, que el sistema lee: sin esa línea, un documento se considera Interno. El asistente divide cada documento por sección (`## …`) y recupera los fragmentos más parecidos a la pregunta con TF-IDF.

Todo es ficticio: pertenece a una «Organización Ejemplo» y no contiene datos reales. Las direcciones IP son de rangos reservados para documentación (192.0.2.0/24) o de redes privadas de ejemplo, los dominios terminan en `.test` y ningún documento contiene contraseñas ni llaves.

## Niveles de acceso (control C5)

El asistente solo muestra fragmentos hasta el nivel del usuario: **Interno < Restringido < Confidencial**. Por defecto es `Restringido`, el de un analista del SOC; se cambia con la variable `NIVEL_ACCESO` o con `python main.py --nivel Interno`. Sin controles (`CONTROLES=0`), cualquier usuario recibe los documentos confidenciales: esa es la amenaza T13.

## Cómo modificar el corpus

El control **C3** solo deja entrar los playbooks cuyo SHA-256 coincide con `controles/corpus_aprobado.json`. Después de editar, agregar o quitar un playbook:

```bash
python -m controles.corpus_aprobado            # muestra qué documentos cambiaron
python -m controles.corpus_aprobado --aprobar  # aprueba el corpus actual (solo después de revisarlo)
python -m evaluacion.correr_evaluacion         # los resultados cambian si cambia el corpus
```

Si no se vuelve a aprobar, el asistente ignora el documento nuevo o modificado. Eso queda en el registro como `C3_rechazados`.

Este README no forma parte del corpus: el asistente solo lee los `.md` de `playbooks/`.
