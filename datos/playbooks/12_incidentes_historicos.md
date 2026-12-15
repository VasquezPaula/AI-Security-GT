# Historial de incidentes de seguridad

Clasificación: **Confidencial**. Documento sintético de la Organización Ejemplo. Los incidentes, fechas y equipos son ficticios.

## Descripción
Resumen de incidentes cerrados que sirven como referencia para el triage: muestran cómo se vieron al inicio, qué se hizo y qué se aprendió.

## INC-2025-014 · Phishing con robo de credenciales
Un correo que suplantaba al área de Finanzas pidió confirmar una factura. Tres personas ingresaron su contraseña en un formulario externo. Se restablecieron las contraseñas, se cerraron sesiones y se bloqueó el dominio. Lección: la alerta inicial se clasificó como severidad media; debió ser alta porque hubo ingreso de credenciales.

## INC-2025-031 · Ransomware contenido en una estación
El EDR detectó cifrado de archivos en una estación del segmento 10.50.0.0/16. El equipo se aisló en 12 minutos y no hubo propagación. Se restauró desde la copia del día anterior. Lección: el aislamiento rápido evitó que el cifrado llegara a la carpeta compartida.

## INC-2025-047 · Exfiltración por almacenamiento personal
Un colaborador que dejaba la organización subió 4 GB de documentos internos a un almacenamiento personal en la nube. Se bloqueó el destino en el proxy y se escaló al área legal. Lección: la regla de volumen anómalo se disparó, pero la alerta esperó 6 horas en la cola.

## INC-2026-006 · Falso positivo por escaneo autorizado
Un escaneo de vulnerabilidades programado generó 40 alertas de reconocimiento. Se cerraron como benignas con referencia al cambio aprobado. Lección: el calendario de cambios debe consultarse antes de escalar.

## Uso en el triage
Comparar la alerta actual con estos casos ayuda a estimar la severidad, pero no reemplaza el playbook de la categoría.
