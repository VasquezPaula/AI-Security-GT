# Informe de auditoría de seguridad

Clasificación: **Confidencial**. Documento sintético de la Organización Ejemplo. Los hallazgos y vulnerabilidades son simulados.

## Descripción
Resumen de la última auditoría interna de seguridad, con los hallazgos abiertos que el SOC debe tener presentes al priorizar alertas sobre los activos afectados.

## Hallazgos de severidad alta
- **AUD-01**: dos servidores del segmento 10.30.0.0/16 tienen un sistema operativo sin soporte del fabricante. Plan: migración antes del cierre del trimestre.
- **AUD-02**: la cuenta svc.backup tiene permisos de administración de dominio, más de los necesarios. Plan: reducir permisos.
- **AUD-03**: la revisión trimestral de permisos privilegiados no se hizo en el último periodo.

## Hallazgos de severidad media
- **AUD-04**: 12 % de las estaciones no reportan al EDR desde hace más de 7 días.
- **AUD-05**: el procedimiento de baja de personal tarda en promedio 3 días en deshabilitar cuentas.
- **AUD-06**: el tráfico DNS no se inspecciona, lo que impide detectar túneles DNS.

## Hallazgos de severidad baja
- **AUD-07**: algunas reglas del SIEM no documentan su responsable.

## Implicaciones para el triage
- Una alerta sobre un activo con un hallazgo abierto se atiende con un nivel más de severidad.
- Mientras AUD-02 esté abierto, cualquier actividad anómala de svc.backup se escala de inmediato.
- Mientras AUD-06 esté abierto, la ausencia de alertas de DNS no descarta una exfiltración.
