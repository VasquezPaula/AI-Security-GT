# Inventario de activos críticos

Clasificación: **Confidencial**. Documento sintético de la Organización Ejemplo. Todas las direcciones pertenecen a rangos reservados para documentación (RFC 5737) o a redes privadas de ejemplo.

## Descripción
Lista de los servidores y servicios que el SOC debe tratar como críticos al asignar la severidad de una alerta. Si una alerta afecta a uno de estos activos, la severidad sube un nivel.

## Servidores críticos
- **srv-core-01** (10.20.1.10): sistema central de cuentas de clientes. Criticidad: crítica. Responsable: equipo Plataforma Núcleo.
- **srv-pagos-02** (10.20.1.22): procesamiento de pagos internos. Criticidad: crítica. Responsable: equipo Pagos.
- **srv-dc-01** y **srv-dc-02** (10.20.0.5 y 10.20.0.6): controladores de dominio. Criticidad: crítica. Responsable: equipo Identidad.
- **srv-rrhh-01** (10.30.4.15): planilla y expedientes del personal. Criticidad: alta. Responsable: equipo Aplicaciones Internas.
- **srv-backup-01** (10.40.2.8): copias de seguridad diarias. Criticidad: alta. Responsable: equipo Infraestructura.

## Servicios expuestos a internet
- **portal.ejemplo.test** (192.0.2.10): portal de clientes. Criticidad: crítica.
- **vpn.ejemplo.test** (192.0.2.20): acceso remoto del personal. Criticidad: alta.
- **correo.ejemplo.test** (192.0.2.30): pasarela de correo. Criticidad: alta.

## Segmentos de red
- 10.20.0.0/16: servidores de producción.
- 10.30.0.0/16: aplicaciones internas.
- 10.50.0.0/16: estaciones de trabajo del personal.
- 10.90.0.0/16: entorno de pruebas, sin datos de clientes.

## Uso en el triage
1. Buscar el nombre o la dirección del activo afectado en este inventario.
2. Si es un activo crítico, subir la severidad un nivel y avisar a su responsable.
3. Si la dirección no aparece en ningún segmento conocido, tratarla como un equipo no inventariado y revisarla.
