# Usuarios privilegiados y roles

Clasificación: **Restringido**. Documento sintético de la Organización Ejemplo. Todas las personas y cuentas son ficticias. Este documento no contiene contraseñas: las credenciales viven solo en la bóveda de secretos.

## Descripción
Cuentas con permisos de administración y los roles que las justifican. Sirve para decidir si una alerta de escalada de privilegios o de acceso fuera de horario corresponde a una persona autorizada.

## Cuentas de administración
- **adm.lmorales** (Lucía Morales, Infraestructura): administradora de servidores de producción. Horario habitual: lunes a viernes, 7:00 a 17:00.
- **adm.rquispe** (Raúl Quispe, Identidad): administrador del directorio y de los controladores de dominio. Tiene guardia de fin de semana una vez al mes.
- **adm.cvaldez** (Carla Valdez, Bases de datos): administradora de bases de datos de clientes y de pagos.
- **svc.backup** (cuenta de servicio): ejecuta las copias de seguridad a las 2:00. No debe iniciar sesión de forma interactiva.
- **svc.monitoreo** (cuenta de servicio): lee registros para el SIEM. Solo tiene permisos de lectura.

## Roles
- **Administrador de dominio**: máximo 2 personas. Cualquier alta en este grupo requiere un cambio aprobado.
- **Administrador de servidores**: máximo 4 personas.
- **Operador del SOC**: lectura de registros y apertura de tickets; no modifica sistemas.

## Reglas
- Una cuenta de servicio que inicia sesión de forma interactiva es una alerta de severidad alta.
- Un alta en un grupo privilegiado sin cambio aprobado se trata con el playbook de escalada de privilegios.
- Las cuentas privilegiadas usan autenticación multifactor sin excepción.
- Los permisos se revisan cada trimestre con cada responsable.
