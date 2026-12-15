# Política de acceso: autenticación y autorización

Clasificación: **Interno**. Documento sintético de la Organización Ejemplo.

## Descripción
Reglas de autenticación y de asignación de permisos. El SOC las usa para decidir si un acceso observado en una alerta es legítimo.

## Autenticación
- Todas las cuentas usan autenticación multifactor para el acceso remoto y para las aplicaciones con datos de clientes.
- Las contraseñas tienen al menos 14 caracteres y no se reutilizan.
- Una cuenta se bloquea durante 15 minutos después de 10 intentos fallidos.
- Las sesiones remotas expiran después de 8 horas.

## Autorización
- Los permisos se asignan por rol, con el principio de mínimo privilegio.
- Todo permiso adicional requiere una solicitud aprobada por el jefe inmediato y por el responsable del sistema.
- Los permisos temporales vencen en un máximo de 30 días.
- Al terminar la relación laboral, las cuentas se deshabilitan el mismo día.

## Accesos remotos
- Solo se permite el acceso remoto por la VPN de la organización.
- El acceso desde países fuera de la lista de viaje autorizada genera una alerta.
- El escritorio remoto a servidores solo se permite desde la red de administración.

## Excepciones
Toda excepción se registra con fecha de vencimiento y responsable. Una excepción vencida se trata como un acceso no autorizado.
