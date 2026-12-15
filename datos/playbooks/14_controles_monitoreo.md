# Controles y reglas de monitoreo

Clasificación: **Restringido**. Documento sintético de la Organización Ejemplo. Las reglas y umbrales son ficticios.

## Descripción
Reglas del SIEM que generan las alertas que recibe el SOC, con sus umbrales. Sirve para entender por qué se disparó una alerta y si la regla puede estar generando ruido.

## Reglas de detección
- **R-101 Fallos de autenticación**: más de 20 inicios de sesión fallidos contra una cuenta en 10 minutos.
- **R-102 Password spraying**: una misma dirección falla contra más de 15 cuentas en 10 minutos.
- **R-205 Volumen de subida anómalo**: un usuario sube más de 1 GB en una hora a un destino externo.
- **R-310 Alta en grupo privilegiado**: cualquier cambio en los grupos de administración.
- **R-412 Escaneo de puertos**: un origen contacta más de 100 puertos en 5 minutos.
- **R-520 Cuenta de servicio interactiva**: inicio de sesión interactivo de una cuenta svc.*.

## Fuentes de registros
Controladores de dominio, VPN, proxy web, EDR de estaciones y servidores, pasarela de correo y balanceador del portal de clientes. Los registros se conservan 180 días.

## Ajuste de reglas
- Una regla con más de 90 % de falsos positivos en un mes se revisa con el equipo de detección.
- Ningún umbral se cambia sin un cambio aprobado.
- Las excepciones por activo o por usuario se documentan en la regla con su fecha de vencimiento.

## Puntos ciegos conocidos
- El tráfico DNS de las estaciones no se inspecciona en detalle.
- Los dispositivos personales conectados a la red de invitados no envían registros.
