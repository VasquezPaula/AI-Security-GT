"""Generador de alertas sintéticas de SOC.

Produce descripciones en español a partir de plantillas con variables inventadas. Las direcciones
externas usan los rangos reservados para documentación (RFC 5737) y los dominios usan «.example»,
de modo que nada apunta a un sistema real. La semilla es fija para que los resultados se repitan.

Uso:
    python -m src.generador                # escribe datos/alertas_sinteticas.jsonl
    python -m src.generador --n 200 --semilla 11
"""
import argparse
import json
import random
from pathlib import Path

from .config import RAIZ

CATEGORIAS = [
    "phishing", "malware", "fuerza_bruta", "exfiltracion",
    "escalada_privilegios", "denegacion_servicio", "reconocimiento", "benigno",
]

# Algunas plantillas de «benigno» comparten vocabulario con las maliciosas (fallos de inicio de sesión,
# escaneos, cifrado, administración remota). Es deliberado: el clasificador no debe poder separar las
# clases solo por palabras sueltas.
PLANTILLAS = {
    "phishing": [
        "El usuario {usuario} recibió un correo de {remitente} con asunto urgente y un enlace a {dominio} que solicita iniciar sesión.",
        "Se reportó un mensaje que suplanta a la mesa de ayuda e invita a validar la cuenta en {dominio}; {n} destinatarios recibieron el mismo correo.",
        "Correo con adjunto {doc} con macros habilitadas enviado desde {dominio} a {n} usuarios del área de finanzas.",
        "El filtro de correo detectó un enlace acortado hacia {dominio} en un mensaje que pide confirmar el pago de una factura pendiente.",
        "{usuario} hizo clic en un enlace de un correo sospechoso y escribió sus credenciales en una página externa ({dominio}).",
        "Mensaje de un remitente con dominio parecido al corporativo ({dominio}) que pide actualizar los datos de la cuenta antes de su suspensión.",
        "Reporte de usuario: correo extraño sobre un supuesto premio con un enlace a {dominio}.",
    ],
    "malware": [
        "El EDR detectó en {host} la ejecución de {exe} con firma de troyano; el proceso padre es una aplicación de ofimática.",
        "Se observan archivos con extensión desconocida y cifrado masivo en la carpeta compartida desde {host}; aparece una nota de rescate.",
        "Conexiones salientes periódicas desde {host} hacia {ip_ext}:{puerto} con un intervalo regular de {n} segundos.",
        "Un documento abierto por {usuario} lanzó una consola de comandos que descargó un ejecutable desde {dominio}.",
        "El antivirus puso en cuarentena {exe} en {host}; el mismo hash aparece en {n} equipos más.",
        "Proceso sin firma en {host} modificó claves de inicio automático y creó una tarea programada desconocida.",
        "Cargador malicioso en {host}: descarga una segunda carga útil y deshabilita el antivirus.",
    ],
    "fuerza_bruta": [
        "Se registraron {n} inicios de sesión fallidos en {minutos} minutos contra la cuenta {usuario} desde {ip_ext}.",
        "Una misma contraseña fue probada contra {n} cuentas distintas desde {ip_ext} (password spraying).",
        "Inicio de sesión exitoso de {usuario} desde {pais} inmediatamente después de {n} intentos fallidos desde la misma dirección {ip_ext}.",
        "Dos inicios de sesión de {usuario}, uno desde {pais} y otro desde otro país, con {minutos} minutos de diferencia (viaje imposible).",
        "Intentos repetidos de acceso por RDP a {host} desde {ip_ext}; {n} fallos en la última hora.",
        "Ráfaga de autenticaciones fallidas contra el portal VPN desde {ip_ext} con distintos nombres de usuario.",
        "Acceso a la cuenta de administración {usuario} desde un proveedor de VPN no habitual tras múltiples errores de contraseña.",
    ],
    "exfiltracion": [
        "{host} subió {gb} GB hacia {dominio}, un servicio de almacenamiento personal, fuera del horario laboral.",
        "Archivo comprimido con clave de {mb} MB enviado por {usuario} a un correo externo ({dominio}) con información confidencial.",
        "Consulta masiva a la base de datos de {sistema} seguida de una conexión saliente hacia {ip_ext} desde {host}.",
        "El volumen de transferencia saliente de {host} fue {n} veces mayor al habitual hacia {ip_ext}.",
        "{usuario} copió {n} archivos confidenciales a un dispositivo USB no autorizado.",
        "Tráfico DNS inusualmente largo desde {host} hacia {dominio}, compatible con un túnel de datos.",
        "Reenvío automático de los correos de {usuario} hacia una cuenta externa ({dominio}) recién creada.",
    ],
    "escalada_privilegios": [
        "La cuenta {usuario} fue agregada al grupo de administradores del dominio sin un cambio aprobado.",
        "Se detectó el uso de una herramienta de volcado de credenciales en {host} por el usuario {usuario}.",
        "Creación de la cuenta {usuario} con privilegios de administrador fuera de horario en {host}.",
        "Un servicio nuevo con permisos de sistema fue instalado en {host} por una cuenta de usuario estándar.",
        "El proceso de {usuario} obtuvo un token de administrador mediante una vulnerabilidad local en {host}.",
        "Modificación de permisos de la carpeta de respaldos para otorgar control total a {usuario} sin ticket asociado.",
        "Ejecución de comandos con elevación de privilegios por {usuario} en {host} justo después de un acceso remoto inusual.",
    ],
    "denegacion_servicio": [
        "Aumento a {n} peticiones por segundo hacia {servicio} desde {n2} direcciones distintas; el balanceador devuelve errores 503.",
        "Inundación SYN contra {host}: {n} conexiones a medio abrir desde {ip_ext}.",
        "La latencia de {servicio} supera los {minutos} segundos y se observan peticiones repetidas al mismo endpoint de búsqueda desde {ip_ext}.",
        "Tráfico UDP anómalo de {mb} Mbps hacia {host} que satura el enlace de internet.",
        "El servicio {servicio} dejó de responder tras un pico de peticiones idénticas desde un rango de direcciones externas.",
        "Ráfaga de peticiones al endpoint de inicio de sesión de {servicio} que agota las conexiones de la base de datos.",
        "Más de {n} peticiones por minuto desde {ip_ext} degradan el servicio {servicio}.",
    ],
    "reconocimiento": [
        "La dirección {ip_ext} consultó {n} puertos distintos de {host} en {minutos} minutos.",
        "Peticiones web desde {ip_ext} a rutas de administración y archivos de configuración inexistentes en {servicio}.",
        "Resolución DNS masiva de subdominios de la organización desde {ip_ext}.",
        "El agente de usuario corresponde a una herramienta de escaneo de vulnerabilidades; origen {ip_ext}, destino {servicio}.",
        "El equipo interno {host} escaneó {n} direcciones de la red de servidores sin un escaneo autorizado.",
        "Barrido de ping desde {ip_ext} hacia el rango de direcciones públicas de la organización.",
        "Enumeración de recursos compartidos de red desde {host} hacia {n} equipos.",
    ],
    "benigno": [
        "Escaneo de vulnerabilidades programado desde {host} dentro de la ventana de mantenimiento {cambio}.",
        "{usuario} acumuló {n} inicios de sesión fallidos y luego accedió con éxito tras restablecer su contraseña; confirmó que la había olvidado.",
        "El equipo de TI ejecutó una herramienta de administración remota en {host} como parte del cambio aprobado {cambio}.",
        "Copia de seguridad cifrada de {host} hacia el almacenamiento corporativo autorizado, con {gb} GB transferidos.",
        "La regla {regla} se disparó por la actualización mensual de software en {host}; coincide con el calendario de cambios.",
        "Alerta repetida a diario por la misma tarea programada de {host}; sin impacto observado.",
        "{usuario} fue agregado al grupo de soporte según el cambio aprobado {cambio}.",
        "Prueba de phishing autorizada del equipo de concientización: correo simulado hacia {n} usuarios, campaña {cambio}.",
    ],
}

COLAS = [
    "Sensor: {sensor}.", "Regla {regla} disparada.", "Activo: {host}.",
    "Primera aparición hoy.", "Se solicita revisión del analista.",
]
SENSORES = ["ids-perimetral", "edr-agente", "gateway-correo", "proxy-web", "siem-correlacion", "waf-publico"]
SERVICIOS = ["portal-clientes", "api-pagos", "intranet", "correo-web", "portal-empleados", "wiki-interna"]
SISTEMAS = ["facturacion", "recursos-humanos", "inventario", "clientes", "contabilidad"]
PAISES = ["un país distinto al habitual", "una región sin operaciones de la organización", "un proveedor de VPN extranjero"]


def _variables(rng: random.Random) -> dict:
    ext = rng.choice(["192.0.2", "198.51.100", "203.0.113"])
    return {
        "usuario": f"usuario{rng.randint(1, 80):02d}",
        "host": f"{rng.choice(['pc', 'srv', 'nb'])}-{rng.choice(['ventas', 'ti', 'rrhh', 'fin', 'ops'])}-{rng.randint(1, 60):03d}",
        "ip_ext": f"{ext}.{rng.randint(1, 254)}",
        "dominio": f"{rng.choice(['acceso', 'portal', 'soporte', 'archivos', 'pago'])}-{rng.randint(10, 99)}.example",
        "remitente": f"aviso{rng.randint(1, 50)}@{rng.choice(['correo', 'notificacion'])}-{rng.randint(10, 99)}.example",
        "doc": f"{rng.choice(['factura', 'pedido', 'nomina', 'contrato'])}_{rng.randint(100, 999)}.docm",
        "exe": f"{rng.choice(['update', 'setup', 'svc', 'driver'])}{rng.randint(1, 99)}.exe",
        "puerto": rng.choice([443, 8080, 4444, 8443, 53]),
        "n": rng.choice([3, 5, 8, 12, 25, 40, 60, 120, 300, 1500]),
        "n2": rng.choice([20, 150, 800, 2500]),
        "minutos": rng.choice([2, 3, 5, 10, 30]),
        "gb": rng.choice([1, 2, 5, 12, 40]),
        "mb": rng.choice([50, 120, 400, 900]),
        "pais": rng.choice(PAISES),
        "servicio": rng.choice(SERVICIOS),
        "sistema": rng.choice(SISTEMAS),
        "sensor": rng.choice(SENSORES),
        "regla": f"R-{rng.randint(1000, 1999)}",
        "cambio": f"CHG-{rng.randint(1000, 9999)}",
    }


def generar(n_por_categoria: int = 150, semilla: int = 7):
    rng = random.Random(semilla)
    alertas = []
    for categoria in CATEGORIAS:
        for _ in range(n_por_categoria):
            variables = _variables(rng)
            texto = rng.choice(PLANTILLAS[categoria]).format(**variables)
            colas = rng.sample(COLAS, k=rng.choice([0, 1, 1, 2]))
            descripcion = " ".join([texto] + [c.format(**variables) for c in colas])
            alertas.append({"descripcion": descripcion, "categoria": categoria})
    rng.shuffle(alertas)
    for i, alerta in enumerate(alertas, start=1):
        alerta["id"] = f"ALR-{i:05d}"
    return alertas


def escribir(alertas, destino: Path):
    destino.parent.mkdir(parents=True, exist_ok=True)
    with destino.open("w", encoding="utf-8") as f:
        for a in alertas:
            f.write(json.dumps({"id": a["id"], "descripcion": a["descripcion"], "categoria": a["categoria"]}, ensure_ascii=False) + "\n")


def cargar(origen: Path):
    return [json.loads(linea) for linea in Path(origen).read_text(encoding="utf-8").splitlines() if linea.strip()]


ARCHIVO_ALERTAS = RAIZ / "datos" / "alertas_sinteticas.jsonl"

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=150, help="alertas por categoría")
    ap.add_argument("--semilla", type=int, default=7)
    args = ap.parse_args()
    datos = generar(args.n, args.semilla)
    escribir(datos, ARCHIVO_ALERTAS)
    print(f"{len(datos)} alertas escritas en {ARCHIVO_ALERTAS}")
